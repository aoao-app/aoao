//! In-memory host implementations: storage, keystore, transport, clock, random.
//!
//! Test infrastructure, not product code: scenario tests drive `ao-client-core`
//! with these, and the transport simulates any number of access points with
//! per-endpoint outage injection, so delivery, retry and AP switching all run
//! without sockets or disks.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use ao_client_core::host::{
    snippet, Append, Clock, ContactRow, Endpoint, Error, EventRow, Keystore, MediaRow, MessageHit,
    MessageIndexRow, Objects, OutboxRow, PullPage, PushReply, Random, RoomAck, RoomDeviceRow,
    RoomRow, Storage, Transport, TransportError, TransportResult,
};
use ao_core::blob::{BlobUpload, ChunkError, BLOB_CHUNK_BYTES};
use ao_core::event;
use ao_core::identity::DeviceCert;
use ao_core::wire::{
    BlobGet, BlobPut, BlobReply, Credential, CredentialReply, Join, JoinReply, PeerQuery,
    PendingJoinRow, PendingJoins, PendingJoinsReply, Pull, PullAck, Push, RoomHead, RoomHeadReply,
    RoomPull, RoomPush, TypingNotice,
};

pub type Key32 = [u8; 32];

// ---------------------------------------------------------------- storage

#[derive(Default)]
struct State {
    meta: HashMap<String, Vec<u8>>,
    events: Vec<EventRow>,
    contacts: HashMap<Key32, ContactRow>,
    sessions: HashMap<Key32, (Vec<Vec<u8>>, u64)>,
    rooms: HashMap<Key32, RoomRow>,
    /// (room, device) → row, so a re-announcement replaces and an older one
    /// cannot roll the KeyPackage back.
    room_devices: HashMap<(Key32, Key32), RoomDeviceRow>,
    outbox: HashMap<u64, OutboxRow>,
    next_outbox: u64,
    credentials: HashMap<(String, Key32), (Vec<u8>, u64)>,
    /// object_hash → media row (§9).
    media: HashMap<Key32, MediaRow>,
    /// event_id → indexed plaintext, the local search corpus.
    message_index: HashMap<Key32, MessageIndexRow>,
}

#[derive(Default)]
pub struct MemStorage {
    state: Mutex<State>,
}

impl MemStorage {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Storage for MemStorage {
    fn schema_version(&self) -> Result<u32, Error> {
        Ok(1)
    }

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.lock().meta.get(key).cloned())
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.lock().meta.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn head(&self, writer: &Key32) -> Result<u64, Error> {
        let s = self.lock();
        Ok(s.events
            .iter()
            .filter(|e| &e.writer == writer)
            .map(|e| e.seq + 1)
            .max()
            .unwrap_or(0))
    }

    fn put_event(&self, row: &EventRow) -> Result<Append, Error> {
        let mut s = self.lock();
        if let Some(existing) = s
            .events
            .iter()
            .find(|e| e.writer == row.writer && e.seq == row.seq)
        {
            return Ok(if existing.id == row.id {
                Append::Duplicate
            } else {
                Append::Fork
            });
        }
        // seq is device-wide across direct messages and room events, so a hole
        // is a seq used on another channel, not corruption. Accept it.
        s.events.push(row.clone());
        Ok(Append::Applied)
    }

    fn events(&self, writer: &Key32, from_seq: u64, limit: usize) -> Result<Vec<EventRow>, Error> {
        let s = self.lock();
        let mut out: Vec<EventRow> = s
            .events
            .iter()
            .filter(|e| &e.writer == writer && e.seq >= from_seq)
            .cloned()
            .collect();
        out.sort_by_key(|e| e.seq);
        out.truncate(limit);
        Ok(out)
    }

    fn writers(&self) -> Result<Vec<(Key32, u64)>, Error> {
        let s = self.lock();
        let mut map: HashMap<Key32, u64> = HashMap::new();
        for e in &s.events {
            let entry = map.entry(e.writer).or_insert(0);
            *entry = (*entry).max(e.seq + 1);
        }
        let mut out: Vec<(Key32, u64)> = map.into_iter().collect();
        out.sort_by_key(|a| a.0);
        Ok(out)
    }

    fn recent_events(&self, limit: usize) -> Result<Vec<EventRow>, Error> {
        let s = self.lock();
        let mut out: Vec<EventRow> = s
            .events
            .iter()
            .filter(|e| e.room.is_none())
            .cloned()
            .collect();
        // Same order as `direct_events_before` (received_at, then id): a pull
        // stamps a batch with one received_at, and the first screen's last row
        // has to be a cursor the pager can continue from.
        out.sort_by(|a, b| {
            b.received_at
                .cmp(&a.received_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        out.truncate(limit);
        Ok(out)
    }

    fn direct_events_before(
        &self,
        limit: usize,
        before_received_at: u64,
        before_id: &Key32,
    ) -> Result<Vec<EventRow>, Error> {
        let s = self.lock();
        let mut out: Vec<EventRow> = s
            .events
            .iter()
            .filter(|e| e.room.is_none())
            // Strictly below the cursor in the newest-first order the SQLite
            // backend uses (received_at, then id descending).
            .filter(|e| (e.received_at, e.id) < (before_received_at, *before_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.received_at
                .cmp(&a.received_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        out.truncate(limit);
        Ok(out)
    }

    fn put_contact(&self, row: &ContactRow) -> Result<(), Error> {
        self.lock().contacts.insert(row.member, row.clone());
        Ok(())
    }

    fn contact(&self, member: &Key32) -> Result<Option<ContactRow>, Error> {
        Ok(self.lock().contacts.get(member).cloned())
    }

    fn contacts(&self) -> Result<Vec<ContactRow>, Error> {
        Ok(self.lock().contacts.values().cloned().collect())
    }

    fn put_session(&self, peer: &Key32, ap_set: &[Vec<u8>], epoch: u64) -> Result<(), Error> {
        self.lock().sessions.insert(*peer, (ap_set.to_vec(), epoch));
        Ok(())
    }

    fn session(&self, peer: &Key32) -> Result<Option<(Vec<Vec<u8>>, u64)>, Error> {
        Ok(self.lock().sessions.get(peer).cloned())
    }

    fn put_room(&self, row: &RoomRow) -> Result<(), Error> {
        self.lock().rooms.insert(row.room_id, row.clone());
        Ok(())
    }

    fn room(&self, room_id: &Key32) -> Result<Option<RoomRow>, Error> {
        Ok(self.lock().rooms.get(room_id).cloned())
    }

    fn rooms(&self) -> Result<Vec<RoomRow>, Error> {
        Ok(self.lock().rooms.values().cloned().collect())
    }

    fn room_events(&self, room_id: &Key32, limit: usize) -> Result<Vec<EventRow>, Error> {
        let mut out = self.room_log(room_id)?;
        out.truncate(limit);
        Ok(out)
    }

    fn room_events_before(
        &self,
        room_id: &Key32,
        limit: usize,
        before_writer: &Key32,
        before_seq: u64,
    ) -> Result<Vec<EventRow>, Error> {
        let mut out: Vec<EventRow> = self
            .room_log(room_id)?
            .into_iter()
            .filter(|e| (e.writer, e.seq) < (*before_writer, before_seq))
            .collect();
        // Keep the window that ends right before the cursor, in log order.
        let start = out.len().saturating_sub(limit);
        out.drain(..start);
        Ok(out)
    }

    fn room_log(&self, room_id: &Key32) -> Result<Vec<EventRow>, Error> {
        let s = self.lock();
        let mut out: Vec<EventRow> = s
            .events
            .iter()
            .filter(|e| e.room.as_ref() == Some(room_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.writer.cmp(&b.writer).then(a.seq.cmp(&b.seq)));
        Ok(out)
    }

    fn room_writers(&self, room_id: &Key32) -> Result<Vec<(Key32, u64)>, Error> {
        let s = self.lock();
        let mut map: HashMap<Key32, u64> = HashMap::new();
        for e in &s.events {
            if e.room.as_ref() != Some(room_id) {
                continue;
            }
            let entry = map.entry(e.writer).or_insert(0);
            *entry = (*entry).max(e.seq + 1);
        }
        let mut out: Vec<(Key32, u64)> = map.into_iter().collect();
        out.sort_by_key(|a| a.0);
        Ok(out)
    }

    fn put_room_device(&self, row: &RoomDeviceRow) -> Result<(), Error> {
        let mut s = self.lock();
        let slot = s
            .room_devices
            .entry((row.room, row.device))
            .or_insert_with(|| row.clone());
        if row.seq > slot.seq {
            *slot = row.clone();
        }
        Ok(())
    }

    fn room_device_rows(&self, room_id: &Key32) -> Result<Vec<RoomDeviceRow>, Error> {
        let s = self.lock();
        let mut out: Vec<RoomDeviceRow> = s
            .room_devices
            .values()
            .filter(|r| &r.room == room_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.member.cmp(&b.member).then(a.device.cmp(&b.device)));
        Ok(out)
    }

    fn enqueue(
        &self,
        event_raw: &[u8],
        recipient: &Key32,
        targets: &[Vec<u8>],
        now: u64,
        room: Option<&Key32>,
    ) -> Result<u64, Error> {
        let mut s = self.lock();
        s.next_outbox += 1;
        let id = s.next_outbox;
        s.outbox.insert(
            id,
            OutboxRow {
                id,
                event_raw: event_raw.to_vec(),
                recipient: *recipient,
                targets: targets.to_vec(),
                attempts: 0,
                next_try_at: now,
                room: room.copied(),
            },
        );
        Ok(id)
    }

    fn due(&self, now: u64, limit: usize) -> Result<Vec<OutboxRow>, Error> {
        let s = self.lock();
        let mut out: Vec<OutboxRow> = s
            .outbox
            .values()
            .filter(|r| r.next_try_at <= now)
            .cloned()
            .collect();
        out.sort_by_key(|r| r.id);
        out.truncate(limit);
        Ok(out)
    }

    fn reschedule(&self, id: u64, attempts: u32, next_try_at: u64) -> Result<(), Error> {
        if let Some(row) = self.lock().outbox.get_mut(&id) {
            row.attempts = attempts;
            row.next_try_at = next_try_at;
        }
        Ok(())
    }

    fn remove(&self, id: u64) -> Result<(), Error> {
        self.lock().outbox.remove(&id);
        Ok(())
    }

    fn outbox_len(&self) -> Result<u64, Error> {
        Ok(self.lock().outbox.len() as u64)
    }

    fn outbox_rows(&self, limit: usize) -> Result<Vec<OutboxRow>, Error> {
        let s = self.lock();
        let mut out: Vec<OutboxRow> = s.outbox.values().cloned().collect();
        out.sort_by_key(|r| r.id);
        out.truncate(limit);
        Ok(out)
    }

    fn put_credential(
        &self,
        kind: &str,
        member: &Key32,
        _ap_id: &Key32,
        raw: &[u8],
        expires_at: u64,
    ) -> Result<(), Error> {
        self.lock()
            .credentials
            .insert((kind.to_owned(), *member), (raw.to_vec(), expires_at));
        Ok(())
    }

    fn credential(&self, kind: &str, member: &Key32) -> Result<Option<(Vec<u8>, u64)>, Error> {
        Ok(self
            .lock()
            .credentials
            .get(&(kind.to_owned(), *member))
            .cloned())
    }

    fn put_media(&self, row: &MediaRow) -> Result<(), Error> {
        let mut s = self.lock();
        let entry = s
            .media
            .entry(row.object_hash)
            .or_insert_with(|| row.clone());
        // Keep what makes the object usable: a later re-read of the same
        // message must not drop a key or a fetched plaintext.
        entry.size = row.size;
        entry.mime = row.mime.clone();
        entry.key_blob = row.key_blob.clone();
        entry.manifest = row.manifest.clone();
        if row.key.is_some() {
            entry.key = row.key.clone();
        }
        Ok(())
    }

    fn media(&self, object_hash: &Key32) -> Result<Option<MediaRow>, Error> {
        Ok(self.lock().media.get(object_hash).cloned())
    }

    fn set_media_path(&self, object_hash: &Key32, path: &str) -> Result<(), Error> {
        if let Some(row) = self.lock().media.get_mut(object_hash) {
            row.path = Some(path.to_string());
        }
        Ok(())
    }

    fn put_message_index(&self, row: &MessageIndexRow) -> Result<(), Error> {
        self.lock().message_index.insert(row.event_id, row.clone());
        Ok(())
    }

    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<MessageHit>, Error> {
        if query.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        // Same rule as the SQLite store: a plain substring, case-insensitive.
        let needle = query.to_lowercase();
        let s = self.lock();
        let mut hits: Vec<MessageHit> = s
            .message_index
            .values()
            .filter(|row| row.text.to_lowercase().contains(&needle))
            .map(|row| MessageHit {
                kind: row.kind,
                session_id: row.session_id,
                event_id: row.event_id,
                snippet: snippet(&row.text, query),
                sent_at: row.sent_at,
            })
            .collect();
        hits.sort_by(|a, b| {
            b.sent_at
                .cmp(&a.sent_at)
                .then_with(|| b.event_id.cmp(&a.event_id))
        });
        hits.truncate(limit);
        Ok(hits)
    }
}

/// Plaintext objects in memory (§9): locators are `mem:<hex>` keys.
#[derive(Default)]
pub struct MemObjects {
    objects: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemObjects {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Objects for MemObjects {
    fn put(&self, object_hash: &Key32, plaintext: &[u8]) -> Result<String, Error> {
        let locator = format!("mem:{}", hex(object_hash));
        self.objects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(locator.clone(), plaintext.to_vec());
        Ok(locator)
    }

    fn get(&self, locator: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .objects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(locator)
            .cloned())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------- keystore

#[derive(Default)]
pub struct MemKeystore {
    secrets: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemKeystore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed a secret before the client opens (tests only).
    pub fn preload(&self, name: &str, secret: &[u8]) {
        self.secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_owned(), secret.to_vec());
    }
}

impl Keystore for MemKeystore {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned())
    }

    fn store(&self, name: &str, secret: &[u8]) -> Result<(), Error> {
        self.secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_owned(), secret.to_vec());
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        self.secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        Ok(())
    }
}

// ----------------------------------------------------------------- clocks

#[derive(Default)]
pub struct FixedClock {
    now: AtomicU64,
}

impl FixedClock {
    pub fn new(now: u64) -> Self {
        Self {
            now: AtomicU64::new(now),
        }
    }

    pub fn set(&self, now: u64) {
        self.now.store(now, Ordering::SeqCst);
    }

    pub fn advance(&self, secs: u64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Deterministic filler: a counter mixed into every byte. Good enough for
/// seeds in tests; never use it in production.
#[derive(Default)]
pub struct CounterRandom {
    counter: AtomicU64,
}

impl CounterRandom {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Random for CounterRandom {
    fn fill(&self, buf: &mut [u8]) {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((n as usize).wrapping_mul(31).wrapping_add(i) & 0xff) as u8;
        }
    }
}

// -------------------------------------------------------------- transport

#[derive(Default)]
struct RoomAp {
    treaty: Option<Vec<u8>>,
    /// (writer, seq) -> raw
    events: HashMap<(Key32, u64), Vec<u8>>,
    order: Vec<(Key32, u64)>,
}

#[derive(Default)]
struct Ap {
    /// recipient -> (writer, seq) -> raw
    inbox: HashMap<Key32, HashMap<(Key32, u64), Vec<u8>>>,
    rooms: HashMap<Key32, RoomAp>,
    peers: HashSet<Key32>,
    /// member -> attachment expiry (§10.6), what this AP will answer for.
    attachments: HashMap<Key32, u64>,
    /// member -> (new endpoints, expiry) migration pointer (§10.6).
    redirects: HashMap<Key32, (Vec<Vec<u8>>, u64)>,
    /// room -> cached join presentations (§10.4). Filled by tests through
    /// [`MemTransport::set_pending`]; the transport only echoes them.
    pending: HashMap<Key32, Vec<PendingJoinRow>>,
    /// token_hash -> the answer this access point gives to a JOIN (§10.4).
    /// Seeded through [`MemTransport::set_join_reply`].
    join_replies: HashMap<Key32, JoinReply>,
    /// object_hash -> opaque body (§9.3), what BLOB_GET answers with.
    blobs: HashMap<Key32, Vec<u8>>,
    /// (uploading device, object_hash) -> chunks assembled so far (§2.4). The
    /// test double keeps unfinished uploads exactly like the access point does:
    /// nothing is stored until the chunk flagged `last`, and an interrupted
    /// transfer is never readable.
    uploads: HashMap<(Key32, Key32), BlobUpload>,
    /// recipient -> typing signals queued for its next pull (§5.6), as
    /// `(frame kind, canonical typing_signal bytes)`. Nothing here is an event:
    /// the in-memory access point keeps them only until they are pulled.
    typing: HashMap<Key32, Vec<(u64, Vec<u8>)>>,
}

#[derive(Default)]
struct MemState {
    aps: HashMap<Vec<u8>, Ap>,
    down: HashSet<Vec<u8>>,
    /// Last ROOM_PULL each endpoint received, so tests can assert the cursors
    /// a client actually asked with (§8.3 / §16 G4).
    room_pulls: HashMap<Vec<u8>, RoomPull>,
    /// Last JOIN each endpoint received (§10.4), so tests can assert what the
    /// client actually presented.
    joins: HashMap<Vec<u8>, Join>,
    /// BLOB_GET calls served, so a test can prove a cached object was not
    /// fetched again.
    blob_gets: usize,
    /// BLOB_PUT calls received, and how many may succeed before this transport
    /// starts answering `Transient` — the way a dropped connection interrupts a
    /// chunked upload mid-object.
    blob_puts: usize,
    blob_put_budget: Option<usize>,
    /// TYPING/TYPING_STOP frames the transport received, so a test can prove a
    /// typist throttles instead of sending one frame per keystroke.
    typing_frames: usize,
}

#[derive(Default)]
pub struct MemTransport {
    state: Mutex<MemState>,
}

impl MemTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Make an endpoint unreachable (network outage, node down).
    pub fn down(&self, endpoint: &[u8]) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .down
            .insert(endpoint.to_vec());
    }

    pub fn up(&self, endpoint: &[u8]) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .down
            .remove(endpoint);
    }

    /// Attachment expiry one access point recorded for `member` (§10.6).
    pub fn attachment_expires(&self, endpoint: &[u8], member: &Key32) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aps
            .get(endpoint)
            .and_then(|a| a.attachments.get(member).copied())
    }

    /// Migration pointer one access point holds for `member` (§10.6).
    pub fn redirect_of(&self, endpoint: &[u8], member: &Key32) -> Option<(Vec<Vec<u8>>, u64)> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aps
            .get(endpoint)
            .and_then(|a| a.redirects.get(member).cloned())
    }

    /// Number of events one access point holds for one recipient.
    pub fn inbox_len(&self, endpoint: &[u8], recipient: &Key32) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aps
            .get(endpoint)
            .and_then(|a| a.inbox.get(recipient))
            .map(|m| m.len())
            .unwrap_or(0)
    }

    pub fn room_len(&self, endpoint: &[u8], room_id: &Key32) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aps
            .get(endpoint)
            .and_then(|a| a.rooms.get(room_id))
            .map(|r| r.order.len())
            .unwrap_or(0)
    }

    /// The last ROOM_PULL one endpoint received: the cursors a client actually
    /// asked with, not the ones the test expected it to ask with.
    pub fn last_room_pull(&self, endpoint: &[u8]) -> Option<RoomPull> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .room_pulls
            .get(endpoint)
            .cloned()
    }

    /// Seed one access point's pending-join cache (§10.4), as if the
    /// presenters had already sent JOIN frames to it.
    pub fn set_pending(&self, endpoint: &[u8], room_id: Key32, rows: Vec<PendingJoinRow>) {
        self.lock()
            .aps
            .entry(endpoint.to_vec())
            .or_default()
            .pending
            .insert(room_id, rows);
    }

    /// Seed the answer one access point gives when `token_hash` is presented
    /// (§10.4). A token without a seeded answer is refused, as a grant the AP
    /// never saw would be.
    pub fn set_join_reply(&self, endpoint: &[u8], token_hash: Key32, reply: JoinReply) {
        self.lock()
            .aps
            .entry(endpoint.to_vec())
            .or_default()
            .join_replies
            .insert(token_hash, reply);
    }

    /// The last JOIN one endpoint received, so a test can check the presented
    /// profile, requester and token hash instead of trusting the caller.
    pub fn last_join(&self, endpoint: &[u8]) -> Option<Join> {
        self.lock().joins.get(endpoint).cloned()
    }

    /// BLOB_GET calls served so far. A second `fetch_media` that hits the local
    /// cache must not move this number.
    pub fn blob_gets(&self) -> usize {
        self.lock().blob_gets
    }

    /// How many complete objects one access point holds (§9.3). A chunked upload
    /// that never finished must not move this number.
    pub fn stored_blobs(&self, endpoint: &[u8]) -> usize {
        self.lock()
            .aps
            .get(endpoint)
            .map(|ap| ap.blobs.len())
            .unwrap_or(0)
    }

    /// Let the first `budget` BLOB_PUT calls through, then answer `Transient`
    /// until the injection is cleared. Models a connection that drops part-way
    /// through a chunked upload.
    pub fn fail_blob_put_after(&self, budget: Option<usize>) {
        self.lock().blob_put_budget = budget;
    }

    /// BLOB_PUT frames received so far, so a test can see how many chunks a
    /// retransmission actually re-sent.
    pub fn blob_puts(&self) -> usize {
        self.lock().blob_puts
    }

    /// TYPING/TYPING_STOP frames received so far (one per `Transport::typing`
    /// call, whatever the number of access points it was aimed at).
    pub fn typing_frames(&self) -> usize {
        self.lock().typing_frames
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Transport for MemTransport {
    fn push(&self, ep: &Endpoint, _cert: &DeviceCert, push: &Push) -> TransportResult<PushReply> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        let ap = s.aps.entry(ep.bytes.clone()).or_default();
        let inbox = ap.inbox.entry(push.recipient).or_default();
        let mut reply = PushReply::default();
        for raw in &push.events {
            let Ok(d) = event::decode_and_verify(raw) else {
                return Err(TransportError::Fatal("bad event".into()));
            };
            inbox.insert((d.event.writer, d.event.seq), raw.clone());
            reply.accepted.push((d.event.writer, d.event.seq));
        }
        reply.delivered = true;
        Ok(reply)
    }

    fn pull(&self, ep: &Endpoint, _cert: &DeviceCert, pull: &Pull) -> TransportResult<PullPage> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        // Typing is taken from the queue even when the inbox is empty: a
        // receiver pulls for both, and consuming it once is the contract.
        let typing = s
            .aps
            .get_mut(&ep.bytes)
            .and_then(|ap| ap.typing.remove(&pull.recipient))
            .unwrap_or_default();
        let Some(ap) = s.aps.get(&ep.bytes) else {
            return Ok(PullPage {
                events: Vec::new(),
                typing,
            });
        };
        let Some(inbox) = ap.inbox.get(&pull.recipient) else {
            return Ok(PullPage {
                events: Vec::new(),
                typing,
            });
        };
        let cursors: HashMap<Key32, u64> = pull.cursors.iter().copied().collect();
        let mut out: Vec<((Key32, u64), Vec<u8>)> = inbox
            .iter()
            .filter(|((w, seq), _)| *seq >= cursors.get(w).copied().unwrap_or(0))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        out.sort_by_key(|a| a.0);
        Ok(PullPage {
            events: out.into_iter().map(|(_, raw)| raw).collect(),
            typing,
        })
    }

    fn typing(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        notice: &TypingNotice,
    ) -> TransportResult<()> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        let Ok(signal) = notice.signal.to_bytes() else {
            return Err(TransportError::Fatal("bad typing signal".into()));
        };
        s.typing_frames += 1;
        let ap = s.aps.entry(ep.bytes.clone()).or_default();
        for to in &notice.to {
            if *to == notice.signal.member {
                continue;
            }
            ap.typing
                .entry(*to)
                .or_default()
                .push((notice.kind, signal.clone()));
        }
        Ok(())
    }

    fn pull_ack(&self, ep: &Endpoint, _cert: &DeviceCert, ack: &PullAck) -> TransportResult<u64> {
        if self.lock().down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        // The in-memory access point keeps everything; the acknowledgement is
        // recorded nowhere because nothing is deleted in tests.
        let _ = ack;
        Ok(0)
    }

    fn room_push(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        push: &RoomPush,
    ) -> TransportResult<RoomAck> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        let ap = s.aps.entry(ep.bytes.clone()).or_default();
        let room = ap.rooms.entry(push.room_id).or_default();
        if let Some(t) = &push.treaty {
            room.treaty = Some(t.clone());
        }
        let mut ack = RoomAck::default();
        for raw in &push.events {
            let Ok(d) = event::decode_and_verify(raw) else {
                return Err(TransportError::Fatal("bad room event".into()));
            };
            let key = (d.event.writer, d.event.seq);
            if room.events.insert(key, raw.clone()).is_none() {
                room.order.push(key);
            }
            ack.accepted.push(key);
        }
        Ok(ack)
    }

    fn room_pull(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> TransportResult<PullPage> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        s.room_pulls.insert(ep.bytes.clone(), pull.clone());
        let typing = s
            .aps
            .get_mut(&ep.bytes)
            .and_then(|a| a.typing.remove(&cert.identity_pub))
            .unwrap_or_default();
        let Some(room) = s
            .aps
            .get(&ep.bytes)
            .and_then(|a| a.rooms.get(&pull.room_id))
        else {
            return Ok(PullPage {
                events: Vec::new(),
                typing,
            });
        };
        let cursors: HashMap<Key32, u64> = pull.cursors.iter().copied().collect();
        let mut out = Vec::new();
        for (w, seq) in &room.order {
            if *seq >= cursors.get(w).copied().unwrap_or(0) {
                if let Some(raw) = room.events.get(&(*w, *seq)) {
                    out.push(raw.clone());
                }
            }
        }
        Ok(PullPage {
            events: out,
            typing,
        })
    }

    fn peer_query(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        q: &PeerQuery,
    ) -> TransportResult<bool> {
        let s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        Ok(s.aps
            .get(&ep.bytes)
            .map(|a| a.peers.contains(&q.ap_id))
            .unwrap_or(false))
    }

    /// Test double for ROOM_HEAD (§11.3): tree_size is the number of stored
    /// events; root and epoch are placeholders because the core only ranks
    /// sources by size.
    fn room_head(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        head: &RoomHead,
    ) -> TransportResult<RoomHeadReply> {
        let s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        let Some(room) = s
            .aps
            .get(&ep.bytes)
            .and_then(|a| a.rooms.get(&head.room_id))
        else {
            return Err(TransportError::Fatal("no such room".into()));
        };
        Ok(RoomHeadReply {
            tree_size: room.order.len() as u64,
            root: [0; 32],
            epoch: 0,
        })
    }

    /// Test double for CREDENTIAL (§10.6): record what this access point was
    /// told, so the client-side rotation flow can be asserted end to end.
    fn credential(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        cred: &Credential,
    ) -> TransportResult<CredentialReply> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        let ap = s.aps.entry(ep.bytes.clone()).or_default();
        match cred.kind {
            0 => {
                let att = ao_core::credentials::Attachment::from_bytes(&cred.body)
                    .map_err(|_| TransportError::Fatal("attachment".into()))?;
                ap.attachments.insert(att.member, att.expires_at);
                Ok(CredentialReply {
                    expires_at: att.expires_at,
                })
            }
            1 => {
                let red = ao_core::credentials::Redirect::from_bytes(&cred.body)
                    .map_err(|_| TransportError::Fatal("redirect".into()))?;
                ap.redirects
                    .insert(red.member, (red.new_ap_endpoint.clone(), red.expires_at));
                Ok(CredentialReply {
                    expires_at: red.expires_at,
                })
            }
            _ => Err(TransportError::Fatal("credential kind".into())),
        }
    }

    /// Test double for PENDING_JOINS (§10.4): echo the seeded cache of this
    /// access point, oldest first, capped by the request's limit.
    fn pending_joins(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        request: &PendingJoins,
    ) -> TransportResult<PendingJoinsReply> {
        let s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        let mut rows = s
            .aps
            .get(&ep.bytes)
            .and_then(|a| a.pending.get(&request.room_id))
            .cloned()
            .unwrap_or_default();
        rows.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.request_id.cmp(&b.request_id))
        });
        if let Some(limit) = request.limit {
            rows.truncate(limit as usize);
        }
        Ok(PendingJoinsReply {
            room_id: request.room_id,
            rows,
        })
    }

    /// Test double for JOIN (§10.4): record the presentation, then answer from
    /// the seeded per-token reply. An unseeded token is refused like a grant
    /// this access point never received.
    fn join(&self, ep: &Endpoint, _cert: &DeviceCert, join: &Join) -> TransportResult<JoinReply> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        s.joins.insert(ep.bytes.clone(), join.clone());
        s.aps
            .get(&ep.bytes)
            .and_then(|a| a.join_replies.get(&join.token_hash))
            .cloned()
            .ok_or(TransportError::Rejected(0x0e))
    }

    fn blob_put(&self, ep: &Endpoint, cert: &DeviceCert, put: &BlobPut) -> TransportResult<()> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        s.blob_puts += 1;
        if let Some(budget) = s.blob_put_budget {
            if s.blob_puts > budget {
                return Err(TransportError::Transient);
            }
        }
        let ap = s.aps.entry(ep.bytes.clone()).or_default();
        let key = (cert.device_pub, put.object_hash);
        // The access point assembles chunks and refuses holes/reorderings with
        // 0x1b; the test double reuses the same state machine so scenario tests
        // prove the behaviour a real one has.
        let upload = ap
            .uploads
            .entry(key)
            .or_insert_with(|| BlobUpload::new(put.object_hash, 0));
        let complete = upload.push(put).map_err(|e| match e {
            ChunkError::TooLarge => TransportError::Rejected(0x11),
            ChunkError::OutOfOrder => TransportError::Rejected(0x1b),
        })?;
        if complete {
            let done = ap.uploads.remove(&key).expect("upload in flight");
            // First write wins, like the real access point (§9.3).
            ap.blobs
                .entry(put.object_hash)
                .or_insert_with(|| done.bytes().to_vec());
        }
        Ok(())
    }

    fn blob_get(
        &self,
        ep: &Endpoint,
        _cert: &DeviceCert,
        get: &BlobGet,
    ) -> TransportResult<BlobReply> {
        let mut s = self.lock();
        if s.down.contains(&ep.bytes) {
            return Err(TransportError::Unreachable);
        }
        s.blob_gets += 1;
        let body = s
            .aps
            .get(&ep.bytes)
            .and_then(|a| a.blobs.get(&get.object_hash))
            .ok_or(TransportError::Rejected(0x14))?;
        let total = body.len() as u64;
        if get.offset > total {
            return Err(TransportError::Rejected(0x1b));
        }
        let start = get.offset as usize;
        let end = start.saturating_add(BLOB_CHUNK_BYTES).min(body.len());
        Ok(BlobReply {
            object_hash: get.object_hash,
            body: body[start..end].to_vec(),
            offset: get.offset,
            total,
            last: end == body.len(),
        })
    }

    /// No HTTP client in tests: an `oss` source is simply unreachable, which is
    /// what makes the peer → delegate → oss order observable.
    fn fetch_url(&self, _url: &str) -> TransportResult<Vec<u8>> {
        Err(TransportError::Unreachable)
    }
}

/// Mark two in-memory access points as peers (§10.7); test setup only.
pub fn set_peer(transport: &MemTransport, a: &[u8], b: Key32) {
    transport
        .lock()
        .aps
        .entry(a.to_vec())
        .or_default()
        .peers
        .insert(b);
}
