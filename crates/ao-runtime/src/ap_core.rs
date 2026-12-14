//! Transport-independent access point core: attachment gate, inbox rules,
//! push/pull frame handling, storage. Both the TCP harness and the iroh server
//! call into this; no socket types here.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use ao_core::{
    blob::{BlobUpload, ChunkError, BLOB_CHUNK_BYTES},
    checkpoint::{Checkpoint, Rejection, Tracker as CheckpointTracker},
    credentials::{Attachment, Redirect},
    event,
    hint::EndpointHint,
    home::{AttachmentError, AttachmentTable, RedirectBook},
    identity::DeviceCert,
    peer::{ApInvite, ApPeer, ApUnpeer},
    profile::Profile,
    rbsr,
    receipt::Typing,
    treaty::Treaty,
    ErrorCode,
};
use ao_storage::{AppendEvent, CleanupStats, JoinPending, Retention, Storage};

use crate::join;
use crate::room_store::RoomStore;
use crate::transport::Wire;
use crate::wire::{
    self, BlobGet, BlobPut, BlobReply, Challenge, Credential, CredentialReply, ErrorReply, Frame,
    Hello, Join, JoinReply, PeerEnvelope, PeerQuery, PeerReply, PendingJoinRow, PendingJoins,
    PendingJoinsReply, Proof, Pull, PullAck, PullAckReply, PullReply, Push, PushAck, Range,
    Reconcile, ReconcileReply, RoomHead, RoomHeadReply, RoomPull, RoomPush, RoomSync,
    RoomSyncReply, Ticket, TypingAck, TypingNotice,
};

/// How many outstanding HTTP challenges one access point keeps. Each is at
/// most `CHALLENGE_TTL` old; over the cap new challenges are refused, not
/// silently dropped.
pub const HTTP_NONCE_LIMIT: usize = 4096;

fn random_bytes<const N: usize>() -> Result<[u8; N], u8> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
    Ok(out)
}

/// How many inbox events one PULL returns. Large rooms pull in pages.
pub const PULL_LIMIT: usize = 500;

/// How many extra events one kind=11 finalize may cover (§16 G13). Field 0 is
/// the primary event, so one stamp covers at most `BATCH_STAMP_MAX + 1`.
pub const BATCH_STAMP_MAX: usize = 64;

/// Decided join presentations are kept this long so a late retransmission
/// still answers the same; pending rows are never pruned (§10.4).
pub const JOIN_PENDING_RETENTION_DAYS: u64 = 30;

const DAY_SECS: u64 = 86_400;

/// How long an access point keeps an undelivered typing signal (§5.6). It only
/// has to survive until the recipient's next pull; anything older is stale and
/// the signal was never worth more than a keystroke.
pub const TYPING_TTL_SECS: u64 = 30;
/// Cap per recipient, so a busy typist cannot grow one queue without bound.
pub const TYPING_QUEUE_MAX: usize = 64;
/// Cap across all recipients, so many senders cannot grow the map together.
pub const TYPING_TOTAL_MAX: usize = 4096;

/// How long an unfinished chunked media upload survives without a new chunk
/// (§9.3). A dropped connection is retransmitted from offset 0; an abandoned
/// upload must not hold memory forever.
pub const BLOB_UPLOAD_TTL_SECS: u64 = 300;
/// Unfinished uploads one device may keep at once. A chunked upload is
/// sequential, so a well-behaved client has one; the cap only bounds a device
/// that opens many.
pub const BLOB_UPLOADS_PER_WRITER: usize = 4;

/// Publish a kind=12 checkpoint after this many new events in a room (§7.3).
pub const CHECKPOINT_EVENT_INTERVAL: u64 = 100;
/// ... or after this many seconds without one, whichever comes first (§7.3).
pub const CHECKPOINT_PUBLISH_SECS: u64 = 600;

/// What one peer room sync ingested.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub accepted: usize,
    pub stored: usize,
    pub rejected: usize,
    /// RBSR probes this pass spent reaching the peer's id lists (§8.2).
    pub rounds: usize,
}

/// One typing signal waiting for its recipient's next pull (§5.6).
///
/// Ephemeral by construction: it lives in this process only, is dropped after
/// one delivery or `TYPING_TTL_SECS`, and never reaches storage or a room log.
#[derive(Clone, Debug)]
pub struct TypingQueued {
    /// `wire::TYPING` or `wire::TYPING_STOP`.
    pub kind: u64,
    pub signal: Typing,
    /// Access point clock when the signal arrived, for the TTL.
    pub at: u64,
}

pub struct ApCore {
    now_override: Option<u64>,
    attachments: AttachmentTable,
    redirects: RedirectBook,
    rooms: HashMap<[u8; 32], RoomStore>,
    /// Access points this one has an `ap_peer` relationship with (§10.5),
    /// plus the endpoint hint they handed out (None when only the id is known).
    peers: HashMap<[u8; 32], Option<EndpointHint>>,
    /// Peer-query rate window (§10.7): second and count within it.
    peer_window: u64,
    peer_count: u32,
    ap_identity: Option<ed25519_dalek::SigningKey>,
    ap_device: Option<ed25519_dalek::SigningKey>,
    ap_cert: Option<DeviceCert>,
    /// The hint this access point hands out in `ap_peer` (§10.5).
    own_hint: Option<EndpointHint>,
    /// Persistent backend; `None` only in the socket-less test harness.
    storage: Option<Arc<dyn Storage>>,
    retention: Retention,
    /// Outstanding HTTP challenges (§2.2): nonce → expiry, AP clock.
    http_nonces: HashMap<[u8; 32], u64>,
    /// Rooms holding at least one pending join presentation, so a push does not
    /// have to scan the pending table on every event (§10.4).
    pending_rooms: HashSet<[u8; 32]>,
    /// §7.3 publishing bookkeeping: room → (tree_size at the last published
    /// checkpoint, publish time). Memory only; a restart simply publishes once
    /// more, which is harmless.
    checkpoint_state: HashMap<[u8; 32], (u64, u64)>,
    /// §7.3 monitor: (writer, scope) → that writer's checkpoint history. One
    /// tracker per pair, never shared across scopes.
    checkpoint_trackers: HashMap<([u8; 32], [u8; 32]), CheckpointTracker>,
    /// Alerts the checkpoint monitor raised (rollback, split view, bad
    /// consistency), newest last. Diagnostics; they do not change a room phase.
    checkpoint_alerts: Vec<String>,
    /// §5.6 typing: recipient identity → signals queued for its next pull.
    /// Memory only; the map is pruned on every use and never persisted.
    typing: HashMap<[u8; 32], Vec<TypingQueued>>,
    /// §9.3 chunked uploads in flight: (uploading device, object address) →
    /// the bytes assembled so far. Memory only, and nothing here is readable:
    /// an object is stored on the last chunk and only then becomes fetchable,
    /// so an interrupted upload leaves no half object behind.
    blob_uploads: HashMap<([u8; 32], [u8; 32]), BlobUpload>,
}

impl ApCore {
    pub fn open(now_override: Option<u64>, data_dir: Option<PathBuf>) -> std::io::Result<Self> {
        let mut core = Self {
            now_override,
            attachments: AttachmentTable::new(),
            redirects: RedirectBook::new(),
            rooms: HashMap::new(),
            peers: HashMap::new(),
            peer_window: 0,
            peer_count: 0,
            ap_identity: None,
            ap_device: None,
            ap_cert: None,
            own_hint: None,
            storage: None,
            retention: Retention::default(),
            http_nonces: HashMap::new(),
            pending_rooms: HashSet::new(),
            checkpoint_state: HashMap::new(),
            checkpoint_trackers: HashMap::new(),
            checkpoint_alerts: Vec::new(),
            typing: HashMap::new(),
            blob_uploads: HashMap::new(),
        };
        if let Some(dir) = &data_dir {
            let store = ao_storage::SqliteStorage::open(&dir.join("ap.db"))
                .map_err(std::io::Error::other)?;
            core.storage = Some(Arc::new(store));
            core.load()?;
        } else {
            // Socket harness without a data dir: same code path, ephemeral db.
            let store = ao_storage::SqliteStorage::open_memory().map_err(std::io::Error::other)?;
            core.storage = Some(Arc::new(store));
        }
        // Approvals logged before this process started still admit their
        // request; replaying the rooms above is what makes them visible.
        core.refresh_pending_rooms();
        core.settle_all_pending();
        // Decided presentations from before the retention window are no
        // longer useful: a token that old cannot still be approved. Pending
        // rows stay, because the owner may approve them at any time.
        let now = core.now();
        core.prune_join_pending(now, true);
        Ok(core)
    }

    /// Rebuild in-memory indexes from the storage backend.
    fn load(&mut self) -> std::io::Result<()> {
        let Some(store) = self.storage.clone() else {
            return Ok(());
        };
        for raw in store.load_attachments().map_err(std::io::Error::other)? {
            if let Ok(a) = Attachment::from_bytes(&raw) {
                self.attachments.insert_unchecked(&a);
            }
        }
        for raw in store.load_redirects().map_err(std::io::Error::other)? {
            if let Ok(r) = Redirect::from_bytes(&raw) {
                self.redirects.insert_unchecked(&r);
            }
        }
        for peer in store.load_peers().map_err(std::io::Error::other)? {
            let hint = peer
                .hint
                .as_deref()
                .and_then(|h| EndpointHint::from_bytes(h).ok());
            self.peers.insert(peer.ap_id, hint);
        }
        if let Some(raw) = store.meta("own_hint").map_err(std::io::Error::other)? {
            self.own_hint = EndpointHint::from_bytes(&raw).ok();
        }
        for (room_id, archived, raw) in store.load_treaties().map_err(std::io::Error::other)? {
            if let Ok(treaty) = Treaty::from_bytes(&raw) {
                let mut room = RoomStore::new(treaty);
                if let Some(raw) = store
                    .meta(&genesis_key(&room_id))
                    .map_err(std::io::Error::other)?
                {
                    room.set_genesis(raw);
                }
                if let Some(mode) = archived {
                    room.set_archived(mode);
                }
                if let Some((size, root)) = store
                    .room_checkpoint(&room_id)
                    .map_err(std::io::Error::other)?
                {
                    room.set_checkpoint(size, root);
                }
                self.rooms.insert(room_id, room);
            }
        }
        let room_ids: Vec<[u8; 32]> = self.rooms.keys().copied().collect();
        for room_id in room_ids {
            let events = store
                .load_room_events(&room_id)
                .map_err(std::io::Error::other)?;
            if let Some(room) = self.rooms.get_mut(&room_id) {
                for raw in &events {
                    room.replay_event(raw);
                }
                room.rebuild_tree();
            }
        }
        Ok(())
    }

    /// The storage backend, when this instance was opened with a data dir.
    pub fn storage(&self) -> Option<&Arc<dyn Storage>> {
        self.storage.as_ref()
    }

    pub fn now(&self) -> u64 {
        self.now_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        })
    }

    /// Give this access point its signing keys: `identity` is `ap.key` (also
    /// the ap_id), the device key signs finalize events (§7.1), both bound by
    /// the certificate (§3.2).
    pub fn set_identity(&mut self, identity: ed25519_dalek::SigningKey) -> Result<(), String> {
        let seed =
            ao_core::object_hash(&[identity.to_bytes().as_slice(), b"ao-ap-device"].concat());
        let device = ed25519_dalek::SigningKey::from_bytes(&seed);
        let now = self.now();
        let mut cert = DeviceCert {
            identity_pub: identity.verifying_key().to_bytes(),
            device_pub: device.verifying_key().to_bytes(),
            scope: 0,
            not_before: now.saturating_sub(300),
            not_after: now + 365 * 86_400,
            sig: [0; 64],
        };
        cert.sign(&identity).map_err(|e| format!("{e:?}"))?;
        self.ap_identity = Some(identity);
        self.ap_device = Some(device);
        self.ap_cert = Some(cert);
        Ok(())
    }

    pub fn add_peer(&mut self, ap_id: [u8; 32]) {
        let now = self.now();
        self.peers.insert(ap_id, None);
        if let Some(store) = &self.storage {
            let _ = store.put_peer(&ap_id, None, now, now);
        }
    }

    /// Record a peer together with the address hint it handed out.
    pub fn add_peer_hint(&mut self, hint: EndpointHint) {
        let now = self.now();
        let ap_id = hint.id;
        let bytes = hint.to_bytes().ok();
        self.peers.insert(ap_id, Some(hint));
        if let Some(store) = &self.storage {
            let _ = store.put_peer(&ap_id, bytes.as_deref(), now, now);
        }
    }

    /// The address hint for a peer, if one was handed out (§10.5).
    pub fn peer_hint(&self, ap_id: &[u8; 32]) -> Option<&EndpointHint> {
        self.peers.get(ap_id).and_then(Option::as_ref)
    }

    pub fn remove_peer(&mut self, ap_id: &[u8; 32]) {
        self.peers.remove(ap_id);
        if let Some(store) = &self.storage {
            let _ = store.delete_peer(ap_id);
        }
    }

    pub fn is_peer(&self, ap_id: &[u8; 32]) -> bool {
        self.peers.contains_key(ap_id)
    }

    /// Install the hint this access point hands out in `ap_peer` (§10.5).
    /// Persisted so a restart does not lose it before the endpoint is rebound.
    pub fn set_own_hint(&mut self, hint: EndpointHint) -> Result<(), String> {
        if let Some(store) = &self.storage {
            let bytes = hint.to_bytes().map_err(|e| format!("{e:?}"))?;
            store
                .set_meta("own_hint", &bytes)
                .map_err(|e| e.to_string())?;
        }
        self.own_hint = Some(hint);
        Ok(())
    }

    pub fn own_hint(&self) -> Option<&EndpointHint> {
        self.own_hint.as_ref()
    }

    /// The device certificate used in the hello frame (ap_id as identity).
    pub fn ap_cert(&self) -> Option<&DeviceCert> {
        self.ap_cert.as_ref()
    }

    /// The device key behind [`Self::ap_cert`]; background tasks that speak the
    /// protocol as this access point sign with it (room sync, §16 G8).
    pub fn ap_device(&self) -> Option<&ed25519_dalek::SigningKey> {
        self.ap_device.as_ref()
    }

    /// This access point's `ap_peer` record: self-signed and carrying its hint.
    pub fn own_ap_peer(&self) -> Result<Vec<u8>, u8> {
        let identity = self
            .ap_identity
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let hint = self
            .own_hint
            .clone()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        ApPeer::new(identity, hint, self.now())
            .and_then(|p| p.to_bytes())
            .map_err(|_| ErrorCode::BadSignature.as_u8())
    }

    /// Present an `ap_invite` (§10.5): verify it, record the caller as a peer
    /// and answer with our own `ap_peer`. Open invites are use-counted.
    pub fn peer_join(&mut self, auth: &HelloAuth, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let now = self.now();
        let invite = ApInvite::from_bytes(payload).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        invite
            .verify(now)
            .map_err(|_| ErrorCode::BadSignature.as_u8())?;
        // The invite must have been issued by this access point.
        let self_id = self.ap_id().ok_or(ErrorCode::NotAttached.as_u8())?;
        if invite.inviter_ap != self_id {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        // Named invites only admit the access point they name.
        if !invite.is_open() && invite.invitee_ap != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        if let Some(store) = &self.storage {
            store
                .consume_invite(&invite.nonce, invite.max_uses, invite.expires_at, now)
                .map_err(|e| match e {
                    ao_storage::Error::Quota => ErrorCode::QuotaExceeded.as_u8(),
                    _ => ErrorCode::NotAttached.as_u8(),
                })?;
        }
        self.add_peer(auth.identity);
        self.own_ap_peer()
    }

    /// Receive the peer's `ap_peer`, verify it, record its hint and answer with
    /// ours (idempotent: an already-paired peer just records the newer hint).
    pub fn peer_confirm(&mut self, auth: &HelloAuth, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let now = self.now();
        let record = ApPeer::from_bytes(payload).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        record
            .verify(now)
            .map_err(|_| ErrorCode::BadSignature.as_u8())?;
        if record.ap_id != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        self.add_peer_hint(record.hint);
        self.own_ap_peer()
    }

    /// `ap_unpeer` (§10.5): either side ends the relationship immediately.
    pub fn peer_unpeer(&mut self, auth: &HelloAuth, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let record = ApUnpeer::from_bytes(payload).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        record
            .verify()
            .map_err(|_| ErrorCode::BadSignature.as_u8())?;
        if record.ap_id != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        self.remove_peer(&auth.identity);
        self.own_ap_unpeer()
    }

    /// This access point's `ap_unpeer` record, to be sent to the other side.
    pub fn own_ap_unpeer(&self) -> Result<Vec<u8>, u8> {
        let identity = self
            .ap_identity
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        ApUnpeer::new(identity, self.now())
            .to_bytes()
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    pub fn rooms(&self) -> &HashMap<[u8; 32], RoomStore> {
        &self.rooms
    }

    /// This access point's id (`ap.key` public half), once `set_identity` ran.
    pub fn ap_id(&self) -> Option<[u8; 32]> {
        self.ap_identity
            .as_ref()
            .map(|k| k.verifying_key().to_bytes())
    }

    /// Issue a one-shot HTTP challenge (§2.2). Nonces are kept until they
    /// expire; over the cap the access point refuses instead of dropping.
    ///
    /// The challenge carries the access point's signature (§16 G12 / decision
    /// 77), so a client learns the real server identity instead of trusting
    /// whatever sits in front of the HTTP entry.
    pub fn issue_challenge(&mut self) -> Result<Challenge, u8> {
        let identity = self
            .ap_identity
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let ap_id = identity.verifying_key().to_bytes();
        let now = self.now();
        self.http_nonces.retain(|_, exp| *exp >= now);
        if self.http_nonces.len() >= HTTP_NONCE_LIMIT {
            return Err(ErrorCode::QuotaExceeded.as_u8());
        }
        let nonce: [u8; 32] = random_bytes()?;
        self.http_nonces.insert(nonce, now + wire::CHALLENGE_TTL);
        let mut challenge = Challenge::new(nonce, now, ap_id);
        challenge
            .sign(identity)
            .map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        Ok(challenge)
    }

    /// Verify a PROOF frame (§2.2). A nonce proof yields a ticket; a ticket
    /// proof yields none (the client keeps the one it has until expiry).
    pub fn accept_proof(
        &mut self,
        auth: &HelloAuth,
        proof: &Proof,
        ticket: Option<&Ticket>,
        body_hash: &[u8; 32],
    ) -> Result<Option<Ticket>, u8> {
        let now = self.now();
        let ap_id = self.ap_id().ok_or(ErrorCode::NotAttached.as_u8())?;
        if &proof.body_hash != body_hash || !proof.verify(&auth.writer, now) {
            return Err(ErrorCode::BadProof.as_u8());
        }
        match proof.ref_kind {
            wire::REF_NONCE => {
                let nonce: [u8; 32] = proof
                    .reference
                    .as_slice()
                    .try_into()
                    .map_err(|_| ErrorCode::BadProof.as_u8())?;
                let expires = self
                    .http_nonces
                    .remove(&nonce)
                    .ok_or(ErrorCode::BadProof.as_u8())?;
                if now > expires {
                    return Err(ErrorCode::BadProof.as_u8());
                }
            }
            wire::REF_TICKET => {
                let t = ticket.ok_or(ErrorCode::TicketExpired.as_u8())?;
                if t.ticket_id.as_slice() != proof.reference.as_slice()
                    || !t.verify(&ap_id, &auth.writer, now)
                {
                    return Err(ErrorCode::TicketExpired.as_u8());
                }
                return Ok(None);
            }
            _ => return Err(ErrorCode::BadProof.as_u8()),
        }
        let identity = self
            .ap_identity
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let mut t = Ticket {
            ticket_id: random_bytes()?,
            device_pub: auth.writer,
            expires_at: now + wire::TICKET_TTL,
            ap_id,
            sig: [0; 64],
        };
        t.sign(identity)
            .map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        Ok(Some(t))
    }

    /// A room push (§5 kind 0..19 events, dense per-writer log). The first push
    /// of a room carries the treaty so the access point can join it.
    pub fn room_push(&mut self, auth: &HelloAuth, push: &RoomPush) -> Result<Vec<u8>, u8> {
        let now = self.now();
        if let Some(bytes) = &push.treaty {
            let treaty = Treaty::from_bytes(bytes).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
            if treaty.room_id != push.room_id {
                return Err(ErrorCode::BadEncoding.as_u8());
            }
            match self.rooms.get(&push.room_id) {
                None => {
                    treaty
                        .verify_genesis()
                        .or_else(|_| treaty.verify())
                        .map_err(|_| ErrorCode::OwnerRequired.as_u8())?;
                    // Storage keeps only the newest revision, so a room that
                    // later revises must have its version 0 kept somewhere:
                    // this is the foot of the policy chain (§8.3, §16 G9).
                    if treaty.version == 0 {
                        if let Some(store) = &self.storage {
                            let _ = store.set_meta(&genesis_key(&push.room_id), bytes);
                        }
                    }
                    self.rooms.insert(push.room_id, RoomStore::new(treaty));
                }
                Some(existing) => {
                    if treaty.version > existing.treaty().version {
                        treaty
                            .verify()
                            .map_err(|_| ErrorCode::OwnerRequired.as_u8())?;
                        self.rooms
                            .get_mut(&push.room_id)
                            .expect("checked above")
                            .update_treaty(treaty);
                    }
                }
            }
            self.persist_treaty(&push.room_id, bytes, now)?;
        }

        let room = self
            .rooms
            .get_mut(&push.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let outcome = room.push(&auth.identity, &auth.writer, &push.events)?;

        // Stamp the newly stored events as this access point (§7.1). One
        // kind=11 event carries a batch of up to BATCH_STAMP_MAX others
        // (§16 G13), so a page of events costs one stamp instead of N.
        let mut stamped: Vec<(u64, Vec<u8>)> = Vec::new();
        if let (Some(identity), Some(device), Some(cert)) = (
            self.ap_identity.as_ref(),
            self.ap_device.as_ref(),
            self.ap_cert.as_ref(),
        ) {
            let writer = device.verifying_key().to_bytes();
            let ids: Vec<[u8; 32]> = outcome.stored.iter().map(|(id, _, _)| *id).collect();
            for chunk in ids.chunks(BATCH_STAMP_MAX + 1) {
                // `chunks` never yields an empty slice, so field 0 exists.
                let seq = room.writer_next_seq(&writer);
                let raw = room
                    .finalize(identity, device, cert, chunk, seq, now)
                    .map_err(|_| ErrorCode::BadSignature.as_u8())?;
                stamped.push((seq, raw));
            }
        }

        if let Some(store) = &self.storage {
            for ((writer, seq), (_, raw, _)) in outcome.accepted.iter().zip(&outcome.stored) {
                let kind = event::decode_and_verify(raw)
                    .map(|d| d.event.kind)
                    .unwrap_or(0);
                store
                    .append_room_event(&push.room_id, writer, *seq, kind, raw, now)
                    .map_err(|_| ErrorCode::NotAttached.as_u8())?;
            }
            if let Some(device) = self.ap_device.as_ref() {
                let writer = device.verifying_key().to_bytes();
                for (seq, raw) in &stamped {
                    store
                        .append_room_event(&push.room_id, &writer, *seq, 11, raw, now)
                        .map_err(|_| ErrorCode::NotAttached.as_u8())?;
                }
            }
        }

        // §7.3: judge every kind=12 claim this push carried, per writer. Our
        // own checkpoints are skipped inside the monitor.
        let incoming: Vec<([u8; 32], Vec<u8>)> = outcome
            .accepted
            .iter()
            .zip(&outcome.stored)
            .filter_map(|((writer, _), (_, raw, _))| {
                let d = event::decode_and_verify(raw).ok()?;
                (d.event.kind == 12).then(|| (*writer, d.event.payload.clone()))
            })
            .collect();
        for (writer, payload) in incoming {
            self.observe_checkpoint(&push.room_id, &writer, &payload);
        }

        // An approval or rejection in this batch decides cached presentations:
        // the log is the authority, the pending table only follows it (§10.4).
        if self.pending_rooms.contains(&push.room_id) {
            self.settle_join_pending(&push.room_id);
        }

        // A kind=14 archive event changes the room's mode; keep the stored
        // treaty row in step so retention and restarts see it.
        let archived = self
            .rooms
            .get(&push.room_id)
            .and_then(RoomStore::archived_mode);
        if archived.is_some() {
            if let Some(room) = self.rooms.get(&push.room_id) {
                if let Ok(bytes) = room.treaty().to_bytes() {
                    self.persist_treaty(&push.room_id, &bytes, now)?;
                }
            }
        }

        PushAck {
            accepted: outcome.accepted,
            rejected: outcome.rejected,
            redirect: None,
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    fn persist_treaty(&self, room_id: &[u8; 32], raw: &[u8], now: u64) -> Result<(), u8> {
        let Some(store) = &self.storage else {
            return Ok(());
        };
        let Some(room) = self.rooms.get(room_id) else {
            return Ok(());
        };
        store
            .put_treaty(
                room_id,
                room.treaty().version,
                room.treaty().epoch,
                room.archived_mode(),
                raw,
                now,
            )
            .map_err(|_| ErrorCode::NotAttached.as_u8())
    }

    pub fn room_pull(&mut self, auth: &HelloAuth, pull: &RoomPull) -> Result<Vec<u8>, u8> {
        let room = self
            .rooms
            .get(&pull.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let events = room.since(&auth.identity, &pull.cursors)?;
        // The same queue serves room pulls: whichever pull runs first delivers
        // the signal, and the TTL keeps a stale one from arriving later.
        let typing = self.drain_typing(&auth.identity);
        PullReply { events, typing }
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Access-point room catch-up (§16 G8, decision 73).
    ///
    /// Peering (§10.5) only grants relay and reachability, so it is not enough
    /// here: the caller must be one of the access points the treaty delegates
    /// for this room. A member asking for somebody else's log gets 0x07 (they
    /// have ROOM_PULL), a stranger gets 0x16. Unknown rooms are 0x17.
    ///
    /// Only this room's log is returned; the cursor rule is the same
    /// `(writer, next_seq)` the member pull uses, so a learner can replay it
    /// without a second cursor vocabulary.
    pub fn room_sync(&mut self, auth: &HelloAuth, sync: &RoomSync) -> Result<Vec<u8>, u8> {
        let room = self
            .rooms
            .get(&sync.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        if !room.ap_delegated(&auth.identity) {
            return Err(if room.is_member(&auth.identity) {
                ErrorCode::NotMember.as_u8()
            } else {
                ErrorCode::NoPeer.as_u8()
            });
        }
        RoomSyncReply {
            room_id: sync.room_id,
            events: room.sync_since(&sync.cursors),
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Ingest a peer's ROOM_SYNC reply into this access point's room log
    /// (§16 G8).
    ///
    /// `fetch` performs the ROOM_SYNC round trip; the core stays transport
    /// independent, so the caller hands it its own client. Only a treaty-
    /// delegated access point is accepted — peering alone grants relay, not the
    /// room log — and every returned event must belong to this room's scope and
    /// be writable by its author (a member, or a delegated AP's finalize stamp).
    /// A learner catching up after a rotation enters through this same path.
    pub fn sync_from_peer<F>(
        &mut self,
        peer: &[u8; 32],
        room_id: [u8; 32],
        fetch: F,
    ) -> Result<SyncStats, u8>
    where
        F: FnOnce(&RoomSync) -> Result<RoomSyncReply, u8>,
    {
        let room = self
            .rooms
            .get(&room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        if !room.ap_delegated(peer) {
            return Err(if room.is_member(peer) {
                ErrorCode::NotMember.as_u8()
            } else {
                ErrorCode::NoPeer.as_u8()
            });
        }
        let cursors = room.cursors();
        let reply = fetch(&RoomSync { room_id, cursors })?;
        self.ingest_sync_reply(peer, room_id, &reply)
    }

    /// Merge one ROOM_SYNC reply into this access point's room log (§16 G8).
    ///
    /// Split out of [`Self::sync_from_peer`] so the background scheduler can
    /// fetch over the network with no core lock held and only take the lock for
    /// this merge. The authority checks are repeated here, not assumed: a reply
    /// is only merged when the peer is delegated for the room and every event
    /// belongs to this room's scope and is writable by its author.
    pub fn ingest_sync_reply(
        &mut self,
        peer: &[u8; 32],
        room_id: [u8; 32],
        reply: &RoomSyncReply,
    ) -> Result<SyncStats, u8> {
        let now = self.now();
        let room = self
            .rooms
            .get(&room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        if !room.ap_delegated(peer) {
            return Err(if room.is_member(peer) {
                ErrorCode::NotMember.as_u8()
            } else {
                ErrorCode::NoPeer.as_u8()
            });
        }
        if reply.room_id != room_id {
            return Err(ErrorCode::BadEncoding.as_u8());
        }

        let (outcome, treaty_bytes) = {
            let room = self.rooms.get_mut(&room_id).expect("checked above");
            let before = (room.treaty().version, room.treaty().epoch);
            let outcome = room.ingest_sync(&reply.events);
            let after = (room.treaty().version, room.treaty().epoch);
            let bytes = if after != before {
                room.treaty().to_bytes().ok()
            } else {
                None
            };
            (outcome, bytes)
        };

        if let Some(store) = &self.storage {
            for (writer, seq, kind, raw) in &outcome.stored {
                store
                    .append_room_event(&room_id, writer, *seq, *kind, raw, now)
                    .map_err(|_| ErrorCode::NotAttached.as_u8())?;
            }
        }

        // §7.3: the synced log may carry peers' checkpoints; judge them the
        // same way a push does.
        let incoming: Vec<([u8; 32], Vec<u8>)> = outcome
            .stored
            .iter()
            .filter(|(_, _, kind, _)| *kind == 12)
            .filter_map(|(writer, _, _, raw)| {
                let d = event::decode_and_verify(raw).ok()?;
                Some((*writer, d.event.payload.clone()))
            })
            .collect();
        for (writer, payload) in incoming {
            self.observe_checkpoint(&room_id, &writer, &payload);
        }
        if let Some(bytes) = &treaty_bytes {
            // The synced log carried a treaty revision; keep the stored row in
            // step so retention and a restart see the same revision.
            self.persist_treaty(&room_id, bytes, now)?;
        }

        Ok(SyncStats {
            accepted: outcome.accepted.len(),
            stored: outcome.stored.len(),
            rejected: outcome.rejected.len(),
            rounds: 0,
        })
    }

    /// Whole-range RBSR fingerprint of one room log (§8.2, §16 G11), or `None`
    /// when this access point does not hold the room.
    pub fn room_fingerprint(&self, room_id: &[u8; 32]) -> Option<[u8; 16]> {
        self.rooms
            .get(room_id)
            .map(|room| room.index().full_fingerprint())
    }

    /// Publish this access point's kind=12 checkpoints (§7.3).
    ///
    /// A room is due when [`CHECKPOINT_EVENT_INTERVAL`] events arrived since
    /// its last checkpoint or [`CHECKPOINT_PUBLISH_SECS`] passed; `force`
    /// publishes every live room regardless. The event is authored by the AP's
    /// device key and scoped to the room, so consumers judge it per
    /// `(writer, scope)` and the room log carries the claim like any other
    /// event. Archived rooms are skipped: they accept no new events.
    pub fn publish_checkpoints(&mut self, force: bool) -> usize {
        let (Some(identity), Some(device), Some(cert)) = (
            self.ap_identity.clone(),
            self.ap_device.clone(),
            self.ap_cert.clone(),
        ) else {
            return 0;
        };
        let now = self.now();
        let writer = device.verifying_key().to_bytes();
        let rooms: Vec<[u8; 32]> = self.rooms.keys().copied().collect();
        let mut published = 0;
        for room_id in rooms {
            let Some(room) = self.rooms.get_mut(&room_id) else {
                continue;
            };
            if room.archived_mode().is_some() {
                continue;
            }
            let (baseline, at) = self
                .checkpoint_state
                .get(&room_id)
                .copied()
                .unwrap_or((0, 0));
            let current = room.tree_size() as u64;
            // A claim that repeats the previous one says nothing; only publish
            // when the log actually moved.
            let due = current.saturating_sub(baseline) >= CHECKPOINT_EVENT_INTERVAL
                || (current > baseline && now >= at.saturating_add(CHECKPOINT_PUBLISH_SECS));
            if !force && !due {
                continue;
            }
            let seq = room.writer_next_seq(&writer);
            let Ok(raw) = room.checkpoint_event(&identity, &device, &cert, seq, now) else {
                continue;
            };
            self.checkpoint_state
                .insert(room_id, (room.tree_size() as u64, now));
            if let Some(store) = &self.storage {
                let _ = store.append_room_event(&room_id, &writer, seq, 12, &raw, now);
            }
            published += 1;
        }
        published
    }

    /// Alerts the §7.3 monitor raised, oldest first. Diagnostics only.
    pub fn checkpoint_alerts(&self) -> &[String] {
        &self.checkpoint_alerts
    }

    /// Judge one kind=12 checkpoint this access point just stored (§7.3).
    ///
    /// The scope must be this room: a checkpoint for another scope says nothing
    /// here. Our own claims are skipped (we published them). A growth needs a
    /// consistency proof from the previous maximum; the proof is taken from
    /// this AP's own copy of the same log, which is sound exactly when the two
    /// copies are the same size — otherwise the claim stays unrecorded, as the
    /// spec requires, because recording it first would let one lying claim
    /// poison every later honest checkpoint.
    fn observe_checkpoint(&mut self, room_id: &[u8; 32], writer: &[u8; 32], payload: &[u8]) {
        let Ok(checkpoint) = Checkpoint::from_bytes(payload) else {
            return;
        };
        if checkpoint.scope != *room_id {
            // A checkpoint must name the log it describes. One claiming another
            // scope under this room's event is malformed, and the two scopes
            // MUST never be compared (§7.3).
            self.note_checkpoint_alert(format!(
                "checkpoint {} from {}: scope mismatch (claim {})",
                hex32(room_id),
                hex32(writer),
                hex32(&checkpoint.scope)
            ));
            return;
        }
        let own_writer = self
            .ap_device
            .as_ref()
            .map(|d| d.verifying_key().to_bytes());
        if own_writer.as_ref() == Some(writer) {
            return;
        }

        let verdict = {
            let tracker = self
                .checkpoint_trackers
                .entry((*writer, *room_id))
                .or_default();
            match tracker.observe(&checkpoint) {
                Ok(()) => None,
                Err(Rejection::MissingConsistency { first, second }) => {
                    // Only a same-size copy can judge: the proof must come from
                    // the exact tree the peer claims, not a shorter or longer
                    // one.
                    let proof = match self.rooms.get(room_id) {
                        Some(room) if room.tree_size() as u64 == second => {
                            room.consistency_proof(first as usize)
                        }
                        _ => None,
                    };
                    match proof {
                        None => None,
                        Some(proof) => match tracker.observe_update(&checkpoint, &proof) {
                            Ok(()) => None,
                            Err(e) => Some(e.to_string()),
                        },
                    }
                }
                Err(e) => Some(e.to_string()),
            }
        };
        if let Some(why) = verdict {
            self.note_checkpoint_alert(format!(
                "checkpoint {} from {}: {why}",
                hex32(room_id),
                hex32(writer)
            ));
        }
    }

    /// Record one monitor verdict: stderr for operators, a bounded in-memory
    /// list for diagnostics. Never changes room state.
    fn note_checkpoint_alert(&mut self, line: String) {
        eprintln!("ao-ap {line}");
        if self.checkpoint_alerts.len() >= 64 {
            self.checkpoint_alerts.remove(0);
        }
        self.checkpoint_alerts.push(line);
    }

    /// Every `(room, peer, hint)` this access point should reconcile on its own
    /// (§16 G8): the treaty delegates the peer for the room, the peer is not
    /// this access point, and a hint for it is known. A room that is archived
    /// for good has nothing to merge, so it is left out; each pair appears once.
    pub fn sync_targets(&self) -> Vec<([u8; 32], [u8; 32], Vec<u8>)> {
        let Some(self_id) = self.ap_id() else {
            return Vec::new();
        };
        let mut seen: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
        let mut out = Vec::new();
        for (room_id, room) in &self.rooms {
            if room.archived_mode() == Some(1) {
                continue;
            }
            for decl in &room.treaty().access_points {
                if decl.ap_id == self_id || !seen.insert((*room_id, decl.ap_id)) {
                    continue;
                }
                let Some(hint) = self.peers.get(&decl.ap_id).and_then(Option::as_ref) else {
                    continue;
                };
                if let Ok(bytes) = hint.to_bytes() {
                    out.push((*room_id, decl.ap_id, bytes));
                }
            }
        }
        out
    }

    /// RBSR probe (§8.2, §16 G11): answer one range per request, skipping ranges
    /// whose fingerprint already matches and sending the records themselves for
    /// ranges at or below [`rbsr::THRESHOLD`]. That is the terminal step of the
    /// caller's recursive drill-down: it never has to ask which keys exist,
    /// only whether a range differs.
    ///
    /// Same authority rule as ROOM_SYNC: only an access point the treaty
    /// delegates may look at the log.
    pub fn reconcile(&mut self, auth: &HelloAuth, req: &Reconcile) -> Result<Vec<u8>, u8> {
        let room_id = req.room_id.ok_or(ErrorCode::BadEncoding.as_u8())?;
        let room = self
            .rooms
            .get(&room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        if !room.ap_delegated(&auth.identity) {
            return Err(if room.is_member(&auth.identity) {
                ErrorCode::NotMember.as_u8()
            } else {
                ErrorCode::NoPeer.as_u8()
            });
        }
        let index = room.index();
        let entries = index.entries();
        let mut ranges = Vec::with_capacity(req.ranges.len());
        let mut lower: Option<rbsr::Key> = None;
        for range in &req.ranges {
            let lo = lower.map_or(0, |k| entries.partition_point(|e| e.key <= k));
            let hi = entries.partition_point(|e| e.key <= range.upper).max(lo);
            let slice = &entries[lo..hi];
            let fingerprint = rbsr::range_fingerprint(slice);
            let answer = if range.mode == wire::RECONCILE_FINGERPRINT {
                if range.payload == fingerprint {
                    Range::skip(range.upper)
                } else if slice.len() <= rbsr::THRESHOLD {
                    // Small enough: hand over the ids instead of another split.
                    Range::idlist(range.upper, slice).map_err(|_| ErrorCode::BadEncoding.as_u8())?
                } else {
                    Range::fingerprint(range.upper, fingerprint)
                }
            } else {
                // The caller asked for records outright (mode 2).
                Range::idlist(range.upper, slice).map_err(|_| ErrorCode::BadEncoding.as_u8())?
            };
            ranges.push(answer);
            lower = Some(range.upper);
        }
        ReconcileReply { ranges }
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// One housekeeping pass: rotation timeout alerts and the daily join
    /// presentation prune. Nothing here changes a room's phase.
    pub fn tick(&mut self, now: u64) {
        for room in self.rooms.values_mut() {
            room.rotation_tick(now);
        }
        self.prune_join_pending(now, false);
        self.prune_typing(now);
    }

    /// Delete decided join presentations older than the retention window.
    /// `force` runs it regardless of the daily gate; startup does, the tick
    /// does not.
    fn prune_join_pending(&mut self, now: u64, force: bool) -> u64 {
        let Some(store) = self.storage.clone() else {
            return 0;
        };
        if !force {
            let last = store
                .meta("join_pending_pruned_at")
                .ok()
                .flatten()
                .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                .map(u64::from_be_bytes);
            if let Some(last) = last {
                if now < last.saturating_add(DAY_SECS) {
                    return 0;
                }
            }
        }
        let cutoff = now.saturating_sub(JOIN_PENDING_RETENTION_DAYS * DAY_SECS);
        let removed = store.prune_join_pending(cutoff).unwrap_or(0);
        let _ = store.set_meta("join_pending_pruned_at", &now.to_be_bytes());
        removed
    }

    /// Register a token presentation (§10.4).
    ///
    /// The token is only as real as the `invite_grant` an owner or admin logged
    /// (§10.3); the room's `join_approve` is what admits somebody, so this can
    /// only answer `pending` until that event arrives. `request_id` is derived
    /// deterministically, so the owner can approve one request id even when the
    /// applicant presented the same token at several access points (§10.2).
    ///
    /// A repeated presentation of the same request id returns the state already
    /// stored: the frame is idempotent, restart or not.
    pub fn join(&mut self, auth: &HelloAuth, request: &Join) -> Result<Vec<u8>, u8> {
        let now = self.now();
        if request.requester != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        // §3.5: the profile is self-signed and is the owner's only view of the
        // applicant, so it has to belong to the key on this connection.
        let profile =
            Profile::from_bytes(&request.profile).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        if profile.member != request.requester || profile.verify().is_err() {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        let request_id =
            wire::join_request_id(&request.room_id, &request.requester, &request.token_hash);
        let store = self.storage.clone().ok_or(ErrorCode::NotAttached.as_u8())?;
        let room = self
            .rooms
            .get(&request.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;

        // Already in the room: the join already took effect, so say so instead
        // of queueing a request nobody has to approve.
        if room.is_member(&request.requester) {
            return join_reply(wire::JOIN_APPROVED, request_id, room.policy_chain());
        }
        let grant = room
            .invite_grant(&request.token_hash)
            .ok_or(ErrorCode::TokenInvalid.as_u8())?;
        if !grant.valid_at(now) || room.invite_revoked(&request.token_hash) {
            return Err(ErrorCode::TokenInvalid.as_u8());
        }
        if room.join_rejected(&request_id) {
            return Err(ErrorCode::TokenInvalid.as_u8());
        }
        let rows = store
            .join_pending_for_token(&request.room_id, &request.token_hash)
            .map_err(|_| ErrorCode::NotAttached.as_u8())?;
        let existing = rows
            .iter()
            .find(|r| r.request_id == request_id)
            .map(|r| r.state);
        let approved_here = room.join_approved(&request_id) || existing == Some(join::APPROVED);
        // §6.1 `join_policy.max_pending` bounds the queue: a token leak can
        // fill it, but it cannot grow without limit. `0` means no cap.
        if existing.is_none() && !approved_here {
            let max_pending = room.treaty().join_policy.max_pending;
            let pending = rows.iter().filter(|r| r.state == join::PENDING).count() as u64;
            if max_pending != 0 && pending >= max_pending {
                return Err(ErrorCode::QuotaExceeded.as_u8());
            }
        }
        if !approved_here && grant.max_uses != 0 {
            // `max_uses` counts finished joins. A single-use token is spent as
            // soon as one request is approved, so a leaked link cannot admit a
            // second person (§10.2). `0` marks a reusable room link, where each
            // requester still needs their own approval.
            let used = rows.iter().filter(|r| r.state == join::APPROVED).count() as u64;
            if used >= grant.max_uses {
                return Err(ErrorCode::TokenInvalid.as_u8());
            }
        }
        let state = if approved_here {
            join::APPROVED
        } else if existing == Some(join::REJECTED) {
            join::REJECTED
        } else {
            join::PENDING
        };
        store
            .put_join_pending(&JoinPending {
                room_id: request.room_id,
                request_id,
                token_hash: request.token_hash,
                requester: request.requester,
                profile_raw: request.profile.clone(),
                created_at: now,
                state,
            })
            .map_err(|_| ErrorCode::NotAttached.as_u8())?;
        // Insert-only storage keeps an older row; move it when the log already
        // decided (approval reached this access point before the presentation).
        if state != join::PENDING && existing != Some(state) {
            store
                .set_join_pending_state(&request.room_id, &request_id, state)
                .map_err(|_| ErrorCode::NotAttached.as_u8())?;
        }
        self.pending_rooms.insert(request.room_id);
        if state != join::PENDING {
            // A decision already in the log may also settle other requesters of
            // this token; let the same pass that runs on room push do it.
            self.settle_join_pending(&request.room_id);
        }
        let chain = if state == join::APPROVED {
            self.rooms
                .get(&request.room_id)
                .map(RoomStore::policy_chain)
                .unwrap_or_default()
        } else {
            // Only an admitted newcomer needs the history (§8.3, §16 G9).
            Vec::new()
        };
        join_reply(state, request_id, chain)
    }

    /// Owner-only, read-only view of this access point's pending join
    /// presentations (§10.4, frame 30/31).
    ///
    /// Any identity other than the room's owner gets `OwnerRequired`. The
    /// answer is the AP's local cache: an approval becomes real only when the
    /// owner's `join_approve` lands in the room log, so querying twice changes
    /// nothing and returns what the cache holds at that moment.
    pub fn pending_joins(&self, auth: &HelloAuth, request: &PendingJoins) -> Result<Vec<u8>, u8> {
        let room = self
            .rooms
            .get(&request.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        // The treaty names the only identity allowed to read the queue; a
        // member, admin or approver is still refused, because the queue holds
        // other applicants' profiles.
        if room.treaty().owner != auth.identity {
            return Err(ErrorCode::OwnerRequired.as_u8());
        }
        let store = self.storage.clone().ok_or(ErrorCode::NotAttached.as_u8())?;
        let rows = store
            .join_pending_room(&request.room_id)
            .map_err(|_| ErrorCode::NotAttached.as_u8())?;
        let limit = request.limit.unwrap_or(100).min(500) as usize;
        let rows = rows
            .into_iter()
            .take(limit)
            .map(|r| PendingJoinRow {
                request_id: r.request_id,
                requester: r.requester,
                token_hash: r.token_hash,
                profile: r.profile_raw,
                created_at: r.created_at,
                state: r.state,
            })
            .collect();
        PendingJoinsReply {
            room_id: request.room_id,
            rows,
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Rebuild the "this room has pending presentations" hint from storage.
    fn refresh_pending_rooms(&mut self) {
        self.pending_rooms.clear();
        let Some(store) = &self.storage else {
            return;
        };
        let Ok(rows) = store.load_join_pending() else {
            return;
        };
        for row in rows.into_iter().filter(|r| r.state == join::PENDING) {
            self.pending_rooms.insert(row.room_id);
        }
    }

    /// Settle every room that still holds a pending presentation; used at
    /// startup, when approvals arrived while this process was down.
    fn settle_all_pending(&mut self) {
        let rooms: Vec<[u8; 32]> = self.pending_rooms.iter().copied().collect();
        for room_id in rooms {
            self.settle_join_pending(&room_id);
        }
    }

    /// Apply the room log's decisions to the cached presentations (§10.2/§10.4).
    ///
    /// The log is the authority: an approval admits exactly its request id. When
    /// that approval spends the grant (`max_uses` reached), every other pending
    /// presentation of the token is marked rejected, so a single-use link that
    /// leaked cannot admit a second person. A reusable room link (`max_uses = 0`
    /// or not yet spent) keeps the other requests pending for their own
    /// approval.
    fn settle_join_pending(&mut self, room_id: &[u8; 32]) {
        let Some(store) = self.storage.clone() else {
            return;
        };
        let Some(room) = self.rooms.get(room_id) else {
            return;
        };
        let Ok(rows) = store.load_join_pending() else {
            return;
        };
        let rows: Vec<JoinPending> = rows.into_iter().filter(|r| &r.room_id == room_id).collect();
        let mut approved: HashMap<[u8; 32], u64> = HashMap::new();
        for row in &rows {
            if row.state == join::APPROVED || room.join_approved(&row.request_id) {
                *approved.entry(row.token_hash).or_default() += 1;
            }
        }
        let spent = |token: &[u8; 32]| {
            room.invite_grant(token)
                .map(|g| g.max_uses)
                .is_some_and(|max| max != 0 && approved.get(token).copied().unwrap_or(0) >= max)
        };
        let mut updates: Vec<([u8; 32], u64)> = Vec::new();
        for row in &rows {
            if row.state != join::PENDING {
                continue;
            }
            let state = if room.join_approved(&row.request_id) {
                join::APPROVED
            } else if room.join_rejected(&row.request_id) || spent(&row.token_hash) {
                join::REJECTED
            } else {
                continue;
            };
            updates.push((row.request_id, state));
        }
        let still_pending = rows.iter().any(|r| {
            r.state == join::PENDING && !updates.iter().any(|(id, _)| id == &r.request_id)
        });
        for (request_id, state) in updates {
            let _ = store.set_join_pending_state(room_id, &request_id, state);
        }
        if still_pending {
            self.pending_rooms.insert(*room_id);
        } else {
            self.pending_rooms.remove(room_id);
        }
    }

    /// Credential submission (§10.6): an attachment ("this is my home AP") or
    /// a migration pointer ("I moved"). The credential must be signed by the
    /// identity on this connection — accepting someone else's would let a
    /// third party attach a member without their key.
    pub fn credential(&mut self, auth: &HelloAuth, cred: &Credential) -> Result<Vec<u8>, u8> {
        let self_id = self.ap_id().ok_or(ErrorCode::NotAttached.as_u8())?;
        let expires_at = match cred.kind {
            0 => {
                let att = Attachment::from_bytes(&cred.body)
                    .map_err(|_| ErrorCode::BadEncoding.as_u8())?;
                if att.member != auth.identity {
                    return Err(ErrorCode::BadSignature.as_u8());
                }
                self.attach(&att, &self_id).map_err(attachment_code)?;
                att.expires_at
            }
            1 => {
                let red =
                    Redirect::from_bytes(&cred.body).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
                if red.member != auth.identity {
                    return Err(ErrorCode::BadSignature.as_u8());
                }
                self.leave_redirect(&red).map_err(attachment_code)?;
                red.expires_at
            }
            _ => return Err(ErrorCode::UnsupportedKind.as_u8()),
        };
        CredentialReply { expires_at }
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Room checkpoint (§11.3): how far this access point's copy of the room
    /// log has got, without returning any event. The client picks the largest
    /// source and drains cursors from it first.
    pub fn room_head(&mut self, auth: &HelloAuth, head: &RoomHead) -> Result<Vec<u8>, u8> {
        let room = self
            .rooms
            .get(&head.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        if !room.is_member(&auth.identity) {
            return Err(ErrorCode::NotMember.as_u8());
        }
        RoomHeadReply {
            tree_size: room.tree_size() as u64,
            root: room.seen_root(),
            epoch: room.epoch(),
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Peer query (§10.7): any authenticated device may ask, only a bool is
    /// returned, and the answer rate is capped. The build graph leaks topology,
    /// not membership; refusing strangers would make creation-time checks
    /// impossible for owners who have no attachment on that access point.
    pub fn peer_query(&self, _auth: &HelloAuth, query: &PeerQuery) -> Result<Vec<u8>, u8> {
        PeerReply {
            peer: self.peers.contains_key(&query.ap_id),
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Rate-limited variant used by the request path: at most 8 answers per
    /// second, then 0x11 QUOTA_EXCEEDED.
    pub fn peer_query_limited(
        &mut self,
        auth: &HelloAuth,
        query: &PeerQuery,
    ) -> Result<Vec<u8>, u8> {
        let now = self.now();
        if now != self.peer_window {
            self.peer_window = now;
            self.peer_count = 0;
        }
        self.peer_count += 1;
        if self.peer_count > 8 {
            return Err(ErrorCode::QuotaExceeded.as_u8());
        }
        self.peer_query(auth, query)
    }

    /// Store one chunk of a media object (§2.4/§9.3). The bytes are opaque: the
    /// address is over the plaintext, so the access point cannot check it and
    /// must not try. Chunks must arrive at contiguous offsets starting at 0; a
    /// hole, a reordering or a repeat with different bytes is refused with
    /// `0x1b BLOB_CHUNK_GAP`, so a broken transfer can never assemble an object
    /// nobody can read. The object becomes fetchable only when the chunk flagged
    /// `last` completes it, and re-uploading an address never replaces stored
    /// bytes.
    fn blob_put(&mut self, auth: &HelloAuth, put: &BlobPut) -> Result<Vec<u8>, u8> {
        let Some(store) = self.storage.clone() else {
            return Err(ErrorCode::NotAttached.as_u8());
        };
        let now = self.now();
        self.prune_blob_uploads(now);
        let key = (auth.writer, put.object_hash);
        if !self.blob_uploads.contains_key(&key) {
            let inflight = self
                .blob_uploads
                .keys()
                .filter(|(writer, _)| *writer == auth.writer)
                .count();
            if inflight >= BLOB_UPLOADS_PER_WRITER {
                return Err(ErrorCode::QuotaExceeded.as_u8());
            }
            self.blob_uploads
                .insert(key, BlobUpload::new(put.object_hash, now));
        }
        let upload = self
            .blob_uploads
            .get_mut(&key)
            .expect("upload inserted above");
        let pushed = upload.push(put);
        upload.touch(now);
        let complete = pushed.map_err(|e| match e {
            // The object or the chunk is above what §9.3 allows.
            ChunkError::TooLarge => ErrorCode::QuotaExceeded.as_u8(),
            // A hole, a reordering, an unstable total or conflicting repeats.
            ChunkError::OutOfOrder => ErrorCode::BlobChunkGap.as_u8(),
        })?;
        if complete {
            let complete = self.blob_uploads.remove(&key).expect("upload in flight");
            store
                .put_blob(&put.object_hash, complete.bytes(), now)
                .map_err(|_| ErrorCode::QuotaExceeded.as_u8())?;
        }
        BlobReply {
            object_hash: put.object_hash,
            body: Vec::new(),
            offset: put.offset,
            total: put.total,
            last: put.last,
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Serve one chunk of a stored media object. An unknown address answers
    /// `0x14 BLOB_HASH_MISMATCH`, the only failure a reader can act on; an
    /// offset past the stored size answers `0x1b`, because that means the reader
    /// skipped bytes rather than that the object is missing.
    fn blob_get(&mut self, get: &BlobGet) -> Result<Vec<u8>, u8> {
        let Some(store) = self.storage.clone() else {
            return Err(ErrorCode::NotAttached.as_u8());
        };
        // Read the size first, then only the chunk: loading a 64 MiB object once
        // per chunk would copy it eight times for one fetch.
        let total = store
            .blob_size(&get.object_hash)
            .map_err(|_| ErrorCode::QuotaExceeded.as_u8())?
            .ok_or(ErrorCode::BlobHashMismatch.as_u8())?;
        if get.offset > total {
            return Err(ErrorCode::BlobChunkGap.as_u8());
        }
        let body = store
            .blob_range(&get.object_hash, get.offset, BLOB_CHUNK_BYTES)
            .map_err(|_| ErrorCode::QuotaExceeded.as_u8())?
            .ok_or(ErrorCode::BlobHashMismatch.as_u8())?;
        let last = get.offset + body.len() as u64 == total;
        BlobReply {
            object_hash: get.object_hash,
            body,
            offset: get.offset,
            total,
            last,
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Drop chunked uploads whose sender went away. A client that loses its
    /// connection retransmits from offset 0 later; keeping the partial buffer
    /// forever would let an abandoned upload hold memory.
    fn prune_blob_uploads(&mut self, now: u64) {
        self.blob_uploads
            .retain(|_, upload| now.saturating_sub(upload.touched_at()) <= BLOB_UPLOAD_TTL_SECS);
    }

    pub fn attach(
        &mut self,
        att: &Attachment,
        self_ap_id: &[u8; 32],
    ) -> Result<(), AttachmentError> {
        let now = self.now();
        self.attachments.register(att, self_ap_id, now)?;
        if let Some(store) = &self.storage {
            let raw = att
                .to_bytes()
                .map_err(|e| AttachmentError::Internal(format!("{e:?}")))?;
            store
                .put_attachment(&att.member, &att.ap_id, att.expires_at, &raw)
                .map_err(|e| AttachmentError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    pub fn leave_redirect(&mut self, r: &Redirect) -> Result<(), AttachmentError> {
        let now = self.now();
        self.redirects.put(r, now)?;
        if let Some(store) = &self.storage {
            let raw = r
                .to_bytes()
                .map_err(|e| AttachmentError::Internal(format!("{e:?}")))?;
            store
                .put_redirect(&r.member, r.expires_at, &raw)
                .map_err(|e| AttachmentError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    pub fn drop_attachment(&mut self, member: &[u8; 32]) {
        self.attachments.remove(member);
        if let Some(store) = &self.storage {
            let _ = store.delete_attachment(member);
        }
    }

    pub fn inbox_len(&self, member: &[u8; 32]) -> usize {
        self.storage
            .as_ref()
            .and_then(|s| s.inbox_len(member).ok())
            .unwrap_or(0) as usize
    }

    /// Attachment expiry this access point holds for `member` (§10.6), if any.
    /// Exposed for diagnostics and tests; there is no listing call on purpose.
    pub fn attachment_expires(&self, member: &[u8; 32]) -> Option<u64> {
        self.attachments
            .lookup(member, self.now())
            .map(|e| e.expires_at)
    }

    /// Handle a PUSH frame body and return the encoded reply frame.
    pub fn push(&mut self, writer: &[u8; 32], push: &Push) -> Result<Vec<u8>, u8> {
        let now = self.now();

        if !self.attachments.answers(&push.recipient, now) {
            let redirect = self
                .redirects
                .lookup(&push.recipient, now)
                .and_then(|r| r.to_bytes().ok());
            return error_frame(ErrorCode::NotAttached.as_u8(), redirect)
                .map_err(|_| ErrorCode::BadEncoding.as_u8());
        }

        let store = self
            .storage
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let mut accepted = Vec::new();
        let mut rejected: Vec<u64> = Vec::new();

        for raw in &push.events {
            let decoded = match event::decode_and_verify(raw) {
                Ok(d) => d,
                Err(e) => {
                    rejected.push(match e {
                        event::Error::BadSignature => ErrorCode::BadSignature.as_u8() as u64,
                        _ => ErrorCode::BadEncoding.as_u8() as u64,
                    });
                    continue;
                }
            };
            if &decoded.event.writer != writer {
                rejected.push(ErrorCode::UnknownWriter.as_u8() as u64);
                continue;
            }
            match store.append_event(
                &push.recipient,
                &decoded.event.writer,
                decoded.event.seq,
                &decoded.id,
                raw,
                now,
            ) {
                Ok(AppendEvent::Accepted | AppendEvent::Duplicate) => {
                    accepted.push((decoded.event.writer, decoded.event.seq));
                }
                Ok(AppendEvent::Gap) => rejected.push(ErrorCode::SeqGap.as_u8() as u64),
                Ok(AppendEvent::Fork) => rejected.push(ErrorCode::SeqFork.as_u8() as u64),
                Err(_) => return Err(ErrorCode::NotAttached.as_u8()),
            }
        }

        eprintln!(
            "ao-ap: push accepted={:?} rejected={:?}",
            accepted
                .iter()
                .map(|(w, s)| format!(
                    "{}:{s}",
                    w.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ))
                .collect::<Vec<_>>(),
            rejected
        );
        PushAck {
            accepted,
            rejected,
            redirect: None,
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Handle a PULL frame body and return the encoded reply frame.
    /// Only the identity the deliveries are addressed to may read them: a
    /// copied device certificate must not open someone else's inbox.
    pub fn pull(&mut self, auth: &HelloAuth, pull: &Pull) -> Result<Vec<u8>, u8> {
        if pull.recipient != auth.identity {
            return Err(ErrorCode::NotAttached.as_u8());
        }
        let store = self
            .storage
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let events = store
            .pull_events(&pull.recipient, &pull.cursors, PULL_LIMIT)
            .map_err(|_| ErrorCode::NotAttached.as_u8())?;
        // §5.6: typing has no push channel — a receiver only ever learns it on
        // its own pull, so the signals queued for this identity ride along.
        let typing = self.drain_typing(&auth.identity);
        PullReply { events, typing }
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// A PULL_ACK confirms deliveries up to each cursor. Only the identity the
    /// deliveries are addressed to may confirm them: confirming another
    /// recipient's inbox would delete messages this connection never read.
    pub fn pull_ack(&mut self, auth: &HelloAuth, ack: &PullAck) -> Result<Vec<u8>, u8> {
        if ack.recipient != auth.identity {
            return Err(ErrorCode::NotAttached.as_u8());
        }
        let store = self
            .storage
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let acked = store
            .ack_deliveries(&ack.recipient, &ack.cursors, self.now())
            .map_err(|_| ErrorCode::NotAttached.as_u8())?;
        PullAckReply { acked }
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Handle one typing signal (§5.6, frames 35/36).
    ///
    /// Nothing is written: the signal is queued in memory for each recipient
    /// and delivered on that recipient's next pull. A room scope is checked
    /// against the treaty — sender and receivers must be members — only when
    /// this access point holds that room; a scope it does not hold (including
    /// every direct scope, a one-way hash it cannot resolve) is taken as given
    /// from the recipients list.
    pub fn typing(&mut self, auth: &HelloAuth, notice: &TypingNotice) -> Result<Vec<u8>, u8> {
        if notice.kind != wire::TYPING && notice.kind != wire::TYPING_STOP {
            return Err(ErrorCode::UnsupportedKind.as_u8());
        }
        // The signal names its sender; a connection may only speak for itself.
        if notice.signal.member != auth.identity {
            return Err(ErrorCode::NotAttached.as_u8());
        }
        if notice.to.is_empty() {
            return Err(ErrorCode::BadEncoding.as_u8());
        }
        if let Some(room) = self.rooms.get(&notice.signal.room_id) {
            if !room.is_member(&auth.identity) {
                return Err(ErrorCode::NotMember.as_u8());
            }
            for to in &notice.to {
                if !room.is_member(to) {
                    return Err(ErrorCode::NotMember.as_u8());
                }
            }
        }
        let now = self.now();
        self.prune_typing(now);
        for to in &notice.to {
            if *to == auth.identity {
                continue;
            }
            if !self.typing.contains_key(to) && self.typing_total_queued() >= TYPING_TOTAL_MAX {
                return Err(ErrorCode::QuotaExceeded.as_u8());
            }
            let queue = self.typing.entry(*to).or_default();
            // One live entry per (scope, sender): a newer signal replaces the
            // older one, so a fast typist cannot stack a queue full of noise.
            queue.retain(|e| {
                e.signal.room_id != notice.signal.room_id || e.signal.member != auth.identity
            });
            queue.push(TypingQueued {
                kind: notice.kind,
                signal: notice.signal.clone(),
                at: now,
            });
            if queue.len() > TYPING_QUEUE_MAX {
                let excess = queue.len() - TYPING_QUEUE_MAX;
                queue.drain(0..excess);
            }
        }
        TypingAck
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Drop typing entries older than `TYPING_TTL_SECS` (§5.6).
    fn prune_typing(&mut self, now: u64) {
        let cutoff = now.saturating_sub(TYPING_TTL_SECS);
        self.typing.retain(|_, queue| {
            queue.retain(|e| e.at >= cutoff);
            !queue.is_empty()
        });
    }

    fn typing_total_queued(&self) -> usize {
        self.typing.values().map(Vec::len).sum()
    }

    /// Take everything queued for `recipient`, as `(frame kind, signal bytes)`.
    /// Pulling is consuming: a signal that was delivered is not repeated.
    pub fn drain_typing(&mut self, recipient: &[u8; 32]) -> Vec<(u64, Vec<u8>)> {
        let Some(queue) = self.typing.remove(recipient) else {
            return Vec::new();
        };
        let now = self.now();
        let cutoff = now.saturating_sub(TYPING_TTL_SECS);
        queue
            .into_iter()
            .filter(|e| e.at >= cutoff)
            .filter_map(|e| e.signal.to_bytes().ok().map(|b| (e.kind, b)))
            .collect()
    }

    /// Run one retention pass. Room events are purged here, not in storage,
    /// because the Merkle checkpoint must be taken from the live tree first.
    pub fn cleanup(&mut self, now: u64) -> Result<CleanupStats, String> {
        // Rotation timeout warnings and the daily presentation prune ride the
        // same maintenance pass; neither changes a room phase.
        self.tick(now);
        let Some(store) = self.storage.clone() else {
            return Ok(CleanupStats::default());
        };
        let mut stats = store
            .cleanup(now, &self.retention)
            .map_err(|e| e.to_string())?;
        for expired in store
            .expired_archived_rooms(now, &self.retention)
            .map_err(|e| e.to_string())?
        {
            if let Some(room) = self.rooms.get_mut(&expired.room_id) {
                let size = room.tree_size() as u64;
                let root = room.seen_root();
                let epoch = room.epoch();
                store
                    .put_room_checkpoint(&expired.room_id, size, &root, epoch, now)
                    .map_err(|e| e.to_string())?;
                room.set_checkpoint(size, root);
            }
            stats.room_events += store
                .drop_room_events(&expired.room_id)
                .map_err(|e| e.to_string())?;
        }
        store.checkpoint_wal().map_err(|e| e.to_string())?;
        store
            .maybe_vacuum(now, &self.retention)
            .map_err(|e| e.to_string())?;
        Ok(stats)
    }
}

/// Start the hourly retention task. It holds only a weak reference, so it
/// exits on its next wake-up after the access point is dropped.
pub fn spawn_cleanup(core: &Arc<std::sync::Mutex<ApCore>>) {
    let weak: Weak<std::sync::Mutex<ApCore>> = Arc::downgrade(core);
    std::thread::spawn(move || loop {
        let Some(core) = weak.upgrade() else {
            return;
        };
        {
            let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
            let now = guard.now();
            if let Err(e) = guard.cleanup(now) {
                eprintln!("ao-ap cleanup: {e}");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3_600));
    });
}

/// How often the reconciliation pass runs (§16 G8).
pub const ROOM_SYNC_PERIOD_SECS: u64 = 60;

/// Retry delays for one `(room, peer)` target after a failed exchange; the last
/// entry is the cap. A success drops the target straight back to the shortest.
const ROOM_SYNC_BACKOFF: [u64; 4] = [60, 120, 300, 600];

/// Per-target retry state: the next attempt is due at `due` (AP clock, seconds)
/// and `delay` is the backoff that produced it (`0` before any failure). Memory
/// only, so a restart retries immediately.
#[derive(Clone, Copy, Debug)]
pub struct SyncBackoff {
    pub due: u64,
    pub delay: u64,
}

pub type SyncState = HashMap<([u8; 32], [u8; 32]), SyncBackoff>;

/// Start the access-point room sync task (§16 G8): every period it compares one
/// whole-range fingerprint per `(room, peer)` target and catches up by cursor.
/// Holds only a weak reference, like [`spawn_cleanup`].
pub fn spawn_room_sync(core: &Arc<Mutex<ApCore>>, wire: Arc<dyn Wire>) {
    spawn_room_sync_with(
        core,
        wire,
        std::time::Duration::from_secs(ROOM_SYNC_PERIOD_SECS),
    );
}

/// [`spawn_room_sync`] with an injectable period, so tests need not wait a
/// minute between passes.
pub fn spawn_room_sync_with(core: &Arc<Mutex<ApCore>>, wire: Arc<dyn Wire>, period: Duration) {
    let weak: Weak<Mutex<ApCore>> = Arc::downgrade(core);
    let mut state = SyncState::new();
    std::thread::spawn(move || loop {
        let Some(core) = weak.upgrade() else {
            return;
        };
        sync_pass(&core, wire.as_ref(), &mut state);
        // The sleep must not keep the access point alive.
        drop(core);
        std::thread::sleep(period);
    });
}

/// One reconciliation pass over every target. The core lock only covers
/// reading targets/fingerprints and merging a reply; every network exchange
/// happens unlocked, so a slow peer cannot stall the access point.
pub fn sync_pass(core: &Arc<Mutex<ApCore>>, wire: &dyn Wire, state: &mut SyncState) {
    // §7.3: each pass also publishes whichever checkpoints are due (100 events
    // or 10 minutes). Publishing needs no network, so it happens under the
    // lock before the exchanges.
    {
        let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
        guard.publish_checkpoints(false);
    }
    let (now, cert, targets) = {
        let guard = core.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cert) = guard.ap_cert().cloned() else {
            return;
        };
        let targets: Vec<_> = guard
            .sync_targets()
            .into_iter()
            .filter_map(|(room_id, peer, hint)| {
                guard
                    .room_fingerprint(&room_id)
                    .map(|fingerprint| (room_id, peer, hint, fingerprint))
            })
            .collect();
        (guard.now(), cert, targets)
    };

    for (room_id, peer, hint, fingerprint) in targets {
        let entry = state
            .entry((room_id, peer))
            .or_insert(SyncBackoff { due: 0, delay: 0 });
        if entry.due > now {
            continue;
        }
        match sync_target(core, wire, &cert, room_id, &peer, &hint, fingerprint) {
            Ok(stats) => {
                entry.due = now;
                // A success drops the target straight back to the base cadence.
                entry.delay = 0;
                if stats.stored > 0 {
                    eprintln!(
                        "ao-ap room sync {} <- {} stored {}",
                        hex32(&room_id),
                        hex32(&peer),
                        stats.stored
                    );
                }
            }
            Err(e) => {
                entry.delay = ROOM_SYNC_BACKOFF
                    .iter()
                    .copied()
                    .find(|d| *d > entry.delay)
                    .unwrap_or(ROOM_SYNC_BACKOFF[ROOM_SYNC_BACKOFF.len() - 1]);
                entry.due = now.saturating_add(entry.delay);
                eprintln!(
                    "ao-ap room sync {} <- {}: {e}",
                    hex32(&room_id),
                    hex32(&peer)
                );
            }
        }
    }
}

/// Reconcile and catch up one target, trying every entry its hint offers.
fn sync_target(
    core: &Arc<Mutex<ApCore>>,
    wire: &dyn Wire,
    cert: &DeviceCert,
    room_id: [u8; 32],
    peer: &[u8; 32],
    hint: &[u8],
    fingerprint: [u8; 16],
) -> Result<SyncStats, String> {
    let hint = EndpointHint::from_bytes(hint).map_err(|e| format!("hint: {e:?}"))?;
    let mut endpoints: Vec<Vec<u8>> = Vec::new();
    if let Some(first) = hint.addrs.first() {
        // QUIC dial form: endpoint id, then the direct addresses.
        let mut addr = hint.id.to_vec();
        addr.push(b'@');
        addr.extend_from_slice(hint.addrs.join(",").as_bytes());
        endpoints.push(addr);
        // TCP harness form: the bare `ip:port` text.
        endpoints.push(first.clone().into_bytes());
    }
    endpoints.extend(hint.http.iter().map(|url| url.as_bytes().to_vec()));
    if endpoints.is_empty() {
        return Err("hint carries no address".into());
    }

    let mut last = String::new();
    for endpoint in endpoints {
        match sync_at(core, wire, cert, room_id, peer, &endpoint, fingerprint) {
            Ok(stats) => return Ok(stats),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Key-space bounds for a drill-down: the first range covers everything up to
/// `KEY_MAX`.
const KEY_MIN: rbsr::Key = rbsr::Key {
    writer: [0u8; 32],
    seq: 0,
};
const KEY_MAX: rbsr::Key = rbsr::Key {
    writer: [0xff; 32],
    seq: u64::MAX,
};

/// One recursive RBSR probe against one endpoint (§8.2, §16 G11).
///
/// The peer answers a matching range with `skip`, a divergent range at or
/// below its threshold with the records themselves, and anything larger with a
/// fingerprint; a fingerprint reply is split at the key-space midpoint and both
/// halves are probed. Each leaf therefore either matches or names exactly the
/// records this side lacks, which is what the caller pulls by cursor.
struct Drill<'a> {
    wire: &'a dyn Wire,
    cert: &'a DeviceCert,
    endpoint: &'a [u8],
    room_id: [u8; 32],
    local: &'a rbsr::Index,
    missing: Vec<rbsr::Key>,
    rounds: usize,
    /// A divergent point range cannot be split any further; the caller then
    /// falls back to a cursor pull over the whole log.
    force_full: bool,
}

impl Drill<'_> {
    fn walk(&mut self, lower: Option<rbsr::Key>, upper: rbsr::Key) -> Result<(), String> {
        let lo = lower
            .as_ref()
            .map_or(0, |k| self.local.entries().partition_point(|e| e.key <= *k));
        let hi = self
            .local
            .entries()
            .partition_point(|e| e.key <= upper)
            .max(lo);
        let fingerprint = self.local.fingerprint(lo, hi);
        let request = Reconcile {
            ranges: vec![Range::fingerprint(upper, fingerprint)],
            room_id: Some(self.room_id),
        };
        let reply = self
            .wire
            .reconcile(self.endpoint, self.cert, &request)
            .map_err(|e| e.to_string())?;
        self.rounds += 1;
        let range = reply
            .ranges
            .last()
            .cloned()
            .ok_or("empty reconcile reply")?;
        match range.mode {
            wire::RECONCILE_SKIP => Ok(()),
            wire::RECONCILE_IDLIST => self.collect_ids(&range.payload),
            _ => {
                // Split at a local record strictly inside the range: the peer's
                // log normally shares most keys, so recursion stays O(log n).
                let low_bound = lower.as_ref().unwrap_or(&KEY_MIN);
                let mut split = None;
                if hi - lo >= 2 {
                    let mut idx = lo + (hi - lo) / 2;
                    loop {
                        let key = self.local.entries()[idx].key;
                        if key > *low_bound && key < upper {
                            split = Some(key);
                            break;
                        }
                        if idx == lo {
                            break;
                        }
                        idx -= 1;
                    }
                }
                match split {
                    Some(mid) => {
                        self.walk(lower, mid)?;
                        self.walk(Some(mid), upper)
                    }
                    // Nothing local to split at (this side is empty, or every
                    // key sits on a boundary): ask for the ids outright. One
                    // extra round beats bisecting empty 320-bit key space.
                    None => self.fetch_ids(upper),
                }
            }
        }
    }

    /// Ask for the records of one range in `idlist` mode and note those this
    /// side lacks (§8.2 mode 2).
    fn fetch_ids(&mut self, upper: rbsr::Key) -> Result<(), String> {
        let request = Reconcile {
            ranges: vec![Range {
                upper,
                mode: wire::RECONCILE_IDLIST,
                payload: Vec::new(),
            }],
            room_id: Some(self.room_id),
        };
        let reply = self
            .wire
            .reconcile(self.endpoint, self.cert, &request)
            .map_err(|e| e.to_string())?;
        self.rounds += 1;
        let range = reply.ranges.last().ok_or("empty reconcile reply")?;
        if range.mode != wire::RECONCILE_IDLIST {
            self.force_full = true;
            return Ok(());
        }
        self.collect_ids(&range.payload)
    }

    fn collect_ids(&mut self, payload: &[u8]) -> Result<(), String> {
        let entries = rbsr::decode_idlist(payload).map_err(|e| format!("idlist: {e}"))?;
        for entry in entries {
            if self.local.get(&entry.key).is_none() {
                self.missing.push(entry.key);
            }
        }
        Ok(())
    }
}

/// Cursors for the catch-up pull: the earliest missing seq for each writer that
/// lacks records, and the local head for every other writer so its log is not
/// re-sent.
fn cursors_for(local: &rbsr::Index, missing: &[rbsr::Key], full: bool) -> Vec<([u8; 32], u64)> {
    if full {
        // Pull everything: an empty cursor list means seq 0 per writer.
        return Vec::new();
    }
    let mut per_writer: HashMap<[u8; 32], u64> = HashMap::new();
    for entry in local.entries() {
        let next = entry.key.seq.saturating_add(1);
        per_writer
            .entry(entry.key.writer)
            .and_modify(|seq| *seq = (*seq).max(next))
            .or_insert(next);
    }
    for key in missing {
        per_writer
            .entry(key.writer)
            .and_modify(|seq| *seq = (*seq).min(key.seq))
            .or_insert(key.seq);
    }
    let mut out: Vec<([u8; 32], u64)> = per_writer.into_iter().collect();
    out.sort_by_key(|(writer, _)| *writer);
    out
}

/// One exchange against one endpoint: drill down over fingerprints until the
/// peer hands over id lists, then pull the log past the earliest missing seq
/// per writer.
fn sync_at(
    core: &Arc<Mutex<ApCore>>,
    wire: &dyn Wire,
    cert: &DeviceCert,
    room_id: [u8; 32],
    peer: &[u8; 32],
    endpoint: &[u8],
    _fingerprint: [u8; 16],
) -> Result<SyncStats, String> {
    let local = {
        let guard = core.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .rooms()
            .get(&room_id)
            .map(RoomStore::index)
            .unwrap_or_default()
    };
    let mut drill = Drill {
        wire,
        cert,
        endpoint,
        room_id,
        local: &local,
        missing: Vec::new(),
        rounds: 0,
        force_full: false,
    };
    drill.walk(None, KEY_MAX)?;
    if drill.missing.is_empty() && !drill.force_full {
        return Ok(SyncStats::default());
    }

    let cursors = cursors_for(&local, &drill.missing, drill.force_full);
    let reply = wire
        .room_sync(endpoint, cert, &RoomSync { room_id, cursors })
        .map_err(|e| e.to_string())?;
    let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
    let mut stats = guard
        .ingest_sync_reply(peer, room_id, &reply)
        .map_err(|code| format!("ingest 0x{code:02x}"))?;
    stats.rounds = drill.rounds;
    Ok(stats)
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Meta key holding a room's genesis treaty bytes (§8.3, §16 G9).
fn genesis_key(room_id: &[u8; 32]) -> String {
    let hex: String = room_id.iter().map(|b| format!("{b:02x}")).collect();
    format!("room.genesis.{hex}")
}

/// Map a credential error onto the §13 codes.
fn attachment_code(e: AttachmentError) -> u8 {
    match e {
        AttachmentError::BadCredential => ErrorCode::BadSignature.as_u8(),
        AttachmentError::WrongAp => ErrorCode::RoleDenied.as_u8(),
        AttachmentError::Internal(_) => ErrorCode::NotAttached.as_u8(),
    }
}

pub fn error_frame(code: u8, redirect: Option<Vec<u8>>) -> Result<Vec<u8>, ao_core::cbor::Error> {
    ErrorReply {
        code: code as u64,
        redirect,
    }
    .to_frame()?
    .encode()
}

fn peer_envelope(kind: u64, payload: Vec<u8>) -> Result<Vec<u8>, ao_core::cbor::Error> {
    PeerEnvelope { payload }.to_frame(kind)?.encode()
}

fn join_reply(state: u64, request_id: [u8; 32], policy_chain: Vec<Vec<u8>>) -> Result<Vec<u8>, u8> {
    JoinReply {
        state,
        request_id,
        policy_chain,
    }
    .to_frame()
    .and_then(|f| f.encode())
    .map_err(|_| ErrorCode::BadEncoding.as_u8())
}

/// Result of one request after the handshake.
pub enum RequestReply {
    /// Encoded reply frame bytes.
    Frame(Vec<u8>),
    /// Error code (§13); the caller sends an error frame and closes.
    Error(u8),
}

/// Who is on this connection: the device that signs frames and the identity it
/// belongs to (§3.2 device certificate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloAuth {
    pub writer: [u8; 32],
    pub identity: [u8; 32],
}

/// Verify a hello frame against the access point clock (§3.2) and return the
/// device key (the writer for everything on this connection) and its identity.
/// `endpoint` is the transport peer id on QUIC; the TCP harness and the HTTP
/// entry pass `None` (HTTP binds through PROOF instead, §2.2.1).
pub fn verify_hello(now: u64, bytes: &[u8], endpoint: Option<[u8; 32]>) -> Result<HelloAuth, u8> {
    let frame = Frame::decode(bytes).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    if frame.kind != wire::HELLO {
        return Err(ao_core::ErrorCode::BadEncoding.as_u8());
    }
    let hello = Hello::from_frame(&frame).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    let cert = DeviceCert::from_bytes(&hello.device_cert)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    let bound = endpoint.unwrap_or(cert.device_pub);
    cert.verify(&bound, now)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    Ok(HelloAuth {
        writer: cert.device_pub,
        identity: cert.identity_pub,
    })
}

/// Parse and validate a hello frame without binding it to a transport endpoint.
///
/// The QUIC path gets that binding from TLS 1.3 raw public keys; the HTTP path
/// gets an equivalent binding from a PROOF frame (§2.2). Certificate structure,
/// signature, scope and time window are checked here.
pub fn parse_hello(now: u64, bytes: &[u8]) -> Result<(HelloAuth, DeviceCert), u8> {
    let frame = Frame::decode(bytes).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    if frame.kind != wire::HELLO {
        return Err(ao_core::ErrorCode::BadEncoding.as_u8());
    }
    let hello = Hello::from_frame(&frame).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    let cert = DeviceCert::from_bytes(&hello.device_cert)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    if cert.scope != 0
        || cert.verify_signature().is_err()
        || now < cert.not_before
        || now > cert.not_after
    {
        return Err(ao_core::ErrorCode::BadCert.as_u8());
    }
    let auth = HelloAuth {
        writer: cert.device_pub,
        identity: cert.identity_pub,
    };
    Ok((auth, cert))
}

impl ApCore {
    /// Handle one post-handshake request. Transport-independent: both the TCP
    /// harness and the iroh server call this.
    pub fn handle_request(&mut self, auth: &HelloAuth, bytes: &[u8]) -> RequestReply {
        let frame = match Frame::decode(bytes) {
            Ok(f) => f,
            Err(_) => return RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
        };
        match frame.kind {
            wire::PUSH => match Push::from_frame(&frame) {
                Ok(p) => match self.push(&auth.writer, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::PULL => match Pull::from_frame(&frame) {
                Ok(p) => match self.pull(auth, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::TYPING | wire::TYPING_STOP => match TypingNotice::from_frame(&frame) {
                Ok(n) => match self.typing(auth, &n) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::PULL_ACK => match PullAck::from_frame(&frame) {
                Ok(a) => match self.pull_ack(auth, &a) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::ROOM_PUSH => match RoomPush::from_frame(&frame) {
                Ok(p) => match self.room_push(auth, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::ROOM_PULL => match RoomPull::from_frame(&frame) {
                Ok(p) => match self.room_pull(auth, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::ROOM_HEAD => match RoomHead::from_frame(&frame) {
                Ok(h) => match self.room_head(auth, &h) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::JOIN => match Join::from_frame(&frame) {
                Ok(j) => match self.join(auth, &j) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::ROOM_SYNC => match RoomSync::from_frame(&frame) {
                Ok(s) => match self.room_sync(auth, &s) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::RECONCILE => match Reconcile::from_frame(&frame) {
                Ok(r) => match self.reconcile(auth, &r) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::PENDING_JOINS => match PendingJoins::from_frame(&frame) {
                Ok(q) => match self.pending_joins(auth, &q) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::CREDENTIAL => match Credential::from_frame(&frame) {
                Ok(c) => match self.credential(auth, &c) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::PEER_QUERY => match PeerQuery::from_frame(&frame) {
                Ok(q) => match self.peer_query_limited(auth, &q) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::BLOB_PUT => match BlobPut::from_frame(&frame) {
                Ok(p) => match self.blob_put(auth, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::BLOB_GET => match BlobGet::from_frame(&frame) {
                Ok(g) => match self.blob_get(&g) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::AP_INVITE => match PeerEnvelope::from_frame(&frame) {
                Ok(e) => match self.peer_join(auth, &e.payload) {
                    Ok(payload) => match peer_envelope(wire::AP_PEER, payload) {
                        Ok(reply) => RequestReply::Frame(reply),
                        Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                    },
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::AP_PEER => match PeerEnvelope::from_frame(&frame) {
                Ok(e) => match self.peer_confirm(auth, &e.payload) {
                    Ok(payload) => match peer_envelope(wire::AP_PEER, payload) {
                        Ok(reply) => RequestReply::Frame(reply),
                        Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                    },
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::AP_UNPEER => match PeerEnvelope::from_frame(&frame) {
                Ok(e) => match self.peer_unpeer(auth, &e.payload) {
                    Ok(payload) => match peer_envelope(wire::AP_UNPEER, payload) {
                        Ok(reply) => RequestReply::Frame(reply),
                        Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                    },
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            _ => RequestReply::Error(ao_core::ErrorCode::UnsupportedKind.as_u8()),
        }
    }
}

/// Decode a frame's kind, for dispatch.
pub fn kind_of(frame: &Frame) -> u64 {
    frame.kind
}
