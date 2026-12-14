//! Host interfaces. Everything the core needs from a platform lives here; the
//! core itself owns no threads, sockets, files or clocks.
//!
//! Five traits: [`Storage`], [`Keystore`], [`Transport`], [`Clock`], [`Random`].
//! A host implements them once per platform and hands them over at construction.

use std::fmt;

use ao_core::identity::DeviceCert;
use ao_core::wire::{
    BlobGet, BlobPut, BlobReply, Credential, CredentialReply, Join, JoinReply, PeerQuery,
    PendingJoins, PendingJoinsReply, Pull, PullAck, Push, RoomHead, RoomHeadReply, RoomPull,
    RoomPush, TypingNotice,
};

pub type Key32 = [u8; 32];

#[derive(Debug)]
pub enum Error {
    /// The backend failed (SQLite error, file I/O, keyring unavailable).
    Backend(String),
    /// A stored value does not fit the schema the core expects.
    Corrupt(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Backend(what) => write!(f, "host backend: {what}"),
            Error::Corrupt(what) => write!(f, "host corrupt: {what}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Outcome of appending one event to the local log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Append {
    Applied,
    /// Same (writer, seq) and same event id: re-delivery, not an error.
    Duplicate,
    /// seq is ahead of the writer's next expected seq.
    Gap,
    /// seq was already used by a different event id.
    Fork,
}

/// One event in the local view of a log (own or received).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRow {
    pub writer: Key32,
    pub seq: u64,
    pub id: Key32,
    pub kind: u64,
    /// `Some` for room events, `None` for the direct-message log.
    pub room: Option<Key32>,
    pub raw: Vec<u8>,
    pub received_at: u64,
    /// `Event.client_time`: the sender's own clock in seconds (§4.2). Display
    /// only inside the protocol, never a causal order — but it is the one thing
    /// a transcript can order two writers by, because `seq` is per writer.
    /// `i64` because that is the column type; a store upgraded from an older
    /// schema carries `received_at` as the stand-in.
    pub client_time: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRow {
    pub member: Key32,
    /// Raw CBOR of a verified `ContactCard`.
    pub card_raw: Vec<u8>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomRow {
    pub room_id: Key32,
    /// Raw CBOR of the current treaty revision.
    pub treaty_raw: Vec<u8>,
    pub epoch: u64,
    /// Timestamp of the archive event, if the room is archived/frozen.
    pub archived: Option<u64>,
}

/// One row of a room's member→devices table (§5.2 kind 24, §16 G3), written
/// when a verified announcement enters the room log and read when a UI asks
/// for the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomDeviceRow {
    pub room: Key32,
    /// Identity the device belongs to.
    pub member: Key32,
    pub device: Key32,
    pub hint: Option<Vec<u8>>,
    /// MLS KeyPackage carried by the announcement.
    pub key_package: Option<Vec<u8>>,
    /// Seq of the announcing event: a later announcement of the same device
    /// replaces the row, an older one never rolls it back.
    pub seq: u64,
}

/// One queued outbound event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxRow {
    pub id: u64,
    pub event_raw: Vec<u8>,
    /// Identity the event is addressed to (peer for direct, room for rooms).
    pub recipient: Key32,
    /// Opaque endpoint bytes; the transport decides QUIC vs HTTP.
    pub targets: Vec<Vec<u8>>,
    pub attempts: u32,
    pub next_try_at: u64,
    /// `Some` for room events.
    pub room: Option<Key32>,
}

/// One media object this client knows about (§9): the manifest identity, the
/// wrapped object key it received with the message, and the local plaintext
/// locator once fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaRow {
    pub object_hash: Key32,
    pub size: u64,
    pub mime: String,
    /// `ao_core::media::wrap_object_key` output: epoch, nonce, wrapped key.
    pub key_blob: Vec<u8>,
    /// Raw manifest CBOR, so a fetch can walk its sources.
    pub manifest: Vec<u8>,
    /// Object key, once this client could unwrap it.
    pub key: Option<Vec<u8>>,
    /// `Objects` locator for the plaintext, once fetched.
    pub path: Option<String>,
}

/// Client-side persistence. Raw CBOR everywhere; verification never reads a
/// column. Event rows are append-only (`put_event` must refuse overwrites).
pub trait Storage: Send + Sync {
    fn schema_version(&self) -> Result<u32>;

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn set_meta(&self, key: &str, value: &[u8]) -> Result<()>;

    // ---- local event log ------------------------------------------------

    /// Highest stored seq plus one for `writer` (0 when nothing is stored).
    fn head(&self, writer: &Key32) -> Result<u64>;

    fn put_event(&self, row: &EventRow) -> Result<Append>;

    /// Events of `writer` from `seq` upwards, capped at `limit`.
    fn events(&self, writer: &Key32, from_seq: u64, limit: usize) -> Result<Vec<EventRow>>;

    /// Every writer seen, with its next expected seq.
    fn writers(&self) -> Result<Vec<(Key32, u64)>>;

    /// Most recently received events across the direct log, newest first.
    fn recent_events(&self, limit: usize) -> Result<Vec<EventRow>>;

    // ---- contacts and sessions -----------------------------------------

    fn put_contact(&self, row: &ContactRow) -> Result<()>;
    fn contact(&self, member: &Key32) -> Result<Option<ContactRow>>;
    fn contacts(&self) -> Result<Vec<ContactRow>>;

    /// The peer's current ap_set, oldest-first.
    fn put_session(&self, peer: &Key32, ap_set: &[Vec<u8>], epoch: u64) -> Result<()>;
    fn session(&self, peer: &Key32) -> Result<Option<(Vec<Vec<u8>>, u64)>>;

    // ---- rooms ---------------------------------------------------------

    fn put_room(&self, row: &RoomRow) -> Result<()>;
    fn room(&self, room_id: &Key32) -> Result<Option<RoomRow>>;

    /// Rooms, newest first, as stored treaty revisions.
    fn rooms(&self) -> Result<Vec<RoomRow>>;

    /// Room events in (writer, seq) order; `limit` caps one pull.
    fn room_events(&self, room_id: &Key32, limit: usize) -> Result<Vec<EventRow>>;

    /// Every event of one room log in (writer, seq) order, uncapped.
    ///
    /// Display ordering (§16 G10) needs the whole causal set: a `limit` that
    /// cuts parents out changes the order a viewer sees, so this path asks for
    /// the log instead of a page of it. The device table (§16 G3) reads its own
    /// rows and only replays the log once, to backfill a store written before
    /// that table existed.
    fn room_log(&self, room_id: &Key32) -> Result<Vec<EventRow>>;

    /// Per-writer next seq within one room log.
    fn room_writers(&self, room_id: &Key32) -> Result<Vec<(Key32, u64)>>;

    // ---- room device table (§16 G3) -------------------------------------

    /// Store one verified announcement. A row for the same (room, device) with
    /// a higher seq replaces it; an older announcement is ignored, so a
    /// re-delivered log cannot roll a device's KeyPackage back.
    fn put_room_device(&self, row: &RoomDeviceRow) -> Result<()>;

    /// Every device row of one room, ordered by (member, device).
    fn room_device_rows(&self, room_id: &Key32) -> Result<Vec<RoomDeviceRow>>;

    // ---- outbox --------------------------------------------------------

    fn enqueue(
        &self,
        event_raw: &[u8],
        recipient: &Key32,
        targets: &[Vec<u8>],
        now: u64,
        room: Option<&Key32>,
    ) -> Result<u64>;
    fn due(&self, now: u64, limit: usize) -> Result<Vec<OutboxRow>>;
    fn reschedule(&self, id: u64, attempts: u32, next_try_at: u64) -> Result<()>;
    fn remove(&self, id: u64) -> Result<()>;
    fn outbox_len(&self) -> Result<u64>;
    /// Queued rows in id order, for diagnostics and UI.
    fn outbox_rows(&self, limit: usize) -> Result<Vec<OutboxRow>>;

    // ---- credentials ---------------------------------------------------

    /// `kind` is `"attachment"` or `"redirect"`; one row per (kind, member).
    fn put_credential(
        &self,
        kind: &str,
        member: &Key32,
        ap_id: &Key32,
        raw: &[u8],
        expires_at: u64,
    ) -> Result<()>;
    fn credential(&self, kind: &str, member: &Key32) -> Result<Option<(Vec<u8>, u64)>>;

    // ---- media (§9) ------------------------------------------------------

    /// Record one object's manifest and key. A row that already carries a key
    /// or a local path keeps them: re-reading the same message must not lose
    /// a fetched object.
    fn put_media(&self, row: &MediaRow) -> Result<()>;

    fn media(&self, object_hash: &Key32) -> Result<Option<MediaRow>>;

    /// Point one media row at its plaintext locator after a successful fetch.
    fn set_media_path(&self, object_hash: &Key32, path: &str) -> Result<()>;
}

/// Secret storage. The core asks for 32-byte seeds and constructs its own
/// signing keys; a host never signs on the core's behalf.
pub trait Keystore: Send + Sync {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>>;
    fn store(&self, name: &str, secret: &[u8]) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}

/// Local plaintext objects (§9): the core decides what to keep, the host
/// decides where. A locator is opaque to the core — a filesystem path on
/// desktop, an in-memory key in tests.
pub trait Objects: Send + Sync {
    fn put(&self, object_hash: &Key32, plaintext: &[u8]) -> Result<String>;
    fn get(&self, locator: &str) -> Result<Option<Vec<u8>>>;
}

/// One access point as seen by a transport: opaque bytes plus the hint fields
/// the transport may use to pick a carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Access point identity when known (QUIC endpoint id, HTTP ticket scope).
    pub ap_id: Option<Key32>,
    /// Opaque locator: endpoint id bytes, `ip:port`, or an HTTP URL.
    pub bytes: Vec<u8>,
    pub addrs: Vec<String>,
    pub http: Vec<String>,
}

impl Endpoint {
    /// Best-effort decode of a `wire::EndpointHint`; falls back to treating the
    /// bytes as a bare locator.
    pub fn from_hint(bytes: &[u8]) -> Self {
        match ao_core::hint::EndpointHint::from_bytes(bytes) {
            Ok(h) => Endpoint {
                ap_id: Some(h.id),
                bytes: h.id.to_vec(),
                addrs: h.addrs,
                http: h.http,
            },
            Err(_) => Endpoint {
                ap_id: None,
                bytes: bytes.to_vec(),
                addrs: Vec::new(),
                http: Vec::new(),
            },
        }
    }

    pub fn label(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushReply {
    /// Any event was accepted, or the access point already had it.
    pub delivered: bool,
    pub accepted: Vec<(Key32, u64)>,
    pub rejected: Vec<u64>,
    pub redirect: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomAck {
    pub accepted: Vec<(Key32, u64)>,
    pub rejected: Vec<u64>,
}

/// One pull answer: the events for the caller's cursors plus any ephemeral
/// typing signals the access point had queued for it (§5.6).
///
/// Typing has no push channel, so a pull is where a receiver learns it; the
/// signals are not events and never appear in `events`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PullPage {
    pub events: Vec<Vec<u8>>,
    /// `(frame kind, canonical typing_signal bytes)`; 35 = typing, 36 = stop.
    pub typing: Vec<(u64, Vec<u8>)>,
}

/// Transport failures, classified so callers never invent their own policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// No carrier reached the access point (QUIC and HTTP both failed) — 0x15.
    Unreachable,
    /// The access point answered with an error code.
    Rejected(u64),
    /// Timeout, reset, temporary DNS/relay failure; retry the same endpoint.
    Transient,
    /// Malformed reply or failed verification; retrying cannot help.
    Fatal(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Unreachable => write!(f, "unreachable"),
            TransportError::Rejected(code) => write!(f, "rejected 0x{code:02x}"),
            TransportError::Transient => write!(f, "transient"),
            TransportError::Fatal(what) => write!(f, "fatal: {what}"),
        }
    }
}

pub type TransportResult<T> = std::result::Result<T, TransportError>;

/// Everything the core needs from a carrier. Implementations may try QUIC and
/// HTTP in the order the routing policy defines; the core only sees outcomes.
pub trait Transport: Send + Sync {
    fn push(&self, ep: &Endpoint, cert: &DeviceCert, push: &Push) -> TransportResult<PushReply>;
    fn pull(&self, ep: &Endpoint, cert: &DeviceCert, pull: &Pull) -> TransportResult<PullPage>;
    fn pull_ack(&self, ep: &Endpoint, cert: &DeviceCert, ack: &PullAck) -> TransportResult<u64>;
    /// Hand one ephemeral typing signal to an access point (§5.6, frames
    /// 35/36). Nothing is queued for retry: a lost typing signal is a lost
    /// keystroke, never a lost message.
    fn typing(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        notice: &TypingNotice,
    ) -> TransportResult<()>;
    fn room_push(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> TransportResult<RoomAck>;
    fn room_pull(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> TransportResult<PullPage>;
    fn peer_query(&self, ep: &Endpoint, cert: &DeviceCert, q: &PeerQuery) -> TransportResult<bool>;
    /// Room checkpoint, so the core can pick one source before pulling (§11.3).
    fn room_head(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> TransportResult<RoomHeadReply>;
    /// Submit an attachment or migration pointer to an access point (§10.6).
    fn credential(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        cred: &Credential,
    ) -> TransportResult<CredentialReply>;
    /// Owner-side pending-join query (§10.4, frame 30/31). One access point per
    /// call; the core fans out across a room's access points itself.
    fn pending_joins(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> TransportResult<PendingJoinsReply>;
    /// Present an invite token at one entry access point (§10.4, frame 26/27).
    /// The answer only reports the AP's state; membership follows the owner's
    /// `join_approve` in the room log.
    fn join(&self, ep: &Endpoint, cert: &DeviceCert, join: &Join) -> TransportResult<JoinReply>;
    /// Upload one §2.4 chunk of a media object to an access point (§9.3, frame
    /// 32). The core splits the object with `ao_core::blob::BlobPut::chunks` and
    /// feeds the chunks in order; a transport carries one frame per call.
    fn blob_put(&self, ep: &Endpoint, cert: &DeviceCert, put: &BlobPut) -> TransportResult<()>;
    /// Fetch one §2.4 chunk of a media object from an access point (frame
    /// 33/34). `Rejected` carries `0x14` when the access point does not hold the
    /// object and `0x1b` when the offset skipped bytes. The reply says where the
    /// chunk sits and whether it ended the object, so the caller keeps asking
    /// until `last`.
    fn blob_get(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        get: &BlobGet,
    ) -> TransportResult<BlobReply>;
    /// Fetch an `oss` source (§9.3): a plain HTTP GET of opaque bytes. The core
    /// verifies the object hash before trusting them.
    fn fetch_url(&self, url: &str) -> TransportResult<Vec<u8>>;
}

/// Unix seconds. Tests use a settable clock; the core never calls `SystemTime`.
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

/// List codec for endpoint byte strings: u32 count + (u32 len, bytes) per
/// item. Shared by hosts so the on-disk format never forks.
pub fn encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        out.extend_from_slice(&(item.len() as u32).to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

pub fn decode_list(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if bytes.len() < 4 {
        return out;
    }
    let count = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let mut i = 4;
    for _ in 0..count {
        if i + 4 > bytes.len() {
            break;
        }
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        i += 4;
        if i + len > bytes.len() {
            break;
        }
        out.push(bytes[i..i + len].to_vec());
        i += len;
    }
    out
}

/// Random bytes for seeds and nonces.
pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}
