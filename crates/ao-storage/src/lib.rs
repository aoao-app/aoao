//! Backend-neutral persistence for an access point.
//!
//! The protocol objects are CBOR byte strings; storage keeps those bytes and
//! indexes them. Verification, Merkle roots and checkpoints are always computed
//! from the bytes, never from row contents, so a different backend cannot change
//! protocol behaviour.
//!
//! Two rules shape this interface:
//!
//! * `events` are append-only. A backend must refuse to overwrite one; the
//!   SQLite implementation enforces it with a trigger as well.
//! * `deliveries` are per recipient and are the only mutable part of a stored
//!   message: a PULL_ACK marks them delivered, the retention job deletes them.
//!
//! SQLite is the default backend. PostgreSQL is the second backend (P3); adding
//! it means implementing [`Storage`] in a new module plus its own migrations,
//! not touching the runtime.

use std::fmt;

pub mod sqlite;

pub use sqlite::SqliteStorage;

pub type Key32 = [u8; 32];

#[derive(Debug)]
pub enum Error {
    Db(rusqlite::Error),
    Io(std::io::Error),
    /// A row held a value the schema cannot represent (wrong length, bad UTF-8).
    Corrupt(String),
    /// An open invite has no uses left, or has expired.
    Quota,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Db(e) => write!(f, "storage: {e}"),
            Error::Io(e) => write!(f, "storage: {e}"),
            Error::Corrupt(what) => write!(f, "storage: corrupt {what}"),
            Error::Quota => write!(f, "storage: invite quota exhausted"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Db(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Outcome of appending one inbox event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendEvent {
    /// Stored (and queued for the recipient).
    Accepted,
    /// Exact same (writer, seq) and event id: retransmission, not an error.
    Duplicate,
    /// `seq` is ahead of the writer's next expected seq.
    Gap,
    /// `seq` was already used by a different event id.
    Fork,
}

/// A peer's endpoint hint, opaque to storage (CBOR of `EndpointHint`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    pub ap_id: Key32,
    pub hint: Option<Vec<u8>>,
}

/// A stored treaty revision: `(room_id, archive mode, raw treaty bytes)`.
pub type TreatyRow = (Key32, Option<u64>, Vec<u8>);

/// One token presentation this access point has registered (§10.2/§10.4).
///
/// This is a cache, not an authority: the room log's `join_approve` event is
/// what admits somebody. Persisting it makes a repeated JOIN frame and a
/// restart after a crash answer the same, and it is what lets the owner's
/// approval reach the access point that holds the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinPending {
    pub room_id: Key32,
    /// `SHA-256(room_id || requester || token_hash)` (§10.4).
    pub request_id: Key32,
    pub token_hash: Key32,
    pub requester: Key32,
    /// Self-signed profile bytes carried in the request (§3.5).
    pub profile_raw: Vec<u8>,
    pub created_at: u64,
    /// 0 = pending, 1 = approved, 2 = rejected.
    pub state: u64,
}

/// One room the retention job may have to checkpoint and purge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivedRoom {
    pub room_id: Key32,
    /// Number of room events currently stored.
    pub events: u64,
}

/// What a cleanup pass removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CleanupStats {
    pub deliveries: u64,
    pub events: u64,
    pub room_events: u64,
    pub attachments: u64,
    pub redirects: u64,
    pub peer_invites: u64,
    pub peers: u64,
}

impl CleanupStats {
    pub fn total(&self) -> u64 {
        self.deliveries
            + self.events
            + self.room_events
            + self.attachments
            + self.redirects
            + self.peer_invites
            + self.peers
    }
}

/// Retention windows in days. `0` disables that class of cleanup: a disabled
/// window must never be read as "delete immediately".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    pub deliveries_days: u64,
    pub events_grace_days: u64,
    pub room_archived_days: u64,
    pub credential_grace_days: u64,
    pub peers_idle_days: u64,
    pub vacuum_days: u64,
    pub batch: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            deliveries_days: 30,
            events_grace_days: 7,
            room_archived_days: 90,
            credential_grace_days: 7,
            peers_idle_days: 180,
            vacuum_days: 30,
            batch: 500,
        }
    }
}

const DAY: u64 = 86_400;

/// The storage contract. Synchronous; the runtime serialises writes through
/// one connection per backend, and multiple access-point threads may call any
/// method concurrently through `&self`.
pub trait Storage: Send + Sync {
    fn schema_version(&self) -> Result<u32>;

    // ---- inbox events and deliveries -------------------------------------

    /// Next seq expected for `writer`, if this access point has seen it.
    fn writer_next(&self, writer: &Key32) -> Result<Option<u64>>;

    fn append_event(
        &self,
        recipient: &Key32,
        writer: &Key32,
        seq: u64,
        event_id: &Key32,
        raw: &[u8],
        received_at: u64,
    ) -> Result<AppendEvent>;

    /// Events for `recipient` at or after each cursor, ordered by
    /// (writer, seq) and capped at `limit`.
    fn pull_events(
        &self,
        recipient: &Key32,
        cursors: &[(Key32, u64)],
        limit: usize,
    ) -> Result<Vec<Vec<u8>>>;

    /// Mark deliveries with `(writer, seq)` below each cursor as delivered.
    /// Returns how many delivery rows changed for the first time.
    fn ack_deliveries(&self, recipient: &Key32, cursors: &[(Key32, u64)], at: u64) -> Result<u64>;

    fn inbox_len(&self, recipient: &Key32) -> Result<u64>;

    // ---- rooms -----------------------------------------------------------

    /// Store (or replace) the current treaty revision for a room.
    fn put_treaty(
        &self,
        room_id: &Key32,
        version: u64,
        epoch: u64,
        archived: Option<u64>,
        raw: &[u8],
        updated_at: u64,
    ) -> Result<()>;

    fn load_treaties(&self) -> Result<Vec<TreatyRow>>;

    /// Append one room event; `false` means it was already stored.
    fn append_room_event(
        &self,
        room_id: &Key32,
        writer: &Key32,
        seq: u64,
        kind: u64,
        raw: &[u8],
        received_at: u64,
    ) -> Result<bool>;

    fn load_room_events(&self, room_id: &Key32) -> Result<Vec<Vec<u8>>>;

    /// Room events per writer, in (writer, seq) order; used to rebuild logs.
    fn writer_next_room(&self, room_id: &Key32, writer: &Key32) -> Result<Option<u64>>;

    /// Rooms whose archive event is older than the retention window, with the
    /// number of events still held (the caller checkpoints and then purges).
    fn expired_archived_rooms(&self, now: u64, retention: &Retention) -> Result<Vec<ArchivedRoom>>;

    fn put_room_checkpoint(
        &self,
        room_id: &Key32,
        tree_size: u64,
        root: &Key32,
        epoch: u64,
        saved_at: u64,
    ) -> Result<()>;

    fn room_checkpoint(&self, room_id: &Key32) -> Result<Option<(u64, Key32)>>;

    /// Drop every stored event of a room; its treaty and checkpoint stay.
    fn drop_room_events(&self, room_id: &Key32) -> Result<u64>;

    // ---- join requests (§10.4) -------------------------------------------

    /// Cache one token presentation. Insert-only: an existing row keeps its
    /// state and original `created_at`, which is what makes a repeated JOIN
    /// frame answer the same.
    fn put_join_pending(&self, row: &JoinPending) -> Result<()>;

    fn join_pending(&self, room_id: &Key32, request_id: &Key32) -> Result<Option<JoinPending>>;

    /// Every presentation of `token_hash` in `room_id`; an approval decides
    /// what happens to all of them at once (§10.2).
    fn join_pending_for_token(
        &self,
        room_id: &Key32,
        token_hash: &Key32,
    ) -> Result<Vec<JoinPending>>;

    /// Every cached presentation in `room_id`, oldest first. This is what the
    /// room owner reads through frame 30/31 (§10.4); it is a read-only view of
    /// the cache, never an authority.
    fn join_pending_room(&self, room_id: &Key32) -> Result<Vec<JoinPending>>;

    fn set_join_pending_state(&self, room_id: &Key32, request_id: &Key32, state: u64)
        -> Result<()>;

    /// Delete decided presentations (`state != 0`) created before
    /// `decided_before`. Pending rows are never pruned: the owner may still
    /// approve them. Returns the number of rows removed.
    fn prune_join_pending(&self, decided_before: u64) -> Result<u64>;

    /// All cached presentations; used at startup to apply approvals that were
    /// logged before the process restarted.
    fn load_join_pending(&self) -> Result<Vec<JoinPending>>;

    // ---- credentials -----------------------------------------------------

    fn put_attachment(
        &self,
        member: &Key32,
        ap_id: &Key32,
        expires_at: u64,
        raw: &[u8],
    ) -> Result<()>;

    fn load_attachments(&self) -> Result<Vec<Vec<u8>>>;

    fn delete_attachment(&self, member: &Key32) -> Result<()>;

    fn put_redirect(&self, member: &Key32, expires_at: u64, raw: &[u8]) -> Result<()>;

    fn load_redirects(&self) -> Result<Vec<Vec<u8>>>;

    // ---- peering ---------------------------------------------------------

    fn put_peer(
        &self,
        ap_id: &Key32,
        hint: Option<&[u8]>,
        since: u64,
        updated_at: u64,
    ) -> Result<()>;

    fn delete_peer(&self, ap_id: &Key32) -> Result<()>;

    fn load_peers(&self) -> Result<Vec<PeerRecord>>;

    fn touch_peer(&self, ap_id: &Key32, at: u64) -> Result<()>;

    /// Count one use of an open invite. `max_uses = 0` means unlimited.
    fn consume_invite(
        &self,
        nonce: &Key32,
        max_uses: u64,
        expires_at: u64,
        now: u64,
    ) -> Result<u64>;

    // ---- media (§9.3) ----------------------------------------------------

    /// Store one media object under its content address. First write wins:
    /// the address is content-defined, so a re-upload must not replace bytes.
    fn put_blob(&self, object_hash: &Key32, body: &[u8], stored_at: u64) -> Result<()>;

    /// The stored object, or `None` when this access point does not hold it.
    fn blob(&self, object_hash: &Key32) -> Result<Option<Vec<u8>>>;

    /// Size of the stored object, or `None` when this access point does not
    /// hold it. A chunked fetch asks for this before it names an offset, so it
    /// never has to load the bytes to learn how far they go.
    fn blob_size(&self, object_hash: &Key32) -> Result<Option<u64>>;

    /// At most `len` bytes of the stored object starting at `offset`, or `None`
    /// when the address is unknown. An offset at or past the end yields an
    /// empty slice rather than an error. Chunked transfer (§2.4) reads through
    /// this: loading a 64 MiB object once per chunk would copy it eight times.
    fn blob_range(&self, object_hash: &Key32, offset: u64, len: usize) -> Result<Option<Vec<u8>>>;

    // ---- meta ------------------------------------------------------------

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>>;

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<()>;

    // ---- maintenance -----------------------------------------------------

    /// Delete expired rows in batches. Room event purging is driven by the
    /// runtime (it must checkpoint the Merkle root first); this method only
    /// handles deliveries, orphaned events, credentials, invites and peers.
    fn cleanup(&self, now: u64, retention: &Retention) -> Result<CleanupStats>;

    fn checkpoint_wal(&self) -> Result<()>;

    /// Run `VACUUM` when the last one is older than `vacuum_days`; returns
    /// whether it ran.
    fn maybe_vacuum(&self, now: u64, retention: &Retention) -> Result<bool>;
}

/// Cutoff timestamp for a retention window, or `None` when disabled.
pub fn cutoff(now: u64, days: u64) -> Option<u64> {
    if days == 0 {
        None
    } else {
        Some(now.saturating_sub(days * DAY))
    }
}
