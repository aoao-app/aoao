//! Client behaviour: identity, sending, delivery retries, pulling, rooms.
//!
//! Everything here is synchronous. A host drives it: UI commands call the
//! command methods, a timer calls [`Client::tick`]. No thread, timer or socket
//! is created in this file.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ao_core::cbor::Value;
use ao_core::credentials::Redirect;
use ao_core::event::{self, Decoded, Event, EventRef};
use ao_core::identity::{self, DeviceCert};
use ao_core::join::{JoinApprove, KIND_JOIN_APPROVE, KIND_JOIN_REJECT};
use ao_core::media::{self, ContentPayload, Manifest, Source, MEDIA_KEY_LABEL};
use ao_core::profile::{Avatar, Profile};
use ao_core::receipt::{Receipt, Typing, RECEIPT_DELIVERED, RECEIPT_READ};
use ao_core::room::{DeviceAdd, RoomWelcome};
use ao_core::session::{
    session_id, ContactCard, SessionAnswer, SessionOffer, ANSWER_CONFLICT, ANSWER_OK, ANSWER_STALE,
    ANSWER_UNREACHABLE, KIND_SESSION_ANSWER, KIND_SESSION_OFFER,
};
use ao_core::treaty::{Treaty, ROLE_ADMIN, ROLE_OWNER};
use ao_core::wire::{
    self as wire, BlobGet, BlobPut, Credential, PeerQuery, Pull, PullAck, Push, RoomHead, RoomPull,
    RoomPush, TypingNotice,
};
use ed25519_dalek::SigningKey;

use crate::export;
use crate::host::{
    self, decode_list, encode_list, Append, Clock, ContactRow, Endpoint, EventRow, Keystore,
    MediaRow, MessageHit, MessageIndexRow, Objects, OutboxRow, Random, RoomRow, SessionKind,
    Storage, Transport,
};

pub const KIND_MESSAGE: u64 = 0;
/// Owner-signed treaty revision (§6.1, §6.3). Remaining members adopt it from
/// the room log, so a membership change reaches everyone — not just the access
/// points (which see the treaty in the push) and the newcomer (whose welcome
/// carries it).
pub const KIND_POLICY: u64 = 3;
pub const KIND_FINALIZE: u64 = 11;
/// Signed contact card; receiving it updates the contact and its ap_set
/// (§5.2 kind 20). This is also how a peer announces a home-AP change.
pub const KIND_CONTACT_CARD: u64 = 20;
/// Direct event carrying a room welcome (§8.3): how an added member learns the
/// room and the MLS group without a separate out-of-band step.
pub const KIND_ROOM_WELCOME: u64 = 21;
/// Room events are MLS-sealed (§8): the payload is a PrivateMessage whose
/// plaintext is the inner envelope {kind, body}; the outer kind hides the type.
pub const KIND_SEALED: u64 = 30;
/// Room event carrying an MLS commit: existing members merge it so their epoch
/// follows add/remove. It is the MLS message itself, not a sealed body.
pub const KIND_COMMIT: u64 = 31;
/// Device declaration in the room log (§5.2 kind 24, §16 G3): the payload is a
/// [`DeviceAdd`] binding `device_pub` to the writer's identity.
pub const KIND_DEVICE_ADD: u64 = 24;
/// Delivered/read receipt (§5.6). Durable, so it is an ordinary event in the
/// log of the conversation it acknowledges: the access point stores it like any
/// other member event and does not need a frame of its own.
pub const KIND_RECEIPT: u64 = 4;

const IDENTITY_SEED: &str = "identity";
const DEVICE_SEED: &str = "device";
const META_HOME_APS: &str = "own.aps";
/// Serialized MLS provider storage (§8): group state survives restarts.
const META_MLS_SNAPSHOT: &str = "mls.snapshot";
const META_DISPLAY_NAME: &str = "own.display_name";
/// This client's own profile, CBOR of [`Profile`]. `own.display_name` stays as
/// a legacy mirror: older builds read it, and `set_profile` keeps both in
/// step. Reads prefer the profile; a missing profile falls back to the bare
/// name so a database written by an older build still shows something.
const META_PROFILE: &str = "own.profile";
/// Device certificate lifetime. Renewal is a host concern in P1 (re-sign with
/// the identity key whenever the client starts).
const DEVICE_CERT_SECS: u64 = 365 * 86_400;
/// Home-AP attachment lifetime (§10.6); re-attach renews it.
const ATTACHMENT_TTL: u64 = 30 * 86_400;
/// Migration pointer window (§10.6): 30 days is the suggested value.
const REDIRECT_TTL: u64 = 30 * 86_400;
/// Outstanding session-offer nonce, keyed per peer.
const META_SESSION_NONCE: &str = "session.nonce.";
/// Per-room pull lower bound learned from a welcome (§8.3 / §16 G4), keyed by
/// room id: `[(writer, next_seq)]` the newcomer must not pull below.
const META_JOIN_CURSORS: &str = "room.join_cursors.";
/// Treaty version chain an access point returned in JOIN_REPLY, keyed by room
/// id: CBOR array of canonical signed treaty bytes, genesis first (§8.3,
/// §16 G9). Absent means the access point could not prove its history.
const META_POLICY_CHAIN: &str = "policy_chain.";
/// MLS exporter secret per (room, epoch), hex room id and decimal epoch (§9.2):
/// `mls.exporter.<hex>.<epoch>`. Written every time a group is stored, so a
/// media key wrapped in an earlier epoch still unwraps after a commit.
const META_EXPORTER: &str = "mls.exporter.";
/// After this many fast attempts the outbox slows down to [`HOURLY_RETRY_SECS`]
/// instead of dropping the event: an unreachable peer is a terminal state, but
/// the user's message still belongs to them. Nothing is ever deleted here.
const MAX_FAST_ATTEMPTS: u32 = 12;
/// Slow-phase retry period: an unreachable peer heals on its own schedule, so
/// keep the queued message and try once an hour.
const HOURLY_RETRY_SECS: u64 = 3_600;
/// One `pull` pass over k access points is several serial RTTs; this bounds the
/// whole pass so one dead source cannot spend every budget of a UI cycle.
/// Sources not reached in time are simply left for the next pass.
const PULL_BUDGET_SECS: u64 = 10;
/// How many pending join rows one access point is asked for (§10.4). Bounded
/// so an owner's approval panel cannot pull an unbounded queue.
const PENDING_JOINS_FETCH: u64 = 200;
/// Objects at or above this size may not advertise an OSS source (§9.3,
/// default 64 MiB). Kept here so a client refuses to build such a manifest
/// even when it never consults a treaty policy.
const MEDIA_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
/// Marker for the one-time build of the local message search index. Absent on a
/// store written before search existed; written only after the direct log and
/// every room log were replayed, so the build never runs twice.
const META_SEARCH_BACKFILL: &str = "search.backfill";
/// How many direct events one backfill page reads. The index build is a local
/// scan, but a store with a long direct log must not hold every raw row in
/// memory at once.
const SEARCH_BACKFILL_PAGE: usize = 500;
/// Largest page a search command returns. The UI asks for less; the cap keeps
/// one pasted query from materialising an unbounded list.
const SEARCH_HITS_MAX: usize = 200;
/// Receipt batching cap (§5.6): one delivered acknowledgement covers at most
/// this many events, so a backlog costs a handful of events, not one per
/// message.
const RECEIPT_BATCH_MAX: usize = 50;
/// Minimum spacing between two delivered receipts of one conversation. A burst
/// of inbound events becomes one acknowledgement instead of one per message.
const RECEIPT_THROTTLE_SECS: u64 = 2;
/// How many of a conversation's displayed events a read receipt may claim.
/// Matches the transcript window, so 「已读到这里」 cannot cover events the user
/// never saw.
const RECEIPT_WINDOW: usize = 200;
/// Kinds never acknowledged: another receipt (an ack of an ack), and the access
/// point's own infrastructure rows (§7.1 finalize, §7.3 checkpoint, §6.7
/// rotation), which say nothing about what a person received.
const RECEIPT_SKIP_KINDS: [u64; 4] = [KIND_RECEIPT, KIND_FINALIZE, 12, 17];
/// Events waiting for a delivered receipt: `scope || writer || seq`.
const META_RECEIPT_PENDING: &str = "receipt.pending";
/// Acknowledgements this device wrote, per conversation and receipt type.
const META_RECEIPT_OUT: &str = "receipt.out.";
/// Acknowledgements other devices wrote, per conversation and receipt type.
const META_RECEIPT_IN: &str = "receipt.in.";
/// When this device last wrote a receipt of one type in one conversation.
const META_RECEIPT_SENT_AT: &str = "receipt.sent.";

#[derive(Clone)]
pub struct Deps {
    pub storage: Arc<dyn Storage>,
    pub keystore: Arc<dyn Keystore>,
    pub transport: Arc<dyn Transport>,
    pub clock: Arc<dyn Clock>,
    pub random: Arc<dyn Random>,
    /// Plaintext media objects (§9). The core owns the policy; the host owns
    /// where the bytes live.
    pub objects: Arc<dyn Objects>,
}

#[derive(Debug)]
pub enum ClientError {
    Host(host::Error),
    /// Encoding, signature or structural failure.
    Protocol(String),
    NoContact(host::Key32),
    NoSession(host::Key32),
    NoRoom(host::Key32),
    /// Room is frozen: every event kind is refused until the owner unfreezes.
    Archived,
    NotMember,
    /// Only the room owner may do this; checked locally before any network I/O
    /// so a non-owner gets a clear refusal instead of a rejected push.
    OwnerRequired,
    /// The event's signed scope is not the log it arrived in (§5.1). Such an
    /// event is dropped instead of stored: one signed event cannot be replayed
    /// into another room or session.
    WrongScope,
    /// Carrier failure for an operation whose outcome is not an event push.
    Transport(String),
    /// No manifest for this address: the message that carried it was never
    /// seen (or was written before media existed).
    NoMedia(host::Key32),
    /// Media handling failed: upload reached nobody, the key could not be
    /// unwrapped, or every source failed its hash check.
    Media(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Host(e) => write!(f, "{e}"),
            ClientError::Protocol(what) => write!(f, "protocol: {what}"),
            ClientError::NoContact(id) => write!(f, "no contact {}", identity::address(id)),
            ClientError::NoSession(id) => write!(f, "no session {}", identity::address(id)),
            ClientError::NoRoom(id) => write!(f, "no room {}", hex(id)),
            ClientError::Archived => write!(f, "room archived"),
            ClientError::NotMember => write!(f, "not a member"),
            ClientError::OwnerRequired => write!(f, "only the room owner may do this"),
            ClientError::WrongScope => write!(f, "event scope mismatch"),
            ClientError::Transport(what) => write!(f, "transport: {what}"),
            ClientError::NoMedia(id) => write!(f, "no media object {}", hex(id)),
            ClientError::Media(what) => write!(f, "media: {what}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<host::Error> for ClientError {
    fn from(e: host::Error) -> Self {
        ClientError::Host(e)
    }
}

fn protocol(e: impl std::fmt::Display) -> ClientError {
    ClientError::Protocol(e.to_string())
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Which log a media message belongs to (§9): a direct session or a room.
/// The variant carries the peer identity or the room id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaTarget {
    Peer(host::Key32),
    Room(host::Key32),
}

/// One outgoing message body: the text, plus the two conversation actions a
/// message may carry (§5.2) — a `quote` naming the event it answers, and the
/// original author's name when the message is a forward.
///
/// A forward is a brand-new event: this device signs it, it points at no
/// original event id, and `forward_from` is a display hint the forwarder chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compose<'a> {
    pub text: &'a str,
    pub quote: Option<EventRef>,
    pub forward_from: Option<&'a str>,
}

impl<'a> Compose<'a> {
    pub fn text(text: &'a str) -> Self {
        Self {
            text,
            quote: None,
            forward_from: None,
        }
    }

    /// A reply: the body answers the event `quote` names.
    pub fn reply(text: &'a str, quote: EventRef) -> Self {
        Self {
            text,
            quote: Some(quote),
            forward_from: None,
        }
    }

    /// A forward of something `from` wrote, attributed by name.
    pub fn forward(text: &'a str, from: &'a str) -> Self {
        Self {
            text,
            quote: None,
            forward_from: Some(from),
        }
    }

    fn payload(&self) -> Result<Vec<u8>> {
        let mut body = ContentPayload::text(self.text);
        if let Some(quote) = &self.quote {
            body = body.with_quote(quote.clone());
        }
        if let Some(from) = self.forward_from {
            body = body.with_forward_from(from);
        }
        body.to_bytes().map_err(protocol)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendState {
    Delivered,
    /// Stored locally and queued; `tick` keeps retrying.
    Queued,
    /// Nothing reached the wire and nothing was queued: the event could not be
    /// built (e.g. a room whose MLS state is gone). Only multi-room drivers
    /// report this, so one broken room does not hide the others.
    Failed,
}

#[derive(Clone, Debug)]
pub struct SendOutcome {
    pub event_id: host::Key32,
    /// Outbox row when the first attempt did not reach any access point.
    pub local_id: Option<u64>,
    pub state: SendState,
    pub accepted: usize,
    pub attempted: usize,
    /// Error codes returned by access points that refused the event.
    pub rejected: Vec<u64>,
    /// Per-endpoint transport errors, in `endpoint: error` form, for the UI.
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PullOutcome {
    pub applied: usize,
    pub sources: usize,
    /// Deliveries the access points marked as confirmed.
    pub acked: u64,
}

#[derive(Clone, Debug)]
pub struct RoomCreated {
    pub room_id: host::Key32,
    pub delivered: bool,
    pub accepted: usize,
    pub attempted: usize,
    /// Per-access-point carrier errors, so a room that reached nobody says why.
    pub errors: Vec<String>,
}

/// One room message as a UI should render it: sealed payloads opened, with the
/// inner kind and body.
#[derive(Clone, Debug)]
pub struct RoomMessage {
    /// Signing device of the event. Kept for diagnostics; the transcript names
    /// the author, not the device.
    pub writer: host::Key32,
    /// Identity that authored the event, taken from the embedded certificate
    /// (§4.3). All-zero when the event failed verification.
    pub author: host::Key32,
    pub seq: u64,
    pub event_id: host::Key32,
    /// `Event.client_time` in seconds: when the author wrote it, for the
    /// transcript's order (see [`host::EventRow::client_time`]).
    pub client_time: i64,
    /// When this device stored the event, in seconds — the local arrival time
    /// the session list previews and unread counts keep using.
    pub received_at: u64,
    pub kind: u64,
    pub body: Vec<u8>,
    /// False when the payload could not be opened (no group / bad ciphertext).
    pub opened: bool,
}

/// One page of a room transcript: the rows plus whether older ones remain.
#[derive(Clone, Debug)]
pub struct RoomMessagePage {
    pub messages: Vec<RoomMessage>,
    /// At least one earlier row of the log exists; an empty page with
    /// `has_more` false means the caller has reached the beginning.
    pub has_more: bool,
}

/// One device registered in a room by a kind 24 `device_add` (§5.2, §16 G3).
/// Rows live in the per-room device table; the log is replayed only once, to
/// backfill a store written before that table existed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomDevice {
    /// Identity the device belongs to.
    pub member: host::Key32,
    pub device: host::Key32,
    /// Endpoint hint the device announced for direct delivery, when present.
    pub hint: Option<Vec<u8>>,
    /// MLS KeyPackage carried by the announcement, so the owner can add this
    /// device to the room group without a fresh contact card.
    pub key_package: Option<Vec<u8>>,
}

/// Outcome of removing one identity (§16 G3): what was sent, and what the
/// device table and MLS covered.
#[derive(Clone, Debug)]
pub struct MemberRemoval {
    pub outcome: SendOutcome,
    /// Devices enumerated for the identity from the room log.
    pub devices: Vec<host::Key32>,
    /// MLS leaves removed by the one commit (0 when the identity had no leaf).
    pub leaves: usize,
}

#[derive(Clone, Debug, Default)]
pub struct RoomPullOutcome {
    pub applied: usize,
    pub sources: usize,
    /// Sealed events this pull could decrypt.
    pub decrypted: usize,
    /// Treaty revisions adopted during this pull (kind 3).
    pub treaty_updates: usize,
    /// The source drained first, picked by checkpoint tree_size (§11.3).
    pub primary: Option<Vec<u8>>,
    /// Finalize stamps per event id collected during this pull.
    pub finalized: Vec<(host::Key32, Vec<host::Key32>)>,
}

/// Which conversation an acknowledgement belongs to (§5.6): a direct session
/// with `peer`, or a room. The signed event scope is derived from it, never
/// passed in — a receipt cannot be replayed into another log (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conversation {
    Direct(host::Key32),
    Room(host::Key32),
}

/// One reader's acknowledgement of one conversation, as a watermark per writer:
/// everything of `writer` up to `seq` was covered by a receipt of that type.
/// §5.6 defines a receipt as 「已读到这里」, so a watermark is the honest shape —
/// it also collapses a hundred batch receipts into one number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptCover {
    pub reader: host::Key32,
    pub writers: Vec<(host::Key32, u64)>,
}

impl ReceiptCover {
    /// Highest seq this reader acknowledged for `writer`, `None` when this
    /// cover never mentions that writer. 0 is a real watermark (the writer's
    /// seq 0 was covered), so it cannot double as 「never seen」.
    pub fn watermark(&self, writer: &host::Key32) -> Option<u64> {
        self.writers
            .iter()
            .find(|(w, _)| w == writer)
            .map(|(_, seq)| *seq)
    }
}

/// One receipt this client wrote, with the push result. `outcome.state` is
/// [`SendState::Queued`] when no access point took it: the event is then in the
/// outbox and `tick` retries it, so an offline acknowledgement still lands
/// after reconnecting.
#[derive(Clone, Debug)]
pub struct ReceiptSent {
    pub conv: Conversation,
    pub event_id: host::Key32,
    /// Events this receipt acknowledges.
    pub targets: usize,
    pub outcome: SendOutcome,
}

/// Outcome of one home-AP rotation step (§10.6).
#[derive(Clone, Debug)]
pub struct Rotation {
    /// When the new attachment (or the pointer) stops being honoured.
    pub expires_at: u64,
    /// Home access points after the step.
    pub home_aps: Vec<Vec<u8>>,
    /// Contacts that accepted the new card.
    pub announced: usize,
    /// Whether the old AP took the migration pointer (step 2 only).
    pub redirect_sent: bool,
}

/// What an invite link resolves to for this client (§10.1).
#[derive(Clone, Debug)]
pub struct InviteAccepted {
    pub room_id: host::Key32,
    pub entry_aps: Vec<Vec<u8>>,
    /// Contact matching the link's 8-byte inviter prefix, when known.
    pub inviter: Option<host::Key32>,
    /// Whether our card (with a fresh KeyPackage) went out to them.
    pub card_sent: bool,
    pub expires_at: u64,
}

/// State an access point reported for one join presentation (§10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinState {
    /// Cached and waiting for an approver.
    Pending,
    /// The room log already carries `join_approve`; the welcome follows.
    Approved,
    /// Refused, or approved then rejected (§10.4 kind 9).
    Rejected,
}

impl JoinState {
    pub fn code(self) -> u64 {
        match self {
            JoinState::Pending => ao_core::wire::JOIN_PENDING,
            JoinState::Approved => ao_core::wire::JOIN_APPROVED,
            JoinState::Rejected => ao_core::wire::JOIN_REJECTED,
        }
    }

    pub fn from_code(code: u64) -> Self {
        match code {
            ao_core::wire::JOIN_APPROVED => JoinState::Approved,
            ao_core::wire::JOIN_REJECTED => JoinState::Rejected,
            _ => JoinState::Pending,
        }
    }
}

/// One entry access point's answer to a presentation (§10.4).
#[derive(Clone, Debug)]
pub struct JoinAttempt {
    /// Endpoint bytes the JOIN was sent to.
    pub entry: Vec<u8>,
    pub state: JoinState,
    pub request_id: host::Key32,
    /// Treaty links the answer carried; empty when the AP could not prove its
    /// history, or when the answer was not an approval (§8.3).
    pub chain_len: usize,
    /// Set when this entry failed, with the carrier's explanation.
    pub error: Option<String>,
}

/// Persisted presentation state for one room (§10.4). The approval itself lives
/// in the room log; this is what the client remembers between runs.
#[derive(Clone, Debug)]
pub struct JoinRecord {
    pub room_id: host::Key32,
    pub request_id: host::Key32,
    pub token_hash: host::Key32,
    pub state: JoinState,
    pub updated_at: u64,
}

/// Outcome of logging an `invite_grant` (§10.3) for an invite link.
#[derive(Clone, Debug)]
pub struct GrantSent {
    pub room_id: host::Key32,
    pub token_hash: host::Key32,
    /// Access points that took the grant.
    pub accepted: usize,
    pub attempted: usize,
    /// Per-event reject codes from the access points.
    pub rejected: Vec<u64>,
    /// Carrier failures, so a grant that reached nobody says why.
    pub errors: Vec<String>,
}

/// Result of presenting one invite token (§10.4). Approving still happens in
/// the room log; this carries whatever the entry access points answered.
#[derive(Clone, Debug)]
pub struct JoinRequest {
    pub room_id: host::Key32,
    pub request_id: host::Key32,
    /// Most advanced state seen across the entry access points.
    pub state: JoinState,
    /// One row per entry AP, in link order.
    pub attempts: Vec<JoinAttempt>,
    /// Whether the approved answer's treaty chain verified and is stored.
    pub chain_verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// Offer sent; the answer has not been pulled yet.
    Proposed,
    /// Both sides stored the same set.
    Agreed,
    /// Refused with a §11.1 reason code.
    Rejected(u64),
}

#[derive(Clone, Debug)]
pub struct SessionNegotiated {
    pub session_id: host::Key32,
    pub ap_set: Vec<Vec<u8>>,
    pub state: SessionState,
}

/// Things the host should surface (UI events, logs, notifications).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreEvent {
    Delivered {
        event_id: host::Key32,
        local_id: Option<u64>,
    },
    OutboxRetry {
        local_id: u64,
        attempts: u32,
        next_try_at: u64,
    },
    /// The fast-retry phase ended. The message is still queued and will be
    /// retried hourly; this is a status change, not data loss.
    OutboxFailed { local_id: u64, attempts: u32 },
    Received {
        writer: host::Key32,
        seq: u64,
        kind: u64,
        room: Option<host::Key32>,
    },
    RoomFinalized {
        room_id: host::Key32,
        event_id: host::Key32,
        aps: Vec<host::Key32>,
    },
}

#[derive(Clone, Debug)]
pub struct Contact {
    pub member: host::Key32,
    pub card: ContactCard,
    pub updated_at: u64,
    /// The profile carried in the card's field 9, verified against the card's
    /// member. `None` for a card written before profiles travelled in cards,
    /// or one whose profile failed verification.
    pub profile: Option<Profile>,
}

impl Contact {
    /// Display name for the UI: empty when the card carries no verified
    /// profile, never a placeholder, so a caller can decide what to show.
    pub fn display_name(&self) -> &str {
        self.profile
            .as_ref()
            .map(|p| p.display_name.as_str())
            .unwrap_or("")
    }

    pub fn avatar(&self) -> Option<&Avatar> {
        self.profile.as_ref().and_then(|p| p.avatar.as_ref())
    }
}

/// One pending join presentation as an owner sees it (frame 30/31, §10.4).
///
/// This is the access point's cached row, not an authoritative decision: the
/// room log's `join_approve` is what admits somebody. Profile fields are parsed
/// from the presenter's self-signed profile; `None`/empty when it did not
/// verify, so a broken profile never blocks the approval itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingJoin {
    pub request_id: host::Key32,
    pub room_id: host::Key32,
    pub requester: host::Key32,
    pub display_name: String,
    pub avatar: Option<Avatar>,
    pub profile: Option<Profile>,
    pub created_at: u64,
    /// Identity whose invite admitted this request, when the room's treaty
    /// already records the requester as a member; `None` while unknown.
    pub inviter: Option<host::Key32>,
    /// `JOIN_PENDING` (0), `JOIN_APPROVED` (1) or `JOIN_REJECTED` (2).
    pub state: u64,
}

/// Outcome of the owner's approve/reject: what the room push did, and the
/// decision that was written.
#[derive(Clone, Debug)]
pub struct JoinDecision {
    pub accepted: usize,
    pub attempted: usize,
    pub rejected: Vec<u64>,
    /// `JOIN_APPROVED` for an approval, `JOIN_REJECTED` for a rejection.
    pub state: u64,
}

/// MLS state lives beside the protocol state: the provider owns key material
/// (persisted as a snapshot), one group per joined room.
struct MlsState {
    provider: ao_mls::Provider,
    identity: ao_mls::Identity,
    groups: HashMap<host::Key32, ao_mls::Group>,
}

/// How long a typing hint stays visible (§5.6). The UI clears at 3.5 s; the
/// core keeps one extra half second so a render that lands late still shows it.
pub const TYPING_HOLD_SECS: u64 = 4;
/// Minimum seconds between two typing frames for one conversation. Keystrokes
/// come far faster than anybody can act on them, and one frame per interval is
/// all the receiver needs to keep the hint alive.
pub const TYPING_THROTTLE_SECS: u64 = 3;

/// One live typing signal as this client knows it (§5.6). Memory only: it is
/// rebuilt by the next pull and disappears when it goes stale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypingSeen {
    /// Room id or direct `session_id`.
    pub scope: host::Key32,
    /// Identity that is typing.
    pub member: host::Key32,
    /// Local clock when the signal arrived.
    pub at: u64,
}

pub struct Client {
    storage: Arc<dyn Storage>,
    /// Seeds live here, never in the storage rows: opening reads them and a
    /// recovery-code import writes the imported identity seed.
    keystore: Arc<dyn Keystore>,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    random: Arc<dyn Random>,
    objects: Arc<dyn Objects>,
    identity: SigningKey,
    device: SigningKey,
    member: host::Key32,
    device_id: host::Key32,
    display_name: String,
    mls: MlsState,
    /// §5.6 typing: scopes where somebody other than us is typing right now.
    /// In memory only — a typing hint old enough to persist is a lie.
    typing_seen: Vec<TypingSeen>,
    /// Last time this device sent a typing frame per scope, for the throttle.
    typing_sent: HashMap<host::Key32, u64>,
}

impl Client {
    /// Open a client, creating the identity and device seeds on first run.
    pub fn open(deps: Deps) -> Result<Self> {
        let identity_seed = load_or_create(&*deps.keystore, &*deps.random, IDENTITY_SEED)?;
        let device_seed = load_or_create(&*deps.keystore, &*deps.random, DEVICE_SEED)?;
        let identity = SigningKey::from_bytes(&identity_seed);
        let device = SigningKey::from_bytes(&device_seed);
        let member = identity.verifying_key().to_bytes();
        let device_id = device.verifying_key().to_bytes();
        let display_name = deps
            .storage
            .meta(META_DISPLAY_NAME)?
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_default();
        // MLS state: restore the provider snapshot, then re-open every room's
        // group. A missing snapshot just means "no groups yet".
        let provider = ao_mls::Provider::new();
        if let Some(blob) = deps.storage.meta(META_MLS_SNAPSHOT)? {
            if let Ok(entries) = decode_mls_snapshot(&blob) {
                provider.restore(&entries);
            }
        }
        let mls_identity = ao_mls::Identity::from_seed(member, device_seed).map_err(protocol)?;
        let mut groups = HashMap::new();
        for room in deps.storage.rooms()? {
            if let Ok(g) = ao_mls::Group::load(&provider, &room.room_id) {
                groups.insert(room.room_id, g);
            }
        }
        let mls = MlsState {
            provider,
            identity: mls_identity,
            groups,
        };
        Ok(Self {
            storage: deps.storage,
            keystore: deps.keystore,
            transport: deps.transport,
            clock: deps.clock,
            random: deps.random,
            objects: deps.objects,
            identity,
            device,
            member,
            device_id,
            display_name,
            mls,
            typing_seen: Vec::new(),
            typing_sent: HashMap::new(),
        })
    }

    // ---- identity import (recovery code) --------------------------------

    /// Import an identity seed from a recovery code into this empty device.
    ///
    /// A second device is the same identity with a device seed of its own: only
    /// `identity` is replaced, `device` stays whatever this machine created at
    /// first open, and MLS is rebuilt from the pair so the certificate this
    /// device signs still binds it to the identity. Only an empty store may
    /// import: a device that already holds rooms, contacts, events or queued
    /// events has rows written under its own identity, and replacing the seed
    /// would orphan every one of them.
    pub fn import_identity_seed(&mut self, seed: [u8; 32]) -> Result<()> {
        if !self.storage.rooms()?.is_empty()
            || !self.storage.contacts()?.is_empty()
            || !self.storage.writers()?.is_empty()
            || self.storage.head(&self.member)? != 0
            || self.storage.head(&self.device_id)? != 0
            || self.storage.outbox_len()? != 0
        {
            return Err(protocol("这台设备已有身份数据，不能导入恢复码"));
        }
        self.keystore.store(IDENTITY_SEED, &seed)?;
        let identity = SigningKey::from_bytes(&seed);
        let member = identity.verifying_key().to_bytes();
        let device_seed = load_or_create(&*self.keystore, &*self.random, DEVICE_SEED)?;
        let device = SigningKey::from_bytes(&device_seed);
        self.device_id = device.verifying_key().to_bytes();
        // Groups stay empty: the precondition guarantees no room, and a group
        // opened under the previous identity would not belong to this one.
        self.mls.groups.clear();
        self.mls.identity = ao_mls::Identity::from_seed(member, device_seed).map_err(protocol)?;
        self.identity = identity;
        self.device = device;
        self.member = member;
        Ok(())
    }

    /// Announce this device in every joined room (§5.2 / §16 G3).
    ///
    /// Importing a recovery code is the caller: a second device that already
    /// knows its rooms declares itself in each one, which is what lets the
    /// identity's existing device add it to the MLS groups. One room failing
    /// does not stop the rest — the other rooms still need the announcement —
    /// and the failure is reported as a `SendState::Failed` row. With no rooms
    /// the call is a no-op; the shape is kept for the "rooms first, recovery
    /// code later" evolution.
    pub fn announce_all_rooms(&mut self, now: u64) -> Result<Vec<(host::Key32, SendOutcome)>> {
        let mut outcomes = Vec::new();
        for room in self.storage.rooms()? {
            match self.announce_device(room.room_id, now) {
                Ok(outcome) => outcomes.push((room.room_id, outcome)),
                Err(e) => outcomes.push((
                    room.room_id,
                    SendOutcome {
                        event_id: [0u8; 32],
                        local_id: None,
                        state: SendState::Failed,
                        accepted: 0,
                        attempted: 0,
                        rejected: Vec::new(),
                        errors: vec![e.to_string()],
                    },
                )),
            }
        }
        Ok(outcomes)
    }

    // ---- MLS -------------------------------------------------------------

    /// Persist provider storage; call after any group mutation.
    fn mls_save(&self) -> Result<()> {
        let blob = encode_mls_snapshot(&self.mls.provider.snapshot());
        self.storage.set_meta(META_MLS_SNAPSHOT, &blob)?;
        Ok(())
    }

    /// A fresh KeyPackage for distribution in the contact card. KeyPackages
    /// are single-use in MLS, so each card carries a new one and the provider
    /// snapshot is saved right away.
    pub fn key_package(&mut self) -> Result<Vec<u8>> {
        let kp = ao_mls::key_package(&self.mls.provider, &self.mls.identity).map_err(protocol)?;
        self.mls_save()?;
        Ok(kp)
    }

    /// Take a room's group out of the map. Group mutation needs `&mut Group`
    /// while the provider is borrowed immutably, so callers re-insert it.
    fn group_take(&mut self, room_id: host::Key32) -> Result<ao_mls::Group> {
        if let Some(g) = self.mls.groups.remove(&room_id) {
            return Ok(g);
        }
        ao_mls::Group::load(&self.mls.provider, &room_id).map_err(protocol)
    }

    fn group_put(&mut self, room_id: host::Key32, group: ao_mls::Group) -> Result<()> {
        // §9.2: keep the epoch's exporter secret. A media key wrapped in this
        // epoch must stay unwrappable after a later commit moves the group on;
        // OpenMLS only exports the current epoch, so the secret is captured
        // here, where every create/join/commit path lands.
        let epoch = group.epoch();
        if let Ok(secret) = group.exporter(&self.mls.provider, MEDIA_KEY_LABEL, 32) {
            self.storage
                .set_meta(&exporter_key(&room_id, epoch), &secret)?;
        }
        self.mls.groups.insert(room_id, group);
        self.mls_save()
    }

    /// True when this client holds MLS state for the room (i.e. it joined it).
    pub fn has_group(&self, room_id: &host::Key32) -> bool {
        self.mls.groups.contains_key(room_id)
    }

    pub fn member(&self) -> host::Key32 {
        self.member
    }

    pub fn device_id(&self) -> host::Key32 {
        self.device_id
    }

    pub fn address(&self) -> String {
        identity::address(&self.member)
    }

    pub fn device_cert(&self, now: u64) -> Result<DeviceCert> {
        let mut cert = DeviceCert {
            identity_pub: [0; 32],
            device_pub: self.device_id,
            scope: 0,
            not_before: now.saturating_sub(300),
            not_after: now + DEVICE_CERT_SECS,
            sig: [0; 64],
        };
        cert.sign(&self.identity).map_err(protocol)?;
        Ok(cert)
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// This client's own profile. Reads `own.profile`; when that is missing
    /// (a database written by an older build) a profile synthesized from the
    /// legacy `own.display_name` is returned, unsigned and never persisted.
    /// Callers that need provenance should compare `profile.version`; a
    /// synthesized one has version 0 and member set, signature all zeros.
    pub fn profile(&self) -> Result<Option<Profile>> {
        if let Some(raw) = self.storage.meta(META_PROFILE)? {
            return Profile::from_bytes(&raw)
                .map(Some)
                .map_err(|e| protocol(format!("own profile: {e}")));
        }
        if self.display_name.is_empty() {
            return Ok(None);
        }
        Ok(Some(Profile {
            version: 0,
            member: self.member,
            display_name: self.display_name.clone(),
            avatar: None,
            orgs: Vec::new(),
            updated_at: 0,
            sig: [0; 64],
        }))
    }

    /// Legacy entry point: keeps the bare-name mirror and, when a profile
    /// already exists, updates it in place (same avatar) without announcing.
    /// New callers should use [`Client::set_profile`], which also re-sends the
    /// card to every contact.
    pub fn set_display_name(&mut self, name: &str) -> Result<()> {
        let existing = self
            .storage
            .meta(META_PROFILE)?
            .and_then(|raw| Profile::from_bytes(&raw).ok());
        match existing {
            Some(p) => self.write_profile(name, p.avatar)?,
            None => {
                self.storage.set_meta(META_DISPLAY_NAME, name.as_bytes())?;
                self.display_name = name.to_owned();
            }
        }
        Ok(())
    }

    /// Replace this client's profile and announce the new card to every
    /// contact, so peers learn the name/avatar without asking.
    ///
    /// The profile is self-signed and replaced wholesale (§3.5); `version` is
    /// bumped on every write so a peer can tell which copy is newer. Org
    /// claims already on the profile are preserved: this call changes display
    /// data only.
    pub fn set_profile(&mut self, display_name: &str, avatar: Option<Avatar>) -> Result<()> {
        self.write_profile(display_name, avatar)?;
        let now = self.clock.now();
        self.announce_profile(now)?;
        Ok(())
    }

    /// Build, sign, and store one profile revision, keeping the legacy
    /// `own.display_name` mirror in step.
    fn write_profile(&mut self, display_name: &str, avatar: Option<Avatar>) -> Result<()> {
        let previous = self
            .storage
            .meta(META_PROFILE)?
            .and_then(|raw| Profile::from_bytes(&raw).ok());
        let mut profile = Profile {
            version: previous.as_ref().map(|p| p.version + 1).unwrap_or(1),
            member: self.member,
            display_name: display_name.to_owned(),
            avatar,
            orgs: previous.map(|p| p.orgs).unwrap_or_default(),
            updated_at: self.clock.now(),
            sig: [0; 64],
        };
        profile
            .validate()
            .map_err(|e| protocol(format!("profile: {e}")))?;
        profile.sign(&self.identity).map_err(protocol)?;
        let raw = profile.to_bytes().map_err(protocol)?;
        self.storage.set_meta(META_PROFILE, &raw)?;
        self.storage
            .set_meta(META_DISPLAY_NAME, display_name.as_bytes())?;
        self.display_name = display_name.to_owned();
        Ok(())
    }

    /// Access points this client is attached to, as hint bytes.
    pub fn home_aps(&self) -> Result<Vec<Vec<u8>>> {
        Ok(self
            .storage
            .meta(META_HOME_APS)?
            .map(|v| decode_list(&v))
            .unwrap_or_default())
    }

    pub fn set_home_aps(&mut self, aps: &[Vec<u8>]) -> Result<()> {
        self.storage.set_meta(META_HOME_APS, &encode_list(aps))?;
        Ok(())
    }

    pub fn my_contact_card(&mut self, now: u64) -> Result<ContactCard> {
        let key_package = Some(self.key_package()?);
        // Field 9: the stored, signed profile bytes verbatim. A client with no
        // profile (older database, no name set) sends a card without field 9,
        // which peers read as "no display data".
        let profile_raw = self.storage.meta(META_PROFILE)?;
        let mut card = ContactCard {
            member: [0; 32],
            home_ap_endpoints: self.home_aps()?,
            push_endpoint: None,
            version: 1,
            updated_at: now,
            key_package,
            profile_raw,
            sig: [0; 64],
        };
        card.sign(&self.identity).map_err(protocol)?;
        Ok(card)
    }

    /// Build an invite link (§6.10): `kind` 1 = one-time, 2 = room, 3 = contact.
    /// Entry APs are given as endpoint hints; the link keeps only their 32-byte
    /// ids (§10.1) plus the first published HTTP URL as `http_hint`, which is
    /// what keeps the link printable and QR-scannable.
    pub fn invite_link(
        &mut self,
        kind: u64,
        room_id: Option<host::Key32>,
        entry_aps: &[Vec<u8>],
        ttl: u64,
        now: u64,
    ) -> Result<String> {
        let mut token = vec![0u8; 32];
        self.random.fill(&mut token);
        let mut ids: Vec<Vec<u8>> = Vec::new();
        let mut http_hint: Option<String> = None;
        for hint_bytes in entry_aps {
            match ao_core::hint::EndpointHint::from_bytes(hint_bytes) {
                Ok(hint) => {
                    if !ids.iter().any(|id| id.as_slice() == hint.id) {
                        ids.push(hint.id.to_vec());
                    }
                    if http_hint.is_none() {
                        http_hint = hint.http.first().cloned();
                    }
                }
                // A bare id is already the link form; anything else is not an
                // entry this client can express.
                Err(_) if hint_bytes.len() == 32 => {
                    if !ids.iter().any(|id| id == hint_bytes) {
                        ids.push(hint_bytes.clone());
                    }
                }
                Err(e) => return Err(protocol(e)),
            }
        }
        let inv = ao_core::invite::Invite {
            version: 0,
            kind,
            room_id: room_id.unwrap_or([0u8; 32]),
            ap_endpoints: ids,
            token,
            expires_at: now + ttl,
            recipient_pub: None,
            inviter_hint: self.member[..8].try_into().unwrap_or([0u8; 8]),
            org_attestation: None,
            http_hint,
        };
        inv.to_link().map_err(protocol)
    }

    /// Signed attachment (归属凭证) for one access point: the AP needs this
    /// before it accepts or stores events for this member (§10.6).
    pub fn attachment(
        &self,
        ap_id: host::Key32,
        now: u64,
        ttl: u64,
    ) -> Result<ao_core::credentials::Attachment> {
        let mut a = ao_core::credentials::Attachment {
            version: 0,
            member: [0; 32],
            ap_id,
            issued_at: now,
            expires_at: now + ttl,
            contact_digest: None,
            sig: [0; 64],
        };
        a.sign(&self.identity).map_err(protocol)?;
        Ok(a)
    }

    // ---- contacts ------------------------------------------------------

    /// Verify and store a contact card; also refreshes the peer's ap_set.
    pub fn add_contact(&mut self, card: &ContactCard, now: u64) -> Result<()> {
        card.verify().map_err(protocol)?;
        if card.member == self.member {
            return Err(ClientError::Protocol("own card".into()));
        }
        let raw = card.to_bytes().map_err(protocol)?;
        self.storage.put_contact(&ContactRow {
            member: card.member,
            card_raw: raw,
            updated_at: now,
        })?;
        self.storage
            .put_session(&card.member, &card.home_ap_endpoints, 0)?;
        Ok(())
    }

    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let mut out = Vec::new();
        for row in self.storage.contacts()? {
            let card = ContactCard::from_bytes(&row.card_raw).map_err(protocol)?;
            out.push(Contact {
                member: row.member,
                profile: card.profile(),
                card,
                updated_at: row.updated_at,
            });
        }
        Ok(out)
    }

    pub fn contact(&self, member: &host::Key32) -> Result<Option<Contact>> {
        let Some(row) = self.storage.contact(member)? else {
            return Ok(None);
        };
        let card = ContactCard::from_bytes(&row.card_raw).map_err(protocol)?;
        Ok(Some(Contact {
            member: row.member,
            profile: card.profile(),
            card,
            updated_at: row.updated_at,
        }))
    }

    /// Display profile of a room member: this client's own profile for itself,
    /// otherwise the profile carried by the stored contact card. `None` means
    /// "unknown", never an invented name — the treaty does not carry profiles.
    pub fn member_profile(&self, member: host::Key32) -> Result<Option<Profile>> {
        if member == self.member {
            return self.profile();
        }
        Ok(self.contact(&member)?.and_then(|c| c.profile))
    }

    // ---- direct messages ------------------------------------------------

    /// Build, sign and store one event, then try every home AP of `to`.
    /// Success means at least one access point accepted it or already had it.
    pub fn send(
        &mut self,
        to: host::Key32,
        kind: u64,
        payload: Vec<u8>,
        now: u64,
    ) -> Result<SendOutcome> {
        let targets = self.targets_for(&to)?;
        let scope = ao_core::session::session_id(&self.member, &to);
        let (raw, decoded) = self.make_event(kind, payload, scope, None, now)?;
        let delivery = self.deliver(&to, &raw, &targets, now);

        if delivery.accepted > 0 {
            Ok(SendOutcome {
                event_id: decoded.id,
                local_id: None,
                state: SendState::Delivered,
                accepted: delivery.accepted,
                attempted: delivery.attempted,
                rejected: delivery.rejected,
                errors: delivery.errors,
            })
        } else {
            let id = self.storage.enqueue(&raw, &to, &targets, now, None)?;
            Ok(SendOutcome {
                event_id: decoded.id,
                local_id: Some(id),
                state: SendState::Queued,
                accepted: 0,
                attempted: delivery.attempted,
                rejected: delivery.rejected,
                errors: delivery.errors,
            })
        }
    }

    // ---- chunked objects (§2.4, §9.3) ----------------------------------

    /// Upload one object to one access point, chunk by chunk (§2.4 BLOB_PUT).
    ///
    /// The access point stores the object only when the chunk flagged `last`
    /// lands, so a transfer that breaks halfway leaves nothing readable behind:
    /// a retry retransmits from offset 0 and replaces the partial bytes.
    fn put_object(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        object_hash: &host::Key32,
        body: &[u8],
    ) -> host::TransportResult<()> {
        for chunk in BlobPut::chunks(object_hash, body) {
            self.transport.blob_put(ep, cert, &chunk)?;
        }
        Ok(())
    }

    /// Fetch one object from one access point, chunk by chunk
    /// (§2.4 BLOB_GET/BLOB_REPLY).
    ///
    /// A reply must sit exactly at the offset asked for, keep the same declared
    /// total and add up to it; anything else is a broken transfer rather than an
    /// object, so it is reported instead of returned. The caller still verifies
    /// BLAKE3 over the assembled plaintext (§9.3) — this only checks framing.
    fn get_object(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        object_hash: &host::Key32,
    ) -> host::TransportResult<Vec<u8>> {
        let mut offset = 0u64;
        let mut total: Option<u64> = None;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let reply = self.transport.blob_get(
                ep,
                cert,
                &BlobGet {
                    object_hash: *object_hash,
                    offset,
                },
            )?;
            if reply.offset != offset {
                return Err(host::TransportError::Fatal(format!(
                    "chunk for offset {offset} answered as {}",
                    reply.offset
                )));
            }
            match total {
                Some(seen) if seen != reply.total => {
                    return Err(host::TransportError::Fatal(format!(
                        "object size changed mid-fetch: {seen} then {}",
                        reply.total
                    )));
                }
                Some(_) => {}
                None => {
                    if reply.total > media::MAX_MEDIA_OBJECT_BYTES {
                        return Err(host::TransportError::Fatal(format!(
                            "object of {} bytes is above the {} cap",
                            reply.total,
                            media::MAX_MEDIA_OBJECT_BYTES
                        )));
                    }
                    total = Some(reply.total);
                }
            }
            let end = offset + reply.body.len() as u64;
            if end > reply.total {
                return Err(host::TransportError::Fatal(format!(
                    "chunk at {offset} runs past the declared total {}",
                    reply.total
                )));
            }
            out.extend_from_slice(&reply.body);
            if reply.last {
                if out.len() as u64 != reply.total {
                    return Err(host::TransportError::Fatal(format!(
                        "last chunk ended at {} of {} bytes",
                        out.len(),
                        reply.total
                    )));
                }
                return Ok(out);
            }
            if reply.body.is_empty() {
                return Err(host::TransportError::Fatal(format!(
                    "chunk at {offset} carried nothing and was not last"
                )));
            }
            offset = end;
        }
    }

    /// Send one media object (§9): encrypt it with a fresh per-object key,
    /// upload the ciphertext to every access point the event will reach, and
    /// publish a kind=0 message carrying the manifest.
    ///
    /// The blob upload happens before the event: a receiver that sees the
    /// manifest must be able to fetch the object, and an event whose sources
    /// hold nothing would be a dangling message. If no access point takes the
    /// object, nothing is sent and the caller sees why.
    pub fn send_media(
        &mut self,
        target: MediaTarget,
        bytes: &[u8],
        mime: &str,
        now: u64,
    ) -> Result<SendOutcome> {
        // §9.3: the stored object is ciphertext, so the ceiling a plaintext may
        // reach is the storage cap minus nonce and tag. Refusing here names the
        // limit; letting it through would fail chunk by chunk on the wire.
        if bytes.len() as u64 > media::MAX_MEDIA_PLAINTEXT_BYTES {
            return Err(protocol(format!(
                "object is {} bytes, above the {} the protocol allows",
                bytes.len(),
                media::MAX_MEDIA_PLAINTEXT_BYTES
            )));
        }
        let (targets, wrap_key, epoch) = match target {
            MediaTarget::Peer(peer) => {
                let targets = self.targets_for(&peer)?;
                (
                    targets,
                    media::session_media_key(&self.member, &peer),
                    // Sessions have no MLS group; the epoch prefix is unused.
                    0u64,
                )
            }
            MediaTarget::Room(room_id) => {
                let targets = self.room_targets(&room_id)?;
                let (key, epoch) = self.room_wrap_key(room_id)?;
                (targets, key, epoch)
            }
        };

        let object_hash = ao_core::object_hash(bytes);
        let mut object_key = [0u8; 32];
        self.random.fill(&mut object_key);
        let mut nonce = [0u8; media::NONCE_LEN as usize];
        self.random.fill(&mut nonce);
        let ciphertext = media::seal_object(&object_key, bytes, &nonce).map_err(protocol)?;
        let mut wrap_nonce = [0u8; media::NONCE_LEN as usize];
        self.random.fill(&mut wrap_nonce);
        let key_blob =
            media::wrap_object_key(&wrap_key, epoch, &object_key, &wrap_nonce).map_err(protocol)?;

        // Sources are the access points that will hold the object, in the
        // order the event is pushed to them. Each carries the access point's
        // endpoint hint, which is what the fetcher dials (the 32-byte id plus
        // any direct addresses it advertised). Peer sources are not
        // advertised: a client is not a server, so only delegates answer.
        let sources: Vec<Source> = targets
            .iter()
            .map(|hint| Source {
                kind: media::SOURCE_DELEGATE,
                addr: hint.clone(),
                expires: 0,
            })
            .collect();
        let manifest = Manifest {
            object_hash,
            size: bytes.len() as u64,
            mime: mime.to_string(),
            key_id: media::key_id(&object_key),
            sources,
            nonce_len: media::NONCE_LEN,
        };
        manifest.validate(MEDIA_THRESHOLD_BYTES).map_err(protocol)?;

        let cert = self.device_cert(now)?;
        let mut stored = 0usize;
        let mut errors = Vec::new();
        for hint in &targets {
            let ep = Endpoint::from_hint(hint);
            match self.put_object(&ep, &cert, &object_hash, &ciphertext) {
                Ok(()) => stored += 1,
                Err(e) => errors.push(format!("{}: {e}", ep.label())),
            }
        }
        if stored == 0 {
            return Err(ClientError::Media(format!(
                "media upload reached no access point ({})",
                errors.join("; ")
            )));
        }

        // The sender keeps its own plaintext: no fetch needed, and the cached
        // key lets it reopen the object after a restart.
        let path = self.objects.put(&object_hash, bytes)?;
        self.storage.put_media(&MediaRow {
            object_hash,
            size: bytes.len() as u64,
            mime: mime.to_string(),
            key_blob: key_blob.clone(),
            manifest: manifest.to_bytes().map_err(protocol)?,
            key: Some(object_key.to_vec()),
            path: Some(path),
        })?;

        let payload = ContentPayload::with_media("", manifest, key_blob)
            .to_bytes()
            .map_err(protocol)?;
        match target {
            MediaTarget::Peer(peer) => self.send(peer, KIND_MESSAGE, payload, now),
            MediaTarget::Room(room_id) => self.room_send(room_id, KIND_MESSAGE, payload, now),
        }
    }

    /// Fetch one media object by hash and hand back its plaintext (§9.3).
    ///
    /// A local copy short-circuits everything: the second fetch never touches
    /// the network. Otherwise the manifest's sources are tried in order
    /// (peer → delegate → oss), every answer is decrypted and checked against
    /// BLAKE3(plaintext), and a source that fails is dropped for the next one.
    /// Nothing is trusted because an access point said so.
    pub fn fetch_media(&mut self, object_hash: &host::Key32) -> Result<Vec<u8>> {
        let row = self
            .storage
            .media(object_hash)?
            .ok_or(ClientError::NoMedia(*object_hash))?;
        if let Some(path) = &row.path {
            if let Ok(Some(bytes)) = self.objects.get(path) {
                if ao_core::object_hash(&bytes) == *object_hash {
                    return Ok(bytes);
                }
                // A corrupt local copy is not a source: fall through to fetch.
            }
        }
        let key: [u8; 32] = row
            .key
            .as_ref()
            .and_then(|k| k.as_slice().try_into().ok())
            .ok_or_else(|| {
                ClientError::Media("object key is not available on this device".into())
            })?;
        let manifest = Manifest::from_bytes(&row.manifest).map_err(protocol)?;
        let cert = self.device_cert(self.clock.now())?;
        let mut errors: Vec<String> = Vec::new();
        for source in manifest.fetch_order(self.clock.now()) {
            let attempt = match source.kind {
                media::SOURCE_PEER | media::SOURCE_DELEGATE => {
                    // The source carries the access point's endpoint hint (the
                    // 32-byte id and any direct addresses), which is exactly
                    // what `Endpoint` knows how to dial.
                    let ep = Endpoint::from_hint(&source.addr);
                    self.get_object(&ep, &cert, object_hash)
                }
                media::SOURCE_OSS => match std::str::from_utf8(&source.addr) {
                    Ok(url) => self.transport.fetch_url(url),
                    Err(_) => Err(host::TransportError::Fatal(
                        "oss source is not a URL".into(),
                    )),
                },
                other => {
                    errors.push(format!("source type {other} skipped"));
                    continue;
                }
            };
            let ciphertext = match attempt {
                Ok(bytes) => bytes,
                Err(e) => {
                    errors.push(format!("source {} : {e}", source.kind));
                    continue;
                }
            };
            let plaintext = match media::open_object(&key, &ciphertext) {
                Ok(p) => p,
                Err(e) => {
                    errors.push(format!("source {} decrypt: {e}", source.kind));
                    continue;
                }
            };
            if plaintext.len() as u64 != manifest.size {
                errors.push(format!(
                    "source {} size {} != {}",
                    source.kind,
                    plaintext.len(),
                    manifest.size
                ));
                continue;
            }
            if ao_core::object_hash(&plaintext) != *object_hash {
                errors.push(format!("source {} hash mismatch", source.kind));
                continue;
            }
            let path = self.objects.put(object_hash, &plaintext)?;
            self.storage.set_media_path(object_hash, &path)?;
            return Ok(plaintext);
        }
        Err(ClientError::Media(format!(
            "no source produced object {} ({})",
            hex(object_hash),
            errors.join("; ")
        )))
    }

    /// Upload this client's avatar object and return the reference to write
    /// into the profile (§3.5).
    ///
    /// The bytes are sealed with [`media::avatar_media_key`]: a profile carries
    /// no key, so every reader derives the same one. They go to this client's
    /// own home access points, which a contact learns from the contact card —
    /// one upload serves every contact, and the object is still there after a
    /// local cache wipe.
    ///
    /// No event is written: an avatar is display data, not a log entry. An
    /// upload that reaches no access point is an error, and the caller is
    /// expected to keep the previous avatar (§3.5 replaces the profile
    /// wholesale, so a half-applied one would strand every reader).
    pub fn set_avatar(&mut self, bytes: &[u8], mime: &str, now: u64) -> Result<Avatar> {
        let size = bytes.len() as u64;
        if size > ao_core::profile::MAX_AVATAR_BYTES {
            return Err(protocol(format!(
                "avatar is {size} bytes, max {}",
                ao_core::profile::MAX_AVATAR_BYTES
            )));
        }
        let mime = mime.trim();
        if mime.is_empty() {
            return Err(protocol("avatar has no mime type"));
        }
        let targets = self.home_aps()?;
        if targets.is_empty() {
            return Err(ClientError::Media(
                "avatar upload needs a home access point".into(),
            ));
        }

        let object_hash = ao_core::object_hash(bytes);
        // One object hash, one key: an address keeps the first ciphertext it
        // was given, so a per-contact key would only serve the first contact.
        let key = media::avatar_media_key(&self.member, &object_hash);
        let mut nonce = [0u8; media::NONCE_LEN as usize];
        self.random.fill(&mut nonce);
        let ciphertext = media::seal_object(&key, bytes, &nonce).map_err(protocol)?;

        let cert = self.device_cert(now)?;
        let mut stored = 0usize;
        let mut errors = Vec::new();
        for hint in &targets {
            let ep = Endpoint::from_hint(hint);
            match self.put_object(&ep, &cert, &object_hash, &ciphertext) {
                Ok(()) => stored += 1,
                Err(e) => errors.push(format!("{}: {e}", ep.label())),
            }
        }
        if stored == 0 {
            return Err(ClientError::Media(format!(
                "avatar upload reached no access point ({})",
                errors.join("; ")
            )));
        }

        // The owner keeps its own plaintext: the avatar renders without a fetch
        // and survives a restart even with every access point unreachable.
        let path = self.objects.put(&object_hash, bytes)?;
        let mime = mime.to_string();
        match self.storage.media(&object_hash)? {
            // A row written by a message fetch owns its own key; only the
            // locator is ours to fill in.
            Some(_) => self.storage.set_media_path(&object_hash, &path)?,
            None => self.storage.put_media(&MediaRow {
                object_hash,
                size,
                mime: mime.clone(),
                key_blob: Vec::new(),
                manifest: Vec::new(),
                key: Some(key.to_vec()),
                path: Some(path),
            })?,
        }
        Ok(Avatar {
            object_hash,
            mime,
            size,
        })
    }

    /// Bytes of one avatar reference (§3.5): this device's cached plaintext,
    /// else the object as stored on the owner's home access points.
    ///
    /// The owner's endpoints come from the contact card that carried the
    /// profile; for this client's own avatar they are its current home access
    /// points. Every answer is checked against `size` and `object_hash` before
    /// it is cached or returned, so a source that answers with the wrong bytes
    /// is dropped the same way §9.3 drops a bad media source.
    pub fn avatar_bytes(&mut self, owner: &host::Key32, avatar: &Avatar) -> Result<Vec<u8>> {
        if let Some(row) = self.storage.media(&avatar.object_hash)? {
            if let Some(path) = &row.path {
                if let Ok(Some(bytes)) = self.objects.get(path) {
                    if bytes.len() as u64 == avatar.size
                        && ao_core::object_hash(&bytes) == avatar.object_hash
                    {
                        return Ok(bytes);
                    }
                }
            }
        }
        let endpoints = if owner == &self.member {
            self.home_aps()?
        } else {
            self.contact(owner)?
                .map(|c| c.card.home_ap_endpoints)
                .ok_or_else(|| protocol("no contact card for the avatar owner"))?
        };
        let key = media::avatar_media_key(owner, &avatar.object_hash);
        let cert = self.device_cert(self.clock.now())?;
        let mut errors = Vec::new();
        for hint in &endpoints {
            let ep = Endpoint::from_hint(hint);
            let ciphertext = match self.get_object(&ep, &cert, &avatar.object_hash) {
                Ok(bytes) => bytes,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.label()));
                    continue;
                }
            };
            let plaintext = match media::open_object(&key, &ciphertext) {
                Ok(p) => p,
                Err(e) => {
                    errors.push(format!("{} decrypt: {e}", ep.label()));
                    continue;
                }
            };
            if plaintext.len() as u64 != avatar.size {
                errors.push(format!(
                    "{} size {} != {}",
                    ep.label(),
                    plaintext.len(),
                    avatar.size
                ));
                continue;
            }
            if ao_core::object_hash(&plaintext) != avatar.object_hash {
                errors.push(format!("{} hash mismatch", ep.label()));
                continue;
            }
            let path = self.objects.put(&avatar.object_hash, &plaintext)?;
            if self.storage.media(&avatar.object_hash)?.is_some() {
                self.storage.set_media_path(&avatar.object_hash, &path)?;
            } else {
                self.storage.put_media(&MediaRow {
                    object_hash: avatar.object_hash,
                    size: avatar.size,
                    mime: avatar.mime.clone(),
                    key_blob: Vec::new(),
                    manifest: Vec::new(),
                    key: Some(key.to_vec()),
                    path: Some(path),
                })?;
            }
            return Ok(plaintext);
        }
        Err(ClientError::Media(format!(
            "avatar {} is not available ({})",
            hex(&avatar.object_hash),
            errors.join("; ")
        )))
    }

    /// Wrap key for a room's current epoch, plus that epoch (§9.2). A room
    /// without MLS state (legacy plaintext room) falls back to a key both
    /// members derive from the room id, so the object stays opaque to the
    /// access point even there.
    fn room_wrap_key(&mut self, room_id: host::Key32) -> Result<([u8; 32], u64)> {
        let group = match self.group_take(room_id) {
            Ok(group) => group,
            Err(_) => return Ok((media::room_media_key(&room_id), 0)),
        };
        let epoch = group.epoch();
        let secret = group.exporter(&self.mls.provider, MEDIA_KEY_LABEL, 32);
        self.group_put(room_id, group)?;
        let secret = secret.map_err(protocol)?;
        let key: [u8; 32] = secret
            .try_into()
            .map_err(|_| protocol("exporter returned the wrong length"))?;
        Ok((key, epoch))
    }

    /// Exporter secret cached for one room epoch. `None` means this device
    /// never held that epoch (it joined later, or the message predates media).
    fn cached_exporter(&self, room_id: host::Key32, epoch: u64) -> Option<[u8; 32]> {
        let raw = self
            .storage
            .meta(&exporter_key(&room_id, epoch))
            .ok()
            .flatten()?;
        raw.try_into().ok()
    }

    /// Record the manifest and wrapped key of a kind=0 payload (§9). Called
    /// wherever a message body becomes readable: send, room_send, pull and
    /// room_pull. `room` selects the MLS exporter, `peer` the session key.
    fn record_media_payload(
        &mut self,
        room: Option<host::Key32>,
        peer: Option<host::Key32>,
        payload: &[u8],
    ) {
        let content = ContentPayload::from_bytes(payload);
        let (Some(manifest), Some(key_blob)) = (content.manifest, content.key_blob) else {
            return;
        };
        let wrap_key = match room {
            Some(room_id) => {
                let epoch = key_blob
                    .get(..8)
                    .and_then(|b| b.try_into().ok())
                    .map(|b: [u8; 8]| u64::from_be_bytes(b));
                epoch.and_then(|epoch| {
                    self.cached_exporter(room_id, epoch).or_else(|| {
                        // epoch 0 with no exporter means the plaintext-room
                        // fallback key (§9.2), which every member derives.
                        (epoch == 0).then(|| media::room_media_key(&room_id))
                    })
                })
            }
            None => peer.map(|peer| media::session_media_key(&self.member, &peer)),
        };
        let key = wrap_key
            .and_then(|k| media::unwrap_object_key(&k, &key_blob).ok())
            .map(|(k, _)| k.to_vec());
        let Ok(manifest_raw) = manifest.to_bytes() else {
            return;
        };
        let _ = self.storage.put_media(&MediaRow {
            object_hash: manifest.object_hash,
            size: manifest.size,
            mime: manifest.mime.clone(),
            key_blob,
            manifest: manifest_raw,
            key,
            path: None,
        });
    }

    pub fn send_text(&mut self, to: host::Key32, text: &str, now: u64) -> Result<SendOutcome> {
        self.send_compose(to, &Compose::text(text), now)
    }

    /// Send one composed message (§5.2 content payload): text, plus the quote
    /// or forward attribution it carries.
    pub fn send_compose(
        &mut self,
        to: host::Key32,
        compose: &Compose,
        now: u64,
    ) -> Result<SendOutcome> {
        let payload = compose.payload()?;
        self.send(to, KIND_MESSAGE, payload, now)
    }

    /// Publish one composed message into a room log: the same kind=0 body a
    /// direct message uses, so replies and forwards work in both.
    pub fn room_send_compose(
        &mut self,
        room_id: host::Key32,
        compose: &Compose,
        now: u64,
    ) -> Result<SendOutcome> {
        let payload = compose.payload()?;
        self.room_send(room_id, KIND_MESSAGE, payload, now)
    }

    /// The event a quote names, when this device has it in the same channel
    /// (§5.2 key 4).
    ///
    /// `(writer, seq)` is the log key, so this is a point lookup. `room` is the
    /// channel the quote must belong to — `None` for the direct log — and a row
    /// from another scope is reported as absent, so a transcript never surfaces
    /// a body it merely happens to hold. Absence is a normal answer: the quoted
    /// writer may not have synced here yet, or the row may sit outside the
    /// loaded window. Callers degrade to 「原消息不可用」 rather than failing the
    /// pull that carried the reply.
    pub fn event_at(&self, room: Option<&host::Key32>, r: &EventRef) -> Result<Option<EventRow>> {
        let Some(row) = self
            .storage
            .events(&r.writer, r.seq, 1)?
            .into_iter()
            .find(|row| row.seq == r.seq)
        else {
            return Ok(None);
        };
        let same_scope = match (room, row.room) {
            (Some(room_id), Some(room)) => room == *room_id,
            (None, None) => true,
            _ => false,
        };
        Ok(same_scope.then_some(row))
    }

    /// Send this device's signed contact card (kind 20). The receiver verifies
    /// it, updates the contact and its ap_set — this is the carrier for
    /// "add me as a contact" and for announcing a home-AP change.
    pub fn send_contact_card(&mut self, to: host::Key32, now: u64) -> Result<SendOutcome> {
        let card = self.my_contact_card(now)?;
        let payload = card.to_bytes().map_err(protocol)?;
        self.send(to, KIND_CONTACT_CARD, payload, now)
    }

    /// Retry due outbox rows. Call every few seconds from the host.
    pub fn tick(&mut self, now: u64) -> Result<Vec<CoreEvent>> {
        let mut events = Vec::new();
        for row in self.storage.due(now, 64)? {
            let mut accepted = 0usize;
            let mut redirects = Vec::new();
            let cert = self.device_cert(now)?;
            for target in &row.targets {
                let ep = Endpoint::from_hint(target);
                // Room events queued while an access point was down must
                // retry as room pushes; the direct channel would deliver them
                // into the wrong inbox (recipient is the room id).
                if let Some(room_id) = row.room {
                    let push = RoomPush {
                        room_id,
                        treaty: None,
                        events: vec![row.event_raw.clone()],
                    };
                    if let Ok(reply) = self.transport.room_push(&ep, &cert, &push) {
                        if reply.rejected.is_empty() {
                            accepted += 1;
                        }
                    }
                    continue;
                }
                let push = Push {
                    recipient: row.recipient,
                    events: vec![row.event_raw.clone()],
                };
                if let Ok(reply) = self.transport.push(&ep, &cert, &push) {
                    if reply.delivered {
                        accepted += 1;
                    }
                    if let Some(r) = reply.redirect {
                        redirects.push(r);
                    }
                }
            }
            if accepted > 0 {
                self.storage.remove(row.id)?;
                events.push(CoreEvent::Delivered {
                    event_id: event_id_of(&row.event_raw)?,
                    local_id: Some(row.id),
                });
                continue;
            }
            let attempts = row.attempts + 1;
            if attempts >= MAX_FAST_ATTEMPTS {
                // Slow phase: keep the row, retry hourly. Dropping it here
                // would silently swallow a message the user believes is sent.
                self.storage
                    .reschedule(row.id, attempts, now + HOURLY_RETRY_SECS)?;
                events.push(CoreEvent::OutboxFailed {
                    local_id: row.id,
                    attempts,
                });
                continue;
            }
            let next_try_at = now + backoff(attempts);
            self.storage.reschedule(row.id, attempts, next_try_at)?;
            events.push(CoreEvent::OutboxRetry {
                local_id: row.id,
                attempts,
                next_try_at,
            });
        }
        Ok(events)
    }

    /// Signal "typing" in one conversation (§5.6).
    ///
    /// Throttled to one frame per [`TYPING_THROTTLE_SECS`] per conversation, so
    /// five keystrokes inside a second still produce one frame. Returns how
    /// many access points took the signal; zero is not an error — a typing hint
    /// that cannot be delivered is dropped, never queued and never surfaced as
    /// a failure (`send` owns that role for messages).
    pub fn send_typing(&mut self, conv: Conversation, now: u64) -> usize {
        if !self.typing_due(conv, now) {
            return 0;
        }
        self.typing_signal(conv, wire::TYPING, now)
    }

    /// Signal "stopped typing" in one conversation (§5.6). Never throttled: the
    /// receiver should clear the hint immediately, not after its own timeout.
    pub fn send_typing_stop(&mut self, conv: Conversation, now: u64) -> usize {
        self.typing_signal(conv, wire::TYPING_STOP, now)
    }

    /// Who is currently typing in one conversation (§5.6), ourselves excluded.
    pub fn typing_in(&self, conv: Conversation, now: u64) -> Vec<host::Key32> {
        let scope = self.scope_of(conv);
        let cutoff = now.saturating_sub(TYPING_HOLD_SECS);
        let mut out: Vec<host::Key32> = Vec::new();
        for seen in &self.typing_seen {
            if seen.scope == scope
                && seen.member != self.member
                && seen.at >= cutoff
                && !out.contains(&seen.member)
            {
                out.push(seen.member);
            }
        }
        out
    }

    /// Which conversations have somebody typing right now, keyed by the
    /// conversation itself (§5.6). A host re-emits this whole map after a pull
    /// instead of diffing, so a hint that went stale simply disappears.
    pub fn typing_conversations(&self, now: u64) -> Vec<(Conversation, Vec<host::Key32>)> {
        let cutoff = now.saturating_sub(TYPING_HOLD_SECS);
        let mut scopes: Vec<host::Key32> = Vec::new();
        for seen in &self.typing_seen {
            if seen.member != self.member && seen.at >= cutoff && !scopes.contains(&seen.scope) {
                scopes.push(seen.scope);
            }
        }
        let mut out = Vec::new();
        for scope in scopes {
            // Only scopes this client can render: a room it holds, or a direct
            // session whose peer is in the contact list.
            let conv = match self.storage.room(&scope) {
                Ok(Some(_)) => Conversation::Room(scope),
                _ => match self.session_peer(scope) {
                    Ok(Some(peer)) => Conversation::Direct(peer),
                    _ => continue,
                },
            };
            let members: Vec<host::Key32> = self
                .typing_seen
                .iter()
                .filter(|t| t.scope == scope && t.member != self.member && t.at >= cutoff)
                .map(|t| t.member)
                .collect();
            out.push((conv, members));
        }
        out
    }

    fn typing_due(&self, conv: Conversation, now: u64) -> bool {
        let scope = self.scope_of(conv);
        match self.typing_sent.get(&scope) {
            Some(last) => now.saturating_sub(*last) >= TYPING_THROTTLE_SECS,
            None => true,
        }
    }

    fn typing_signal(&mut self, conv: Conversation, kind: u64, now: u64) -> usize {
        let (scope, to, targets) = match conv {
            Conversation::Direct(peer) => {
                let Ok(targets) = self.targets_for(&peer) else {
                    return 0;
                };
                (session_id(&self.member, &peer), vec![peer], targets)
            }
            Conversation::Room(room_id) => {
                let Ok(targets) = self.room_targets(&room_id) else {
                    return 0;
                };
                let Ok(members) = self.room_member_idents(&room_id) else {
                    return 0;
                };
                (room_id, members, targets)
            }
        };
        let to: Vec<host::Key32> = to.into_iter().filter(|m| *m != self.member).collect();
        if to.is_empty() || targets.is_empty() {
            return 0;
        }
        let Ok(cert) = self.device_cert(now) else {
            return 0;
        };
        let notice = TypingNotice {
            kind,
            signal: Typing {
                room_id: scope,
                member: self.member,
                at: now,
            },
            to,
        };
        let mut sent = 0;
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            if self.transport.typing(&ep, &cert, &notice).is_ok() {
                sent += 1;
            }
        }
        if sent > 0 {
            self.typing_sent.insert(scope, now);
        }
        sent
    }

    /// Members of one room as identities, read from the stored treaty revision.
    fn room_member_idents(&self, room_id: &host::Key32) -> Result<Vec<host::Key32>> {
        let Some(row) = self.storage.room(room_id)? else {
            return Err(ClientError::NoRoom(*room_id));
        };
        let treaty = Treaty::from_bytes(&row.treaty_raw).map_err(protocol)?;
        Ok(treaty.members.iter().map(|m| m.identity).collect())
    }

    /// Fold one pull's typing signals into the local view (§5.6).
    ///
    /// A signal is accepted only when its scope is something this client can
    /// render — a room it holds, or a direct session whose peer is in the
    /// contact list — and never when it names us: our own signal round-tripping
    /// through a shared access point would otherwise show us typing to
    /// ourselves.
    fn absorb_typing(&mut self, typing: &[(u64, Vec<u8>)], now: u64) {
        for (kind, raw) in typing {
            let Ok(signal) = Typing::from_bytes(raw) else {
                continue;
            };
            if signal.member == self.member {
                continue;
            }
            match self.typing_scope_known(signal.room_id) {
                Ok(true) => {}
                _ => continue,
            }
            self.typing_seen
                .retain(|t| t.scope != signal.room_id || t.member != signal.member);
            if *kind == wire::TYPING {
                self.typing_seen.push(TypingSeen {
                    scope: signal.room_id,
                    member: signal.member,
                    at: now,
                });
            }
        }
        let cutoff = now.saturating_sub(TYPING_HOLD_SECS);
        self.typing_seen.retain(|t| t.at >= cutoff);
    }

    fn typing_scope_known(&self, scope: host::Key32) -> Result<bool> {
        if self.storage.room(&scope)?.is_some() {
            return Ok(true);
        }
        Ok(self.session_peer(scope)?.is_some())
    }

    /// Pull from every access point of the peer's ap_set, merge by
    /// (writer, seq), then confirm deliveries with the new cursors.
    pub fn pull(&mut self, peer: host::Key32, now: u64) -> Result<PullOutcome> {
        // Inbound mail waits at *our* home access points; `peer` only selects
        // the log scope for the caller's convenience.
        let _ = peer;
        let targets = self.home_aps()?;
        let cert = self.device_cert(now)?;
        let mut out = PullOutcome::default();

        let cursors: Vec<(host::Key32, u64)> = self.storage.writers()?;
        let started = self.clock.now();
        for target in &targets {
            // Budget the whole pass, not each source: with k=3 this loop is up
            // to six serial RTTs (pull + ack per source). A source that times
            // out is skipped as transient and retried next pass.
            if self.clock.now().saturating_sub(started) >= PULL_BUDGET_SECS {
                break;
            }
            let ep = Endpoint::from_hint(target);
            let pull = Pull {
                recipient: self.member,
                cursors: cursors.clone(),
            };
            let Ok(page) = self.transport.pull(&ep, &cert, &pull) else {
                continue;
            };
            out.sources += 1;
            self.absorb_typing(&page.typing, now);
            for raw in page.events {
                if let Ok(d) = event::decode_and_verify(&raw) {
                    let applied = match self.absorb(&d, None, now) {
                        Ok(Append::Applied) => true,
                        Ok(_) => false,
                        // §5.1: a direct event must be scoped to the session
                        // between its author and us; anything else is dropped.
                        Err(ClientError::WrongScope) => continue,
                        Err(e) => return Err(e),
                    };
                    if applied {
                        out.applied += 1;
                    }
                    // kind 20: a contact card refreshes the contact and its
                    // ap_set, which is how a peer announces a home-AP change.
                    if d.event.kind == KIND_CONTACT_CARD {
                        if let Ok(card) = ContactCard::from_bytes(&d.event.payload) {
                            let _ = self.add_contact(&card, now);
                        }
                    }
                    // kind 21: a room welcome — register the room and join the
                    // MLS group; no separate invite bootstrap needed.
                    if d.event.kind == KIND_ROOM_WELCOME {
                        let _ = self.accept_room_welcome(&d.event.payload);
                    }
                    // kind 22/23: session negotiation (§11.1). The responder
                    // answers in one event; the proposer applies the answer
                    // only against the nonce it stored.
                    if d.event.kind == KIND_SESSION_OFFER {
                        let _ = self.accept_session_offer(&d.event.payload, now);
                    }
                    if d.event.kind == KIND_SESSION_ANSWER {
                        let _ = self.handle_session_answer(&d.event.payload, now);
                    }
                    // §9: a direct message carrying a manifest gets its media
                    // row now, while the session key is derivable.
                    if d.event.kind == KIND_MESSAGE {
                        let author = d.author;
                        self.record_media_payload(None, Some(author), &d.event.payload);
                    }
                }
            }
        }

        // Confirm what this client now holds, so the AP can drop deliveries.
        let cursors: Vec<(host::Key32, u64)> = self.storage.writers()?;
        let ack = PullAck {
            recipient: self.member,
            cursors,
        };
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            if let Ok(n) = self.transport.pull_ack(&ep, &cert, &ack) {
                out.acked += n;
            }
        }
        Ok(out)
    }

    // ---- rooms ----------------------------------------------------------

    /// Seal + sign a genesis treaty, store it, and register it on every access
    /// point of `ap_endpoints`.
    pub fn create_room(
        &mut self,
        mut treaty: Treaty,
        ap_endpoints: &[Vec<u8>],
        now: u64,
    ) -> Result<RoomCreated> {
        if treaty.is_genesis() {
            treaty.seal_genesis().map_err(protocol)?;
        }
        treaty.sign(&self.identity).map_err(protocol)?;
        treaty.verify_genesis().map_err(protocol)?;
        let room_id = treaty.room_id;
        let raw = treaty.to_bytes().map_err(protocol)?;
        self.store_room(&treaty, raw.clone(), ap_endpoints)?;

        // MLS (§8): create the group, then welcome every member whose contact
        // card carries a KeyPackage. Members without one stay in the treaty
        // but outside MLS until `add_member` is called later.
        let group = ao_mls::Group::create(&self.mls.provider, &self.mls.identity, &room_id)
            .map_err(protocol)?;
        self.group_put(room_id, group)?;
        let mut welcomes: Vec<(host::Key32, Vec<u8>)> = Vec::new();
        for m in &treaty.members {
            if m.identity == self.member {
                continue;
            }
            let Some(row) = self.storage.contact(&m.identity)? else {
                continue;
            };
            let Ok(card) = ContactCard::from_bytes(&row.card_raw) else {
                continue;
            };
            let Some(kp) = card.key_package.clone() else {
                continue;
            };
            let mut group = self.group_take(room_id)?;
            let added = group.add(&self.mls.provider, &self.mls.identity, &kp);
            self.group_put(room_id, group)?;
            if let Ok(commit) = added {
                welcomes.push((m.identity, commit.welcome));
            }
        }

        let cert = self.device_cert(now)?;
        let mut created = RoomCreated {
            room_id,
            delivered: false,
            accepted: 0,
            attempted: ap_endpoints.len(),
            errors: Vec::new(),
        };
        for target in ap_endpoints {
            let ep = Endpoint::from_hint(target);
            let push = RoomPush {
                room_id,
                treaty: Some(raw.clone()),
                events: Vec::new(),
            };
            match self.transport.room_push(&ep, &cert, &push) {
                Ok(ack) => {
                    if ack.rejected.is_empty() {
                        created.accepted += 1;
                        created.delivered = true;
                    } else {
                        created
                            .errors
                            .push(format!("{} rejected {:?}", ep.label(), ack.rejected));
                    }
                }
                Err(e) => created.errors.push(format!("{}: {e}", ep.label())),
            }
        }
        // Hand each new member its welcome over the direct channel; it carries
        // the treaty and the join cursors too, so the invitee needs no separate
        // bootstrap and knows where its own history starts (§8.3).
        let join_cursors = self.storage.room_writers(&room_id)?;
        for (to, welcome) in welcomes {
            let payload = welcome_payload(room_id, &raw, ap_endpoints, &welcome, &join_cursors);
            let _ = self.send(to, KIND_ROOM_WELCOME, payload, now);
        }
        Ok(created)
    }

    /// Store a treaty this client received (genesis or revision) and the
    /// access points it should talk to. Does not sign: the treaty must already
    /// carry a valid owner signature.
    pub fn register_room(&mut self, treaty: &Treaty, ap_endpoints: &[Vec<u8>]) -> Result<()> {
        treaty.verify().map_err(protocol)?;
        let raw = treaty.to_bytes().map_err(protocol)?;
        self.store_room(treaty, raw, ap_endpoints)
    }

    /// Owner-side treaty revision: sign, publish locally, push to every access
    /// point. `treaty` must keep `room_id` and advance `epoch`.
    pub fn publish_treaty(
        &mut self,
        mut treaty: Treaty,
        ap_endpoints: &[Vec<u8>],
        now: u64,
    ) -> Result<RoomCreated> {
        treaty.sign(&self.identity).map_err(protocol)?;
        treaty.verify().map_err(protocol)?;
        if treaty.room_id == [0u8; 32] {
            return Err(ClientError::Protocol("revision without room id".into()));
        }
        let raw = treaty.to_bytes().map_err(protocol)?;
        let room_id = treaty.room_id;
        self.store_room(&treaty, raw.clone(), ap_endpoints)?;
        let cert = self.device_cert(now)?;
        let mut created = RoomCreated {
            room_id,
            delivered: false,
            accepted: 0,
            attempted: ap_endpoints.len(),
            errors: Vec::new(),
        };
        for target in ap_endpoints {
            let ep = Endpoint::from_hint(target);
            let push = RoomPush {
                room_id,
                treaty: Some(raw.clone()),
                events: Vec::new(),
            };
            if let Ok(ack) = self.transport.room_push(&ep, &cert, &push) {
                if ack.rejected.is_empty() {
                    created.accepted += 1;
                    created.delivered = true;
                }
            }
        }
        Ok(created)
    }

    fn store_room(&self, treaty: &Treaty, raw: Vec<u8>, ap_endpoints: &[Vec<u8>]) -> Result<()> {
        self.storage.put_room(&RoomRow {
            room_id: treaty.room_id,
            treaty_raw: raw,
            epoch: treaty.epoch,
            archived: None,
        })?;
        self.storage
            .set_meta(&room_aps_key(&treaty.room_id), &encode_list(ap_endpoints))?;
        Ok(())
    }

    /// Send one room event. The payload is already encoded by the caller (MLS
    /// application message in M2; plaintext only in tests).
    pub fn room_send(
        &mut self,
        room_id: host::Key32,
        kind: u64,
        payload: Vec<u8>,
        now: u64,
    ) -> Result<SendOutcome> {
        let Some(room) = self.storage.room(&room_id)? else {
            return Err(ClientError::NoRoom(room_id));
        };
        let treaty = Treaty::from_bytes(&room.treaty_raw).map_err(protocol)?;
        if !treaty.is_member(&self.member) {
            return Err(ClientError::NotMember);
        }
        if room.archived.is_some() {
            // §6.5: archived rooms accept nothing; frozen is stricter still.
            return Err(ClientError::Archived);
        }
        let targets = self.room_targets(&room_id)?;
        // §8: seal with MLS when this client holds the room's group; rooms
        // without MLS state keep the plaintext path (legacy and tests).
        let (outer_kind, outer_payload) = if self.has_group(&room_id) {
            let mut group = self.group_take(room_id)?;
            let sealed = group
                .encrypt(
                    &self.mls.provider,
                    &self.mls.identity,
                    &inner_envelope(kind, &payload),
                )
                .map_err(protocol);
            self.group_put(room_id, group)?;
            (KIND_SEALED, sealed?)
        } else {
            (kind, payload.clone())
        };
        // §9: our own message never comes back through `room_pull` before a
        // receiver would need it, so the media row is written here while the
        // plaintext and the per-object key are still at hand.
        if kind == KIND_MESSAGE {
            self.record_media_payload(Some(room_id), None, &payload);
        }
        let (raw, decoded) =
            self.make_event(outer_kind, outer_payload, room_id, Some(room_id), now)?;
        // Cache the outgoing plaintext: the sender reads its own history from
        // the cache instead of reopening its own ciphertext.
        let _ = self.storage.set_meta(
            &format!("inner.{}", hex(&decoded.id)),
            &inner_envelope(kind, &payload),
        );
        // §16 G3: our own announcement never comes back through `room_pull`, so
        // the device table is written here where the plaintext is still known.
        if kind == KIND_DEVICE_ADD {
            self.record_device_add(
                room_id,
                decoded.author,
                decoded.event.seq,
                decoded.event.writer,
                kind,
                &payload,
            )?;
        }
        // §6 search: our own message never comes back through `room_pull`, so it
        // enters the local index here, where the plaintext is still at hand.
        if kind == KIND_MESSAGE {
            self.index_message(SessionKind::Room, room_id, decoded.id, &payload, now)?;
        }
        let cert = self.device_cert(now)?;
        let mut accepted = 0usize;
        let mut attempted = 0usize;
        let mut rejected = Vec::new();
        let mut errors = Vec::new();
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            attempted += 1;
            let push = RoomPush {
                room_id,
                treaty: None,
                events: vec![raw.clone()],
            };
            match self.transport.room_push(&ep, &cert, &push) {
                Ok(ack) => {
                    if ack.rejected.is_empty() {
                        accepted += 1;
                    } else {
                        rejected.extend(ack.rejected);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", ep.label())),
            }
        }
        if accepted > 0 {
            Ok(SendOutcome {
                event_id: decoded.id,
                local_id: None,
                state: SendState::Delivered,
                accepted,
                attempted,
                rejected,
                errors: Vec::new(),
            })
        } else {
            let id = self
                .storage
                .enqueue(&raw, &room_id, &targets, now, Some(&room_id))?;
            Ok(SendOutcome {
                event_id: decoded.id,
                local_id: Some(id),
                state: SendState::Queued,
                accepted: 0,
                attempted,
                rejected,
                errors: Vec::new(),
            })
        }
    }

    pub fn room_pull(&mut self, room_id: host::Key32, now: u64) -> Result<RoomPullOutcome> {
        let Some(_room) = self.storage.room(&room_id)? else {
            return Err(ClientError::NoRoom(room_id));
        };
        let targets = self.room_targets(&room_id)?;
        let cert = self.device_cert(now)?;
        let mut out = RoomPullOutcome::default();
        let mut stamps: Vec<(host::Key32, Vec<host::Key32>)> = Vec::new();

        // §11.3: ask every source for its checkpoint, then drain the largest
        // one first. Its cursors advance, so the remaining sources return only
        // the gap — usually nothing — instead of the same history again.
        let started = self.clock.now();
        let ordered = self.rank_room_sources(room_id, &targets, &cert, started);
        out.primary = ordered.first().cloned();

        let cursors = self.room_pull_cursors(&room_id)?;
        for target in &ordered {
            if self.clock.now().saturating_sub(started) >= PULL_BUDGET_SECS {
                break;
            }
            let ep = Endpoint::from_hint(target);
            let pull = RoomPull {
                room_id,
                cursors: cursors.clone(),
            };
            let Ok(page) = self.transport.room_pull(&ep, &cert, &pull) else {
                continue;
            };
            out.sources += 1;
            self.absorb_typing(&page.typing, now);
            for raw in page.events {
                let Ok(d) = event::decode_and_verify(&raw) else {
                    continue;
                };
                if d.event.kind == KIND_FINALIZE {
                    if let Ok(p) = ao_core::finalize::FinalizePayload::from_bytes(&d.event.payload)
                    {
                        match stamps.iter_mut().find(|(id, _)| *id == p.event_id) {
                            Some((_, aps)) => {
                                if !aps.contains(&p.ap_id) {
                                    aps.push(p.ap_id);
                                }
                            }
                            None => stamps.push((p.event_id, vec![p.ap_id])),
                        }
                    }
                    continue;
                }
                // A commit updates our epoch; merge it before anything else in
                // this batch is opened.
                if d.event.kind == KIND_COMMIT {
                    if let Ok(mut group) = self.group_take(room_id) {
                        let _ = group.process(&self.mls.provider, &d.event.payload);
                        let _ = self.group_put(room_id, group);
                    }
                }
                // An owner-signed treaty revision (kind 3) changes the member
                // list; adopting it is what makes a removal visible here.
                if d.event.kind == KIND_POLICY
                    && self.adopt_room_policy(room_id, &d.event.payload)?
                {
                    out.treaty_updates += 1;
                }
                let applied = match self.absorb(&d, Some(room_id), now) {
                    Ok(Append::Applied) => true,
                    Ok(_) => false,
                    // §5.1: the signed scope fixes the log. An event delivered
                    // into the wrong room is dropped, not stored and not fatal
                    // — one bad delivery cannot stop the rest of the pull.
                    Err(ClientError::WrongScope) => continue,
                    Err(e) => return Err(e),
                };
                if applied {
                    out.applied += 1;
                }
                // Sealed events carry an inner kind: cards inside a room let
                // members start direct chats without an out-of-band step.
                if let Some((inner_kind, body)) = self.open_inner(room_id, &d.event, d.id) {
                    if d.event.kind == KIND_SEALED && applied {
                        out.decrypted += 1;
                    }
                    // §16 G3: a sealed announcement's body only exists once
                    // opened, so its device row is written here; a plaintext one
                    // was already written by `absorb`.
                    if d.event.kind == KIND_SEALED {
                        self.record_device_add(
                            room_id,
                            d.author,
                            d.event.seq,
                            d.event.writer,
                            inner_kind,
                            &body,
                        )?;
                    }
                    if inner_kind == KIND_CONTACT_CARD {
                        if let Ok(card) = ContactCard::from_bytes(&body) {
                            let _ = self.add_contact(&card, now);
                        }
                    }
                    // §5.6: a room receipt travels sealed like any other room
                    // content, so it is only readable once the inner body opens.
                    if inner_kind == KIND_RECEIPT {
                        self.record_receipt(&d.event, &d.author, &body)?;
                    }
                    // §5.6 batching: the inner kind decides whether a sealed
                    // event owes a delivered receipt. `absorb` cannot see it;
                    // `acknowledged_kind` keeps a receipt out, so room receipts
                    // never acknowledge each other (§5.6 skip list).
                    if d.event.kind == KIND_SEALED
                        && d.author != self.member
                        && acknowledged_kind(inner_kind)
                    {
                        self.note_pending(d.event.scope, d.event.writer, d.event.seq)?;
                    }
                    // §9: a sealed media message's manifest is readable now;
                    // its media row is written while the epoch exporter that
                    // wrapped the object key is still cached.
                    if inner_kind == KIND_MESSAGE {
                        self.record_media_payload(Some(room_id), None, &body);
                        // Only a newly stored event needs an index row; a
                        // re-delivered one is already there (and the write is
                        // idempotent anyway).
                        if applied {
                            self.index_message(SessionKind::Room, room_id, d.id, &body, now)?;
                        }
                    }
                }
            }
        }
        out.finalized = stamps;
        Ok(out)
    }

    // ---- join approvals (§10.4) -----------------------------------------

    /// Ask every access point of the room for its pending join presentations
    /// and merge the answers by `request_id`.
    ///
    /// The access points cache presentations independently, so the same request
    /// may be known to several of them with different states. A duplicate keeps
    /// the most advanced state (decided beats pending: a restart may leave one
    /// AP behind); a decided row is never downgraded. One unreachable or
    /// refusing source is skipped, never fatal — the same rule `room_pull`
    /// follows (§11.3).
    pub fn pending_joins(&mut self, room_id: host::Key32, now: u64) -> Result<Vec<PendingJoin>> {
        let Some(row) = self.storage.room(&room_id)? else {
            return Err(ClientError::NoRoom(room_id));
        };
        let treaty = Treaty::from_bytes(&row.treaty_raw).map_err(protocol)?;
        let targets = self.room_targets(&room_id)?;
        let cert = self.device_cert(now)?;
        let mut merged: HashMap<host::Key32, PendingJoin> = HashMap::new();
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            let request = ao_core::wire::PendingJoins {
                room_id,
                limit: Some(PENDING_JOINS_FETCH),
            };
            let Ok(reply) = self.transport.pending_joins(&ep, &cert, &request) else {
                continue;
            };
            for row in reply.rows {
                let profile = Profile::from_bytes(&row.profile)
                    .ok()
                    .filter(|p| p.member == row.requester && p.verify().is_ok());
                let entry = PendingJoin {
                    request_id: row.request_id,
                    room_id,
                    requester: row.requester,
                    display_name: profile
                        .as_ref()
                        .map(|p| p.display_name.clone())
                        .unwrap_or_default(),
                    avatar: profile.as_ref().and_then(|p| p.avatar.clone()),
                    inviter: treaty
                        .members
                        .iter()
                        .find(|m| m.identity == row.requester)
                        .map(|m| m.invited_by),
                    profile,
                    created_at: row.created_at,
                    state: row.state,
                };
                match merged.get(&entry.request_id) {
                    Some(old) if old.state != ao_core::wire::JOIN_PENDING => {}
                    _ => {
                        merged.insert(entry.request_id, entry);
                    }
                }
            }
        }
        let mut out: Vec<PendingJoin> = merged.into_values().collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.request_id.cmp(&b.request_id))
        });
        Ok(out)
    }

    /// Pending joins across every room this client holds. Rooms whose access
    /// points cannot be reached contribute nothing; they never fail the call,
    /// because one offline room must not blank the approval panel.
    pub fn pending_joins_all(&mut self, now: u64) -> Result<Vec<PendingJoin>> {
        let mut out = Vec::new();
        for room in self.storage.rooms()? {
            if let Ok(mut rows) = self.pending_joins(room.room_id, now) {
                out.append(&mut rows);
            }
        }
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.request_id.cmp(&b.request_id))
        });
        Ok(out)
    }

    /// Owner-only: approve one pending request by writing `join_approve`
    /// (kind 8) into the room log — the access points admit on that event, not
    /// on this call (§10.4).
    pub fn approve_join(
        &mut self,
        room_id: host::Key32,
        request_id: host::Key32,
        now: u64,
    ) -> Result<JoinDecision> {
        self.decide_join(room_id, request_id, KIND_JOIN_APPROVE, now)
    }

    /// Owner-only: reject one pending request (`join_reject`, kind 9). Same
    /// payload shape as an approval; the kind is the decision.
    pub fn reject_join(
        &mut self,
        room_id: host::Key32,
        request_id: host::Key32,
        now: u64,
    ) -> Result<JoinDecision> {
        self.decide_join(room_id, request_id, KIND_JOIN_REJECT, now)
    }

    fn decide_join(
        &mut self,
        room_id: host::Key32,
        request_id: host::Key32,
        kind: u64,
        now: u64,
    ) -> Result<JoinDecision> {
        let room = self
            .storage
            .room(&room_id)?
            .ok_or(ClientError::NoRoom(room_id))?;
        let treaty = Treaty::from_bytes(&room.treaty_raw).map_err(protocol)?;
        // Local gate: the access point refuses a non-owner's kind 8/9 too, but
        // failing here keeps the UI honest without a doomed round trip.
        if treaty.owner != self.member {
            return Err(ClientError::OwnerRequired);
        }
        let payload = JoinApprove { request_id }.to_bytes().map_err(protocol)?;
        // Control events travel in the room log *unsealed*: an access point
        // cannot open MLS, and it is the AP that must see the decision. Other
        // members read the same plaintext event from the log.
        let (raw, _decoded) = self.make_event(kind, payload, room_id, Some(room_id), now)?;
        let targets = self.room_targets(&room_id)?;
        let cert = self.device_cert(now)?;
        let mut accepted = 0usize;
        let mut attempted = 0usize;
        let mut rejected = Vec::new();
        let mut errors = Vec::new();
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            attempted += 1;
            let push = RoomPush {
                room_id,
                treaty: None,
                events: vec![raw.clone()],
            };
            match self.transport.room_push(&ep, &cert, &push) {
                Ok(ack) => {
                    if ack.rejected.is_empty() {
                        accepted += 1;
                    } else {
                        rejected.extend(ack.rejected);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", ep.label())),
            }
        }
        if accepted == 0 {
            // Same durability rule as room_send: a decision that reached no
            // access point is queued, not lost.
            self.storage
                .enqueue(&raw, &room_id, &targets, now, Some(&room_id))?;
        }
        Ok(JoinDecision {
            accepted,
            attempted,
            rejected,
            state: if kind == KIND_JOIN_APPROVE {
                ao_core::wire::JOIN_APPROVED
            } else {
                ao_core::wire::JOIN_REJECTED
            },
        })
    }

    /// Decrypt a sealed room event into its inner {kind, body}. Plaintext
    /// events pass through unchanged so rooms without MLS state still work.
    fn open_inner(
        &mut self,
        room_id: host::Key32,
        event: &Event,
        event_id: host::Key32,
    ) -> Option<(u64, Vec<u8>)> {
        if event.kind != KIND_SEALED {
            return Some((event.kind, event.payload.clone()));
        }
        // A PrivateMessage opens once; cache the body so history reads and
        // repeated pulls don't try to decrypt it again.
        let cache_key = format!("inner.{}", hex(&event_id));
        if let Ok(Some(blob)) = self.storage.meta(&cache_key) {
            if let Some(v) = parse_inner(&blob) {
                return Some(v);
            }
        }
        let mut group = self.group_take(room_id).ok()?;
        let opened = group.decrypt(&self.mls.provider, &event.payload);
        let _ = self.group_put(room_id, group);
        let (plain, _member) = opened.ok()?;
        let parsed = parse_inner(&plain)?;
        let _ = self
            .storage
            .set_meta(&cache_key, &inner_envelope(parsed.0, &parsed.1));
        Some(parsed)
    }

    /// Take the treaty chain an access point returned in JOIN_REPLY field 2
    /// (§8.3, §16 G9) and verify it before the welcome arrives.
    ///
    /// Every link is an owner-signed treaty, so a chain that verifies is the
    /// room's real version history: one room id, versions 0..n with no gap,
    /// epochs that never step back. An empty chain means the access point has
    /// no history to show (pre-G9 or an incomplete log); the join then behaves
    /// as it did before G9, and the room is reported chain-unverified.
    pub fn accept_policy_chain(&mut self, room_id: host::Key32, chain: &[Vec<u8>]) -> Result<()> {
        if chain.is_empty() {
            return Ok(());
        }
        let latest = ao_core::policy::verify_chain(chain).map_err(protocol)?;
        if latest.room_id != room_id {
            return Err(protocol("policy chain belongs to another room"));
        }
        let items = chain.iter().map(|raw| Value::Bytes(raw.clone())).collect();
        let bytes = ao_core::cbor::to_bytes(&Value::Array(items)).map_err(protocol)?;
        self.storage.set_meta(&policy_chain_key(&room_id), &bytes)?;
        Ok(())
    }

    /// Verified chain for `room_id`, genesis first, empty when the join carried
    /// none. Read-only: display and diagnostics, not admission.
    pub fn room_policy_chain(&self, room_id: host::Key32) -> Result<Vec<Vec<u8>>> {
        let Some(bytes) = self.storage.meta(&policy_chain_key(&room_id))? else {
            return Ok(Vec::new());
        };
        ao_core::cbor::decode(&bytes)
            .map_err(protocol)?
            .as_array()
            .ok_or_else(|| protocol("stored policy chain is not an array"))?
            .iter()
            .map(|raw| {
                raw.as_bytes()
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| protocol("stored policy chain entry is not bytes"))
            })
            .collect()
    }

    /// Accept a room welcome (§8.3): register the treaty it carries, persist the
    /// join cursors it carries, and join the MLS group so this client can read
    /// the room right away.
    ///
    /// §16 G4: `join_cursors` are the per-writer watermarks at the commit that
    /// added this device. They become the `room_pull` floor, so a first pull
    /// never asks for history from before the join and never receives it.
    fn accept_room_welcome(&mut self, payload: &[u8]) -> Result<()> {
        let welcome = RoomWelcome::from_bytes(payload).map_err(protocol)?;
        let treaty = Treaty::from_bytes(&welcome.treaty).map_err(protocol)?;
        if treaty.room_id != welcome.room_id {
            return Err(protocol("welcome room id does not match its treaty"));
        }
        // §16 G9: a chain verified at join time must end exactly at the treaty
        // the welcome hands over. A mismatch means the access point showed one
        // history and admitted this client into another; refuse the room.
        if let Some(latest) = self.room_policy_chain(welcome.room_id)?.last() {
            if latest != &welcome.treaty {
                return Err(protocol(
                    "welcome treaty does not match the verified policy chain",
                ));
            }
        }
        self.register_room(&treaty, &welcome.aps)?;
        // Only a device that is not yet in the group may lower its cursors to
        // the join point. An existing device of the same identity also receives
        // the welcome (the inbox is per identity) and must keep pulling its own
        // backlog; taking the floor would skip history it is entitled to.
        if !self.has_group(&welcome.room_id) && !welcome.join_cursors.is_empty() {
            self.storage.set_meta(
                &join_cursors_key(&welcome.room_id),
                &encode_cursors(&welcome.join_cursors),
            )?;
        }
        let group = ao_mls::Group::join(&self.mls.provider, &self.mls.identity, &welcome.welcome)
            .map_err(protocol)?;
        self.group_put(welcome.room_id, group)?;
        Ok(())
    }

    /// Per-writer pull floor this client learned from its welcome, empty when
    /// the room was joined without one.
    pub fn room_join_cursors(&self, room_id: host::Key32) -> Result<Vec<(host::Key32, u64)>> {
        Ok(self
            .storage
            .meta(&join_cursors_key(&room_id))?
            .map(|v| decode_cursors(&v))
            .unwrap_or_default())
    }

    /// Cursors for one `ROOM_PULL`: actual progress per writer, raised to the
    /// join floor where the newcomer has no progress yet (§8.3).
    fn room_pull_cursors(&self, room_id: &host::Key32) -> Result<Vec<(host::Key32, u64)>> {
        let mut merged: HashMap<host::Key32, u64> =
            self.storage.room_writers(room_id)?.into_iter().collect();
        for (writer, floor) in self.room_join_cursors(*room_id)? {
            let next = merged.entry(writer).or_insert(0);
            *next = (*next).max(floor);
        }
        let mut out: Vec<(host::Key32, u64)> = merged.into_iter().collect();
        out.sort_by_key(|(writer, _)| *writer);
        Ok(out)
    }

    /// Adopt an owner-signed treaty revision pulled from the room log (§6.3).
    /// Returns true when the local treaty moved forward. Older revisions and
    /// revisions to other rooms are ignored; a bad signature is an error.
    fn adopt_room_policy(&mut self, room_id: host::Key32, payload: &[u8]) -> Result<bool> {
        let policy = ao_core::policy::PolicyPayload::from_bytes(payload).map_err(protocol)?;
        let revised = policy.treaty().map_err(protocol)?;
        if revised.room_id != room_id {
            return Ok(false);
        }
        let Some(row) = self.storage.room(&room_id)? else {
            return Ok(false);
        };
        let current = Treaty::from_bytes(&row.treaty_raw).map_err(protocol)?;
        if revised.version <= current.version {
            return Ok(false);
        }
        let aps = self.room_targets(&room_id)?;
        self.register_room(&revised, &aps)?;
        Ok(true)
    }

    /// Owner-side add: welcome one more member (needs their card's KeyPackage)
    /// and revise the treaty so the newcomer is a member in protocol terms too.
    pub fn add_member(
        &mut self,
        room_id: host::Key32,
        member: host::Key32,
        now: u64,
    ) -> Result<SendOutcome> {
        let room = self
            .storage
            .room(&room_id)?
            .ok_or(ClientError::NoRoom(room_id))?;
        let treaty_raw = room.treaty_raw.clone();
        let card_row = self
            .storage
            .contact(&member)?
            .ok_or(ClientError::NoContact(member))?;
        let card = ContactCard::from_bytes(&card_row.card_raw).map_err(protocol)?;
        let kp = card
            .key_package
            .clone()
            .ok_or_else(|| ClientError::Protocol("contact has no key package".into()))?;
        let aps = self.room_targets(&room_id)?;

        // MLS first: the commit is what makes the newcomer able to decrypt.
        let mut group = self.group_take(room_id)?;
        let added = group.add(&self.mls.provider, &self.mls.identity, &kp);
        self.group_put(room_id, group)?;
        let commit = added.map_err(protocol)?;

        // Then the treaty revision: membership is a protocol fact, not just an
        // MLS fact, or the newcomer could read but not send.
        let mut treaty = Treaty::from_bytes(&treaty_raw).map_err(protocol)?;
        let mut revised = treaty_raw.clone();
        let mut announcements: Vec<Vec<u8>> = Vec::new();
        if !treaty.is_member(&member) {
            if treaty.owner != self.member {
                return Err(protocol("only the room owner may add members"));
            }
            treaty.members.push(ao_core::treaty::Member {
                identity: member,
                role: ao_core::treaty::ROLE_MEMBER,
                joined_at: now,
                invited_by: self.member,
            });
            treaty.version += 1;
            treaty.epoch += 1;
            self.publish_treaty(treaty.clone(), &aps, now)?;
            revised = self
                .storage
                .room(&room_id)?
                .map(|r| r.treaty_raw)
                .unwrap_or(revised);
            // Existing members learn the change from the room log; the welcome
            // only reaches the newcomer.
            let policy = ao_core::policy::PolicyPayload {
                treaty: revised.clone(),
                epoch: treaty.epoch,
            };
            let (raw, _) = self.make_event(
                KIND_POLICY,
                policy.to_bytes().map_err(protocol)?,
                room_id,
                Some(room_id),
                now,
            )?;
            announcements.push(raw);
        }

        // Broadcast the commit so existing members merge it and follow the
        // epoch; a welcome alone would leave them decrypting with stale keys.
        let cert = self.device_cert(now)?;
        let (commit_raw, _) = self.make_event(
            KIND_COMMIT,
            commit.commit.clone(),
            room_id,
            Some(room_id),
            now,
        )?;
        announcements.push(commit_raw);
        for target in &aps {
            let ep = Endpoint::from_hint(target);
            let push = RoomPush {
                room_id,
                treaty: None,
                events: announcements.clone(),
            };
            let _ = self.transport.room_push(&ep, &cert, &push);
        }

        // §8.3 / §16 G4: the newcomer starts at the watermarks the commit left
        // behind, so its first pull cannot reach pre-join history.
        let join_cursors = self.storage.room_writers(&room_id)?;
        let payload = welcome_payload(room_id, &revised, &aps, &commit.welcome, &join_cursors);
        self.send(member, KIND_ROOM_WELCOME, payload, now)
    }

    /// Owner-side removal (§6.3, §8.3): MLS remove, then the treaty revision,
    /// then one broadcast carrying both. Removing from MLS alone leaves the
    /// treaty listing the member (they can still send); revising the treaty
    /// alone leaves them holding the current epoch keys.
    pub fn remove_member(
        &mut self,
        room_id: host::Key32,
        member: host::Key32,
        now: u64,
    ) -> Result<SendOutcome> {
        Ok(self.remove_identity(room_id, member, now)?.outcome)
    }

    /// Remove one identity and report what the device table and MLS covered
    /// (§16 G3). `remove_member` is the send-outcome view of the same call.
    ///
    /// Devices are enumerated from the room's device table (§16 G3), written
    /// from the log's kind 24 rows; because an MLS credential carries the
    /// identity, one `Group::remove` drops a leaf per device in a single
    /// commit. An identity with no kind 24 rows takes the pre-G3 single-device
    /// path: presence is checked in the group and removed the same way.
    pub fn remove_identity(
        &mut self,
        room_id: host::Key32,
        member: host::Key32,
        now: u64,
    ) -> Result<MemberRemoval> {
        let room = self
            .storage
            .room(&room_id)?
            .ok_or(ClientError::NoRoom(room_id))?;
        if room.archived.is_some() {
            return Err(ClientError::Archived);
        }
        let mut treaty = Treaty::from_bytes(&room.treaty_raw).map_err(protocol)?;
        if treaty.owner != self.member {
            return Err(protocol("only the room owner may remove members"));
        }
        if member == treaty.owner {
            return Err(protocol("the owner cannot be removed"));
        }
        if !treaty.is_member(&member) {
            return Err(protocol("not a member of this room"));
        }
        let aps = self.room_targets(&room_id)?;
        let devices: Vec<host::Key32> = self
            .room_devices(room_id)?
            .into_iter()
            .filter(|d| d.member == member)
            .map(|d| d.device)
            .collect();

        // MLS first: without the commit the removed member keeps the epoch keys.
        // A member who never made it into the group (no KeyPackage when added)
        // has nothing to remove; the treaty revision is the whole change.
        let mut commit: Option<Vec<u8>> = None;
        let mut leaves = 0usize;
        if self.has_group(&room_id) {
            let mut group = self.group_take(room_id)?;
            leaves = group
                .members()
                .iter()
                .filter(|identity| **identity == member)
                .count();
            let removed = if leaves > 0 {
                // One commit removes every leaf whose credential is `member`:
                // one per device from the table that had joined the group.
                group.remove(&self.mls.provider, &self.mls.identity, &member)
            } else {
                Ok(ao_mls::Commit {
                    commit: Vec::new(),
                    welcome: Vec::new(),
                })
            };
            self.group_put(room_id, group)?;
            let removed = removed.map_err(protocol)?;
            if !removed.commit.is_empty() {
                commit = Some(removed.commit);
            }
        }

        // Then the treaty: after this the access points refuse the removed
        // member's pushes and pulls, and remaining members see the new list.
        treaty.members.retain(|m| m.identity != member);
        treaty.version += 1;
        treaty.epoch += 1;
        self.publish_treaty(treaty.clone(), &aps, now)?;
        let revised = self
            .storage
            .room(&room_id)?
            .map(|r| r.treaty_raw)
            .unwrap_or_default();
        let policy = ao_core::policy::PolicyPayload {
            treaty: revised,
            epoch: treaty.epoch,
        };
        let (policy_raw, decoded) = self.make_event(
            KIND_POLICY,
            policy.to_bytes().map_err(protocol)?,
            room_id,
            Some(room_id),
            now,
        )?;
        let mut announcements = vec![policy_raw];
        if let Some(c) = commit {
            let (commit_raw, _) = self.make_event(KIND_COMMIT, c, room_id, Some(room_id), now)?;
            announcements.push(commit_raw);
        }

        let outcome = self.broadcast_room_events(room_id, &aps, announcements, decoded.id, now)?;
        Ok(MemberRemoval {
            outcome,
            devices,
            leaves,
        })
    }

    /// Owner-side rename of the room itself (§6.1 misc key 2, §6.3 fast policy).
    ///
    /// The name is a protocol field, not a local label: the owner revises the
    /// treaty (version + 1, epoch untouched — no MLS state changes) and the same
    /// path as a membership change carries it to everyone, `ROOM_PUSH`'s treaty
    /// field for the access points and one kind=3 policy event for the members.
    pub fn rename_room(
        &mut self,
        room_id: host::Key32,
        name: &str,
        now: u64,
    ) -> Result<SendOutcome> {
        let room = self
            .storage
            .room(&room_id)?
            .ok_or(ClientError::NoRoom(room_id))?;
        if room.archived.is_some() {
            return Err(ClientError::Archived);
        }
        let mut treaty = Treaty::from_bytes(&room.treaty_raw).map_err(protocol)?;
        // §6.2: only the owner writes kind=3, so only the owner may rename.
        if treaty.owner != self.member {
            return Err(protocol("only the room owner may rename the room"));
        }
        treaty.set_room_name(name.trim()).map_err(protocol)?;
        treaty.version += 1;
        let aps = self.room_targets(&room_id)?;
        self.publish_treaty(treaty.clone(), &aps, now)?;
        let revised = self
            .storage
            .room(&room_id)?
            .map(|r| r.treaty_raw)
            .unwrap_or_default();
        let policy = ao_core::policy::PolicyPayload {
            treaty: revised,
            epoch: treaty.epoch,
        };
        let (policy_raw, decoded) = self.make_event(
            KIND_POLICY,
            policy.to_bytes().map_err(protocol)?,
            room_id,
            Some(room_id),
            now,
        )?;
        self.broadcast_room_events(room_id, &aps, vec![policy_raw], decoded.id, now)
    }

    /// Push a batch of already-encoded room events to every source, then queue
    /// them locally when no source took them: a room event that never reached an
    /// access point is retried by `tick` until one does (§11.2).
    fn broadcast_room_events(
        &mut self,
        room_id: host::Key32,
        aps: &[Vec<u8>],
        announcements: Vec<Vec<u8>>,
        event_id: host::Key32,
        now: u64,
    ) -> Result<SendOutcome> {
        let cert = self.device_cert(now)?;
        let mut accepted = 0usize;
        let mut attempted = 0usize;
        let mut rejected = Vec::new();
        let mut errors = Vec::new();
        for target in aps {
            let ep = Endpoint::from_hint(target);
            attempted += 1;
            let push = RoomPush {
                room_id,
                treaty: None,
                events: announcements.clone(),
            };
            match self.transport.room_push(&ep, &cert, &push) {
                Ok(ack) => {
                    if ack.rejected.is_empty() {
                        accepted += 1;
                    } else {
                        rejected.extend(ack.rejected);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", ep.label())),
            }
        }
        let local_id = if accepted == 0 {
            let mut id = None;
            for raw in &announcements {
                id = Some(
                    self.storage
                        .enqueue(raw, &room_id, aps, now, Some(&room_id))?,
                );
            }
            id
        } else {
            None
        };
        Ok(SendOutcome {
            event_id,
            local_id,
            state: if accepted > 0 {
                SendState::Delivered
            } else {
                SendState::Queued
            },
            accepted,
            attempted,
            rejected,
            errors,
        })
    }

    /// Room history with sealed payloads opened: what a UI should render.
    pub fn room_messages(
        &mut self,
        room_id: host::Key32,
        limit: usize,
    ) -> Result<Vec<RoomMessage>> {
        Ok(self.room_messages_before(room_id, limit, None)?.messages)
    }

    /// One page of room history in causal order (§16 G10), ending right
    /// before `before` — the event id of the oldest message the caller already
    /// holds; `None` asks for the newest page.
    ///
    /// A transcript pages by event id, not by `(writer, seq)`: display order
    /// is the linearized log, so anchoring on an event keeps a newly inserted
    /// page from reordering the causal prefix the viewer already saw. An id
    /// this client no longer holds returns an empty page at the beginning
    /// rather than restarting from the newest end.
    pub fn room_messages_before(
        &mut self,
        room_id: host::Key32,
        limit: usize,
        before: Option<host::Key32>,
    ) -> Result<RoomMessagePage> {
        let ordered = self.room_messages_ordered(room_id)?;
        let end = match before {
            Some(id) => ordered.iter().position(|m| m.event_id == id).unwrap_or(0),
            None => ordered.len(),
        };
        let start = end.saturating_sub(limit);
        Ok(RoomMessagePage {
            messages: ordered[start..end].to_vec(),
            has_more: start > 0,
        })
    }

    /// The whole room log in causal display order, payloads opened.
    fn room_messages_ordered(&mut self, room_id: host::Key32) -> Result<Vec<RoomMessage>> {
        // §16 G10: causal order, not (writer, seq) dictionary order. A reply
        // must follow the message it answers even when its writer prefix sorts
        // lower; concurrent events are broken by the same key on every node.
        let entries = self.room_log_entries(room_id)?;
        let present: HashSet<(host::Key32, u64)> = entries
            .iter()
            .filter_map(|e| e.decoded.as_ref().map(|d| (d.event.writer, d.event.seq)))
            .collect();
        let mut decoded: Vec<Decoded> = entries.iter().filter_map(|e| e.decoded.clone()).collect();
        // §5.3: seq is device-wide, so a room log has holes where another
        // channel used a seq. A parent outside this log is not missing data —
        // it is out of view — and only edges to visible events can order what
        // is displayed. Leaving those refs in would taint every event whose
        // parent was a direct message and push it to the end of the timeline.
        for event in &mut decoded {
            event
                .event
                .parents
                .retain(|parent| present.contains(&(parent.writer, parent.seq)));
        }
        let order = ao_core::order::linearize(&decoded);
        let mut by_id: HashMap<host::Key32, usize> = HashMap::with_capacity(decoded.len());
        for (index, entry) in entries.iter().enumerate() {
            if entry.decoded.is_some() {
                by_id.insert(entry.row.id, index);
            }
        }
        let mut out: Vec<RoomMessage> = Vec::with_capacity(entries.len());
        for id in &order {
            if let Some(&index) = by_id.get(id) {
                out.push(room_message(&entries[index]));
            }
        }
        // Rows that failed verification cannot take part in the causal order;
        // keep them visible after the ordered prefix rather than hiding them.
        for entry in entries.iter().filter(|e| e.decoded.is_none()) {
            out.push(room_message(entry));
        }
        Ok(out)
    }

    /// One room's history as readable rows — what a human-readable export
    /// writes.
    ///
    /// Same entries as [`Client::room_messages`]: the transcript's visible
    /// kinds, sealed bodies opened through the same path. What changes is the
    /// addressing — an author is named, never printed as a device key or an
    /// address — and that a sealed body this device cannot open stays in the
    /// document as [`export::ExportBody::Unreadable`] instead of vanishing.
    /// A quietly shorter history would misrepresent the room.
    pub fn room_export(
        &mut self,
        room_id: host::Key32,
        limit: usize,
    ) -> Result<Vec<export::ExportRow>> {
        let rows = self.room_messages(room_id, limit)?;
        // Quoted rows are resolved from these same opened bodies: a sealed
        // payload's outer bytes are ciphertext, so decoding them again would
        // print garbage where the original message should be.
        let mut opened: HashMap<(host::Key32, u64), (host::Key32, String, bool)> =
            HashMap::with_capacity(rows.len());
        for row in &rows {
            if !row.opened || row.kind != KIND_MESSAGE {
                continue;
            }
            let content = ao_core::media::ContentPayload::from_bytes(&row.body);
            let author = if row.author == [0u8; 32] {
                row.writer
            } else {
                row.author
            };
            opened.insert(
                (row.writer, row.seq),
                (author, content.text, content.manifest.is_some()),
            );
        }
        let mut out: Vec<export::ExportRow> = Vec::with_capacity(rows.len());
        for row in rows {
            let sent_at = row.client_time.max(0) as u64;
            let author = if row.author == [0u8; 32] {
                row.writer
            } else {
                row.author
            };
            // An un-openable sealed body keeps its place but cannot be
            // attributed: the certificate lives inside the ciphertext.
            if !row.opened {
                out.push(export::ExportRow {
                    author: export::UNKNOWN_AUTHOR.to_string(),
                    sent_at,
                    body: export::ExportBody::Unreadable,
                });
                continue;
            }
            let author = self.export_author_name(author);
            let body = match row.kind {
                KIND_MESSAGE => {
                    let content = ao_core::media::ContentPayload::from_bytes(&row.body);
                    export::ExportBody::Message {
                        text: content.text,
                        quote: content
                            .quote
                            .as_ref()
                            .map(|quote| self.export_quote(&opened, quote)),
                        attachment: content.manifest.as_ref().map(|manifest| {
                            export::ExportAttachment {
                                mime: manifest.mime.clone(),
                                size: manifest.size,
                            }
                        }),
                        forwarded_from: content.forward_from,
                    }
                }
                KIND_POLICY => export::ExportBody::Event(export::EVENT_SETTINGS.to_string()),
                KIND_JOIN_APPROVE => {
                    export::ExportBody::Event(export::EVENT_JOIN_APPROVED.to_string())
                }
                KIND_JOIN_REJECT => {
                    export::ExportBody::Event(export::EVENT_JOIN_REJECTED.to_string())
                }
                KIND_DEVICE_ADD => {
                    export::ExportBody::Event(export::EVENT_DEVICE_ADDED.to_string())
                }
                // Everything else in a room log is protocol bookkeeping — a
                // receipt, a profile card, a commit — and is not a transcript
                // entry, exactly as the chat pane decides.
                _ => continue,
            };
            out.push(export::ExportRow {
                author,
                sent_at,
                body,
            });
        }
        Ok(out)
    }

    /// Display name for one member in a document that names people.
    ///
    /// Own profile first, then the profile carried by a stored contact card,
    /// then a neutral fallback. Never the address and never the device key:
    /// `writer` is a signing key, and a transcript is for readers.
    fn export_author_name(&self, identity: host::Key32) -> String {
        let name = self
            .member_profile(identity)
            .ok()
            .flatten()
            .map(|profile| profile.display_name.trim().to_string())
            .unwrap_or_default();
        if !name.is_empty() {
            return name;
        }
        if identity == self.member {
            export::ME_FALLBACK.to_string()
        } else {
            export::MEMBER_FALLBACK.to_string()
        }
    }

    /// The message a reply answers, as far as this device can resolve it
    /// (§5.2 key 4). A missing row or an undecodable body reports absence; the
    /// reply itself is never affected.
    fn export_quote(
        &self,
        opened: &HashMap<(host::Key32, u64), (host::Key32, String, bool)>,
        quote: &EventRef,
    ) -> export::ExportQuote {
        let absent = export::ExportQuote {
            author: String::new(),
            text: String::new(),
            has_media: false,
            available: false,
        };
        let Some((author, text, has_media)) = opened.get(&(quote.writer, quote.seq)) else {
            // Not in this transcript window (or from another channel): the reply
            // stays readable and its quote block says the original is gone.
            return absent;
        };
        export::ExportQuote {
            author: self.export_author_name(*author),
            text: text.clone(),
            has_media: *has_media,
            available: true,
        }
    }

    /// The member→devices table of one room (§16 G3), read from storage.
    ///
    /// Rows are written when a verified kind 24 announcement enters the log
    /// (see [`Client::record_device_add`]), so a read is a table scan instead of
    /// a replay of the room log.
    ///
    /// The trigger is the missing `devices.backfill.<room>` marker, not an empty
    /// table: a store written before the table existed can take a fresh
    /// announcement first (rows non-empty) and still needs its pre-upgrade rows,
    /// so the replay runs once whenever the marker is absent — a room with no
    /// announcements at all is marked too, and never rescanned. `put_room_device`
    /// keeps the larger seq, so replaying over rows that already exist is
    /// idempotent. The marker is written only by a complete replay (see
    /// [`Client::backfill_room_devices`]).
    ///
    /// Only announcements whose embedded certificate binds `device_pub` to the
    /// event's author are kept; a forged row is ignored, not surfaced.
    pub fn room_devices(&mut self, room_id: host::Key32) -> Result<Vec<RoomDevice>> {
        if self
            .storage
            .meta(&devices_backfill_key(&room_id))?
            .is_none()
        {
            self.backfill_room_devices(room_id)?;
        }
        let rows = self.storage.room_device_rows(&room_id)?;
        let mut out: Vec<RoomDevice> = rows
            .into_iter()
            .map(|row| RoomDevice {
                member: row.member,
                device: row.device,
                hint: row.hint,
                key_package: row.key_package,
            })
            .collect();
        out.sort_by(|a, b| a.member.cmp(&b.member).then(a.device.cmp(&b.device)));
        Ok(out)
    }

    /// Replay a room log into the device table once, then mark the room done.
    /// The marker is written only after a complete replay: a sealed event whose
    /// body cannot be opened yet (the MLS group is missing, or the room was
    /// joined after it landed) may itself be a kind 24 announcement, so the
    /// replay is incomplete and the room stays unmarked for the next read to
    /// retry. Rows that cannot be interpreted — a forged announcement, a
    /// non-kind-24 payload, an undecodeable DeviceAdd — are skipped silently and
    /// do not hold the marker back.
    fn backfill_room_devices(&mut self, room_id: host::Key32) -> Result<()> {
        let entries = self.room_log_entries(room_id)?;
        let mut complete = true;
        for entry in &entries {
            let Some(decoded) = &entry.decoded else {
                continue;
            };
            let Some(inner) = &entry.inner else {
                complete = false;
                continue;
            };
            self.record_device_add(
                room_id,
                decoded.author,
                decoded.event.seq,
                decoded.event.writer,
                inner.0,
                &inner.1,
            )?;
        }
        if complete {
            self.storage
                .set_meta(&devices_backfill_key(&room_id), &[1])?;
        }
        Ok(())
    }

    /// Write one announcement into the room device table (§16 G3). `inner` is
    /// the opened payload — a plaintext event's own body, or the decrypted
    /// inner envelope of a sealed one. A row is written only when the
    /// announcement's certificate binds this device to the authoring identity
    /// and the author is the event's writer, so a forged announcement is
    /// skipped silently rather than surfaced as a device.
    fn record_device_add(
        &self,
        room_id: host::Key32,
        author: host::Key32,
        seq: u64,
        writer: host::Key32,
        inner_kind: u64,
        body: &[u8],
    ) -> Result<()> {
        if inner_kind != KIND_DEVICE_ADD {
            return Ok(());
        }
        let Ok(add) = DeviceAdd::from_bytes(body) else {
            return Ok(());
        };
        let Ok(cert) = DeviceCert::from_bytes(&add.device_cert) else {
            return Ok(());
        };
        if cert.verify_signature().is_err()
            || cert.device_pub != add.device_pub
            || add.device_pub != writer
            || cert.identity_pub != author
        {
            return Ok(());
        }
        self.storage
            .put_room_device(&host::RoomDeviceRow {
                room: room_id,
                member: author,
                device: add.device_pub,
                hint: add.hint,
                key_package: add.key_package,
                seq,
            })
            .map_err(|e| ClientError::Protocol(format!("device table: {e}")))
    }

    /// Declare this device in a room log (kind 24, §5.2 / §16 G3). Existing
    /// members collect the row into their member→devices table, so removing
    /// the identity later covers every leaf of it.
    ///
    /// The announcement carries a fresh KeyPackage, which is what lets an owner
    /// add a second device to the MLS group without a new contact card.
    pub fn announce_device(&mut self, room_id: host::Key32, now: u64) -> Result<SendOutcome> {
        let cert = self.device_cert(now)?;
        let add = DeviceAdd {
            device_pub: self.device_id,
            device_cert: cert.to_bytes().map_err(protocol)?,
            hint: self.home_aps()?.into_iter().next(),
            key_package: Some(self.key_package()?),
        };
        self.room_send(
            room_id,
            KIND_DEVICE_ADD,
            add.to_bytes().map_err(protocol)?,
            now,
        )
    }

    /// Add one announced device of a member to the room's MLS group (§16 G3).
    /// Membership is unchanged — only a new leaf appears, announced by kind 24
    /// and added through the KeyPackage it carried.
    ///
    /// The owner may add any announced device. Anyone else may add only a
    /// device whose announcement certifies it as their own identity, so signing
    /// in on a second device does not need the owner once per room. `Group::add`
    /// itself does not distinguish the owner (crates/ao-mls), so the commit is
    /// valid whichever member of the group sends it.
    pub fn add_device(
        &mut self,
        room_id: host::Key32,
        device_pub: host::Key32,
        now: u64,
    ) -> Result<SendOutcome> {
        let room = self
            .storage
            .room(&room_id)?
            .ok_or(ClientError::NoRoom(room_id))?;
        let treaty = Treaty::from_bytes(&room.treaty_raw).map_err(protocol)?;
        let announced = self
            .room_devices(room_id)?
            .into_iter()
            .find(|d| d.device == device_pub)
            .ok_or_else(|| protocol("device has not announced itself in this room"))?;
        if treaty.owner != self.member && announced.member != self.member {
            return Err(protocol("只有群主可以添加他人设备"));
        }
        let key_package = announced
            .key_package
            .ok_or_else(|| protocol("device announcement has no key package"))?;
        if !self.has_group(&room_id) {
            return Err(protocol("no MLS group for this room"));
        }

        let mut group = self.group_take(room_id)?;
        let added = group.add(&self.mls.provider, &self.mls.identity, &key_package);
        self.group_put(room_id, group)?;
        let commit = added.map_err(protocol)?;

        // The commit makes existing members follow the epoch; the welcome is
        // what the new device joins with. Both are needed, as in add_member.
        let aps = self.room_targets(&room_id)?;
        let cert = self.device_cert(now)?;
        let (commit_raw, _) = self.make_event(
            KIND_COMMIT,
            commit.commit.clone(),
            room_id,
            Some(room_id),
            now,
        )?;
        for target in &aps {
            let ep = Endpoint::from_hint(target);
            let push = RoomPush {
                room_id,
                treaty: None,
                events: vec![commit_raw.clone()],
            };
            let _ = self.transport.room_push(&ep, &cert, &push);
        }

        let join_cursors = self.storage.room_writers(&room_id)?;
        let payload = welcome_payload(
            room_id,
            &room.treaty_raw,
            &aps,
            &commit.welcome,
            &join_cursors,
        );
        self.send(announced.member, KIND_ROOM_WELCOME, payload, now)
    }

    /// Decode and open every event of a room log in storage order (writer, seq).
    /// The log is needed whole: display ordering and the device table both work
    /// on the causal set, and sealed events must be opened in log order because
    /// the MLS ratchet is stateful.
    fn room_log_entries(&mut self, room_id: host::Key32) -> Result<Vec<RoomLogEntry>> {
        let rows = self.storage.room_log(&room_id)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            match event::decode_and_verify(&row.raw) {
                Ok(decoded) => {
                    let inner = self.open_inner(room_id, &decoded.event, row.id);
                    out.push(RoomLogEntry {
                        row,
                        decoded: Some(decoded),
                        inner,
                    });
                }
                Err(_) => out.push(RoomLogEntry {
                    row,
                    decoded: None,
                    inner: None,
                }),
            }
        }
        Ok(out)
    }

    pub fn room_events(&self, room_id: host::Key32, limit: usize) -> Result<Vec<EventRow>> {
        Ok(self.storage.room_events(&room_id, limit)?)
    }

    /// One page of the raw room log older than `(before_writer, before_seq)`,
    /// in ascending `(writer, seq)` order. See [`host::Storage`] for the
    /// cursor contract; a transcript pages by event id instead.
    pub fn room_events_before(
        &self,
        room_id: host::Key32,
        limit: usize,
        before_writer: &host::Key32,
        before_seq: u64,
    ) -> Result<Vec<EventRow>> {
        Ok(self
            .storage
            .room_events_before(&room_id, limit, before_writer, before_seq)?)
    }

    // ---- local message search -------------------------------------------

    /// Search opened message bodies on this device, newest first.
    ///
    /// Only plaintext this client could actually open is indexed: room bodies
    /// arrive sealed and enter the index when they are decrypted (at pull, at
    /// send, or by the one-time backfill below). The first call after an upgrade
    /// also builds that index, which is why this method needs `&mut self`.
    pub fn search_messages(&mut self, query: &str, limit: usize) -> Result<Vec<MessageHit>> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_message_index()?;
        Ok(self
            .storage
            .search_messages(query, limit.clamp(1, SEARCH_HITS_MAX))?)
    }

    /// Build the search index once per store. The trigger is the missing
    /// `search.backfill` marker, not an empty index: a store upgraded before
    /// search existed can already hold a freshly indexed message and would
    /// otherwise skip its whole history.
    fn ensure_message_index(&mut self) -> Result<()> {
        if self.storage.meta(META_SEARCH_BACKFILL)?.is_some() {
            return Ok(());
        }
        self.backfill_message_index()?;
        self.storage.set_meta(META_SEARCH_BACKFILL, &[1])?;
        Ok(())
    }

    /// Replay the direct log and every room log through the opener the
    /// transcript uses, so only bodies whose plaintext exists are indexed.
    ///
    /// A sealed row whose group is missing (a room joined after the row landed,
    /// an epoch this device cannot read) is skipped silently; the marker is
    /// still written, because the ratchet never goes back and a later replay
    /// could not open it either. New events are indexed at ingest.
    fn backfill_message_index(&mut self) -> Result<()> {
        let mut before_at = u64::MAX;
        let mut before_id = [0xffu8; 32];
        loop {
            let rows =
                self.storage
                    .direct_events_before(SEARCH_BACKFILL_PAGE, before_at, &before_id)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                if row.room.is_some() || row.kind != KIND_MESSAGE {
                    continue;
                }
                let Ok(decoded) = event::decode_and_verify(&row.raw) else {
                    continue;
                };
                // The session is the other side of the conversation: an event we
                // wrote names no recipient, so its scope is inverted, exactly as
                // the transcript does (`direct_peer` in the desktop shell).
                let session = if decoded.author != self.member {
                    Some(decoded.author)
                } else {
                    self.session_peer(decoded.event.scope).ok().flatten()
                };
                let Some(session) = session else {
                    continue;
                };
                self.index_message(
                    SessionKind::Contact,
                    session,
                    decoded.id,
                    &decoded.event.payload,
                    row.received_at,
                )?;
            }
            let last = rows.last().expect("a non-empty page has a last row");
            before_at = last.received_at;
            before_id = last.id;
        }
        for room in self.storage.rooms()? {
            let entries = self.room_log_entries(room.room_id)?;
            for entry in &entries {
                let Some((kind, body)) = &entry.inner else {
                    continue;
                };
                if *kind != KIND_MESSAGE {
                    continue;
                }
                self.index_message(
                    SessionKind::Room,
                    room.room_id,
                    entry.row.id,
                    body,
                    entry.row.received_at,
                )?;
            }
        }
        Ok(())
    }

    /// Index one opened kind 0 body. A body with no text (a media-only bubble)
    /// has nothing to search and is skipped.
    fn index_message(
        &self,
        kind: SessionKind,
        session_id: host::Key32,
        event_id: host::Key32,
        body: &[u8],
        sent_at: u64,
    ) -> Result<()> {
        let text = ContentPayload::from_bytes(body).text;
        if text.is_empty() {
            return Ok(());
        }
        self.storage
            .put_message_index(&MessageIndexRow {
                kind,
                session_id,
                event_id,
                text,
                sent_at,
            })
            .map_err(|e| ClientError::Protocol(format!("message index: {e}")))
    }

    pub fn rooms(&self) -> Result<Vec<RoomRow>> {
        Ok(self.storage.rooms()?)
    }

    // ---- home access points: attach, rotate, invite (§10.6) -------------

    /// Register this client's attachment on `hint` (§10.6). The hint becomes a
    /// home AP only after the access point accepted it, so a failed rotation
    /// never leaves an address nobody answers for.
    pub fn attach_home_ap(&mut self, hint: &[u8], now: u64) -> Result<u64> {
        let ap_id = hint_id(hint)?;
        let att = self.attachment(ap_id, now, ATTACHMENT_TTL)?;
        let cred = Credential {
            kind: 0,
            body: att.to_bytes().map_err(protocol)?,
        };
        let ep = Endpoint::from_hint(hint);
        let cert = self.device_cert(now)?;
        let reply = self
            .transport
            .credential(&ep, &cert, &cred)
            .map_err(|e| ClientError::Transport(format!("{}: {e}", ep.label())))?;
        let mut aps = self.home_aps()?;
        // Deduplicate by the access point's identity, not by hint bytes: a
        // discovery response is re-signed per request, so binding the same
        // domain twice yields the same `ap_id` under a different `issued_at`.
        // Keep one row and refresh it, otherwise the stored hint ages out while
        // a duplicate row keeps pointing at the same AP.
        let existing = aps.iter().position(|h| hint_id(h).ok() == Some(ap_id));
        match existing {
            Some(index) => aps[index] = hint.to_vec(),
            None => aps.push(hint.to_vec()),
        }
        self.set_home_aps(&aps)?;
        Ok(reply.expires_at)
    }

    /// Rolling replacement, step 1 (§10.6): attach on the new AP, then start
    /// announcing it while the old one keeps serving. Both remain home APs, so
    /// there is never a moment with zero reachable addresses ("add first,
    /// remove later").
    pub fn rotate_home_ap(&mut self, new_hint: &[u8], now: u64) -> Result<Rotation> {
        let expires_at = self.attach_home_ap(new_hint, now)?;
        let announced = self.announce_profile(now)?;
        Ok(Rotation {
            expires_at,
            home_aps: self.home_aps()?,
            announced,
            redirect_sent: false,
        })
    }

    /// Rolling replacement, step 2: leave a migration pointer on the old AP
    /// (best effort — the reason for moving may be that it is down), drop it
    /// from `home_aps`, and announce the final set.
    pub fn finish_rotation(&mut self, old_hint: &[u8], now: u64) -> Result<Rotation> {
        let old_ap = hint_id(old_hint)?;
        let mut aps = self.home_aps()?;
        let before = aps.len();
        // Match by access point identity, not by hint bytes: re-binding the
        // same AP stores a freshly signed hint, so the bytes the caller held
        // when it started the rotation are no longer what `home_aps` carries.
        aps.retain(|h| hint_id(h).ok() != Some(old_ap));
        if aps.is_empty() || aps.len() == before {
            return Err(protocol("not a current home access point"));
        }
        let redirect_sent = self.send_redirect(old_hint, &aps, now);
        self.set_home_aps(&aps)?;
        let announced = self.announce_profile(now)?;
        Ok(Rotation {
            expires_at: now + REDIRECT_TTL,
            home_aps: aps,
            announced,
            redirect_sent,
        })
    }

    /// Explicitly detach one access point (§10.6) without the rolling
    /// replacement's announce step. Removing the last one is allowed: the local
    /// store keeps its history, but nothing can be sent until a new node is
    /// bound, and the surface must say so. With other access points left, the
    /// old one gets a best-effort redirect and contacts learn the narrower set.
    pub fn detach_home_ap(&mut self, hint: &[u8], now: u64) -> Result<Vec<Vec<u8>>> {
        let old_ap = hint_id(hint)?;
        let mut aps = self.home_aps()?;
        let before = aps.len();
        aps.retain(|h| hint_id(h).ok() != Some(old_ap));
        if aps.len() == before {
            return Err(protocol("not a current home access point"));
        }
        if !aps.is_empty() {
            // Best effort: an AP being removed is exactly the one that may be
            // unreachable, so a failed pointer never blocks the local change.
            let _ = self.send_redirect(hint, &aps, now);
        }
        self.set_home_aps(&aps)?;
        if !aps.is_empty() {
            self.announce_profile(now)?;
        }
        Ok(aps)
    }

    /// Sign a migration pointer for an access point being dropped and hand it
    /// to that AP. Returns whether the AP accepted it.
    fn send_redirect(&mut self, old_hint: &[u8], new_aps: &[Vec<u8>], now: u64) -> bool {
        let mut pointer = Redirect {
            version: 0,
            member: [0; 32],
            new_ap_endpoint: new_aps.to_vec(),
            issued_at: now,
            expires_at: now + REDIRECT_TTL,
            sig: [0; 64],
        };
        if pointer.sign(&self.identity).is_err() {
            return false;
        }
        let body = match pointer.to_bytes() {
            Ok(body) => body,
            Err(_) => return false,
        };
        let cred = Credential { kind: 1, body };
        let ep = Endpoint::from_hint(old_hint);
        let cert = match self.device_cert(now) {
            Ok(cert) => cert,
            Err(_) => return false,
        };
        self.transport.credential(&ep, &cert, &cred).is_ok()
    }

    /// Send a fresh card (with a new KeyPackage and the current profile) to
    /// every known contact so they learn the new address set or display data
    /// (§11.1). Unreachable contacts keep the old copy and heal on the next
    /// card. Returns how many contacts accepted it.
    pub fn announce_profile(&mut self, now: u64) -> Result<usize> {
        let mut sent = 0;
        let peers: Vec<host::Key32> = self
            .storage
            .contacts()?
            .into_iter()
            .map(|c| c.member)
            .collect();
        for peer in peers {
            if self.send_contact_card(peer, now).is_ok() {
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Resolve an invite link (§10.1). Joining itself is the owner's
    /// `add_member` (kind 21 welcome); the invitee's part is to become known:
    /// send a card carrying a fresh KeyPackage to the inviter. An 8-byte
    /// prefix cannot be resolved without a global directory (by design), so an
    /// unknown inviter comes back as `inviter: None` for the UI to handle.
    pub fn accept_invite(&mut self, link: &str, now: u64) -> Result<InviteAccepted> {
        let inv = ao_core::invite::Invite::from_link(link).map_err(protocol)?;
        inv.validate().map_err(protocol)?;
        if now > inv.expires_at {
            return Err(protocol("invite expired"));
        }
        let inviter = self
            .storage
            .contacts()?
            .into_iter()
            .map(|c| c.member)
            .find(|m| m[..8] == inv.inviter_hint);
        let card_sent = match inviter {
            Some(peer) => self.send_contact_card(peer, now).is_ok(),
            None => false,
        };
        Ok(InviteAccepted {
            room_id: inv.room_id,
            entry_aps: inv.ap_endpoints.clone(),
            inviter,
            card_sent,
            expires_at: inv.expires_at,
        })
    }

    /// Present the token in an invite link to its entry access points
    /// (§10.4, frame 26/27).
    ///
    /// Every entry AP is tried once, in link order; an unreachable one is
    /// recorded and skipped, because a second entry may still answer. The most
    /// advanced answer wins (approved beats pending beats rejected), and an
    /// approved answer's treaty chain is verified and stored before it is
    /// reported — the same chain `accept_room_welcome` later binds the welcome
    /// to (§8.3, §16 G9).
    ///
    /// Presenting a token never makes this client a member: the owner's
    /// `join_approve` in the room log does, and the welcome arrives by direct
    /// event afterwards. So this returns `pending` in the normal case.
    ///
    /// `extra_entries` are endpoint hints distributed out of band (§10.1): a
    /// link normally carries ids plus `http_hint`, and an id alone is not an
    /// address. A link with neither is refused explicitly instead of being
    /// tried silently.
    pub fn request_join(
        &mut self,
        link: &str,
        extra_entries: &[Vec<u8>],
        now: u64,
    ) -> Result<JoinRequest> {
        use sha2::{Digest, Sha256};

        let inv = ao_core::invite::Invite::from_link(link).map_err(protocol)?;
        inv.validate().map_err(protocol)?;
        if inv.kind == 3 {
            return Err(protocol("contact link does not join a room"));
        }
        if now > inv.expires_at {
            return Err(protocol("invite expired"));
        }
        if let Some(bound) = inv.recipient_pub {
            if bound != self.member {
                return Err(protocol("invite is bound to another identity"));
            }
        }
        // §10.4: the AP checks the profile is self-signed and belongs to the
        // requester; a join without one would be refused there anyway.
        let profile = self
            .storage
            .meta(META_PROFILE)?
            .ok_or_else(|| protocol("join needs a profile: set one first"))?;
        let token_hash: [u8; 32] = Sha256::digest(&inv.token).into();
        let entries = entry_endpoints(&inv, extra_entries)?;
        let join = ao_core::wire::Join {
            room_id: inv.room_id,
            token_hash,
            requester: self.member,
            profile,
        };
        let cert = self.device_cert(now)?;
        let mut attempts = Vec::new();
        let mut best: Option<(JoinState, [u8; 32])> = None;
        let mut chain: Option<Vec<Vec<u8>>> = None;
        for ep in &entries {
            match self.transport.join(ep, &cert, &join) {
                Ok(reply) => {
                    let state = JoinState::from_code(reply.state);
                    if state == JoinState::Approved && !reply.policy_chain.is_empty() {
                        chain = Some(reply.policy_chain.clone());
                    }
                    attempts.push(JoinAttempt {
                        entry: ep.bytes.clone(),
                        state,
                        request_id: reply.request_id,
                        chain_len: reply.policy_chain.len(),
                        error: None,
                    });
                    best = Some(match best {
                        None => (state, reply.request_id),
                        Some((current, id)) => match (current, state) {
                            (JoinState::Approved, _) => (current, id),
                            (_, JoinState::Approved) => (state, reply.request_id),
                            (JoinState::Pending, JoinState::Rejected) => (state, reply.request_id),
                            _ => (current, id),
                        },
                    });
                }
                Err(e) => attempts.push(JoinAttempt {
                    entry: ep.bytes.clone(),
                    state: JoinState::Pending,
                    request_id: [0; 32],
                    chain_len: 0,
                    error: Some(e.to_string()),
                }),
            }
        }
        let (state, request_id) = best.ok_or_else(|| {
            let why = attempts
                .first()
                .and_then(|a| a.error.clone())
                .unwrap_or_else(|| "no entry access point answered".into());
            protocol(why)
        })?;
        let mut chain_verified = false;
        if let Some(chain) = chain {
            self.accept_policy_chain(inv.room_id, &chain)?;
            chain_verified = true;
        }
        self.store_join(&inv.room_id, request_id, token_hash, state, now)?;
        Ok(JoinRequest {
            room_id: inv.room_id,
            request_id,
            state,
            attempts,
            chain_verified,
        })
    }

    /// Last presentation this client made for `room_id`, from local metadata.
    /// Absent means this client never presented a token for that room.
    pub fn join_request(&self, room_id: host::Key32) -> Result<Option<JoinRecord>> {
        let Some(bytes) = self.storage.meta(&join_key(&room_id))? else {
            return Ok(None);
        };
        let v = ao_core::cbor::decode(&bytes).map_err(protocol)?;
        let request_id: [u8; 32] = v
            .get(0)
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| protocol("stored join record is corrupt"))?;
        let state = JoinState::from_code(
            v.get(1)
                .and_then(Value::as_uint)
                .ok_or_else(|| protocol("stored join record is corrupt"))?,
        );
        let token_hash: [u8; 32] = v
            .get(2)
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| protocol("stored join record is corrupt"))?;
        let updated_at = v.get(3).and_then(Value::as_uint).unwrap_or(0);
        Ok(Some(JoinRecord {
            room_id,
            request_id,
            token_hash,
            state,
            updated_at,
        }))
    }

    fn store_join(
        &mut self,
        room_id: &host::Key32,
        request_id: [u8; 32],
        token_hash: [u8; 32],
        state: JoinState,
        now: u64,
    ) -> Result<()> {
        let record = Value::int_map(vec![
            (0, Value::Bytes(request_id.to_vec())),
            (1, Value::Uint(state.code())),
            (2, Value::Bytes(token_hash.to_vec())),
            (3, Value::Uint(now)),
        ]);
        let bytes = ao_core::cbor::to_bytes(&record).map_err(protocol)?;
        self.storage.set_meta(&join_key(room_id), &bytes)?;
        Ok(())
    }

    /// Log the `invite_grant` (kind 6) that makes an invite token real
    /// (§10.3). An invite link alone grants nothing: access points only admit
    /// a presentation whose token hash an owner or admin wrote into the room
    /// log, so issuing a link for somebody else is a two-step act.
    ///
    /// `max_uses` 1 spends the token on the first approved join; 0 marks a
    /// reusable room link where each requester still needs an approval.
    pub fn grant_invite_link(
        &mut self,
        link: &str,
        role_hint: u64,
        max_uses: u64,
        now: u64,
    ) -> Result<GrantSent> {
        use sha2::{Digest, Sha256};

        let inv = ao_core::invite::Invite::from_link(link).map_err(protocol)?;
        inv.validate().map_err(protocol)?;
        if inv.kind == 3 {
            return Err(protocol("contact link does not join a room"));
        }
        let room = self
            .storage
            .room(&inv.room_id)?
            .ok_or(ClientError::NoRoom(inv.room_id))?;
        let treaty = Treaty::from_bytes(&room.treaty_raw).map_err(protocol)?;
        if !matches!(
            treaty.role_of(&self.member),
            Some(ROLE_OWNER) | Some(ROLE_ADMIN)
        ) {
            return Err(ClientError::OwnerRequired);
        }
        let token_hash: [u8; 32] = Sha256::digest(&inv.token).into();
        let payload = ao_core::join::InviteGrant {
            token_hash,
            kind: inv.kind,
            role_hint,
            expires_at: inv.expires_at,
            max_uses,
            issuer: self.member,
        }
        .to_bytes()
        .map_err(protocol)?;
        // Unsealed like the join decisions: the AP has no MLS state and must
        // read the grant to build its token table (§6.3 control events).
        let (raw, _decoded) = self.make_event(
            ao_core::join::KIND_INVITE_GRANT,
            payload,
            inv.room_id,
            Some(inv.room_id),
            now,
        )?;
        let targets = self.room_targets(&inv.room_id)?;
        let cert = self.device_cert(now)?;
        let mut accepted = 0usize;
        let mut attempted = 0usize;
        let mut rejected = Vec::new();
        let mut errors = Vec::new();
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            attempted += 1;
            let push = RoomPush {
                room_id: inv.room_id,
                treaty: None,
                events: vec![raw.clone()],
            };
            match self.transport.room_push(&ep, &cert, &push) {
                Ok(ack) => {
                    if ack.rejected.is_empty() {
                        accepted += 1;
                    } else {
                        rejected.extend(ack.rejected);
                    }
                }
                Err(e) => errors.push(format!("{}: {e}", ep.label())),
            }
        }
        if accepted == 0 {
            self.storage
                .enqueue(&raw, &inv.room_id, &targets, now, Some(&inv.room_id))?;
        }
        Ok(GrantSent {
            room_id: inv.room_id,
            token_hash,
            accepted,
            attempted,
            rejected,
            errors,
        })
    }

    pub fn propose_session(
        &mut self,
        peer: host::Key32,
        neutral: Option<&[u8]>,
        now: u64,
    ) -> Result<SessionNegotiated> {
        let row = self
            .storage
            .contact(&peer)?
            .ok_or(ClientError::NoContact(peer))?;
        let card = ContactCard::from_bytes(&row.card_raw).map_err(protocol)?;
        let mine = self.home_aps()?;
        let my_anchor = mine
            .first()
            .cloned()
            .ok_or_else(|| protocol("no home AP"))?;
        let peer_anchor = card
            .home_ap_endpoints
            .first()
            .cloned()
            .ok_or_else(|| protocol("peer has no home AP"))?;

        // Fixed set: both anchors and one neutral AP, filled from advertised
        // addresses when the caller did not name one. One entry per access
        // point identity, not per hint: the same AP reaches us under different
        // bytes (each discovery response is re-signed, and our stored copy and
        // the peer's card carry different signatures), so byte dedup would let
        // a "three access point" set hold fewer than three distinct APs.
        let mut ap_set: Vec<Vec<u8>> = Vec::new();
        push_unique_ap(&mut ap_set, &my_anchor)?;
        push_unique_ap(&mut ap_set, &peer_anchor)?;
        if let Some(n) = neutral {
            push_unique_ap(&mut ap_set, n)?;
        }
        for hint in card.home_ap_endpoints.iter().chain(mine.iter()) {
            if ap_set.len() == 3 {
                break;
            }
            push_unique_ap(&mut ap_set, hint)?;
        }
        if ap_set.len() != 3 {
            return Err(protocol("cannot form a three-access-point set"));
        }
        if !self.ap_set_reachable(&ap_set, now)? {
            return Err(protocol("no reachable access point pair"));
        }

        let sid = session_id(&self.member, &peer);
        let mut nonce = [0u8; 32];
        self.random.fill(&mut nonce);
        // Keep the nonce and whose session it belongs to: the answer only
        // echoes the id, and the id is a hash of both keys, not reversible.
        let mut record = Vec::with_capacity(64);
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&peer);
        self.storage.set_meta(&session_nonce_key(&sid), &record)?;
        let offer = SessionOffer {
            session_id: sid,
            proposer: self.member,
            responder: peer,
            ap_set: ap_set.clone(),
            nonce,
            created_at: now,
        };
        self.send(
            peer,
            KIND_SESSION_OFFER,
            offer.to_bytes().map_err(protocol)?,
            now,
        )?;
        Ok(SessionNegotiated {
            session_id: sid,
            ap_set,
            state: SessionState::Proposed,
        })
    }

    /// Responder side: check the proposed set and answer with the same set or a
    /// reason code. Called from `pull`; ignoring strangers is deliberate — a
    /// session is only agreed between contacts.
    fn accept_session_offer(&mut self, payload: &[u8], now: u64) -> Result<()> {
        let offer = SessionOffer::from_bytes(payload).map_err(protocol)?;
        if offer.responder != self.member {
            return Ok(());
        }
        if self.storage.contact(&offer.proposer)?.is_none() {
            return Ok(());
        }
        let (accepted, reason) = if offer.session_id != session_id(&self.member, &offer.proposer) {
            (false, ANSWER_STALE)
        } else {
            match self.storage.session(&offer.proposer)? {
                // A session already negotiated (epoch > 0): replaying the same
                // set is idempotent, any other set conflicts. A bare delivery
                // target from a contact card (epoch 0) is not a negotiation.
                Some((existing, epoch)) if epoch > 0 => (
                    existing == offer.ap_set,
                    if existing == offer.ap_set {
                        ANSWER_OK
                    } else {
                        ANSWER_CONFLICT
                    },
                ),
                _ => {
                    let my_anchor = self.home_aps()?.into_iter().next();
                    let names_us = my_anchor
                        .as_ref()
                        .map(|a| offer.ap_set.iter().any(|h| h == a))
                        .unwrap_or(false);
                    if !names_us {
                        (false, ANSWER_STALE)
                    } else if !self.ap_set_reachable(&offer.ap_set, now)? {
                        (false, ANSWER_UNREACHABLE)
                    } else {
                        (true, ANSWER_OK)
                    }
                }
            }
        };
        if accepted {
            self.storage
                .put_session(&offer.proposer, &offer.ap_set, now)?;
        }
        let answer = SessionAnswer {
            session_id: offer.session_id,
            nonce: offer.nonce,
            accepted,
            reason,
            ap_set: if accepted {
                offer.ap_set.clone()
            } else {
                Vec::new()
            },
            created_at: now,
        };
        self.send(
            offer.proposer,
            KIND_SESSION_ANSWER,
            answer.to_bytes().map_err(protocol)?,
            now,
        )?;
        Ok(())
    }

    /// Proposer side: apply an answer only when it echoes the nonce we stored
    /// for this session, so a stale or forged answer cannot rewrite the set.
    fn handle_session_answer(&mut self, payload: &[u8], now: u64) -> Result<()> {
        let answer = SessionAnswer::from_bytes(payload).map_err(protocol)?;
        let Some(record) = self.storage.meta(&session_nonce_key(&answer.session_id))? else {
            return Ok(());
        };
        if record.len() != 64 || record[..32] != answer.nonce {
            return Ok(());
        }
        if answer.accepted && answer.ap_set.len() == 3 {
            let peer: host::Key32 = record[32..]
                .try_into()
                .map_err(|_| protocol("session peer"))?;
            self.storage.put_session(&peer, &answer.ap_set, now)?;
        }
        Ok(())
    }

    /// Session set currently in force for `peer`, if any.
    pub fn session_ap_set(&self, peer: host::Key32) -> Result<Option<Vec<Vec<u8>>>> {
        Ok(self.storage.session(&peer)?.map(|(aps, _)| aps))
    }

    /// Which contact the signed scope of a direct event belongs to, if any.
    ///
    /// A direct event carries no recipient: its scope is the session id
    /// (§11.1), and the session id is a pure function of the two members. So
    /// inverting it needs no extra storage — walking the contact list answers
    /// "whose conversation is this" for both directions, including the events
    /// this device sent, whose writer is us and which a writer-based view
    /// therefore cannot attribute.
    ///
    /// `Ok(None)` for a scope this device has no contact for: a room log's id,
    /// a contact removed since, or rows written before the contact was added.
    /// Callers fall back to the writer, they never fail the query.
    pub fn session_peer(&self, scope: host::Key32) -> Result<Option<host::Key32>> {
        if scope == [0u8; 32] {
            return Ok(None);
        }
        for row in self.storage.contacts()? {
            if ao_core::session::session_id(&self.member, &row.member) == scope {
                return Ok(Some(row.member));
            }
        }
        Ok(None)
    }

    /// At least one pair of the three endpoints must answer yes to a peer
    /// query (§11.1). Every pair is checked before deciding — regular
    /// nomination, not "first success wins" (RFC 8445 §8.1.1).
    fn ap_set_reachable(&self, ap_set: &[Vec<u8>], now: u64) -> Result<bool> {
        let cert = self.device_cert(now)?;
        let mut ids = Vec::with_capacity(ap_set.len());
        for hint in ap_set {
            ids.push(hint_id(hint)?);
        }
        let mut pairs = 0usize;
        for (i, hint) in ap_set.iter().enumerate() {
            let ep = Endpoint::from_hint(hint);
            for (j, id) in ids.iter().enumerate() {
                if i == j {
                    continue;
                }
                if self
                    .transport
                    .peer_query(&ep, &cert, &PeerQuery { ap_id: *id })
                    .unwrap_or(false)
                {
                    pairs += 1;
                }
            }
        }
        Ok(pairs > 0)
    }

    /// Newest received direct events, for the conversation view.
    pub fn recent(&self, limit: usize) -> Result<Vec<EventRow>> {
        Ok(self.storage.recent_events(limit)?)
    }

    /// One page of direct events older than `(before_received_at, before_id)`,
    /// still newest first. See [`host::Storage`] for the cursor contract.
    pub fn recent_before(
        &self,
        limit: usize,
        before_received_at: u64,
        before_id: &host::Key32,
    ) -> Result<Vec<EventRow>> {
        Ok(self
            .storage
            .direct_events_before(limit, before_received_at, before_id)?)
    }

    /// Set the ap_set for a peer without a contact card (CLI bootstrap and
    /// tests). Normal flows go through [`Client::add_contact`].
    pub fn set_session(&mut self, peer: host::Key32, aps: &[Vec<u8>]) -> Result<()> {
        self.storage.put_session(&peer, aps, 0)?;
        Ok(())
    }

    pub fn outbox(&self) -> Result<Vec<OutboxRow>> {
        Ok(self.storage.outbox_rows(64)?)
    }

    pub fn outbox_len(&self) -> Result<u64> {
        Ok(self.storage.outbox_len()?)
    }

    /// Unix seconds from the injected clock.
    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    // ---- receipts (§5.6) -------------------------------------------------

    /// Send one batched delivered receipt for every conversation with newly
    /// arrived events this device has not acknowledged yet.
    ///
    /// A host calls this after a pull (`pull` and `room_pull` only store what
    /// arrives; they never acknowledge on their own, so a test can drive both
    /// phases apart). Rules §5.6 fixes:
    ///
    /// * at most [`RECEIPT_BATCH_MAX`] events per receipt, so a backlog costs a
    ///   few events rather than one per message;
    /// * at most one receipt per conversation every
    ///   [`RECEIPT_THROTTLE_SECS`] seconds — a burst becomes one ack;
    /// * only events this device actually holds are referenced, and only events
    ///   authored by somebody else (§5.6 "MUST 只引用该 writer 已存在于本地的引用");
    /// * a receipt that reaches no access point is queued like any other event,
    ///   so reconnecting flushes it without any extra state.
    ///
    /// Returns the number of receipts written.
    pub fn send_delivered_receipts(&mut self, now: u64) -> Result<usize> {
        let pending = self.pending_receipts()?;
        if pending.is_empty() {
            return Ok(0);
        }
        // Group by scope, keeping arrival order so the batch mirrors what came in.
        let mut scopes: Vec<(host::Key32, Vec<(host::Key32, u64)>)> = Vec::new();
        for (scope, writer, seq) in &pending {
            match scopes.iter_mut().find(|(s, _)| s == scope) {
                Some((_, refs)) => refs.push((*writer, *seq)),
                None => scopes.push((*scope, vec![(*writer, *seq)])),
            }
        }
        let mut handled: HashSet<(host::Key32, host::Key32, u64)> = HashSet::new();
        let mut sent = 0usize;
        for (scope, refs) in scopes {
            let Some(conv) = self.conversation_of(scope)? else {
                // Nothing to route to (a peer whose contact is gone, a room this
                // device left): an acknowledgement is impossible, so stop
                // carrying these entries forever.
                handled.extend(refs.into_iter().map(|(w, s)| (scope, w, s)));
                continue;
            };
            let sent_at_key = receipt_key(META_RECEIPT_SENT_AT, RECEIPT_DELIVERED, &scope);
            if self.throttled(&sent_at_key, now)? {
                continue;
            }
            let mut first = true;
            for chunk in refs.chunks(RECEIPT_BATCH_MAX) {
                let payload = match self.receipt_payload(RECEIPT_DELIVERED, chunk, now) {
                    Ok(payload) => payload,
                    // Encoding cannot fail for a validated receipt; a failure
                    // here must not wedge the queue.
                    Err(_) => {
                        handled.extend(chunk.iter().map(|(w, s)| (scope, *w, *s)));
                        continue;
                    }
                };
                let sending = match conv {
                    Conversation::Direct(peer) => self.send(peer, KIND_RECEIPT, payload, now),
                    Conversation::Room(room_id) => {
                        self.room_send(room_id, KIND_RECEIPT, payload, now)
                    }
                };
                // A room this device no longer belongs to, or an archived one,
                // refuses the event forever. Either way the entries leave the
                // queue below instead of being retried on every pass; a queued
                // receipt is already in the outbox, so it still lands later.
                if sending.is_ok() {
                    if first {
                        self.storage.set_meta(&sent_at_key, &now.to_be_bytes())?;
                        first = false;
                    }
                    sent += 1;
                }
                handled.extend(chunk.iter().map(|(w, s)| (scope, *w, *s)));
            }
        }
        if !handled.is_empty() {
            let left: Vec<(host::Key32, host::Key32, u64)> = self
                .pending_receipts()?
                .into_iter()
                .filter(|entry| !handled.contains(entry))
                .collect();
            self.storage
                .set_meta(META_RECEIPT_PENDING, &encode_pending(&left))?;
        }
        Ok(sent)
    }

    /// Acknowledge the newest displayed events of one conversation as read
    /// (§5.6). The UI calls this when a conversation is opened.
    ///
    /// Only events already covered by nothing (the previous read receipt's
    /// watermark) are referenced, so reopening a conversation writes nothing.
    /// The reference set is what the transcript shows — the same window
    /// `room_messages`/`recent` return — which keeps 「已读到这里」 from claiming
    /// events the user never saw, and every reference is a locally stored event.
    ///
    /// `Ok(None)` means there was nothing new to acknowledge.
    pub fn mark_read(&mut self, conv: Conversation, now: u64) -> Result<Option<ReceiptSent>> {
        let scope = self.scope_of(conv);
        let mut latest = self.displayed_watermarks(conv)?;
        let covered = self
            .covers(META_RECEIPT_OUT, RECEIPT_READ, scope)?
            .into_iter()
            .find(|c| c.reader == self.device_id)
            .map(|c| c.writers)
            .unwrap_or_default();
        latest.retain(
            |(writer, seq)| match covered.iter().find(|(w, _)| w == writer) {
                Some((_, done)) => seq > done,
                None => true,
            },
        );
        if latest.is_empty() {
            return Ok(None);
        }
        let payload = self.receipt_payload(RECEIPT_READ, &latest, now)?;
        let outcome = match conv {
            Conversation::Direct(peer) => self.send(peer, KIND_RECEIPT, payload, now)?,
            Conversation::Room(room_id) => self.room_send(room_id, KIND_RECEIPT, payload, now)?,
        };
        self.raise_cover(
            META_RECEIPT_OUT,
            RECEIPT_READ,
            scope,
            self.device_id,
            &latest,
        )?;
        Ok(Some(ReceiptSent {
            conv,
            event_id: outcome.event_id,
            targets: latest.len(),
            outcome,
        }))
    }

    /// Read receipts this conversation's participants have written, keyed by the
    /// identity that read: a display query, no state change.
    pub fn read_covers(&self, conv: Conversation) -> Result<Vec<ReceiptCover>> {
        self.covers(META_RECEIPT_IN, RECEIPT_READ, self.scope_of(conv))
    }

    /// Delivered receipts of this conversation, same shape as [`Self::read_covers`].
    pub fn delivered_covers(&self, conv: Conversation) -> Result<Vec<ReceiptCover>> {
        self.covers(META_RECEIPT_IN, RECEIPT_DELIVERED, self.scope_of(conv))
    }

    /// Signed receipt payload for a set of (writer, seq) references.
    fn receipt_payload(&self, kind: u64, refs: &[(host::Key32, u64)], now: u64) -> Result<Vec<u8>> {
        let mut receipt = Receipt {
            kind,
            targets: refs
                .iter()
                .map(|(writer, seq)| EventRef {
                    writer: *writer,
                    seq: *seq,
                })
                .collect(),
            at: now,
            // §5.6 field 3: which device produced the receipt (multi-device).
            device: Some(self.device_id),
            sig: [0; 64],
        };
        receipt.sign(&self.device).map_err(protocol)?;
        receipt.to_bytes().map_err(protocol)
    }

    /// Store a verified receipt that arrived from someone else (§5.6).
    ///
    /// A receipt whose signature, kind or target list does not check out is
    /// ignored: an acknowledgement is display state, so a broken one must never
    /// fail a pull. `payload` is the event payload for a plaintext receipt and
    /// the opened inner body for a sealed room one.
    fn record_receipt(&self, event: &Event, author: &host::Key32, payload: &[u8]) -> Result<()> {
        let Ok(receipt) = Receipt::from_bytes(payload) else {
            return Ok(());
        };
        // The receipt is signed by the device that wrote the enclosing event.
        if receipt.verify(&event.writer).is_err() {
            return Ok(());
        }
        // Our own receipt pulled back from another access point: the cover it
        // describes is already written where it was sent.
        if author == &self.member {
            return Ok(());
        }
        let refs: Vec<(host::Key32, u64)> =
            receipt.targets.iter().map(|t| (t.writer, t.seq)).collect();
        self.raise_cover(META_RECEIPT_IN, receipt.kind, event.scope, *author, &refs)
    }

    /// Queue one event for a delivered acknowledgement (§5.6 batching).
    fn note_pending(&self, scope: host::Key32, writer: host::Key32, seq: u64) -> Result<()> {
        let mut entries = self.pending_receipts()?;
        if entries.contains(&(scope, writer, seq)) {
            return Ok(());
        }
        entries.push((scope, writer, seq));
        self.storage
            .set_meta(META_RECEIPT_PENDING, &encode_pending(&entries))?;
        Ok(())
    }

    fn pending_receipts(&self) -> Result<Vec<(host::Key32, host::Key32, u64)>> {
        Ok(self
            .storage
            .meta(META_RECEIPT_PENDING)?
            .map(|raw| decode_pending(&raw))
            .unwrap_or_default())
    }

    /// Conversation an event scope belongs to: a room this client knows, else a
    /// direct session with a known contact.
    fn conversation_of(&self, scope: host::Key32) -> Result<Option<Conversation>> {
        if self.storage.room(&scope)?.is_some() {
            return Ok(Some(Conversation::Room(scope)));
        }
        Ok(self.session_peer(scope)?.map(Conversation::Direct))
    }

    fn scope_of(&self, conv: Conversation) -> host::Key32 {
        match conv {
            Conversation::Direct(peer) => session_id(&self.member, &peer),
            Conversation::Room(room_id) => room_id,
        }
    }

    /// Newest displayed event seq per author-written device in one conversation
    /// (§5.6 read receipts): others' events only, and none of the kinds that are
    /// not content (`RECEIPT_SKIP_KINDS`).
    fn displayed_watermarks(&mut self, conv: Conversation) -> Result<Vec<(host::Key32, u64)>> {
        let mut latest: HashMap<host::Key32, u64> = HashMap::new();
        match conv {
            Conversation::Direct(peer) => {
                let scope = session_id(&self.member, &peer);
                for row in self.recent(RECEIPT_WINDOW)? {
                    if row.room.is_some() {
                        continue;
                    }
                    let Ok(decoded) = event::decode(&row.raw) else {
                        continue;
                    };
                    if decoded.event.scope != scope || decoded.author == self.member {
                        continue;
                    }
                    if acknowledged_kind(decoded.event.kind) {
                        bump_watermark(&mut latest, row.writer, row.seq);
                    }
                }
            }
            Conversation::Room(room_id) => {
                for message in self.room_messages(room_id, RECEIPT_WINDOW)? {
                    if message.author == self.member || !acknowledged_kind(message.kind) {
                        continue;
                    }
                    bump_watermark(&mut latest, message.writer, message.seq);
                }
            }
        }
        let mut out: Vec<(host::Key32, u64)> = latest.into_iter().collect();
        out.sort();
        Ok(out)
    }

    /// Acknowledgements stored for one conversation and one receipt type.
    fn covers(&self, prefix: &str, kind: u64, scope: host::Key32) -> Result<Vec<ReceiptCover>> {
        Ok(self
            .storage
            .meta(&receipt_key(prefix, kind, &scope))?
            .map(|raw| decode_covers(&raw))
            .unwrap_or_default())
    }

    /// Raise one reader's watermark over a set of references, storing the
    /// conversation's whole cover set.
    fn raise_cover(
        &self,
        prefix: &str,
        kind: u64,
        scope: host::Key32,
        reader: host::Key32,
        refs: &[(host::Key32, u64)],
    ) -> Result<()> {
        let mut covers = self.covers(prefix, kind, scope)?;
        match covers.iter_mut().find(|c| c.reader == reader) {
            Some(cover) => {
                for (writer, seq) in refs {
                    match cover.writers.iter_mut().find(|(w, _)| w == writer) {
                        Some((_, done)) => *done = (*done).max(*seq),
                        None => cover.writers.push((*writer, *seq)),
                    }
                }
            }
            None => covers.push(ReceiptCover {
                reader,
                writers: refs.to_vec(),
            }),
        }
        covers.sort_by_key(|c| c.reader);
        for cover in &mut covers {
            cover.writers.sort();
        }
        self.storage
            .set_meta(&receipt_key(prefix, kind, &scope), &encode_covers(&covers))?;
        Ok(())
    }

    /// True while the last receipt of this key is too fresh to write another.
    fn throttled(&self, key: &str, now: u64) -> Result<bool> {
        let Some(raw) = self.storage.meta(key)? else {
            return Ok(false);
        };
        let last = raw
            .as_slice()
            .try_into()
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        Ok(now < last.saturating_add(RECEIPT_THROTTLE_SECS))
    }

    // ---- internals -------------------------------------------------------

    fn targets_for(&self, peer: &host::Key32) -> Result<Vec<Vec<u8>>> {
        if let Some((aps, _)) = self.storage.session(peer)? {
            if !aps.is_empty() {
                return Ok(aps);
            }
        }
        // §16 G3: a welcome addressed to our own identity is delivered to our
        // own inbox at our home access points; there is no contact or session
        // row for ourselves to read it from.
        if peer == &self.member {
            let home = self.home_aps()?;
            if !home.is_empty() {
                return Ok(home);
            }
        }
        match self.storage.contact(peer)? {
            Some(row) => {
                let card = ContactCard::from_bytes(&row.card_raw).map_err(protocol)?;
                Ok(card.home_ap_endpoints)
            }
            None => Err(ClientError::NoContact(*peer)),
        }
    }

    fn room_targets(&self, room_id: &host::Key32) -> Result<Vec<Vec<u8>>> {
        Ok(self
            .storage
            .meta(&room_aps_key(room_id))?
            .map(|v| decode_list(&v))
            .unwrap_or_default())
    }

    /// Order room sources by checkpoint tree_size, largest first (§11.3). A
    /// source that cannot answer goes last: it either has no copy or is down.
    fn rank_room_sources(
        &self,
        room_id: host::Key32,
        targets: &[Vec<u8>],
        cert: &DeviceCert,
        started: u64,
    ) -> Vec<Vec<u8>> {
        let mut scored: Vec<(u64, usize, Vec<u8>)> = targets
            .iter()
            .enumerate()
            .map(|(i, t)| {
                // Ranking is itself one RTT per source; stop asking when the
                // pass budget is spent so a dead source cannot eat the whole
                // window before the pull even starts.
                if self.clock.now().saturating_sub(started) >= PULL_BUDGET_SECS {
                    return (0, i, t.clone());
                }
                let ep = Endpoint::from_hint(t);
                let size = self
                    .transport
                    .room_head(&ep, cert, &RoomHead { room_id })
                    .map(|h| h.tree_size)
                    .unwrap_or(0);
                (size, i, t.clone())
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, _, t)| t).collect()
    }

    fn make_event(
        &self,
        kind: u64,
        payload: Vec<u8>,
        scope: [u8; 32],
        room: Option<host::Key32>,
        now: u64,
    ) -> Result<(Vec<u8>, Decoded)> {
        let seq = self.storage.head(&self.device_id)?;
        let mut parents = Vec::new();
        for (writer, head) in self.storage.writers()? {
            if writer == self.device_id || head == 0 {
                continue;
            }
            parents.push(EventRef {
                writer,
                seq: head - 1,
            });
        }
        let cert = self.device_cert(now)?;
        let mut e = Event {
            version: event::EVENT_VERSION,
            writer: [0; 32],
            seq,
            parents,
            kind,
            payload,
            client_time: now,
            scope,
            device_cert: cert.to_bytes().map_err(protocol)?,
            sig: [0; 64],
        };
        e.sign(&self.device).map_err(protocol)?;
        let raw = e.to_bytes().map_err(protocol)?;
        let decoded = event::decode_and_verify(&raw).map_err(protocol)?;
        self.absorb(&decoded, room, now)?;
        Ok((raw, decoded))
    }

    /// Store a verified event in the local log.
    fn absorb(&self, d: &Decoded, room: Option<host::Key32>, now: u64) -> Result<Append> {
        // §5.1: the signed scope fixes the log an event belongs to, so one
        // signed event cannot be replayed into another room or session.
        match room {
            Some(room_id) => {
                if d.event.scope != room_id {
                    return Err(ClientError::WrongScope);
                }
            }
            None => {
                // A direct event must be scoped to the session between its
                // author and us. Our own outgoing events are scoped by the
                // recipient at send time, which `absorb` cannot see, so local
                // writes are trusted.
                if d.author != self.member && d.event.scope != session_id(&self.member, &d.author) {
                    return Err(ClientError::WrongScope);
                }
            }
        }
        // §5.1 v1: the certificate inside the event binds writer→identity, so
        // room events can be checked without the connection that delivered
        // them. AP infrastructure events (finalize/checkpoint) are authored by
        // a delegated access point, everything else by a member.
        if let Some(room_id) = room {
            let Some(row) = self.storage.room(&room_id)? else {
                return Err(ClientError::NotMember);
            };
            let treaty = ao_core::treaty::Treaty::from_bytes(&row.treaty_raw).map_err(protocol)?;
            let ok = match d.event.kind {
                11 | 12 => treaty.access_points.iter().any(|ap| ap.ap_id == d.author),
                _ => treaty.is_member(&d.author),
            };
            if !ok {
                return Err(ClientError::NotMember);
            }
        }
        let row = EventRow {
            writer: d.event.writer,
            seq: d.event.seq,
            id: d.id,
            kind: d.event.kind,
            room,
            raw: d.event.to_bytes().map_err(protocol)?,
            received_at: now,
            client_time: d.event.client_time as i64,
        };
        let appended = self.storage.put_event(&row)?;
        // Local search: index a message body where the event lands. A sealed
        // room body cannot be opened here, so `room_pull` and `room_send` index
        // those once decrypted; a plaintext room body and every direct message
        // are readable right now.
        if appended == Append::Applied && d.event.kind == KIND_MESSAGE {
            match room {
                Some(room_id) => {
                    self.index_message(SessionKind::Room, room_id, d.id, &d.event.payload, now)?
                }
                None => {
                    let session = if d.author != self.member {
                        Some(d.author)
                    } else {
                        self.session_peer(d.event.scope).ok().flatten()
                    };
                    if let Some(session) = session {
                        self.index_message(
                            SessionKind::Contact,
                            session,
                            d.id,
                            &d.event.payload,
                            now,
                        )?;
                    }
                }
            }
        }
        // §16 G3: a verified announcement updates the room's device table right
        // where the event lands, so reads never replay the log. A sealed body is
        // not readable here; `room_pull` and `room_send` record the same row as
        // soon as they have opened it.
        if let Some(room_id) = room {
            if d.event.kind == KIND_DEVICE_ADD {
                self.record_device_add(
                    room_id,
                    d.author,
                    d.event.seq,
                    d.event.writer,
                    d.event.kind,
                    &d.event.payload,
                )?;
            }
        }
        // §5.6: an inbound receipt is display state, so it is folded into the
        // conversation's cover set right where the event lands.
        if d.event.kind == KIND_RECEIPT {
            self.record_receipt(&d.event, &d.author, &d.event.payload)?;
        }
        // §5.6 batching: remember what still owes a delivered receipt. The queue
        // lives in storage so a restart or an outage does not lose the intent to
        // acknowledge; `send_delivered_receipts` drains it. A sealed room event
        // hides its inner kind here, so `room_pull` queues it once it has opened
        // the body — acknowledging the envelope as if it were content would let
        // a room receipt acknowledge another room receipt without end.
        if appended == Append::Applied
            && d.author != self.member
            && d.event.kind != KIND_SEALED
            && acknowledged_kind(d.event.kind)
        {
            self.note_pending(d.event.scope, d.event.writer, d.event.seq)?;
        }
        Ok(appended)
    }

    fn deliver(&self, to: &host::Key32, raw: &[u8], targets: &[Vec<u8>], now: u64) -> Delivery {
        let mut delivery = Delivery::default();
        let Ok(cert) = self.device_cert(now) else {
            delivery.errors.push("cert".into());
            return delivery;
        };
        for target in targets {
            let ep = Endpoint::from_hint(target);
            delivery.attempted += 1;
            let push = Push {
                recipient: *to,
                events: vec![raw.to_vec()],
            };
            match self.transport.push(&ep, &cert, &push) {
                Ok(reply) => {
                    if reply.delivered {
                        delivery.accepted += 1;
                    }
                    delivery.rejected.extend(reply.rejected);
                    if let Some(r) = reply.redirect {
                        delivery.redirects.push(r);
                    }
                }
                Err(e) => delivery.errors.push(format!("{}: {e}", ep.label())),
            }
        }
        // Stale contact card: follow migration pointers once, only when nothing
        // accepted the event.
        if delivery.accepted == 0 {
            let mut followed: Vec<Vec<u8>> = Vec::new();
            for r in &delivery.redirects {
                if let Ok(red) = Redirect::from_bytes(r) {
                    for ep in red.new_ap_endpoint {
                        if !followed.contains(&ep) {
                            followed.push(ep);
                        }
                    }
                }
            }
            for target in followed {
                let ep = Endpoint::from_hint(&target);
                delivery.attempted += 1;
                let push = Push {
                    recipient: *to,
                    events: vec![raw.to_vec()],
                };
                if let Ok(reply) = self.transport.push(&ep, &cert, &push) {
                    if reply.delivered {
                        delivery.accepted += 1;
                    }
                }
            }
        }
        delivery
    }
}

#[derive(Default)]
struct Delivery {
    accepted: usize,
    attempted: usize,
    redirects: Vec<Vec<u8>>,
    rejected: Vec<u64>,
    errors: Vec<String>,
}

/// One stored room event with its verified form and opened inner body. Built
/// over the whole log so display order and the device table see the same rows.
struct RoomLogEntry {
    row: EventRow,
    /// `None` when the stored bytes fail verification (kept visible, never
    /// ordered).
    decoded: Option<Decoded>,
    /// `(inner kind, body)`; plaintext events pass through as themselves.
    inner: Option<(u64, Vec<u8>)>,
}

fn room_message(entry: &RoomLogEntry) -> RoomMessage {
    RoomMessage {
        writer: entry.row.writer,
        author: entry
            .decoded
            .as_ref()
            .map(|d| d.author)
            .unwrap_or([0u8; 32]),
        seq: entry.row.seq,
        event_id: entry.row.id,
        client_time: entry.row.client_time,
        received_at: entry.row.received_at,
        kind: entry
            .inner
            .as_ref()
            .map(|(kind, _)| *kind)
            .unwrap_or(entry.row.kind),
        body: entry
            .inner
            .as_ref()
            .map(|(_, body)| body.clone())
            .unwrap_or_default(),
        opened: entry.inner.is_some(),
    }
}

fn backoff(attempts: u32) -> u64 {
    let shift = attempts.min(8);
    2u64.saturating_pow(shift).min(300)
}

fn event_id_of(raw: &[u8]) -> Result<host::Key32> {
    Ok(event::decode_and_verify(raw).map_err(protocol)?.id)
}

fn load_or_create(keystore: &dyn Keystore, random: &dyn Random, name: &str) -> Result<[u8; 32]> {
    if let Some(secret) = keystore.load(name)? {
        let bytes: [u8; 32] = secret
            .try_into()
            .map_err(|_| host::Error::Corrupt(format!("{name} seed")))?;
        return Ok(bytes);
    }
    let mut seed = [0u8; 32];
    random.fill(&mut seed);
    keystore.store(name, &seed)?;
    Ok(seed)
}

/// Inner envelope carried inside an MLS-sealed room event: {kind, body}.
fn inner_envelope(kind: u64, body: &[u8]) -> Vec<u8> {
    ao_core::cbor::to_bytes(&Value::int_map(vec![
        (0, Value::Uint(kind)),
        (1, Value::Bytes(body.to_vec())),
    ]))
    .unwrap_or_default()
}

fn parse_inner(bytes: &[u8]) -> Option<(u64, Vec<u8>)> {
    let v = ao_core::cbor::decode(bytes).ok()?;
    let kind = v.get(0)?.as_uint()?;
    let body = v.get(1)?.as_bytes()?.to_vec();
    Some((kind, body))
}

/// Direct payload of kind 21: the canonical `RoomWelcome` encoding, which
/// carries `join_cursors` in field 5 (§8.3, §16 G4).
fn welcome_payload(
    room_id: host::Key32,
    treaty_raw: &[u8],
    aps: &[Vec<u8>],
    welcome: &[u8],
    join_cursors: &[(host::Key32, u64)],
) -> Vec<u8> {
    RoomWelcome {
        room_id,
        treaty: treaty_raw.to_vec(),
        aps: aps.to_vec(),
        welcome: welcome.to_vec(),
        join_cursors: join_cursors.to_vec(),
    }
    .to_bytes()
    .unwrap_or_default()
}

/// MLS provider storage as a flat list of key/value entries, stored in the
/// client meta table so group state survives restarts.
fn encode_mls_snapshot(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    ao_core::cbor::to_bytes(&Value::Array(
        entries
            .iter()
            .map(|(k, v)| Value::Array(vec![Value::Bytes(k.clone()), Value::Bytes(v.clone())]))
            .collect(),
    ))
    .unwrap_or_default()
}

fn decode_mls_snapshot(bytes: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let v = ao_core::cbor::decode(bytes).map_err(protocol)?;
    let arr = v.as_array().ok_or_else(|| protocol("mls snapshot"))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let pair = entry
            .as_array()
            .ok_or_else(|| protocol("mls snapshot entry"))?;
        if pair.len() != 2 {
            return Err(protocol("mls snapshot entry"));
        }
        let k = pair[0]
            .as_bytes()
            .ok_or_else(|| protocol("mls snapshot key"))?
            .to_vec();
        let val = pair[1]
            .as_bytes()
            .ok_or_else(|| protocol("mls snapshot value"))?
            .to_vec();
        out.push((k, val));
    }
    Ok(out)
}

fn room_aps_key(room_id: &host::Key32) -> String {
    format!("room.aps.{}", hex(room_id))
}

/// Where a room's join cursors from its welcome are kept (§8.3, §16 G4).
fn join_cursors_key(room_id: &host::Key32) -> String {
    format!("{META_JOIN_CURSORS}{}", hex(room_id))
}

fn policy_chain_key(room_id: &host::Key32) -> String {
    format!("{META_POLICY_CHAIN}{}", hex(room_id))
}

/// Cache slot for one room epoch's MLS exporter secret (§9.2).
fn exporter_key(room_id: &host::Key32, epoch: u64) -> String {
    format!("{META_EXPORTER}{}.{epoch}", hex(room_id))
}

/// Whether a room's device table was already replayed from its log (§16 G3).
/// The marker is what keeps `room_devices` from rescanning a log that holds no
/// announcements at all.
fn devices_backfill_key(room_id: &host::Key32) -> String {
    format!("devices.backfill.{}", hex(room_id))
}

/// Local presentation state for one room (§10.4).
fn join_key(room_id: &host::Key32) -> String {
    format!("join.{}", hex(room_id))
}

/// Entry access points a JOIN presentation should try (§10.1).
///
/// A link carries 32-byte ids, so an id alone names no address; `http_hint`
/// gives the HTTP entry, and `extra` hints (full `EndpointHint` bytes shared
/// out of band) supply QUIC addresses for the same ids. Extras are merged only
/// onto ids the link already lists — a hint for an unrelated AP must not
/// silently add an entry.
fn entry_endpoints(inv: &ao_core::invite::Invite, extra: &[Vec<u8>]) -> Result<Vec<Endpoint>> {
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut out: Vec<Endpoint> = Vec::new();
    for raw in &inv.ap_endpoints {
        let id: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| protocol("entry access point id must be 32 bytes"))?;
        if !seen.insert(id) {
            continue;
        }
        let mut ep = Endpoint {
            ap_id: Some(id),
            bytes: id.to_vec(),
            addrs: Vec::new(),
            http: Vec::new(),
        };
        if let Some(url) = &inv.http_hint {
            ep.http.push(url.clone());
        }
        for hint_bytes in extra {
            let Ok(hint) = ao_core::hint::EndpointHint::from_bytes(hint_bytes) else {
                continue;
            };
            if hint.id != id {
                continue;
            }
            for addr in hint.addrs {
                if !ep.addrs.contains(&addr) {
                    ep.addrs.push(addr);
                }
            }
            for url in hint.http {
                if !ep.http.contains(&url) {
                    ep.http.push(url);
                }
            }
        }
        out.push(ep);
    }
    if out.is_empty() {
        return Err(protocol("invite link lists no entry access point"));
    }
    if out
        .iter()
        .all(|ep| ep.http.is_empty() && ep.addrs.is_empty())
    {
        // §10.1: report the missing address, never try an id silently.
        return Err(protocol(
            "invite link carries no entry address: no http_hint, no endpoint hint supplied",
        ));
    }
    Ok(out)
}

/// Kinds an acknowledgement may cover (§5.6): anything a person can receive,
/// minus receipts themselves and access-point infrastructure rows.
fn acknowledged_kind(kind: u64) -> bool {
    !RECEIPT_SKIP_KINDS.contains(&kind)
}

fn bump_watermark(map: &mut HashMap<host::Key32, u64>, writer: host::Key32, seq: u64) {
    let entry = map.entry(writer).or_insert(seq);
    *entry = (*entry).max(seq);
}

/// Per-conversation receipt key: `<prefix><kind>.<scope hex>`.
fn receipt_key(prefix: &str, kind: u64, scope: &host::Key32) -> String {
    format!("{prefix}{kind}.{}", hex(scope))
}

/// Pending acknowledgements: `scope || writer || seq(BE)`, in arrival order,
/// through the shared list codec.
fn encode_pending(entries: &[(host::Key32, host::Key32, u64)]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = entries
        .iter()
        .map(|(scope, writer, seq)| {
            let mut item = Vec::with_capacity(72);
            item.extend_from_slice(scope);
            item.extend_from_slice(writer);
            item.extend_from_slice(&seq.to_be_bytes());
            item
        })
        .collect();
    encode_list(&items)
}

fn decode_pending(bytes: &[u8]) -> Vec<(host::Key32, host::Key32, u64)> {
    decode_list(bytes)
        .into_iter()
        .filter_map(|item| {
            if item.len() != 72 {
                return None;
            }
            let mut scope = [0u8; 32];
            scope.copy_from_slice(&item[..32]);
            let mut writer = [0u8; 32];
            writer.copy_from_slice(&item[32..64]);
            let seq = u64::from_be_bytes(item[64..].try_into().ok()?);
            Some((scope, writer, seq))
        })
        .collect()
}

/// One conversation's cover set: `reader || encode_cursors(writer → seq)` per
/// item through the shared list codec.
fn encode_covers(covers: &[ReceiptCover]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = covers
        .iter()
        .map(|cover| {
            let mut item = Vec::with_capacity(36 + cover.writers.len() * 44);
            item.extend_from_slice(&cover.reader);
            item.extend_from_slice(&encode_cursors(&cover.writers));
            item
        })
        .collect();
    encode_list(&items)
}

fn decode_covers(bytes: &[u8]) -> Vec<ReceiptCover> {
    decode_list(bytes)
        .into_iter()
        .filter_map(|item| {
            if item.len() < 36 {
                return None;
            }
            let mut reader = [0u8; 32];
            reader.copy_from_slice(&item[..32]);
            Some(ReceiptCover {
                reader,
                writers: decode_cursors(&item[32..]),
            })
        })
        .collect()
}

/// Cursor pairs in the shared list codec: each item is `writer || next_seq`.
/// Reusing the host codec keeps one on-disk format for byte lists.
fn encode_cursors(cursors: &[(host::Key32, u64)]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = cursors
        .iter()
        .map(|(writer, seq)| {
            let mut item = Vec::with_capacity(40);
            item.extend_from_slice(writer);
            item.extend_from_slice(&seq.to_be_bytes());
            item
        })
        .collect();
    encode_list(&items)
}

fn decode_cursors(bytes: &[u8]) -> Vec<(host::Key32, u64)> {
    let mut out = Vec::new();
    for item in decode_list(bytes) {
        if item.len() != 40 {
            continue;
        }
        let mut writer = [0u8; 32];
        writer.copy_from_slice(&item[..32]);
        let seq = u64::from_be_bytes(item[32..].try_into().unwrap_or([0u8; 8]));
        out.push((writer, seq));
    }
    out
}

/// Where the outstanding offer for a session keeps `nonce || peer`.
fn session_nonce_key(session_id: &host::Key32) -> String {
    format!("{META_SESSION_NONCE}{}", hex(session_id))
}

/// Access point id carried by an endpoint hint.
fn hint_id(hint: &[u8]) -> Result<host::Key32> {
    ao_core::hint::EndpointHint::from_bytes(hint)
        .map(|h| h.id)
        .map_err(protocol)
}

/// Append `hint` unless `set` already carries that access point. Hints for one
/// AP differ in their signature and `issued_at`, so identity, not bytes,
/// decides membership (a session set needs three distinct APs).
fn push_unique_ap(set: &mut Vec<Vec<u8>>, hint: &[u8]) -> Result<()> {
    let id = hint_id(hint)?;
    if !set.iter().any(|h| hint_id(h).ok() == Some(id)) {
        set.push(hint.to_vec());
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
