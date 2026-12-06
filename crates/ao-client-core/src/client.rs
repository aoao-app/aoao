//! Client behaviour: identity, sending, delivery retries, pulling, rooms.
//!
//! Everything here is synchronous. A host drives it: UI commands call the
//! command methods, a timer calls [`Client::tick`]. No thread, timer or socket
//! is created in this file.

use std::collections::HashMap;
use std::sync::Arc;

use ao_core::cbor::Value;
use ao_core::credentials::Redirect;
use ao_core::event::{self, Decoded, Event, EventRef};
use ao_core::identity::{self, DeviceCert};
use ao_core::session::{
    session_id, ContactCard, SessionAnswer, SessionOffer, ANSWER_CONFLICT, ANSWER_OK, ANSWER_STALE,
    ANSWER_UNREACHABLE, KIND_SESSION_ANSWER, KIND_SESSION_OFFER,
};
use ao_core::treaty::Treaty;
use ao_core::wire::{Credential, PeerQuery, Pull, PullAck, Push, RoomHead, RoomPull, RoomPush};
use ed25519_dalek::SigningKey;

use crate::host::{
    self, decode_list, encode_list, Append, Clock, ContactRow, Endpoint, EventRow, Keystore,
    OutboxRow, Random, RoomRow, Storage, Transport,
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

const IDENTITY_SEED: &str = "identity";
const DEVICE_SEED: &str = "device";
const META_HOME_APS: &str = "own.aps";
/// Serialized MLS provider storage (§8): group state survives restarts.
const META_MLS_SNAPSHOT: &str = "mls.snapshot";
const META_DISPLAY_NAME: &str = "own.display_name";
/// Device certificate lifetime. Renewal is a host concern in P1 (re-sign with
/// the identity key whenever the client starts).
const DEVICE_CERT_SECS: u64 = 365 * 86_400;
/// Home-AP attachment lifetime (§10.6); re-attach renews it.
const ATTACHMENT_TTL: u64 = 30 * 86_400;
/// Migration pointer window (§10.6): 30 days is the suggested value.
const REDIRECT_TTL: u64 = 30 * 86_400;
/// Outstanding session-offer nonce, keyed per peer.
const META_SESSION_NONCE: &str = "session.nonce.";
/// After this many attempts the outbox slows down to hourly retries instead of
/// dropping the event: an unreachable peer is a terminal state, not data loss.
const MAX_FAST_ATTEMPTS: u32 = 12;

#[derive(Clone)]
pub struct Deps {
    pub storage: Arc<dyn Storage>,
    pub keystore: Arc<dyn Keystore>,
    pub transport: Arc<dyn Transport>,
    pub clock: Arc<dyn Clock>,
    pub random: Arc<dyn Random>,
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
    /// Carrier failure for an operation whose outcome is not an event push.
    Transport(String),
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
            ClientError::Transport(what) => write!(f, "transport: {what}"),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendState {
    Delivered,
    /// Stored locally and queued; `tick` keeps retrying.
    Queued,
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
}

/// One room message as a UI should render it: sealed payloads opened, with the
/// inner kind and body.
#[derive(Clone, Debug)]
pub struct RoomMessage {
    pub writer: host::Key32,
    pub seq: u64,
    pub event_id: host::Key32,
    pub kind: u64,
    pub body: Vec<u8>,
    /// False when the payload could not be opened (no group / bad ciphertext).
    pub opened: bool,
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
    OutboxFailed {
        local_id: u64,
        attempts: u32,
    },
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
}

/// MLS state lives beside the protocol state: the provider owns key material
/// (persisted as a snapshot), one group per joined room.
struct MlsState {
    provider: ao_mls::Provider,
    identity: ao_mls::Identity,
    groups: HashMap<host::Key32, ao_mls::Group>,
}

pub struct Client {
    storage: Arc<dyn Storage>,
    /// Kept for device/identity rotation (M4); opening only reads from it.
    #[allow(dead_code)]
    keystore: Arc<dyn Keystore>,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    #[allow(dead_code)]
    random: Arc<dyn Random>,
    identity: SigningKey,
    device: SigningKey,
    member: host::Key32,
    device_id: host::Key32,
    display_name: String,
    mls: MlsState,
}

impl Client {
    /// Open a client, creating the identity and device seeds on first run.
    pub fn open(deps: Deps) -> Result<Self> {
        let identity_seed = load_or_create(&deps, IDENTITY_SEED)?;
        let device_seed = load_or_create(&deps, DEVICE_SEED)?;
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
            identity,
            device,
            member,
            device_id,
            display_name,
            mls,
        })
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

    pub fn set_display_name(&mut self, name: &str) -> Result<()> {
        self.storage.set_meta(META_DISPLAY_NAME, name.as_bytes())?;
        self.display_name = name.to_owned();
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
        let mut card = ContactCard {
            member: [0; 32],
            home_ap_endpoints: self.home_aps()?,
            push_endpoint: None,
            version: 1,
            updated_at: now,
            key_package,
            sig: [0; 64],
        };
        card.sign(&self.identity).map_err(protocol)?;
        Ok(card)
    }

    /// Build an invite link (§6.10): `kind` 1 = one-time, 2 = room, 3 = contact.
    /// Entry APs are the hints handed to the invitee; `http_hint` is taken from
    /// the first entry AP's published HTTP URL so the link works through an
    /// HTTPS reverse proxy.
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
        let http_hint = entry_aps
            .first()
            .and_then(|h| ao_core::hint::EndpointHint::from_bytes(h).ok())
            .and_then(|h| h.http.first().cloned());
        let inv = ao_core::invite::Invite {
            version: 0,
            kind,
            room_id: room_id.unwrap_or([0u8; 32]),
            ap_endpoints: entry_aps.to_vec(),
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
            card,
            updated_at: row.updated_at,
        }))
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
        let (raw, decoded) = self.make_event(kind, payload, None, now)?;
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

    pub fn send_text(&mut self, to: host::Key32, text: &str, now: u64) -> Result<SendOutcome> {
        self.send(to, KIND_MESSAGE, text.as_bytes().to_vec(), now)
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
                self.storage.remove(row.id)?;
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
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            let pull = Pull {
                recipient: self.member,
                cursors: cursors.clone(),
            };
            let Ok(frames) = self.transport.pull(&ep, &cert, &pull) else {
                continue;
            };
            out.sources += 1;
            for raw in frames {
                if let Ok(d) = event::decode_and_verify(&raw) {
                    let applied = self.absorb(&d, None, now)? == Append::Applied;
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
        // Hand each new member its welcome over the direct channel; it carries
        // the treaty too, so the invitee needs no separate bootstrap.
        for (to, welcome) in welcomes {
            let payload = welcome_payload(room_id, &raw, ap_endpoints, &welcome);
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
        let (raw, decoded) = self.make_event(outer_kind, outer_payload, Some(room_id), now)?;
        // Cache the outgoing plaintext: the sender reads its own history from
        // the cache instead of reopening its own ciphertext.
        let _ = self.storage.set_meta(
            &format!("inner.{}", hex(&decoded.id)),
            &inner_envelope(kind, &payload),
        );
        let cert = self.device_cert(now)?;
        let mut accepted = 0usize;
        let mut attempted = 0usize;
        let mut rejected = Vec::new();
        for target in &targets {
            let ep = Endpoint::from_hint(target);
            attempted += 1;
            let push = RoomPush {
                room_id,
                treaty: None,
                events: vec![raw.clone()],
            };
            if let Ok(ack) = self.transport.room_push(&ep, &cert, &push) {
                if ack.rejected.is_empty() {
                    accepted += 1;
                } else {
                    rejected.extend(ack.rejected);
                }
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
        let ordered = self.rank_room_sources(room_id, &targets, &cert);
        out.primary = ordered.first().cloned();

        let cursors = self.storage.room_writers(&room_id)?;
        for target in &ordered {
            let ep = Endpoint::from_hint(target);
            let pull = RoomPull {
                room_id,
                cursors: cursors.clone(),
            };
            let Ok(frames) = self.transport.room_pull(&ep, &cert, &pull) else {
                continue;
            };
            out.sources += 1;
            for raw in frames {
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
                let applied = self.absorb(&d, Some(room_id), now)? == Append::Applied;
                if applied {
                    out.applied += 1;
                }
                // Sealed events carry an inner kind: cards inside a room let
                // members start direct chats without an out-of-band step.
                if let Some((inner_kind, body)) = self.open_inner(room_id, &d.event, d.id) {
                    if d.event.kind == KIND_SEALED && applied {
                        out.decrypted += 1;
                    }
                    if inner_kind == KIND_CONTACT_CARD {
                        if let Ok(card) = ContactCard::from_bytes(&body) {
                            let _ = self.add_contact(&card, now);
                        }
                    }
                }
            }
        }
        out.finalized = stamps;
        Ok(out)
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

    /// Accept a room welcome (§8.3): register the treaty it carries and join
    /// the MLS group, so this client can read the room right away.
    fn accept_room_welcome(&mut self, payload: &[u8]) -> Result<()> {
        let v = ao_core::cbor::decode(payload).map_err(protocol)?;
        let room_id = bytes32_of(&v, 0)?;
        let treaty_raw = bytes_of(&v, 1)?;
        let aps = list_of(&v, 2)?;
        let welcome = bytes_of(&v, 3)?;
        let treaty = Treaty::from_bytes(&treaty_raw).map_err(protocol)?;
        self.register_room(&treaty, &aps)?;
        let group = ao_mls::Group::join(&self.mls.provider, &self.mls.identity, &welcome)
            .map_err(protocol)?;
        self.group_put(room_id, group)?;
        Ok(())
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
                Some(room_id),
                now,
            )?;
            announcements.push(raw);
        }

        // Broadcast the commit so existing members merge it and follow the
        // epoch; a welcome alone would leave them decrypting with stale keys.
        let cert = self.device_cert(now)?;
        let (commit_raw, _) =
            self.make_event(KIND_COMMIT, commit.commit.clone(), Some(room_id), now)?;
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

        let payload = welcome_payload(room_id, &revised, &aps, &commit.welcome);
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

        // MLS first: without the commit the removed member keeps the epoch keys.
        // A member who never made it into the group (no KeyPackage when added)
        // has nothing to remove; the treaty revision is the whole change.
        let mut commit: Option<Vec<u8>> = None;
        if self.has_group(&room_id) {
            let mut group = self.group_take(room_id)?;
            let in_group = group.members().contains(&member);
            let removed = if in_group {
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
            Some(room_id),
            now,
        )?;
        let mut announcements = vec![policy_raw];
        if let Some(c) = commit {
            let (commit_raw, _) = self.make_event(KIND_COMMIT, c, Some(room_id), now)?;
            announcements.push(commit_raw);
        }

        let cert = self.device_cert(now)?;
        let mut accepted = 0usize;
        let mut attempted = 0usize;
        let mut rejected = Vec::new();
        let mut errors = Vec::new();
        for target in &aps {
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
                        .enqueue(raw, &room_id, &aps, now, Some(&room_id))?,
                );
            }
            id
        } else {
            None
        };
        Ok(SendOutcome {
            event_id: decoded.id,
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
        let rows = self.storage.room_events(&room_id, limit)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(d) = event::decode_and_verify(&row.raw) else {
                out.push(RoomMessage {
                    writer: row.writer,
                    seq: row.seq,
                    event_id: row.id,
                    kind: row.kind,
                    body: Vec::new(),
                    opened: false,
                });
                continue;
            };
            let opened = self.open_inner(room_id, &d.event, row.id);
            out.push(RoomMessage {
                writer: row.writer,
                seq: row.seq,
                event_id: row.id,
                kind: opened.as_ref().map(|(k, _)| *k).unwrap_or(row.kind),
                body: opened.as_ref().map(|(_, b)| b.clone()).unwrap_or_default(),
                opened: opened.is_some(),
            });
        }
        Ok(out)
    }

    pub fn room_events(&self, room_id: host::Key32, limit: usize) -> Result<Vec<EventRow>> {
        Ok(self.storage.room_events(&room_id, limit)?)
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
        if !aps.iter().any(|h| h.as_slice() == hint) {
            aps.push(hint.to_vec());
            self.set_home_aps(&aps)?;
        }
        Ok(reply.expires_at)
    }

    /// Rolling replacement, step 1 (§10.6): attach on the new AP, then start
    /// announcing it while the old one keeps serving. Both remain home APs, so
    /// there is never a moment with zero reachable addresses ("add first,
    /// remove later").
    pub fn rotate_home_ap(&mut self, new_hint: &[u8], now: u64) -> Result<Rotation> {
        let expires_at = self.attach_home_ap(new_hint, now)?;
        let announced = self.announce_card(now)?;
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
        let mut aps = self.home_aps()?;
        let before = aps.len();
        aps.retain(|h| h.as_slice() != old_hint);
        if aps.is_empty() || aps.len() == before {
            return Err(protocol("not a current home access point"));
        }
        let mut pointer = Redirect {
            version: 0,
            member: [0; 32],
            new_ap_endpoint: aps.clone(),
            issued_at: now,
            expires_at: now + REDIRECT_TTL,
            sig: [0; 64],
        };
        pointer.sign(&self.identity).map_err(protocol)?;
        let cred = Credential {
            kind: 1,
            body: pointer.to_bytes().map_err(protocol)?,
        };
        let ep = Endpoint::from_hint(old_hint);
        let cert = self.device_cert(now)?;
        let redirect_sent = self.transport.credential(&ep, &cert, &cred).is_ok();
        self.set_home_aps(&aps)?;
        let announced = self.announce_card(now)?;
        Ok(Rotation {
            expires_at: pointer.expires_at,
            home_aps: aps,
            announced,
            redirect_sent,
        })
    }

    /// Send a fresh card (with a new KeyPackage) to every known contact so they
    /// learn the new address set (§11.1). Unreachable contacts keep the old
    /// address and heal on the next card.
    fn announce_card(&mut self, now: u64) -> Result<usize> {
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

    /// Session proposal, ICE-style (§11.1): gather both anchors plus a neutral
    /// candidate, check every pair locally, then offer the fixed set. The
    /// answer arrives as a direct event (kind 23) and is applied in `pull`.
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
        // addresses when the caller did not name one.
        let mut ap_set: Vec<Vec<u8>> = Vec::new();
        for hint in [my_anchor, peer_anchor] {
            if !ap_set.contains(&hint) {
                ap_set.push(hint);
            }
        }
        if let Some(n) = neutral {
            if !ap_set.iter().any(|h| h.as_slice() == n) {
                ap_set.push(n.to_vec());
            }
        }
        for hint in card.home_ap_endpoints.iter().chain(mine.iter()) {
            if ap_set.len() == 3 {
                break;
            }
            if !ap_set.contains(hint) {
                ap_set.push(hint.clone());
            }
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

    // ---- internals -------------------------------------------------------

    fn targets_for(&self, peer: &host::Key32) -> Result<Vec<Vec<u8>>> {
        if let Some((aps, _)) = self.storage.session(peer)? {
            if !aps.is_empty() {
                return Ok(aps);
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
    ) -> Vec<Vec<u8>> {
        let mut scored: Vec<(u64, usize, Vec<u8>)> = targets
            .iter()
            .enumerate()
            .map(|(i, t)| {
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
        let mut e = Event {
            version: 0,
            writer: [0; 32],
            seq,
            parents,
            kind,
            payload,
            client_time: now,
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
        let row = EventRow {
            writer: d.event.writer,
            seq: d.event.seq,
            id: d.id,
            kind: d.event.kind,
            room,
            raw: d.event.to_bytes().map_err(protocol)?,
            received_at: now,
        };
        Ok(self.storage.put_event(&row)?)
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

fn backoff(attempts: u32) -> u64 {
    let shift = attempts.min(8);
    2u64.saturating_pow(shift).min(300)
}

fn event_id_of(raw: &[u8]) -> Result<host::Key32> {
    Ok(event::decode_and_verify(raw).map_err(protocol)?.id)
}

fn load_or_create(deps: &Deps, name: &str) -> Result<[u8; 32]> {
    if let Some(secret) = deps.keystore.load(name)? {
        let bytes: [u8; 32] = secret
            .try_into()
            .map_err(|_| host::Error::Corrupt(format!("{name} seed")))?;
        return Ok(bytes);
    }
    let mut seed = [0u8; 32];
    deps.random.fill(&mut seed);
    deps.keystore.store(name, &seed)?;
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

/// Direct payload of kind 21: {room_id, treaty_raw, aps, welcome}.
fn welcome_payload(
    room_id: host::Key32,
    treaty_raw: &[u8],
    aps: &[Vec<u8>],
    welcome: &[u8],
) -> Vec<u8> {
    ao_core::cbor::to_bytes(&Value::int_map(vec![
        (0, Value::Bytes(room_id.to_vec())),
        (1, Value::Bytes(treaty_raw.to_vec())),
        (
            2,
            Value::Array(aps.iter().cloned().map(Value::Bytes).collect()),
        ),
        (3, Value::Bytes(welcome.to_vec())),
    ]))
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

fn bytes_of(v: &Value, key: u64) -> Result<Vec<u8>> {
    v.get(key)
        .and_then(Value::as_bytes)
        .map(|b| b.to_vec())
        .ok_or_else(|| protocol("missing field"))
}

fn bytes32_of(v: &Value, key: u64) -> Result<host::Key32> {
    bytes_of(v, key)?
        .try_into()
        .map_err(|_| protocol("expected 32 bytes"))
}

fn list_of(v: &Value, key: u64) -> Result<Vec<Vec<u8>>> {
    let arr = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| protocol("missing list"))?;
    arr.iter()
        .map(|e| {
            e.as_bytes()
                .map(|b| b.to_vec())
                .ok_or_else(|| protocol("bad list entry"))
        })
        .collect()
}

fn room_aps_key(room_id: &host::Key32) -> String {
    format!("room.aps.{}", hex(room_id))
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

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
