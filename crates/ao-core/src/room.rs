//! Room state machine (protocol-00 §6, §12.1).
//!
//! This is the policy layer: it consumes already-verified events of the kinds
//! that change room state and decides whether they may. Everything else is
//! storage/transport work and is reported as `NotHandled` so the caller can
//! keep applying its own rules (media, receipts, ...).
//!
//! Order of checks is deliberate: archive gating first, then authorship, then
//! content, because an archived room must not even parse a policy payload from
//! an unauthorized writer.

use std::collections::HashMap;

use crate::cbor::{self, Value};
use crate::event::Decoded;
use crate::identity::verify;
use crate::policy::{check_binding, BindingError, CommitPayload, PolicyPayload};
use crate::treaty::Treaty;

pub const KIND_COMMIT: u64 = 2;
pub const KIND_POLICY: u64 = 3;
pub const KIND_ARCHIVE: u64 = 14;
/// Welcome direct message to a newly added member (§5.2, decision 69).
pub const KIND_ROOM_WELCOME: u64 = 21;
/// Device enrolment in a room log (decision 75). The event signature is the
/// identity's authorization; the payload carries no second signature.
pub const KIND_DEVICE_ADD: u64 = 24;

pub const ARCHIVE_READONLY: u64 = 0;
pub const ARCHIVE_FROZEN: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveMode {
    ReadOnly,
    Frozen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    TreatyUpdated,
    CommitApplied,
    Archived,
    /// Not a policy-layer kind; the caller decides.
    NotHandled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    /// Policy event not written by the treaty owner (§6.2).
    OwnerRequired,
    /// Revised treaty does not parse, or does not verify (§6.4).
    BadTreaty,
    /// A revision tried to change room_id.
    RoomIdChanged,
    /// treaty.version must strictly increase.
    VersionNotAdvanced {
        current: u64,
        seen: u64,
    },
    /// Treaty epoch may not go backwards.
    EpochRegression {
        current: u64,
        seen: u64,
    },
    /// Commit references a policy event this node has not seen.
    MissingPolicy,
    Binding(BindingError),
    /// Commit arrives for an epoch other than the room's.
    CommitEpochMismatch {
        room: u64,
        commit: u64,
    },
    /// Room is read-only and this kind is not allowed (§6.5).
    Archived {
        kind: u64,
    },
    /// Room is frozen; no new events at all.
    Frozen {
        kind: u64,
    },
    BadArchiveMode(u64),
    /// A treaty version chain did not hold together (§8.3, §16 G9).
    BadChain(&'static str),
}

impl From<cbor::Error> for Error {
    fn from(e: cbor::Error) -> Self {
        Error::Encoding(e)
    }
}

impl From<crate::policy::Error> for Error {
    fn from(e: crate::policy::Error) -> Self {
        match e {
            crate::policy::Error::Encoding(c) => Error::Encoding(c),
            crate::policy::Error::BadField(n) => Error::BadField(n),
            crate::policy::Error::BadChain(why) => Error::BadChain(why),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Encoding(e) => write!(f, "bad encoding: {e}"),
            Error::BadField(n) => write!(f, "bad or missing field: {n}"),
            Error::OwnerRequired => write!(f, "only the owner may write policy"),
            Error::BadTreaty => write!(f, "revised treaty invalid"),
            Error::RoomIdChanged => write!(f, "revision changed room_id"),
            Error::VersionNotAdvanced { current, seen } => {
                write!(f, "treaty version {seen} does not advance {current}")
            }
            Error::EpochRegression { current, seen } => {
                write!(f, "epoch {seen} below current {current}")
            }
            Error::MissingPolicy => write!(f, "commit references an unseen policy event"),
            Error::Binding(e) => write!(f, "commit binding: {e}"),
            Error::CommitEpochMismatch { room, commit } => {
                write!(f, "commit epoch {commit} != room epoch {room}")
            }
            Error::Archived { kind } => write!(f, "room is read-only, kind {kind} rejected"),
            Error::Frozen { kind } => write!(f, "room is frozen, kind {kind} rejected"),
            Error::BadArchiveMode(m) => write!(f, "bad archive mode {m}"),
            Error::BadChain(why) => write!(f, "bad treaty chain: {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    pub fn code(&self) -> crate::ErrorCode {
        use crate::ErrorCode::*;
        match self {
            Error::Encoding(_) => BadEncoding,
            Error::BadField(_) => BadEncoding,
            Error::OwnerRequired => OwnerRequired,
            Error::BadTreaty => BadEncoding,
            Error::RoomIdChanged => BadEncoding,
            Error::VersionNotAdvanced { .. } => BadEncoding,
            Error::EpochRegression { .. } => EpochMismatch,
            Error::MissingPolicy => BadEncoding,
            Error::Binding(b) => b.code(),
            Error::CommitEpochMismatch { .. } => EpochMismatch,
            Error::Archived { .. } | Error::Frozen { .. } => Archived,
            Error::BadArchiveMode(_) => BadEncoding,
            Error::BadChain(_) => BadEncoding,
        }
    }
}

/// `archive` payload (§6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Archive {
    pub by: [u8; 32],
    pub mode: u64,
    pub sig: [u8; 64],
}

impl Archive {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.by.to_vec())),
            (1, Value::Uint(self.mode)),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.unsigned_value())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(2), Value::Bytes(self.sig.to_vec())));
        cbor::to_bytes(&Value::Map(entries))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            by: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("by"))?)?,
            mode: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("mode"))?,
            sig: fixed64(v.get(2).ok_or(cbor::Error::UnsupportedType("sig"))?)?,
        })
    }

    pub fn verify(&self) -> Result<(), Error> {
        verify(
            &self.by,
            &self.unsigned_bytes().map_err(Error::Encoding)?,
            &self.sig,
        )
        .map_err(|_| Error::BadField("archive signature"))
    }
}

/// `room_welcome` payload (§5.2 kind 21, §8.3, decision 69).
///
/// Field 5 was added after the first welcome encoding; decoding stays tolerant
/// when it is absent (empty cursor list), while encoding always writes it.
/// Fields 0..3 keep the original welcome shape so existing senders remain
/// readable. Field 4 is reserved and never written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomWelcome {
    pub room_id: [u8; 32],
    /// Canonical latest treaty bytes.
    pub treaty: Vec<u8>,
    /// Entry access-point endpoint hints.
    pub aps: Vec<Vec<u8>>,
    /// MLS Welcome message bytes.
    pub welcome: Vec<u8>,
    /// Room watermarks at the commit that added the member: `(writer, next
    /// seq)`. The client uses them as its initial `ROOM_PULL` cursors so it
    /// does not request pre-join history (§8.3).
    pub join_cursors: Vec<([u8; 32], u64)>,
}

impl RoomWelcome {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.room_id.to_vec())),
            (1, Value::Bytes(self.treaty.clone())),
            (2, bytes_vec_value(&self.aps)),
            (3, Value::Bytes(self.welcome.clone())),
            (5, cursor_pairs_value(&self.join_cursors)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            room_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
            treaty: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("treaty"))?
                .to_vec(),
            aps: bytes_vec_from(v.get(2), "aps")?,
            welcome: v
                .get(3)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("welcome"))?
                .to_vec(),
            join_cursors: match v.get(5) {
                None => Vec::new(),
                Some(cursors) => cursor_pairs_from(cursors)?,
            },
        })
    }
}

/// `device_add` payload (§5.2 kind 24, decision 75).
///
/// A device addition is a normal signed room event: the event's `writer` and
/// embedded `device_cert` are the identity authorization, so the payload does
/// not carry a second signature. `hint` and `key_package` are optional so an
/// older device can announce itself before it has either.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAdd {
    pub device_pub: [u8; 32],
    /// Canonical DeviceCert bytes binding `device_pub` to the identity.
    pub device_cert: Vec<u8>,
    /// Endpoint hint bytes for direct delivery.
    pub hint: Option<Vec<u8>>,
    /// MLS KeyPackage bytes for adding this device to the room group.
    pub key_package: Option<Vec<u8>>,
}

impl DeviceAdd {
    pub fn to_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Bytes(self.device_pub.to_vec())),
            (1, Value::Bytes(self.device_cert.clone())),
        ];
        if let Some(hint) = &self.hint {
            entries.push((2, Value::Bytes(hint.clone())));
        }
        if let Some(key_package) = &self.key_package {
            entries.push((3, Value::Bytes(key_package.clone())));
        }
        Value::int_map(entries)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            device_pub: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("device_pub"))?)?,
            device_cert: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("device_cert"))?
                .to_vec(),
            hint: optional_bytes(v.get(2), "hint")?,
            key_package: optional_bytes(v.get(3), "key_package")?,
        })
    }
}

fn bytes_vec_value(items: &[Vec<u8>]) -> Value {
    Value::Array(items.iter().cloned().map(Value::Bytes).collect())
}

fn bytes_vec_from(v: Option<&Value>, what: &'static str) -> Result<Vec<Vec<u8>>, cbor::Error> {
    v.and_then(Value::as_array)
        .ok_or(cbor::Error::UnsupportedType(what))?
        .iter()
        .map(|item| {
            item.as_bytes()
                .map(|b| b.to_vec())
                .ok_or(cbor::Error::UnsupportedType(what))
        })
        .collect()
}

fn cursor_pairs_value(cursors: &[([u8; 32], u64)]) -> Value {
    Value::Array(
        cursors
            .iter()
            .map(|(writer, seq)| {
                Value::Array(vec![Value::Bytes(writer.to_vec()), Value::Uint(*seq)])
            })
            .collect(),
    )
}

fn cursor_pairs_from(v: &Value) -> Result<Vec<([u8; 32], u64)>, cbor::Error> {
    v.as_array()
        .ok_or(cbor::Error::UnsupportedType("join_cursors"))?
        .iter()
        .map(|pair| {
            let arr = pair
                .as_array()
                .ok_or(cbor::Error::UnsupportedType("join_cursor pair"))?;
            let writer = fixed32(
                arr.first()
                    .ok_or(cbor::Error::UnsupportedType("join_cursor writer"))?,
            )?;
            let seq = arr
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("join_cursor seq"))?;
            Ok((writer, seq))
        })
        .collect()
}

fn optional_bytes(v: Option<&Value>, what: &'static str) -> Result<Option<Vec<u8>>, cbor::Error> {
    match v {
        None => Ok(None),
        Some(value) => Ok(Some(
            value
                .as_bytes()
                .ok_or(cbor::Error::UnsupportedType(what))?
                .to_vec(),
        )),
    }
}

#[derive(Clone, Debug)]
struct SeenPolicy {
    payload: PolicyPayload,
    writer: [u8; 32],
}

/// A room's policy state, derived from the genesis treaty plus applied events.
#[derive(Clone, Debug)]
pub struct Room {
    treaty: Treaty,
    archive: Option<ArchiveMode>,
    policies: HashMap<[u8; 32], SeenPolicy>,
}

impl Room {
    /// Start from a genesis treaty. The treaty must verify and its room_id must
    /// be the hash of its own content (§4.4).
    pub fn new(treaty: Treaty) -> Result<Self, Error> {
        treaty.verify_genesis().map_err(|_| Error::BadTreaty)?;
        Ok(Self {
            treaty,
            archive: None,
            policies: HashMap::new(),
        })
    }

    pub fn treaty(&self) -> &Treaty {
        &self.treaty
    }

    pub fn room_id(&self) -> [u8; 32] {
        self.treaty.room_id
    }

    pub fn epoch(&self) -> u64 {
        self.treaty.epoch
    }

    pub fn archive_mode(&self) -> Option<ArchiveMode> {
        self.archive
    }

    pub fn is_member(&self, identity: &[u8; 32]) -> bool {
        self.treaty.is_member(identity)
    }

    /// Apply one verified event.
    pub fn apply(&mut self, event: &Decoded) -> Result<Accepted, Error> {
        let kind = event.event.kind;
        match self.archive {
            Some(ArchiveMode::Frozen) => return Err(Error::Frozen { kind }),
            Some(ArchiveMode::ReadOnly) if !allowed_when_readonly(kind) => {
                return Err(Error::Archived { kind })
            }
            _ => {}
        }
        match kind {
            KIND_POLICY => self.apply_policy(event),
            KIND_COMMIT => self.apply_commit(event),
            KIND_ARCHIVE => self.apply_archive(event),
            _ => Ok(Accepted::NotHandled),
        }
    }

    fn apply_policy(&mut self, event: &Decoded) -> Result<Accepted, Error> {
        if event.event.writer != self.treaty.owner {
            return Err(Error::OwnerRequired);
        }
        let policy = PolicyPayload::from_bytes(&event.event.payload)?;
        let next = policy.treaty().map_err(|_| Error::BadTreaty)?;
        if next.room_id != self.treaty.room_id {
            return Err(Error::RoomIdChanged);
        }
        if next.version <= self.treaty.version {
            return Err(Error::VersionNotAdvanced {
                current: self.treaty.version,
                seen: next.version,
            });
        }
        if next.epoch < self.treaty.epoch {
            return Err(Error::EpochRegression {
                current: self.treaty.epoch,
                seen: next.epoch,
            });
        }
        self.policies.insert(
            event.id,
            SeenPolicy {
                payload: policy,
                writer: event.event.writer,
            },
        );
        self.treaty = next;
        Ok(Accepted::TreatyUpdated)
    }

    fn apply_commit(&mut self, event: &Decoded) -> Result<Accepted, Error> {
        let commit = CommitPayload::from_bytes(&event.event.payload)?;
        let seen = self
            .policies
            .get(&commit.treaty_ref)
            .ok_or(Error::MissingPolicy)?;
        let next = check_binding(&commit, &commit.treaty_ref, &seen.payload, &seen.writer)
            .map_err(Error::Binding)?;
        if next.room_id != self.treaty.room_id {
            return Err(Error::RoomIdChanged);
        }
        if next.epoch != self.treaty.epoch {
            return Err(Error::CommitEpochMismatch {
                room: self.treaty.epoch,
                commit: next.epoch,
            });
        }
        Ok(Accepted::CommitApplied)
    }

    fn apply_archive(&mut self, event: &Decoded) -> Result<Accepted, Error> {
        if event.event.writer != self.treaty.owner {
            return Err(Error::OwnerRequired);
        }
        let archive = Archive::from_bytes(&event.event.payload)?;
        if archive.by != self.treaty.owner {
            return Err(Error::OwnerRequired);
        }
        archive.verify()?;
        self.archive = Some(match archive.mode {
            ARCHIVE_READONLY => ArchiveMode::ReadOnly,
            ARCHIVE_FROZEN => ArchiveMode::Frozen,
            m => return Err(Error::BadArchiveMode(m)),
        });
        Ok(Accepted::Archived)
    }

    /// True if the event kind may still be accepted in read-only mode (§6.5).
    pub fn accepts_kind(&self, kind: u64) -> bool {
        match self.archive {
            None => true,
            Some(ArchiveMode::ReadOnly) => allowed_when_readonly(kind),
            Some(ArchiveMode::Frozen) => false,
        }
    }
}

fn allowed_when_readonly(kind: u64) -> bool {
    // Content and its acknowledgements, plus infrastructure events that are
    // not policy: checkpoints and finalize stamps keep flowing. Archive stays
    // allowed: read-only -> frozen is the owner tightening, and forbidding it
    // would make frozen unreachable.
    matches!(kind, 0 | 4 | 5 | 11 | 12 | KIND_ARCHIVE)
}

fn fixed32(v: &Value) -> Result<[u8; 32], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("32-byte value"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("32-byte value"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("64-byte signature"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("64-byte signature"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;
    use crate::profile::OrgAttestation;
    use crate::treaty::{ApDecl, JoinPolicy, Member, Misc, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER};
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn genesis() -> Treaty {
        let owner = key(1).verifying_key().to_bytes();
        let mut t = Treaty {
            version: 0,
            room_id: [0; 32],
            owner,
            epoch: 0,
            members: vec![Member {
                identity: owner,
                role: ROLE_OWNER,
                joined_at: 100,
                invited_by: owner,
            }],
            access_points: vec![ApDecl {
                ap_id: [0xa1; 32],
                announcement_id: [0xb1; 32],
            }],
            join_policy: JoinPolicy {
                mode: JOIN_OPEN,
                approvers: vec![],
                link_ttl: 86_400,
                max_pending: 100,
                apply_ttl: 86_400,
                on_close: 0,
            },
            orgs: vec![],
            misc: Misc {
                media_threshold_bytes: 64 * 1024 * 1024,
                report_recipients: vec![],
                name: String::new(),
            },
            sig: [0; 64],
        };
        t.seal_genesis().unwrap();
        t.sign(&key(1)).unwrap();
        t
    }

    fn event(kind: u64, payload: Vec<u8>, signer: &SigningKey) -> Decoded {
        use crate::identity::DeviceCert;
        let mut c = DeviceCert {
            identity_pub: [0; 32],
            device_pub: signer.verifying_key().to_bytes(),
            scope: 0,
            not_before: 0,
            not_after: u64::MAX,
            sig: [0; 64],
        };
        c.sign(&key(2)).unwrap();
        let mut e = Event {
            version: 1,
            writer: [0; 32],
            seq: 0,
            parents: vec![],
            kind,
            payload,
            client_time: 0,
            scope: [7; 32],
            device_cert: c.to_bytes().unwrap(),
            sig: [0; 64],
        };
        e.sign(signer).unwrap();
        crate::event::decode_and_verify(&e.to_bytes().unwrap()).unwrap()
    }

    fn revised(room: &Room, epoch: u64) -> Vec<u8> {
        let mut t = room.treaty().clone();
        t.version += 1;
        t.epoch = epoch;
        t.sign(&key(1)).unwrap();
        t.to_bytes().unwrap()
    }

    fn policy_event(room: &Room, epoch: u64) -> Decoded {
        let payload = PolicyPayload {
            treaty: revised(room, epoch),
            epoch,
        };
        event(KIND_POLICY, payload.to_bytes().unwrap(), &key(1))
    }

    fn commit_event(policy_id: &[u8; 32]) -> Decoded {
        let commit = CommitPayload {
            mls_commit: vec![0xee; 8],
            treaty_ref: *policy_id,
            removed_devices: vec![],
            added_devices: vec![],
            reason: None,
        };
        event(KIND_COMMIT, commit.to_bytes().unwrap(), &key(1))
    }

    #[test]
    fn genesis_only_creates_room() {
        let room = Room::new(genesis()).unwrap();
        assert_eq!(room.epoch(), 0);
        assert!(room.archive_mode().is_none());
    }

    #[test]
    fn unsigned_genesis_is_rejected() {
        let mut t = genesis();
        t.sig[0] ^= 1;
        assert!(matches!(Room::new(t), Err(Error::BadTreaty)));
    }

    #[test]
    fn policy_updates_treaty_and_records_event() {
        let mut room = Room::new(genesis()).unwrap();
        let ev = policy_event(&room, 0);
        assert_eq!(room.apply(&ev).unwrap(), Accepted::TreatyUpdated);
        assert_eq!(room.treaty().version, 1);
        assert!(room.treaty().is_member(&key(1).verifying_key().to_bytes()));
    }

    #[test]
    fn non_owner_policy_is_rejected() {
        let mut room = Room::new(genesis()).unwrap();
        let payload = PolicyPayload {
            treaty: revised(&room, 0),
            epoch: 0,
        };
        let ev = event(KIND_POLICY, payload.to_bytes().unwrap(), &key(2));
        assert_eq!(room.apply(&ev).unwrap_err(), Error::OwnerRequired);
        assert_eq!(room.treaty().version, 0);
    }

    #[test]
    fn version_must_advance() {
        let mut room = Room::new(genesis()).unwrap();
        let ev = policy_event(&room, 0);
        room.apply(&ev).unwrap();
        // Same version again.
        let payload = PolicyPayload {
            treaty: room.treaty().to_bytes().unwrap(),
            epoch: 0,
        };
        let ev2 = event(KIND_POLICY, payload.to_bytes().unwrap(), &key(1));
        assert!(matches!(
            room.apply(&ev2),
            Err(Error::VersionNotAdvanced { .. })
        ));
    }

    #[test]
    fn commit_requires_the_referenced_policy() {
        let mut room = Room::new(genesis()).unwrap();
        let ev = commit_event(&[0x42; 32]);
        assert_eq!(room.apply(&ev).unwrap_err(), Error::MissingPolicy);
    }

    #[test]
    fn commit_bound_to_policy_is_applied() {
        let mut room = Room::new(genesis()).unwrap();
        let pe = policy_event(&room, 0);
        room.apply(&pe).unwrap();
        let ce = commit_event(&pe.id);
        assert_eq!(room.apply(&ce).unwrap(), Accepted::CommitApplied);
    }

    #[test]
    fn commit_for_other_epoch_is_rejected() {
        let mut room = Room::new(genesis()).unwrap();
        // Two revisions move the room 0 -> 1 -> 2.
        let pe1 = policy_event(&room, 1);
        room.apply(&pe1).unwrap();
        let pe2 = policy_event(&room, 2);
        room.apply(&pe2).unwrap();
        assert_eq!(room.epoch(), 2);
        // A commit still bound to the epoch-1 policy cannot apply now.
        let ce = commit_event(&pe1.id);
        assert!(matches!(
            room.apply(&ce),
            Err(Error::CommitEpochMismatch { room: 2, commit: 1 })
        ));
    }

    #[test]
    fn archive_gates_readonly_and_frozen() {
        let mut room = Room::new(genesis()).unwrap();
        let mut a = Archive {
            by: key(1).verifying_key().to_bytes(),
            mode: ARCHIVE_READONLY,
            sig: [0; 64],
        };
        a.sig = key(1).sign(&a.unsigned_bytes().unwrap()).to_bytes();
        let ev = event(KIND_ARCHIVE, a.to_bytes().unwrap(), &key(1));
        assert_eq!(room.apply(&ev).unwrap(), Accepted::Archived);
        assert_eq!(room.archive_mode(), Some(ArchiveMode::ReadOnly));

        // Content still allowed, policy no longer.
        assert!(room.accepts_kind(0));
        assert!(!room.accepts_kind(KIND_POLICY));
        let pe = policy_event(&room, 0);
        assert!(matches!(
            room.apply(&pe),
            Err(Error::Archived { kind: KIND_POLICY })
        ));

        // Second archive to frozen; everything stops.
        let mut a2 = Archive {
            by: key(1).verifying_key().to_bytes(),
            mode: ARCHIVE_FROZEN,
            sig: [0; 64],
        };
        a2.sig = key(1).sign(&a2.unsigned_bytes().unwrap()).to_bytes();
        let ev2 = event(KIND_ARCHIVE, a2.to_bytes().unwrap(), &key(1));
        assert_eq!(room.apply(&ev2).unwrap(), Accepted::Archived);
        let content = event(0, vec![0xa0], &key(1));
        assert!(matches!(
            room.apply(&content),
            Err(Error::Frozen { kind: 0 })
        ));
    }

    #[test]
    fn archive_by_non_owner_is_rejected() {
        let mut room = Room::new(genesis()).unwrap();
        let mut a = Archive {
            by: key(2).verifying_key().to_bytes(),
            mode: ARCHIVE_READONLY,
            sig: [0; 64],
        };
        a.sig = key(2).sign(&a.unsigned_bytes().unwrap()).to_bytes();
        let ev = event(KIND_ARCHIVE, a.to_bytes().unwrap(), &key(2));
        assert_eq!(room.apply(&ev).unwrap_err(), Error::OwnerRequired);
    }

    #[test]
    fn room_welcome_roundtrips_join_cursors_and_tolerates_absence() {
        let welcome = RoomWelcome {
            room_id: [0x21; 32],
            treaty: vec![0xa0],
            aps: vec![vec![0xaa; 32]],
            welcome: vec![0xbb; 8],
            join_cursors: vec![([0x01; 32], 5), ([0x02; 32], 0)],
        };
        let bytes = welcome.to_bytes().unwrap();
        assert_eq!(RoomWelcome::from_bytes(&bytes).unwrap(), welcome);

        // Field 5 absent: the original four-field welcome must still decode.
        let legacy = cbor::to_bytes(&Value::int_map(vec![
            (0, Value::Bytes(welcome.room_id.to_vec())),
            (1, Value::Bytes(welcome.treaty.clone())),
            (2, bytes_vec_value(&welcome.aps)),
            (3, Value::Bytes(welcome.welcome.clone())),
        ]))
        .unwrap();
        let decoded = RoomWelcome::from_bytes(&legacy).unwrap();
        assert_eq!(decoded.join_cursors, Vec::new());
        assert_eq!(decoded.room_id, welcome.room_id);

        // Encoding always carries field 5.
        let value = cbor::decode(&bytes).unwrap();
        assert!(value.get(5).is_some());
    }

    #[test]
    fn device_add_roundtrips_optional_fields() {
        let full = DeviceAdd {
            device_pub: [0x31; 32],
            device_cert: vec![0xcc; 16],
            hint: Some(vec![0xdd; 4]),
            key_package: Some(vec![0xee; 9]),
        };
        assert_eq!(
            DeviceAdd::from_bytes(&full.to_bytes().unwrap()).unwrap(),
            full
        );

        let minimal = DeviceAdd {
            hint: None,
            key_package: None,
            ..full.clone()
        };
        assert_eq!(
            DeviceAdd::from_bytes(&minimal.to_bytes().unwrap()).unwrap(),
            minimal
        );
    }

    #[test]
    fn new_kind_constants_match_the_spec_table() {
        assert_eq!(KIND_ROOM_WELCOME, 21);
        assert_eq!(KIND_DEVICE_ADD, 24);
    }

    #[test]
    fn unrelated_kinds_are_not_handled() {
        let mut room = Room::new(genesis()).unwrap();
        let ev = event(0, vec![0xa0], &key(1));
        assert_eq!(room.apply(&ev).unwrap(), Accepted::NotHandled);
        // OrgAttestation exists but is not a room event; keep the import used.
        let _ = std::mem::size_of::<OrgAttestation>();
        let _ = ROLE_MEMBER;
    }
}
