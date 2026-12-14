//! Treaties (protocol-00 §6.1).
//!
//! A treaty is the whole room state, retransmitted in full on every revision.
//! `room_id` is fixed forever and equals the hash of the genesis treaty taken
//! with field 1 zeroed — the field cannot contain its own hash, so the hash
//! domain excludes the value it defines (§4.4).

use ed25519_dalek::{Signer, SigningKey};

use crate::cbor::{self, Value};
use crate::identity::verify;

pub const ROLE_OWNER: u64 = 0;
pub const ROLE_ADMIN: u64 = 1;
pub const ROLE_MEMBER: u64 = 2;
pub const ROLE_OBSERVER: u64 = 3;

pub const JOIN_OPEN: u64 = 0;
pub const JOIN_APPROVAL: u64 = 1;
pub const JOIN_CLOSED: u64 = 2;

pub const DEFAULT_MEDIA_THRESHOLD: u64 = 64 * 1024 * 1024;

/// §6.1 misc key 2: the room's shared name, in bytes. The same ceiling the
/// profile's `display_name` uses, so a name never needs truncating on screen.
pub const MAX_ROOM_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    BadRole(u64),
    OwnerNotUnique,
    OwnerMissing,
    RoomIdMismatch,
    ApproverNotMember,
    EmptyApSet,
    NameTooLong(usize),
}

impl From<cbor::Error> for Error {
    fn from(e: cbor::Error) -> Self {
        Error::Encoding(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Encoding(e) => write!(f, "bad encoding: {e}"),
            Error::BadField(n) => write!(f, "bad or missing field: {n}"),
            Error::BadSignature => write!(f, "bad signature"),
            Error::BadRole(r) => write!(f, "bad role {r}"),
            Error::OwnerNotUnique => write!(f, "exactly one owner required"),
            Error::OwnerMissing => write!(f, "owner is not a member"),
            Error::RoomIdMismatch => write!(f, "room_id does not match this treaty"),
            Error::ApproverNotMember => write!(f, "approver is not a member"),
            Error::EmptyApSet => write!(f, "at least one access point required"),
            Error::NameTooLong(n) => write!(f, "room name is {n} bytes, max {MAX_ROOM_NAME_BYTES}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub identity: [u8; 32],
    pub role: u64,
    pub joined_at: u64,
    /// For genesis members this equals the owner.
    pub invited_by: [u8; 32],
}

impl Member {
    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.identity.to_vec())),
            (1, Value::Uint(self.role)),
            (2, Value::Uint(self.joined_at)),
            (3, Value::Bytes(self.invited_by.to_vec())),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            identity: fixed32(v.get(0).ok_or(Error::BadField("member.identity"))?)?,
            role: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("member.role"))?,
            joined_at: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("member.joined_at"))?,
            invited_by: fixed32(v.get(3).ok_or(Error::BadField("member.invited_by"))?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApDecl {
    pub ap_id: [u8; 32],
    /// Event id of the access point's latest `ap_announcement`.
    pub announcement_id: [u8; 32],
}

impl ApDecl {
    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.ap_id.to_vec())),
            (1, Value::Bytes(self.announcement_id.to_vec())),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            ap_id: fixed32(v.get(0).ok_or(Error::BadField("ap_decl.ap_id"))?)?,
            announcement_id: fixed32(v.get(1).ok_or(Error::BadField("ap_decl.announcement_id"))?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinPolicy {
    pub mode: u64,
    /// Identities allowed to approve join requests (approval mode).
    pub approvers: Vec<[u8; 32]>,
    pub link_ttl: u64,
    pub max_pending: u64,
    pub apply_ttl: u64,
    /// 0 = pause (issued tokens stay valid), 1 = revoke.
    pub on_close: u64,
}

impl JoinPolicy {
    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.mode)),
            (
                1,
                Value::Array(
                    self.approvers
                        .iter()
                        .map(|p| Value::Bytes(p.to_vec()))
                        .collect(),
                ),
            ),
            (2, Value::Uint(self.link_ttl)),
            (3, Value::Uint(self.max_pending)),
            (4, Value::Uint(self.apply_ttl)),
            (5, Value::Uint(self.on_close)),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            mode: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("join_policy.mode"))?,
            approvers: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("join_policy.approvers"))?
                .iter()
                .map(fixed32)
                .collect::<Result<Vec<_>, _>>()?,
            link_ttl: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("join_policy.link_ttl"))?,
            max_pending: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("join_policy.max_pending"))?,
            apply_ttl: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("join_policy.apply_ttl"))?,
            on_close: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("join_policy.on_close"))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Org {
    pub pubkey: [u8; 32],
    pub name: String,
}

/// §6.1 misc: the extensible corner of the treaty. Keys stay numeric so the
/// structure keeps the int-key convention of every other map here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Misc {
    pub media_threshold_bytes: u64,
    pub report_recipients: Vec<[u8; 32]>,
    /// Shared room name (§6.1 misc key 2). Empty means unnamed: the key is then
    /// omitted, so an unnamed treaty encodes byte-identically to a pre-name one.
    pub name: String,
}

impl Misc {
    fn to_value(&self) -> Value {
        let mut entries = vec![
            (0, Value::Uint(self.media_threshold_bytes)),
            (
                1,
                Value::Array(
                    self.report_recipients
                        .iter()
                        .map(|p| Value::Bytes(p.to_vec()))
                        .collect(),
                ),
            ),
        ];
        if !self.name.is_empty() {
            entries.push((2, Value::Text(self.name.clone())));
        }
        Value::int_map(entries)
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            media_threshold_bytes: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("misc.media_threshold_bytes"))?,
            report_recipients: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("misc.report_recipients"))?
                .iter()
                .map(fixed32)
                .collect::<Result<Vec<_>, _>>()?,
            // A treaty written before the name existed has no key 2: the room is
            // simply unnamed, which is not an error.
            name: v
                .get(2)
                .and_then(Value::as_text)
                .unwrap_or_default()
                .to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Treaty {
    pub version: u64,
    pub room_id: [u8; 32],
    pub owner: [u8; 32],
    pub epoch: u64,
    pub members: Vec<Member>,
    pub access_points: Vec<ApDecl>,
    pub join_policy: JoinPolicy,
    pub orgs: Vec<Org>,
    pub misc: Misc,
    pub sig: [u8; 64],
}

impl Treaty {
    /// Unsigned structure. Genesis hashes are defined over the same structure
    /// with field 1 set to 32 zero bytes (§4.4).
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.room_id.to_vec())),
            (2, Value::Bytes(self.owner.to_vec())),
            (3, Value::Uint(self.epoch)),
            (
                4,
                Value::Array(self.members.iter().map(Member::to_value).collect()),
            ),
            (
                5,
                Value::Array(self.access_points.iter().map(ApDecl::to_value).collect()),
            ),
            (6, self.join_policy.to_value()),
            (
                7,
                Value::Array(
                    self.orgs
                        .iter()
                        .map(|o| {
                            Value::int_map(vec![
                                (0, Value::Bytes(o.pubkey.to_vec())),
                                (1, Value::Text(o.name.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (8, self.misc.to_value()),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    /// room_id = SHA-256(canonical(genesis treaty without sig, field 1 zeroed)).
    pub fn compute_room_id(&self) -> Result<[u8; 32], Error> {
        let mut v = self.unsigned_value();
        if let Value::Map(entries) = &mut v {
            for (k, val) in entries.iter_mut() {
                if matches!(k, Value::Uint(1)) {
                    *val = Value::Bytes(vec![0; 32]);
                }
            }
        }
        let bytes = cbor::to_bytes(&v)?;
        Ok(sha256(&bytes))
    }

    pub fn is_genesis(&self) -> bool {
        self.room_id == [0u8; 32]
    }

    /// Turn a produced treaty into genesis: computes and writes the room id.
    pub fn seal_genesis(&mut self) -> Result<[u8; 32], Error> {
        if !self.is_genesis() {
            return Err(Error::BadField("room_id already set"));
        }
        let id = self.compute_room_id()?;
        self.room_id = id;
        Ok(id)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(9), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let members = v
            .get(4)
            .and_then(Value::as_array)
            .ok_or(Error::BadField("members"))?
            .iter()
            .map(Member::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let access_points = v
            .get(5)
            .and_then(Value::as_array)
            .ok_or(Error::BadField("ap_decls"))?
            .iter()
            .map(ApDecl::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let orgs = match v.get(7).and_then(Value::as_array) {
            None => Vec::new(),
            Some(items) => items
                .iter()
                .map(|o| {
                    Ok(Org {
                        pubkey: fixed32(o.get(0).ok_or(Error::BadField("org.pubkey"))?)?,
                        name: o
                            .get(1)
                            .and_then(Value::as_text)
                            .ok_or(Error::BadField("org.name"))?
                            .to_string(),
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
        };
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            room_id: fixed32(v.get(1).ok_or(Error::BadField("room_id"))?)?,
            owner: fixed32(v.get(2).ok_or(Error::BadField("owner"))?)?,
            epoch: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("epoch"))?,
            members,
            access_points,
            join_policy: JoinPolicy::from_value(v.get(6).ok_or(Error::BadField("join_policy"))?)?,
            orgs,
            misc: Misc::from_value(v.get(8).ok_or(Error::BadField("misc"))?)?,
            sig: fixed64(v.get(9).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn sign(&mut self, owner: &SigningKey) -> Result<(), Error> {
        if self.owner != [0u8; 32] && self.owner != owner.verifying_key().to_bytes() {
            return Err(Error::BadField("owner key mismatch"));
        }
        self.owner = owner.verifying_key().to_bytes();
        self.sig = owner.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Structural checks that hold for every revision.
    pub fn validate(&self) -> Result<(), Error> {
        let owners = self.members.iter().filter(|m| m.role == ROLE_OWNER).count();
        if owners != 1 {
            return Err(Error::OwnerNotUnique);
        }
        if !self
            .members
            .iter()
            .any(|m| m.identity == self.owner && m.role == ROLE_OWNER)
        {
            return Err(Error::OwnerMissing);
        }
        for m in &self.members {
            if m.role > ROLE_OBSERVER {
                return Err(Error::BadRole(m.role));
            }
        }
        if self.access_points.is_empty() {
            return Err(Error::EmptyApSet);
        }
        if self.misc.name.len() > MAX_ROOM_NAME_BYTES {
            return Err(Error::NameTooLong(self.misc.name.len()));
        }
        let member_ids: Vec<[u8; 32]> = self.members.iter().map(|m| m.identity).collect();
        for a in &self.join_policy.approvers {
            if !member_ids.contains(a) {
                return Err(Error::ApproverNotMember);
            }
        }
        Ok(())
    }

    /// Verify the owner signature and the structural rules. Works for every
    /// revision: only the genesis treaty's content hashes to `room_id`.
    pub fn verify(&self) -> Result<(), Error> {
        verify(&self.owner, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)?;
        self.validate()
    }

    /// Additionally require `room_id` to be the hash of this content. Only the
    /// genesis treaty satisfies this; revisions carry the id unchanged.
    pub fn verify_genesis(&self) -> Result<(), Error> {
        self.verify()?;
        if self.room_id != self.compute_room_id()? {
            return Err(Error::RoomIdMismatch);
        }
        Ok(())
    }

    pub fn role_of(&self, identity: &[u8; 32]) -> Option<u64> {
        self.members
            .iter()
            .find(|m| &m.identity == identity)
            .map(|m| m.role)
    }

    pub fn is_member(&self, identity: &[u8; 32]) -> bool {
        self.role_of(identity).is_some()
    }

    /// §6.1 misc key 2: the room's shared name. Empty means unnamed.
    pub fn room_name(&self) -> &str {
        &self.misc.name
    }

    /// Set the shared room name. The caller still has to re-sign and publish;
    /// this only writes the field and enforces the §6.1 length ceiling.
    pub fn set_room_name(&mut self, name: &str) -> Result<(), Error> {
        if name.len() > MAX_ROOM_NAME_BYTES {
            return Err(Error::NameTooLong(name.len()));
        }
        self.misc.name = name.to_string();
        Ok(())
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte value"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte value"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("64-byte signature"))?
        .try_into()
        .map_err(|_| Error::BadField("64-byte signature"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn genesis(owner: u8) -> Treaty {
        Treaty {
            version: 0,
            room_id: [0; 32],
            owner: key(owner).verifying_key().to_bytes(),
            epoch: 0,
            members: vec![Member {
                identity: key(owner).verifying_key().to_bytes(),
                role: ROLE_OWNER,
                joined_at: 100,
                invited_by: key(owner).verifying_key().to_bytes(),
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
                apply_ttl: 7 * 86_400,
                on_close: 0,
            },
            orgs: vec![],
            misc: Misc {
                media_threshold_bytes: DEFAULT_MEDIA_THRESHOLD,
                report_recipients: vec![],
                name: String::new(),
            },
            sig: [0; 64],
        }
    }

    #[test]
    fn genesis_seals_id_and_verifies() {
        let mut t = genesis(1);
        let id = t.seal_genesis().unwrap();
        t.sign(&key(1)).unwrap();
        assert_eq!(t.room_id, id);
        assert!(t.verify_genesis().is_ok());

        let round = Treaty::from_bytes(&t.to_bytes().unwrap()).unwrap();
        assert_eq!(round, t);
        assert!(round.verify_genesis().is_ok());
    }

    #[test]
    fn sealing_is_deterministic_and_ignores_room_id_field() {
        let mut a = genesis(1);
        let mut b = genesis(1);
        assert_eq!(a.seal_genesis().unwrap(), b.seal_genesis().unwrap());
        // Same content, different room_id field => same hash.
        b.room_id = [0xff; 32];
        assert_eq!(a.compute_room_id().unwrap(), b.compute_room_id().unwrap());
    }

    #[test]
    fn tampered_room_id_is_rejected() {
        let mut t = genesis(1);
        t.seal_genesis().unwrap();
        t.sign(&key(1)).unwrap();
        t.room_id = [9; 32];
        // Tampering alone breaks the signature first.
        assert!(matches!(t.verify(), Err(Error::BadSignature)));
        // Re-signing makes the signature valid but the id still cannot match.
        t.sign(&key(1)).unwrap();
        assert!(t.verify().is_ok());
        assert!(matches!(t.verify_genesis(), Err(Error::RoomIdMismatch)));
    }

    #[test]
    fn revision_keeps_room_id_and_epoch_grows() {
        let mut t = genesis(1);
        t.seal_genesis().unwrap();
        t.sign(&key(1)).unwrap();
        let id = t.room_id;
        t.version = 1;
        t.epoch = 1;
        t.members.push(Member {
            identity: key(2).verifying_key().to_bytes(),
            role: ROLE_MEMBER,
            joined_at: 200,
            invited_by: t.owner,
        });
        t.sign(&key(1)).unwrap();
        assert_eq!(t.room_id, id);
        // room_id no longer hashes this content: that is correct, the id is
        // fixed by genesis and revisions carry it unchanged.
        assert!(t.verify().is_ok());
        assert!(matches!(t.verify_genesis(), Err(Error::RoomIdMismatch)));
    }

    #[test]
    fn structural_rules() {
        let mut t = genesis(1);
        t.seal_genesis().unwrap();
        // Two owners: rejected.
        t.members.push(Member {
            identity: key(2).verifying_key().to_bytes(),
            role: ROLE_OWNER,
            joined_at: 100,
            invited_by: t.owner,
        });
        assert!(matches!(t.validate(), Err(Error::OwnerNotUnique)));

        let mut t = genesis(1);
        t.seal_genesis().unwrap();
        t.join_policy.approvers = vec![key(3).verifying_key().to_bytes()];
        assert!(matches!(t.validate(), Err(Error::ApproverNotMember)));

        let mut t = genesis(1);
        t.access_points.clear();
        assert!(matches!(t.validate(), Err(Error::EmptyApSet)));
    }

    #[test]
    fn roles_and_membership() {
        let mut t = genesis(1);
        t.seal_genesis().unwrap();
        let owner = t.owner;
        assert_eq!(t.role_of(&owner), Some(ROLE_OWNER));
        assert!(t.is_member(&owner));
        assert!(!t.is_member(&[0; 32]));
    }

    #[test]
    fn room_name_roundtrips_and_is_signed() {
        let mut t = genesis(1);
        t.set_room_name("周末徒步").unwrap();
        t.seal_genesis().unwrap();
        t.sign(&key(1)).unwrap();
        assert!(t.verify_genesis().is_ok());

        let round = Treaty::from_bytes(&t.to_bytes().unwrap()).unwrap();
        assert_eq!(round.room_name(), "周末徒步");
        assert_eq!(round, t);
        assert!(round.verify_genesis().is_ok());

        // The name sits inside the signed domain: renaming without re-signing
        // breaks the signature, which is what makes a non-owner rename fail.
        let mut tampered = round;
        tampered.misc.name = "别人的名字".into();
        assert!(matches!(tampered.verify(), Err(Error::BadSignature)));
        // Even re-encoded as a valid revision, the id is fixed by genesis.
        tampered.version += 1;
        tampered.sign(&key(1)).unwrap();
        assert!(tampered.verify().is_ok());
        assert!(matches!(
            tampered.verify_genesis(),
            Err(Error::RoomIdMismatch)
        ));
    }

    #[test]
    fn unnamed_treaty_reencodes_byte_identically_and_decodes_without_name() {
        // A treaty written before §6.1 gained misc key 2: the key is absent, so
        // the bytes a pre-name client produced still verify and re-encode.
        let mut t = genesis(1);
        t.seal_genesis().unwrap();
        t.sign(&key(1)).unwrap();
        let raw = t.to_bytes().unwrap();
        let decoded = Treaty::from_bytes(&raw).unwrap();
        assert_eq!(decoded.room_name(), "");
        assert_eq!(decoded.to_bytes().unwrap(), raw);
        assert!(decoded.verify_genesis().is_ok());

        // An explicit two-key misc decodes the same way.
        let value = cbor::decode(&raw).unwrap();
        let misc = value.get(8).unwrap();
        assert!(misc.get(2).is_none());
        assert_eq!(Misc::from_value(misc).unwrap().name, "");
    }

    #[test]
    fn room_name_length_is_bounded() {
        let mut t = genesis(1);
        assert!(matches!(
            t.set_room_name(&"x".repeat(MAX_ROOM_NAME_BYTES + 1)),
            Err(Error::NameTooLong(_))
        ));
        t.set_room_name(&"x".repeat(MAX_ROOM_NAME_BYTES)).unwrap();
        assert!(t.validate().is_ok());
        // A treaty carrying an over-long name (from a hostile or future writer)
        // fails the structural check, not just the setter.
        t.misc.name = "x".repeat(MAX_ROOM_NAME_BYTES + 1);
        assert!(matches!(t.validate(), Err(Error::NameTooLong(_))));
    }
}
