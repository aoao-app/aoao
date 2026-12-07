//! Sessions (one-to-one chats) and contact cards (protocol-00 §11).
//!
//! A session has no owner, no treaty and no finalize: it is two peers, three
//! access points, and the same per-writer logs. Ordering is causal only.

use crate::cbor::{self, Value};
use crate::identity::verify;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// Three access points per session (§11.1).
pub const AP_SET_LEN: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    ApSetLen(usize),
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
            Error::ApSetLen(n) => write!(f, "ap_set has {n} entries, exactly 3 required"),
        }
    }
}

impl std::error::Error for Error {}

/// session_id = SHA-256(sorted(a, b) concatenated) (§11.1).
pub fn session_id(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(lo);
    h.update(hi);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub session_id: [u8; 32],
    pub a: [u8; 32],
    pub b: [u8; 32],
    pub created_at: u64,
    /// Exactly three endpoints, at least a reachable pair (§11.1).
    pub ap_set: Vec<Vec<u8>>,
}

impl Session {
    pub fn new(
        a: [u8; 32],
        b: [u8; 32],
        created_at: u64,
        ap_set: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        if ap_set.len() != AP_SET_LEN {
            return Err(Error::ApSetLen(ap_set.len()));
        }
        Ok(Self {
            session_id: session_id(&a, &b),
            a,
            b,
            created_at,
            ap_set,
        })
    }

    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.session_id.to_vec())),
            (1, Value::Bytes(self.a.to_vec())),
            (2, Value::Bytes(self.b.to_vec())),
            (3, Value::Uint(self.created_at)),
            (
                4,
                Value::Array(self.ap_set.iter().cloned().map(Value::Bytes).collect()),
            ),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let stored_id: [u8; 32] = fixed32(v.get(0).ok_or(Error::BadField("session_id"))?)?;
        let a = fixed32(v.get(1).ok_or(Error::BadField("a"))?)?;
        let b = fixed32(v.get(2).ok_or(Error::BadField("b"))?)?;
        let created_at = v
            .get(3)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("created_at"))?;
        let ap_set = v
            .get(4)
            .and_then(Value::as_array)
            .ok_or(Error::BadField("ap_set"))?
            .iter()
            .map(|e| {
                e.as_bytes()
                    .map(|b| b.to_vec())
                    .ok_or(Error::BadField("ap_set entry"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ap_set.len() != AP_SET_LEN {
            return Err(Error::ApSetLen(ap_set.len()));
        }
        // The id must match the parties; otherwise a forged object could point
        // at someone else's session.
        if stored_id != session_id(&a, &b) {
            return Err(Error::BadField("session_id mismatch"));
        }
        Ok(Self {
            session_id: stored_id,
            a,
            b,
            created_at,
            ap_set,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }
}

/// Negotiation events (§11.1): direct messages that agree on the session's
/// three access points before either side stores a session.
///
/// The shape follows ICE's gather → exchange → check → nominate model
/// (RFC 8445): the proposer fixes the candidate set in an offer, the responder
/// runs reachability checks over every pair, and only then answers with the
/// same set. Regular nomination, not "first successful check wins": all pairs
/// are checked before the answer is decided, so the result does not depend on
/// which query returned first.
pub const KIND_SESSION_OFFER: u64 = 22;
pub const KIND_SESSION_ANSWER: u64 = 23;

/// Answer reasons: 0 ok, 1 no reachable pair, 2 set does not name us,
/// 3 conflicting set already agreed.
pub const ANSWER_OK: u64 = 0;
pub const ANSWER_UNREACHABLE: u64 = 1;
pub const ANSWER_STALE: u64 = 2;
pub const ANSWER_CONFLICT: u64 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOffer {
    pub session_id: [u8; 32],
    pub proposer: [u8; 32],
    pub responder: [u8; 32],
    /// Exactly three endpoint hints, in preference order.
    pub ap_set: Vec<Vec<u8>>,
    /// Binds the answer to this offer; makes a replayed offer harmless.
    pub nonce: [u8; 32],
    pub created_at: u64,
}

impl SessionOffer {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.session_id.to_vec())),
            (1, Value::Bytes(self.proposer.to_vec())),
            (2, Value::Bytes(self.responder.to_vec())),
            (
                3,
                Value::Array(self.ap_set.iter().cloned().map(Value::Bytes).collect()),
            ),
            (4, Value::Bytes(self.nonce.to_vec())),
            (5, Value::Uint(self.created_at)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        let ap_set = v
            .get(3)
            .and_then(Value::as_array)
            .ok_or(Error::BadField("ap_set"))?
            .iter()
            .map(|e| {
                e.as_bytes()
                    .map(|b| b.to_vec())
                    .ok_or(Error::BadField("ap_set entry"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ap_set.len() != AP_SET_LEN {
            return Err(Error::ApSetLen(ap_set.len()));
        }
        let offer = Self {
            session_id: fixed32(v.get(0).ok_or(Error::BadField("session_id"))?)?,
            proposer: fixed32(v.get(1).ok_or(Error::BadField("proposer"))?)?,
            responder: fixed32(v.get(2).ok_or(Error::BadField("responder"))?)?,
            ap_set,
            nonce: fixed32(v.get(4).ok_or(Error::BadField("nonce"))?)?,
            created_at: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("created_at"))?,
        };
        // The id must name exactly these two parties.
        if offer.session_id != session_id(&offer.proposer, &offer.responder) {
            return Err(Error::BadField("session_id mismatch"));
        }
        Ok(offer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionAnswer {
    pub session_id: [u8; 32],
    pub nonce: [u8; 32],
    pub accepted: bool,
    /// `ANSWER_*`; 0 when accepted.
    pub reason: u64,
    /// The set the responder agreed to, when accepted.
    pub ap_set: Vec<Vec<u8>>,
    pub created_at: u64,
}

impl SessionAnswer {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.session_id.to_vec())),
            (1, Value::Bytes(self.nonce.to_vec())),
            (2, Value::Uint(u64::from(self.accepted))),
            (3, Value::Uint(self.reason)),
            (
                4,
                Value::Array(self.ap_set.iter().cloned().map(Value::Bytes).collect()),
            ),
            (5, Value::Uint(self.created_at)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        let ap_set = v
            .get(4)
            .and_then(Value::as_array)
            .ok_or(Error::BadField("ap_set"))?
            .iter()
            .map(|e| {
                e.as_bytes()
                    .map(|b| b.to_vec())
                    .ok_or(Error::BadField("ap_set entry"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            session_id: fixed32(v.get(0).ok_or(Error::BadField("session_id"))?)?,
            nonce: fixed32(v.get(1).ok_or(Error::BadField("nonce"))?)?,
            accepted: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("accepted"))?
                != 0,
            reason: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("reason"))?,
            ap_set,
            created_at: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("created_at"))?,
        })
    }
}

/// True if at least two entries of `ap_set` are mutually reachable (§11.1).
///
/// `reachable(x, y)` is whatever the transport layer can establish: direct
/// delivery or an established peer edge. Symmetry is assumed, not checked.
pub fn has_reachable_pair<F>(ap_set: &[Vec<u8>], reachable: F) -> bool
where
    F: Fn(&[u8], &[u8]) -> bool,
{
    for i in 0..ap_set.len() {
        for j in (i + 1)..ap_set.len() {
            if reachable(&ap_set[i], &ap_set[j]) {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactCard {
    pub member: [u8; 32],
    /// Home access points, anchor first. Distributed by relationship only.
    pub home_ap_endpoints: Vec<Vec<u8>>,
    pub push_endpoint: Option<Vec<u8>>,
    pub version: u64,
    pub updated_at: u64,
    /// MLS KeyPackage (§8.3), so a peer can add this device to a room without
    /// a separate out-of-band exchange. Absent before MLS is set up.
    pub key_package: Option<Vec<u8>>,
    /// Field 9: a self-signed [`crate::profile::Profile`] describing the member
    /// behind this card. The card carries the profile so a peer learns a
    /// display name and avatar from the same exchange that teaches it the home
    /// access points. Optional: cards written before this field existed still
    /// parse and verify.
    ///
    /// The profile is inside the card's signed domain, so a card cannot be
    /// taken apart and given somebody else's profile; the profile keeps its own
    /// signature as well, which is what [`ContactCard::profile`] checks.
    pub profile_raw: Option<Vec<u8>>,
    pub sig: [u8; 64],
}

impl ContactCard {
    pub fn unsigned_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Bytes(self.member.to_vec())),
            (
                1,
                Value::Array(
                    self.home_ap_endpoints
                        .iter()
                        .cloned()
                        .map(Value::Bytes)
                        .collect(),
                ),
            ),
            (3, Value::Uint(self.version)),
            (4, Value::Uint(self.updated_at)),
        ];
        if let Some(p) = &self.push_endpoint {
            entries.push((2, Value::Bytes(p.clone())));
        }
        if let Some(kp) = &self.key_package {
            entries.push((8, Value::Bytes(kp.clone())));
        }
        if let Some(p) = &self.profile_raw {
            entries.push((9, Value::Bytes(p.clone())));
        }
        Value::int_map(entries)
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(5), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            member: fixed32(v.get(0).ok_or(Error::BadField("member"))?)?,
            home_ap_endpoints: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("home_ap_endpoints"))?
                .iter()
                .map(|e| {
                    e.as_bytes()
                        .map(|b| b.to_vec())
                        .ok_or(Error::BadField("home_ap_endpoints entry"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            push_endpoint: match v.get(2) {
                None => None,
                Some(x) => Some(
                    x.as_bytes()
                        .ok_or(Error::BadField("push_endpoint"))?
                        .to_vec(),
                ),
            },
            version: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            updated_at: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("updated_at"))?,
            key_package: match v.get(8) {
                None => None,
                Some(x) => Some(x.as_bytes().ok_or(Error::BadField("key_package"))?.to_vec()),
            },
            profile_raw: match v.get(9) {
                None => None,
                Some(x) => Some(x.as_bytes().ok_or(Error::BadField("profile"))?.to_vec()),
            },
            sig: fixed64(v.get(5).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn sign(&mut self, member: &SigningKey) -> Result<(), Error> {
        self.member = member.verifying_key().to_bytes();
        self.sig = member.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self) -> Result<(), Error> {
        verify(&self.member, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }

    /// A card is stale once a newer version is seen for the same member.
    pub fn is_newer_than(&self, other: &ContactCard) -> bool {
        self.version > other.version
    }

    /// The carried profile, but only when it verifies and belongs to the card's
    /// member. Both checks matter: the profile's own signature proves its
    /// author, the member comparison proves the card did not carry somebody
    /// else's profile. A malformed or foreign profile reads as `None`, so a
    /// card stays usable for delivery even when its display data is bad.
    pub fn profile(&self) -> Option<crate::profile::Profile> {
        let raw = self.profile_raw.as_ref()?;
        let profile = crate::profile::Profile::from_bytes(raw).ok()?;
        if profile.member != self.member || profile.verify().is_err() {
            return None;
        }
        Some(profile)
    }
}

/// Session commit conflicts are resolved by the smaller commit hash (§11.2);
/// this is the whole ordering rule, since there is no quorum.
pub fn session_commit_winner(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    if left <= right {
        left
    } else {
        right
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte key"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte key"))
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

    #[test]
    fn session_id_is_symmetric() {
        let (a, b) = ([1; 32], [2; 32]);
        assert_eq!(session_id(&a, &b), session_id(&b, &a));
        assert_ne!(session_id(&a, &b), session_id(&a, &[3; 32]));
    }

    #[test]
    fn session_requires_three_aps_and_matching_id() {
        let a = [1; 32];
        let b = [2; 32];
        let s = Session::new(a, b, 5, vec![vec![1], vec![2], vec![3]]).unwrap();
        let back = Session::from_bytes(&s.to_bytes().unwrap()).unwrap();
        assert_eq!(back, s);

        assert!(matches!(
            Session::new(a, b, 5, vec![vec![1], vec![2]]),
            Err(Error::ApSetLen(2))
        ));

        let mut v = s.to_value();
        if let Value::Map(entries) = &mut v {
            for (k, val) in entries.iter_mut() {
                if matches!(k, Value::Uint(0)) {
                    *val = Value::Bytes(vec![0xee; 32]);
                }
            }
        }
        assert!(matches!(
            Session::from_value(&v),
            Err(Error::BadField("session_id mismatch"))
        ));
    }

    #[test]
    fn reachable_pair_logic() {
        let set = vec![vec![1u8], vec![2], vec![3]];
        assert!(has_reachable_pair(&set, |a, b| a == [1] && b == [2]));
        assert!(!has_reachable_pair(&set, |_, _| false));
        assert!(!has_reachable_pair(&[vec![1], vec![2]], |a, b| a == [1] && b == [9]));
    }

    #[test]
    fn contact_card_signs_and_verifies() {
        let mut card = ContactCard {
            member: [0; 32],
            home_ap_endpoints: vec![vec![0xaa; 32], vec![0xbb; 32]],
            push_endpoint: None,
            version: 1,
            updated_at: 100,
            key_package: None,
            profile_raw: None,
            sig: [0; 64],
        };
        card.sign(&key(1)).unwrap();
        assert!(card.verify().is_ok());

        let mut tampered = card.clone();
        tampered.version = 2;
        assert!(matches!(tampered.verify(), Err(Error::BadSignature)));

        let round = ContactCard::from_bytes(&card.to_bytes().unwrap()).unwrap();
        assert_eq!(round, card);
        assert!(round.is_newer_than(&ContactCard {
            version: 0,
            ..round.clone()
        }));
    }

    #[test]
    fn contact_card_field_nine_carries_a_verified_profile() {
        use crate::profile::{Avatar, Profile};
        let member = key(4);
        let mut profile = Profile {
            version: 1,
            member: member.verifying_key().to_bytes(),
            display_name: "小明".into(),
            avatar: Some(Avatar {
                object_hash: [7; 32],
                mime: "image/png".into(),
                size: 2048,
            }),
            orgs: Vec::new(),
            updated_at: 100,
            sig: [0; 64],
        };
        profile.sign(&member).unwrap();
        let mut card = ContactCard {
            member: [0; 32],
            home_ap_endpoints: vec![vec![0xaa; 32]],
            push_endpoint: None,
            version: 1,
            updated_at: 100,
            key_package: None,
            profile_raw: Some(profile.to_bytes().unwrap()),
            sig: [0; 64],
        };
        card.sign(&member).unwrap();
        assert!(card.verify().is_ok());
        assert_eq!(card.profile().as_ref(), Some(&profile));

        // A card whose field 9 is somebody else's profile verifies (the card
        // signature covers the bytes) but must not surface that profile.
        let mut foreign = card.clone();
        let mut other = profile.clone();
        other.member = key(5).verifying_key().to_bytes();
        other.sign(&key(5)).unwrap();
        foreign.profile_raw = Some(other.to_bytes().unwrap());
        foreign.sign(&member).unwrap();
        assert!(foreign.profile().is_none());

        // Field 9 is inside the signed domain: swapping it breaks the card.
        let mut swapped = card.clone();
        swapped.profile_raw = None;
        assert!(matches!(swapped.verify(), Err(Error::BadSignature)));

        // Cards without field 9 still parse and verify.
        let mut bare = card.clone();
        bare.profile_raw = None;
        bare.sign(&member).unwrap();
        let round = ContactCard::from_bytes(&bare.to_bytes().unwrap()).unwrap();
        assert_eq!(round.profile_raw, None);
        assert_eq!(round.profile(), None);
        assert!(round.verify().is_ok());
    }

    #[test]
    fn session_commit_conflict_takes_smaller_hash() {
        assert_eq!(session_commit_winner([2; 32], [1; 32]), [1; 32]);
        assert_eq!(session_commit_winner([1; 32], [2; 32]), [1; 32]);
    }
}
