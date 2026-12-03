//! Treaty revisions and commit binding (protocol-00 §6.3–§6.4).
//!
//! A commit without its policy event is the dangerous half-state: MLS has
//! removed someone while the treaty still lists them (or the reverse). The
//! binding rule is deliberately mechanical:
//!
//!   * the commit payload references the policy event id,
//!   * the policy event carries the full new treaty and its epoch,
//!   * the treaty epoch equals the policy epoch,
//!   * the policy event was written by the treaty owner.
//!
//! Anything else is rejected; there is no "close enough" path (§6.4).

use crate::cbor::{self, Value};
use crate::treaty::{Treaty, ROLE_OWNER};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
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
        }
    }
}

impl std::error::Error for Error {}

/// kind=3 payload: the whole revised treaty, never a diff (§6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPayload {
    /// Canonical bytes of the revised treaty.
    pub treaty: Vec<u8>,
    pub epoch: u64,
}

impl PolicyPayload {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.treaty.clone())),
            (1, Value::Uint(self.epoch)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            treaty: v
                .get(0)
                .and_then(Value::as_bytes)
                .ok_or(Error::BadField("treaty"))?
                .to_vec(),
            epoch: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("epoch"))?,
        })
    }

    /// Parse and verify the embedded treaty.
    pub fn treaty(&self) -> Result<Treaty, BindingError> {
        let t = Treaty::from_bytes(&self.treaty).map_err(|_| BindingError::BadTreaty)?;
        t.verify().map_err(|_| BindingError::BadTreaty)?;
        Ok(t)
    }
}

/// kind=2 payload: the MLS Commit plus what it changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitPayload {
    pub mls_commit: Vec<u8>,
    /// Event id of the policy event this commit is bound to.
    pub treaty_ref: [u8; 32],
    pub removed_devices: Vec<[u8; 32]>,
    pub added_devices: Vec<[u8; 32]>,
    pub reason: Option<String>,
}

impl CommitPayload {
    pub fn to_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Bytes(self.mls_commit.clone())),
            (1, Value::Bytes(self.treaty_ref.to_vec())),
            (
                2,
                Value::Array(
                    self.removed_devices
                        .iter()
                        .map(|p| Value::Bytes(p.to_vec()))
                        .collect(),
                ),
            ),
            (
                3,
                Value::Array(
                    self.added_devices
                        .iter()
                        .map(|p| Value::Bytes(p.to_vec()))
                        .collect(),
                ),
            ),
        ];
        if let Some(r) = &self.reason {
            entries.push((4, Value::Text(r.clone())));
        }
        Value::int_map(entries)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            mls_commit: v
                .get(0)
                .and_then(Value::as_bytes)
                .ok_or(Error::BadField("mls_commit"))?
                .to_vec(),
            treaty_ref: fixed32(v.get(1).ok_or(Error::BadField("treaty_ref"))?)?,
            removed_devices: v
                .get(2)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("removed_devices"))?
                .iter()
                .map(fixed32)
                .collect::<Result<Vec<_>, _>>()?,
            added_devices: v
                .get(3)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("added_devices"))?
                .iter()
                .map(fixed32)
                .collect::<Result<Vec<_>, _>>()?,
            reason: match v.get(4) {
                None => None,
                Some(r) => Some(r.as_text().ok_or(Error::BadField("reason"))?.to_string()),
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingError {
    /// commit.treaty_ref does not name this policy event.
    TreatyHashMismatch,
    /// Policy epoch and treaty epoch disagree.
    EpochMismatch { policy: u64, treaty: u64 },
    /// The policy event was not written by the treaty owner.
    OwnerRequired,
    /// The embedded treaty bytes do not parse or do not verify.
    BadTreaty,
}

impl std::fmt::Display for BindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BindingError::TreatyHashMismatch => write!(f, "commit does not reference this policy"),
            BindingError::EpochMismatch { policy, treaty } => {
                write!(f, "epoch mismatch: policy {policy}, treaty {treaty}")
            }
            BindingError::OwnerRequired => write!(f, "policy event not signed by owner"),
            BindingError::BadTreaty => write!(f, "embedded treaty invalid"),
        }
    }
}

impl std::error::Error for BindingError {}

impl BindingError {
    /// Maps to the error codes of §13.
    pub fn code(&self) -> crate::ErrorCode {
        use crate::ErrorCode::*;
        match self {
            BindingError::TreatyHashMismatch | BindingError::BadTreaty => BadEncoding,
            BindingError::EpochMismatch { .. } => EpochMismatch,
            BindingError::OwnerRequired => OwnerRequired,
        }
    }
}

/// Validate that `commit` belongs to the policy event `policy_event_id`
/// written by `policy_writer`, and return the new treaty.
pub fn check_binding(
    commit: &CommitPayload,
    policy_event_id: &[u8; 32],
    policy: &PolicyPayload,
    policy_writer: &[u8; 32],
) -> Result<Treaty, BindingError> {
    if &commit.treaty_ref != policy_event_id {
        return Err(BindingError::TreatyHashMismatch);
    }
    let treaty = policy.treaty()?;
    if treaty.epoch != policy.epoch {
        return Err(BindingError::EpochMismatch {
            policy: policy.epoch,
            treaty: treaty.epoch,
        });
    }
    if &treaty.owner != policy_writer {
        return Err(BindingError::OwnerRequired);
    }
    // Owner must remain the owner role in the revised treaty.
    if treaty.role_of(&treaty.owner) != Some(ROLE_OWNER) {
        return Err(BindingError::BadTreaty);
    }
    Ok(treaty)
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte value"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte value"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::treaty::{
        ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
    };
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn genesis(owner_seed: u8) -> Treaty {
        let owner = key(owner_seed).verifying_key().to_bytes();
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
            },
            sig: [0; 64],
        };
        t.seal_genesis().unwrap();
        t.sign(&key(owner_seed)).unwrap();
        t
    }

    #[test]
    fn payload_roundtrips() {
        let p = PolicyPayload {
            treaty: vec![1, 2, 3],
            epoch: 2,
        };
        assert_eq!(
            PolicyPayload::from_bytes(&p.to_bytes().unwrap()).unwrap(),
            p
        );
        let c = CommitPayload {
            mls_commit: vec![9; 10],
            treaty_ref: [4; 32],
            removed_devices: vec![[5; 32]],
            added_devices: vec![],
            reason: Some("left".into()),
        };
        assert_eq!(
            CommitPayload::from_bytes(&c.to_bytes().unwrap()).unwrap(),
            c
        );
    }

    fn bound_pair(
        owner_seed: u8,
        new_epoch: u64,
    ) -> (CommitPayload, [u8; 32], PolicyPayload, [u8; 32]) {
        let mut t = genesis(owner_seed);
        t.epoch = new_epoch;
        t.version += 1;
        t.members.push(Member {
            identity: key(2).verifying_key().to_bytes(),
            role: ROLE_MEMBER,
            joined_at: 200,
            invited_by: t.owner,
        });
        t.sign(&key(owner_seed)).unwrap();
        let policy = PolicyPayload {
            treaty: t.to_bytes().unwrap(),
            epoch: new_epoch,
        };
        let policy_event_id = [0x42; 32]; // event ids are not modelled here
        let commit = CommitPayload {
            mls_commit: vec![0xee; 16],
            treaty_ref: policy_event_id,
            removed_devices: vec![],
            added_devices: vec![key(2).verifying_key().to_bytes()],
            reason: None,
        };
        (commit, policy_event_id, policy, t.owner)
    }

    #[test]
    fn happy_path_returns_new_treaty() {
        let (commit, id, policy, owner) = bound_pair(1, 1);
        let t = check_binding(&commit, &id, &policy, &owner).unwrap();
        assert_eq!(t.epoch, 1);
        assert!(t.is_member(&key(2).verifying_key().to_bytes()));
    }

    #[test]
    fn mismatched_reference_is_rejected() {
        let (commit, _id, policy, owner) = bound_pair(1, 1);
        let err = check_binding(&commit, &[0x43; 32], &policy, &owner).unwrap_err();
        assert_eq!(err, BindingError::TreatyHashMismatch);
        assert_eq!(err.code(), crate::ErrorCode::BadEncoding);
    }

    #[test]
    fn epoch_disagreement_is_rejected() {
        let (commit, id, mut policy, owner) = bound_pair(1, 1);
        policy.epoch = 2;
        let err = check_binding(&commit, &id, &policy, &owner).unwrap_err();
        assert!(matches!(err, BindingError::EpochMismatch { .. }));
        assert_eq!(err.code(), crate::ErrorCode::EpochMismatch);
    }

    #[test]
    fn non_owner_policy_is_rejected() {
        let (commit, id, policy, _owner) = bound_pair(1, 1);
        let err =
            check_binding(&commit, &id, &policy, &key(2).verifying_key().to_bytes()).unwrap_err();
        assert_eq!(err, BindingError::OwnerRequired);
        assert_eq!(err.code(), crate::ErrorCode::OwnerRequired);
    }

    #[test]
    fn unsigned_treaty_is_rejected() {
        let (commit, id, policy, owner) = bound_pair(1, 1);
        let mut t = Treaty::from_bytes(&policy.treaty).unwrap();
        t.sig[0] ^= 1; // corrupt the owner signature
        let bad = PolicyPayload {
            treaty: t.to_bytes().unwrap(),
            epoch: 1,
        };
        assert_eq!(
            check_binding(&commit, &id, &bad, &owner).unwrap_err(),
            BindingError::BadTreaty
        );
    }
}
