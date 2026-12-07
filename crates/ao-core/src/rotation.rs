//! Access point rotation: the local phase machine and its kind=17 payloads.
//!
//! Rotation changes which access points a room delegates, never who peers with
//! whom, and never involves handing over a secret — access points hold no room
//! key and are not the only copy. The phases are borrowed from etcd learner
//! and Raft joint consensus:
//!
//! ```text
//! proposed -> learner -> joint -> switched
//!                        \-----> rolled_back (abort event for this proposal)
//! ```
//!
//! The effective point is advanced by the log, not by a local clock (§6.7,
//! decision 74): a committed treaty at a new epoch reaches us as
//! [`Rotation::switch_by_commit`], and a cancellation reaches us as an
//! [`RotationEvent::Abort`] carrying our proposal id. [`Rotation::tick`] only
//! raises [`Rotation::expired_alert`] once joint has been open for
//! [`JOINT_TIMEOUT_SECS`]; it never changes a phase, because a local timeout
//! must not decide safety. One node at a time: a proposal swaps exactly one
//! access point.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::cbor::{self, Value};
use crate::identity;

/// Joint phase alert threshold: past this, the room warns that joint has been
/// open for 72 hours. It is only an alert (§6.7, decision 74).
pub const JOINT_TIMEOUT_SECS: u64 = 72 * 3600;

/// kind=17 payload type: proposal.
pub const ROTATION_PROPOSE: u64 = 0;
/// kind=17 payload type: a new access point reports it caught up.
pub const ROTATION_READY: u64 = 1;
/// kind=17 payload type: a current access point acknowledges readiness.
pub const ROTATION_READY_ACK: u64 = 2;
/// kind=17 payload type: joint entered.
pub const ROTATION_JOINT_ENTER: u64 = 3;
/// kind=17 payload type: proposal cancelled (§6.7).
pub const ROTATION_ABORT: u64 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationProposal {
    pub version: u64,
    pub room_id: [u8; 32],
    pub old_set: Vec<[u8; 32]>,
    pub new_set: Vec<[u8; 32]>,
    pub reason: String,
    /// After this timestamp the proposal is void.
    pub deadline: u64,
    /// Field 5. Any member may sign, not only the owner; the signature is part
    /// of the proposal id so a proposal cannot be rewritten under its id.
    pub sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposalError {
    Empty,
    SizeMismatch {
        old: usize,
        new: usize,
    },
    /// Exactly one access point may be swapped per proposal.
    NotSingleSwap,
    DuplicateAp,
    /// Proposal deadline already passed.
    DeadlinePassed,
    /// The proposal cannot be canonically encoded, so it has no id.
    Encoding(cbor::Error),
}

impl std::fmt::Display for ProposalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProposalError::Empty => write!(f, "empty access point set"),
            ProposalError::SizeMismatch { old, new } => {
                write!(f, "old set has {old}, new set has {new}")
            }
            ProposalError::NotSingleSwap => {
                write!(f, "proposal must swap exactly one access point")
            }
            ProposalError::DuplicateAp => write!(f, "duplicate access point in a set"),
            ProposalError::DeadlinePassed => write!(f, "proposal deadline passed"),
            ProposalError::Encoding(e) => write!(f, "proposal cannot be encoded: {e}"),
        }
    }
}

impl std::error::Error for ProposalError {}

impl From<cbor::Error> for ProposalError {
    fn from(e: cbor::Error) -> Self {
        ProposalError::Encoding(e)
    }
}

impl RotationProposal {
    /// Canonical body: fields 0..=5 of `propose` (§6.7).
    pub fn to_value(&self) -> Value {
        let mut entries = self.unsigned_value_entries();
        entries.push((Value::Uint(5), Value::Bytes(self.sig.to_vec())));
        Value::Map(entries)
    }

    fn unsigned_value_entries(&self) -> Vec<(Value, Value)> {
        vec![
            (Value::Uint(0), Value::Bytes(self.room_id.to_vec())),
            (
                Value::Uint(1),
                Value::Array(
                    self.old_set
                        .iter()
                        .map(|a| Value::Bytes(a.to_vec()))
                        .collect(),
                ),
            ),
            (
                Value::Uint(2),
                Value::Array(
                    self.new_set
                        .iter()
                        .map(|a| Value::Bytes(a.to_vec()))
                        .collect(),
                ),
            ),
            (Value::Uint(3), Value::Text(self.reason.clone())),
            (Value::Uint(4), Value::Uint(self.deadline)),
        ]
    }

    /// The bytes the signer signs: everything but field 5.
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&Value::Map(self.unsigned_value_entries()))?)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let value = cbor::decode(bytes).map_err(|_| Error::BadField("cbor"))?;
        Self::from_value(&value)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let mut proposal = Self {
            version: 0,
            room_id: fixed32(v.get(0).ok_or(Error::BadField("room_id"))?)?,
            old_set: ap_list(v.get(1).ok_or(Error::BadField("old_set"))?)?,
            new_set: ap_list(v.get(2).ok_or(Error::BadField("new_set"))?)?,
            reason: v
                .get(3)
                .and_then(Value::as_text)
                .ok_or(Error::BadField("reason"))?
                .to_string(),
            deadline: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("deadline"))?,
            sig: [0; 64],
        };
        // Field 5 is required by §6.7, but decoding an unsigned proposal is
        // useful (drafts in tests, and the id is still well defined); the
        // signature is the caller's to verify.
        if let Some(sig) = v.get(5) {
            proposal.sig = fixed64(sig)?;
        }
        Ok(proposal)
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), Error> {
        self.sig = key.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Check the proposal against the member the event attributes it to.
    pub fn verify(&self, signer: &[u8; 32]) -> Result<(), Error> {
        identity::verify(signer, &self.unsigned_bytes()?, &self.sig)
            .map_err(|_| Error::BadSignature)
    }

    /// `proposal_id = SHA-256(canonical(propose))`, signature included, so an
    /// abort can name exactly this proposal (§6.7).
    pub fn id(&self) -> Result<[u8; 32], cbor::Error> {
        Ok(Sha256::digest(self.to_bytes()?).into())
    }
}

impl RotationProposal {
    /// Check the proposal against the treaty's delegated set size `k`.
    pub fn validate(&self, k: usize) -> Result<(), ProposalError> {
        if self.old_set.is_empty() || self.new_set.is_empty() {
            return Err(ProposalError::Empty);
        }
        if self.old_set.len() != self.new_set.len() {
            return Err(ProposalError::SizeMismatch {
                old: self.old_set.len(),
                new: self.new_set.len(),
            });
        }
        if self.old_set.len() != k {
            return Err(ProposalError::SizeMismatch {
                old: self.old_set.len(),
                new: k,
            });
        }
        let old: HashSet<_> = self.old_set.iter().collect();
        let new: HashSet<_> = self.new_set.iter().collect();
        if old.len() != self.old_set.len() || new.len() != self.new_set.len() {
            return Err(ProposalError::DuplicateAp);
        }
        let leaving = old.difference(&new).count();
        let joining = new.difference(&old).count();
        if leaving != 1 || joining != 1 {
            return Err(ProposalError::NotSingleSwap);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadyInfo {
    pub epoch: u64,
    pub tree_size: u64,
    pub root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Proposal seen, no readiness yet.
    Proposed,
    /// Some new access points report ready; none is acknowledged yet.
    Learner,
    /// Both sets must stamp; clock started at `since`. Only an alert, never a
    /// rollback, depends on `since`.
    Joint { since: u64 },
    /// New set only, from `epoch` onward.
    Switched { epoch: u64 },
    /// An abort event cancelled this proposal; old set is authoritative again.
    RolledBack,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    WrongPhase {
        expected: &'static str,
    },
    NotInNewSet,
    NotInOldSet,
    /// Ack for a readiness report we have not seen.
    ReadyNotSeen,
    /// Ack root differs from the readiness root.
    RootMismatch,
    /// Proposal deadline passed.
    DeadlinePassed,
    /// New epoch must be strictly greater than the proposal epoch.
    EpochNotAdvanced,
    /// kind=17 payload field is missing or malformed.
    BadField(&'static str),
    /// A kind=17 body cannot be canonically encoded.
    Encoding(cbor::Error),
    /// A signed kind=17 body does not verify against its author.
    BadSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::WrongPhase { expected } => write!(f, "wrong phase, expected {expected}"),
            Error::NotInNewSet => write!(f, "access point is not in the proposed new set"),
            Error::NotInOldSet => write!(f, "acknowledger is not a current access point"),
            Error::ReadyNotSeen => write!(f, "readiness report not seen"),
            Error::RootMismatch => write!(f, "acknowledged root differs from readiness root"),
            Error::DeadlinePassed => write!(f, "proposal deadline passed"),
            Error::EpochNotAdvanced => write!(f, "new epoch does not advance the proposal epoch"),
            Error::BadField(n) => write!(f, "bad or missing rotation field: {n}"),
            Error::Encoding(e) => write!(f, "bad encoding: {e}"),
            Error::BadSignature => write!(f, "bad signature"),
        }
    }
}

impl From<cbor::Error> for Error {
    fn from(e: cbor::Error) -> Self {
        Error::Encoding(e)
    }
}

impl std::error::Error for Error {}

/// What a room must require from finalize stamps in the current phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuorumRequirement {
    /// Old set only.
    Old,
    /// Both sets must reach their own threshold (joint consensus).
    Joint,
    /// New set only.
    New,
}

#[derive(Clone, Debug)]
pub struct Rotation {
    proposal: RotationProposal,
    k: usize,
    phase: Phase,
    base_epoch: u64,
    ready: HashMap<[u8; 32], ReadyInfo>,
    acked: HashSet<[u8; 32]>,
    proposal_id: [u8; 32],
    expired_alert: bool,
}

impl Rotation {
    /// `base_epoch` is the room epoch the proposal was made in; `now` is used
    /// to reject an already-expired proposal.
    pub fn new(
        proposal: RotationProposal,
        k: usize,
        base_epoch: u64,
        now: u64,
    ) -> Result<Self, ProposalError> {
        proposal.validate(k)?;
        if now > proposal.deadline {
            return Err(ProposalError::DeadlinePassed);
        }
        let proposal_id = proposal.id()?;
        Ok(Self {
            proposal,
            k,
            phase: Phase::Proposed,
            base_epoch,
            ready: HashMap::new(),
            acked: HashSet::new(),
            proposal_id,
            expired_alert: false,
        })
    }

    pub fn proposal(&self) -> &RotationProposal {
        &self.proposal
    }

    /// `SHA-256(canonical(propose))` of this round; an abort names this value.
    pub fn proposal_id(&self) -> [u8; 32] {
        self.proposal_id
    }

    /// True once joint has been open past [`JOINT_TIMEOUT_SECS`] without a
    /// commit. Only a warning: the phase stays joint (§6.7).
    pub fn expired_alert(&self) -> bool {
        self.expired_alert
    }

    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn base_epoch(&self) -> u64 {
        self.base_epoch
    }

    /// A new access point reports it has caught up.
    pub fn ready(&mut self, ap: &[u8; 32], info: ReadyInfo) -> Result<(), Error> {
        if !self.proposal.new_set.contains(ap) {
            return Err(Error::NotInNewSet);
        }
        if !matches!(self.phase, Phase::Proposed | Phase::Learner) {
            return Err(Error::WrongPhase {
                expected: "proposed or learner",
            });
        }
        self.ready.insert(*ap, info);
        self.phase = Phase::Learner;
        Ok(())
    }

    /// A current access point acknowledges a readiness report after comparing
    /// the root. One ack per new access point is enough to enter joint.
    pub fn ack(&mut self, by: &[u8; 32], ready_ap: &[u8; 32], root: [u8; 32]) -> Result<(), Error> {
        if !self.proposal.old_set.contains(by) {
            return Err(Error::NotInOldSet);
        }
        if !matches!(self.phase, Phase::Proposed | Phase::Learner) {
            return Err(Error::WrongPhase {
                expected: "proposed or learner",
            });
        }
        let info = self.ready.get(ready_ap).ok_or(Error::ReadyNotSeen)?;
        if info.root != root {
            return Err(Error::RootMismatch);
        }
        self.acked.insert(*ready_ap);
        Ok(())
    }

    /// Access points that join by this proposal (new minus old).
    pub fn joining_set(&self) -> Vec<[u8; 32]> {
        self.proposal
            .new_set
            .iter()
            .filter(|ap| !self.proposal.old_set.contains(ap))
            .copied()
            .collect()
    }

    /// Every joining access point has at least one acknowledgement. Access
    /// points already in the old set need no readiness report.
    pub fn can_enter_joint(&self) -> bool {
        self.joining_set().iter().all(|ap| self.acked.contains(ap))
    }

    /// Enter joint; from now both sets must stamp everything.
    pub fn enter_joint(&mut self, now: u64) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Proposed | Phase::Learner) {
            return Err(Error::WrongPhase {
                expected: "proposed or learner",
            });
        }
        if !self.can_enter_joint() {
            return Err(Error::ReadyNotSeen);
        }
        self.phase = Phase::Joint { since: now };
        self.expired_alert = false;
        Ok(())
    }

    /// Timeout check; it only raises [`Self::expired_alert`] and never changes
    /// the phase. Call periodically (decision 74).
    ///
    /// A local clock cannot decide whether joint succeeded: peers that saw the
    /// commit earlier are already switched, and rolling back here would split
    /// the room. The phase moves on [`Self::switch_by_commit`] or
    /// [`Self::observe_abort`] alone.
    pub fn tick(&mut self, now: u64) -> &Phase {
        if let Phase::Joint { since } = self.phase {
            if now >= since.saturating_add(JOINT_TIMEOUT_SECS) {
                self.expired_alert = true;
            }
        }
        &self.phase
    }

    /// Atomic switch: the new epoch must advance past the base epoch.
    ///
    /// This applies a commit directly, from joint only. A deployment that
    /// learns the commit from the log uses [`Self::switch_by_commit`], which
    /// also works before joint was entered locally.
    pub fn switch(&mut self, new_epoch: u64) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Joint { .. }) {
            return Err(Error::WrongPhase { expected: "joint" });
        }
        if new_epoch <= self.base_epoch {
            return Err(Error::EpochNotAdvanced);
        }
        self.phase = Phase::Switched { epoch: new_epoch };
        self.expired_alert = false;
        Ok(())
    }

    /// Switch because a treaty commit at `new_epoch` was observed in the log
    /// (§6.7, decision 74). This is the log-driven replacement for the old
    /// local timer: the commit may arrive before every readiness report, so
    /// the switch is accepted from proposed, learner, or joint.
    ///
    /// Replaying the same commit is idempotent. A commit for an epoch that does
    /// not advance past the proposal's base epoch, or one that arrives after
    /// the round already rolled back, is rejected: the new set is not the one
    /// the room agreed to.
    pub fn switch_by_commit(&mut self, new_epoch: u64) -> Result<(), Error> {
        if new_epoch <= self.base_epoch {
            return Err(Error::EpochNotAdvanced);
        }
        match self.phase {
            Phase::Switched { epoch } if epoch == new_epoch => return Ok(()),
            Phase::Switched { .. } | Phase::RolledBack => {
                return Err(Error::WrongPhase {
                    expected: "proposed, learner or joint",
                })
            }
            Phase::Proposed | Phase::Learner | Phase::Joint { .. } => {}
        }
        self.phase = Phase::Switched { epoch: new_epoch };
        self.expired_alert = false;
        Ok(())
    }

    /// An abort event for this proposal arrived (§6.7): joint ends and the old
    /// set is authoritative again.
    ///
    /// Returns `true` when the phase moved to [`Phase::RolledBack`]. An abort
    /// naming a different proposal is ignored, and so is one that arrives after
    /// the round already settled — a late cancellation cannot undo a switch or
    /// a previous rollback. The caller verifies the abort's signature against
    /// its author before calling this ([`RotationAbort::verify`]).
    pub fn observe_abort(&mut self, proposal_id: &[u8; 32]) -> bool {
        if *proposal_id != self.proposal_id {
            return false;
        }
        if !matches!(
            self.phase,
            Phase::Proposed | Phase::Learner | Phase::Joint { .. }
        ) {
            return false;
        }
        self.phase = Phase::RolledBack;
        self.expired_alert = false;
        true
    }

    /// What finalize must satisfy right now.
    pub fn quorum_requirement(&self) -> QuorumRequirement {
        match self.phase {
            Phase::Joint { .. } => QuorumRequirement::Joint,
            Phase::Switched { .. } => QuorumRequirement::New,
            Phase::Proposed | Phase::Learner | Phase::RolledBack => QuorumRequirement::Old,
        }
    }

    /// Access points whose finalize stamps count in the current phase.
    pub fn active_sets(&self) -> (&[[u8; 32]], &[[u8; 32]]) {
        (&self.proposal.old_set, &self.proposal.new_set)
    }
}

/// kind=17 type=4 `abort` (§6.7): any member may sign it, and it cancels the
/// proposal it names.
///
/// The signature covers fields 0..=2 — proposal id, epoch, reason — and lives
/// in field 3. An abort for a different proposal id MUST be ignored, which is
/// what [`Rotation::observe_abort`] enforces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationAbort {
    pub proposal_id: [u8; 32],
    /// Epoch the abort was issued in.
    pub epoch: u64,
    pub reason: String,
    pub sig: [u8; 64],
}

impl RotationAbort {
    /// Canonical body: fields 0..=3 of `abort`.
    pub fn to_value(&self) -> Value {
        let mut entries = self.unsigned_value_entries();
        entries.push((Value::Uint(3), Value::Bytes(self.sig.to_vec())));
        Value::Map(entries)
    }

    fn unsigned_value_entries(&self) -> Vec<(Value, Value)> {
        vec![
            (Value::Uint(0), Value::Bytes(self.proposal_id.to_vec())),
            (Value::Uint(1), Value::Uint(self.epoch)),
            (Value::Uint(2), Value::Text(self.reason.clone())),
        ]
    }

    /// The bytes the signer signs: everything but field 3.
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&Value::Map(self.unsigned_value_entries()))?)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let value = cbor::decode(bytes).map_err(|_| Error::BadField("cbor"))?;
        Self::from_value(&value)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            proposal_id: fixed32(v.get(0).ok_or(Error::BadField("proposal_id"))?)?,
            epoch: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("epoch"))?,
            reason: v
                .get(2)
                .and_then(Value::as_text)
                .ok_or(Error::BadField("reason"))?
                .to_string(),
            sig: fixed64(v.get(3).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), Error> {
        self.sig = key.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Check against the signer the event attributes the abort to.
    pub fn verify(&self, signer: &[u8; 32]) -> Result<(), Error> {
        identity::verify(signer, &self.unsigned_bytes()?, &self.sig)
            .map_err(|_| Error::BadSignature)
    }
}

/// kind=17 payload (§5.2): the wire carrier for a rotation round.
///
/// The phase machine above stays wire-agnostic; this is what a deployment
/// puts into a `rotation` event. Encoding follows the same integer-keyed CBOR
/// map convention as the rest of the protocol, so unknown fields can be
/// forwarded untouched (前向兼容).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationEvent {
    Proposal(RotationProposal),
    Ready {
        ap_id: [u8; 32],
        info: ReadyInfo,
        ready_at: u64,
    },
    Ack {
        by: [u8; 32],
        ready_ap: [u8; 32],
        root: [u8; 32],
    },
    /// Type 3. §6.7 names this body `joint_enter`; the body here carries the
    /// epoch joint was entered at.
    Switch {
        new_epoch: u64,
    },
    Abort(RotationAbort),
}

impl RotationEvent {
    /// Outer payload type (§6.7 field 1).
    pub fn kind(&self) -> u64 {
        match self {
            RotationEvent::Proposal(_) => ROTATION_PROPOSE,
            RotationEvent::Ready { .. } => ROTATION_READY,
            RotationEvent::Ack { .. } => ROTATION_READY_ACK,
            RotationEvent::Switch { .. } => ROTATION_JOINT_ENTER,
            RotationEvent::Abort(_) => ROTATION_ABORT,
        }
    }

    pub fn to_value(&self) -> Value {
        let body = match self {
            RotationEvent::Proposal(p) => p.to_value(),
            RotationEvent::Ready {
                ap_id,
                info,
                ready_at,
            } => Value::int_map(vec![
                (0, Value::Bytes(ap_id.to_vec())),
                (1, Value::Uint(info.epoch)),
                (2, Value::Uint(info.tree_size)),
                (3, Value::Bytes(info.root.to_vec())),
                (4, Value::Uint(*ready_at)),
            ]),
            RotationEvent::Ack { by, ready_ap, root } => Value::int_map(vec![
                (0, Value::Bytes(by.to_vec())),
                (1, Value::Bytes(ready_ap.to_vec())),
                (2, Value::Bytes(root.to_vec())),
            ]),
            RotationEvent::Switch { new_epoch } => {
                Value::int_map(vec![(0, Value::Uint(*new_epoch))])
            }
            RotationEvent::Abort(a) => a.to_value(),
        };
        Value::int_map(vec![
            (0, Value::Uint(0)),
            (1, Value::Uint(self.kind())),
            (2, body),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        cbor::to_bytes(&self.to_value()).map_err(|_| Error::BadField("cbor"))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let value = cbor::decode(bytes).map_err(|_| Error::BadField("cbor"))?;
        Self::from_value(&value)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let kind = v
            .get(1)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("type"))?;
        let body = v.get(2).ok_or(Error::BadField("body"))?;
        Ok(match kind {
            ROTATION_PROPOSE => RotationEvent::Proposal(RotationProposal::from_value(body)?),
            ROTATION_READY => RotationEvent::Ready {
                ap_id: fixed32(body.get(0).ok_or(Error::BadField("ap_id"))?)?,
                info: ReadyInfo {
                    epoch: body
                        .get(1)
                        .and_then(Value::as_uint)
                        .ok_or(Error::BadField("epoch"))?,
                    tree_size: body
                        .get(2)
                        .and_then(Value::as_uint)
                        .ok_or(Error::BadField("tree_size"))?,
                    root: fixed32(body.get(3).ok_or(Error::BadField("root"))?)?,
                },
                ready_at: body
                    .get(4)
                    .and_then(Value::as_uint)
                    .ok_or(Error::BadField("ready_at"))?,
            },
            ROTATION_READY_ACK => RotationEvent::Ack {
                by: fixed32(body.get(0).ok_or(Error::BadField("by"))?)?,
                ready_ap: fixed32(body.get(1).ok_or(Error::BadField("ready_ap"))?)?,
                root: fixed32(body.get(2).ok_or(Error::BadField("root"))?)?,
            },
            ROTATION_JOINT_ENTER => RotationEvent::Switch {
                new_epoch: body
                    .get(0)
                    .and_then(Value::as_uint)
                    .ok_or(Error::BadField("new_epoch"))?,
            },
            ROTATION_ABORT => RotationEvent::Abort(RotationAbort::from_value(body)?),
            _ => return Err(Error::BadField("type")),
        })
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::BadField("fixed32"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], Error> {
    v.as_bytes()
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::BadField("fixed64"))
}

fn ap_list(v: &Value) -> Result<Vec<[u8; 32]>, Error> {
    let arr = v.as_array().ok_or(Error::BadField("ap_set"))?;
    arr.iter().map(fixed32).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ap(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn proposal() -> RotationProposal {
        RotationProposal {
            version: 0,
            room_id: [0x11; 32],
            old_set: vec![ap(1), ap(2), ap(3)],
            new_set: vec![ap(1), ap(2), ap(4)],
            reason: "termin expired".into(),
            deadline: 10_000,
            sig: [0; 64],
        }
    }

    fn signed_proposal() -> (RotationProposal, SigningKey) {
        let key = SigningKey::from_bytes(&[0x70; 32]);
        let mut p = proposal();
        p.sign(&key).unwrap();
        (p, key)
    }

    fn abort_for(proposal_id: [u8; 32]) -> RotationAbort {
        RotationAbort {
            proposal_id,
            epoch: 1,
            reason: "term revoked".into(),
            sig: [0; 64],
        }
    }

    fn ready_info() -> ReadyInfo {
        ReadyInfo {
            epoch: 0,
            tree_size: 100,
            root: [7; 32],
        }
    }

    fn joint_ready() -> Rotation {
        let mut r = Rotation::new(proposal(), 3, 0, 0).unwrap();
        r.ready(&ap(4), ready_info()).unwrap();
        r.ack(&ap(1), &ap(4), [7; 32]).unwrap();
        r
    }

    #[test]
    fn single_swap_is_required() {
        assert!(proposal().validate(3).is_ok());

        let mut two = proposal();
        two.new_set = vec![ap(1), ap(4), ap(5)];
        assert_eq!(two.validate(3).unwrap_err(), ProposalError::NotSingleSwap);

        let mut same = proposal();
        same.new_set = same.old_set.clone();
        assert_eq!(same.validate(3).unwrap_err(), ProposalError::NotSingleSwap);

        let wrong_k = proposal();
        assert!(wrong_k.validate(5).is_err());
    }

    #[test]
    fn readiness_needs_ack_to_enter_joint() {
        let mut r = Rotation::new(proposal(), 3, 0, 0).unwrap();
        r.ready(&ap(4), ready_info()).unwrap();
        assert!(!r.can_enter_joint());
        assert!(r.enter_joint(10).is_err());
        r.ack(&ap(1), &ap(4), [7; 32]).unwrap();
        assert!(r.can_enter_joint());
        r.enter_joint(10).unwrap();
        assert_eq!(r.phase(), &Phase::Joint { since: 10 });
        assert_eq!(r.quorum_requirement(), QuorumRequirement::Joint);
    }

    #[test]
    fn ack_must_come_from_current_ap_and_match_root() {
        let mut r = Rotation::new(proposal(), 3, 0, 0).unwrap();
        r.ready(&ap(4), ready_info()).unwrap();
        assert_eq!(
            r.ack(&ap(9), &ap(4), [7; 32]).unwrap_err(),
            Error::NotInOldSet
        );
        assert_eq!(
            r.ack(&ap(1), &ap(4), [8; 32]).unwrap_err(),
            Error::RootMismatch
        );
        assert_eq!(
            r.ack(&ap(1), &ap(9), [7; 32]).unwrap_err(),
            Error::ReadyNotSeen
        );
    }

    #[test]
    fn joint_expiry_only_alerts_never_rolls_back() {
        let mut r = joint_ready();
        r.enter_joint(100).unwrap();
        assert!(!r.expired_alert());
        assert_eq!(
            r.tick(100 + JOINT_TIMEOUT_SECS - 1),
            &Phase::Joint { since: 100 }
        );
        assert!(!r.expired_alert(), "alert starts only at the threshold");

        // Past 72h the phase stays joint and quorum still needs both sets: a
        // local clock cannot decide the effective point (§6.7, decision 74).
        assert_eq!(
            r.tick(100 + JOINT_TIMEOUT_SECS),
            &Phase::Joint { since: 100 }
        );
        assert!(r.expired_alert());
        assert_eq!(r.quorum_requirement(), QuorumRequirement::Joint);

        // The commit finally arrives: switch clears the warning.
        r.switch_by_commit(1).unwrap();
        assert_eq!(r.phase(), &Phase::Switched { epoch: 1 });
        assert!(!r.expired_alert());
        assert_eq!(r.quorum_requirement(), QuorumRequirement::New);
    }

    #[test]
    fn commit_advances_the_effective_point() {
        let mut r = joint_ready();
        r.enter_joint(100).unwrap();
        r.tick(100 + JOINT_TIMEOUT_SECS);
        assert!(r.expired_alert());

        // A commit for an epoch that does not advance is not a switch.
        assert_eq!(r.switch_by_commit(0).unwrap_err(), Error::EpochNotAdvanced);
        assert_eq!(r.phase(), &Phase::Joint { since: 100 });

        r.switch_by_commit(1).unwrap();
        assert_eq!(r.phase(), &Phase::Switched { epoch: 1 });
        // Replaying the same commit is idempotent; a later epoch is not ours.
        r.switch_by_commit(1).unwrap();
        assert!(matches!(
            r.switch_by_commit(2).unwrap_err(),
            Error::WrongPhase { .. }
        ));
    }

    #[test]
    fn commit_can_switch_before_joint_is_entered() {
        // Peers ahead of us already committed; readiness never arrives here.
        let mut r = Rotation::new(proposal(), 3, 0, 0).unwrap();
        r.switch_by_commit(1).unwrap();
        assert_eq!(r.phase(), &Phase::Switched { epoch: 1 });
        assert_eq!(r.quorum_requirement(), QuorumRequirement::New);
    }

    #[test]
    fn abort_for_this_proposal_rolls_back_and_foreign_aborts_are_ignored() {
        let mut r = joint_ready();
        r.enter_joint(100).unwrap();
        let ours = r.proposal_id();

        // An abort naming another proposal changes nothing.
        assert!(!r.observe_abort(&[0xee; 32]));
        assert_eq!(r.phase(), &Phase::Joint { since: 100 });

        assert!(r.observe_abort(&ours));
        assert_eq!(r.phase(), &Phase::RolledBack);
        assert_eq!(r.quorum_requirement(), QuorumRequirement::Old);
        // A repeat is a no-op, and a late commit cannot resurrect the round.
        assert!(!r.observe_abort(&ours));
        assert!(matches!(
            r.switch_by_commit(1).unwrap_err(),
            Error::WrongPhase { .. }
        ));
    }

    #[test]
    fn abort_after_a_switch_is_ignored() {
        let mut r = joint_ready();
        r.enter_joint(0).unwrap();
        r.switch_by_commit(1).unwrap();
        let ours = r.proposal_id();
        assert!(!r.observe_abort(&ours));
        assert_eq!(r.phase(), &Phase::Switched { epoch: 1 });
    }

    #[test]
    fn switch_advances_epoch_and_narrows_quorum() {
        let mut r = joint_ready();
        r.enter_joint(0).unwrap();
        assert_eq!(r.switch(0).unwrap_err(), Error::EpochNotAdvanced);
        r.switch(1).unwrap();
        assert_eq!(r.phase(), &Phase::Switched { epoch: 1 });
        assert_eq!(r.quorum_requirement(), QuorumRequirement::New);

        // No further switches from the switched state.
        assert!(matches!(r.switch(2).unwrap_err(), Error::WrongPhase { .. }));
    }

    #[test]
    fn ready_from_outsider_is_rejected() {
        let mut r = Rotation::new(proposal(), 3, 0, 0).unwrap();
        assert_eq!(
            r.ready(&ap(5), ready_info()).unwrap_err(),
            Error::NotInNewSet
        );
    }

    #[test]
    fn rotation_event_round_trips_all_five_bodies() {
        let (proposal, key) = signed_proposal();
        let mut abort = abort_for([0x33; 32]);
        abort.sign(&key).unwrap();
        let events = vec![
            RotationEvent::Proposal(proposal),
            RotationEvent::Ready {
                ap_id: ap(1),
                info: ready_info(),
                ready_at: 7,
            },
            RotationEvent::Ack {
                by: ap(1),
                ready_ap: ap(2),
                root: [3; 32],
            },
            RotationEvent::Switch { new_epoch: 9 },
            RotationEvent::Abort(abort),
        ];
        for ev in events {
            let bytes = ev.to_bytes().unwrap();
            assert_eq!(RotationEvent::from_bytes(&bytes).unwrap(), ev);
        }
    }

    #[test]
    fn abort_signature_covers_the_body_but_not_the_sig_field() {
        let key = SigningKey::from_bytes(&[0x71; 32]);
        let signer = key.verifying_key().to_bytes();
        let mut abort = abort_for([0x33; 32]);
        abort.sign(&key).unwrap();
        abort.verify(&signer).unwrap();

        // The signed domain is fields 0..=2: three keys, no signature.
        let unsigned = cbor::decode(&abort.unsigned_bytes().unwrap()).unwrap();
        assert_eq!(unsigned.as_map().unwrap().len(), 3);
        assert!(unsigned.get(3).is_none());
        // The full body carries the signature in field 3.
        let full = abort.to_value();
        assert_eq!(full.as_map().unwrap().len(), 4);
        assert_eq!(
            full.get(3).and_then(Value::as_bytes),
            Some(&abort.sig[..]),
            "field 3 is the signature"
        );

        // A rewritten reason or proposal id no longer verifies, while the
        // signature bytes themselves are untouched.
        let mut rewritten = abort.clone();
        rewritten.reason = "never mind".into();
        assert!(rewritten.verify(&signer).is_err());
        let mut renamed = abort.clone();
        renamed.proposal_id = [0x34; 32];
        assert!(renamed.verify(&signer).is_err());
        assert!(abort.verify(&[0x72; 32]).is_err(), "wrong signer");

        // The wire form round-trips, signature included.
        let bytes = abort.to_bytes().unwrap();
        assert_eq!(RotationAbort::from_bytes(&bytes).unwrap(), abort);
        assert_eq!(
            RotationEvent::from_bytes(&RotationEvent::Abort(abort.clone()).to_bytes().unwrap())
                .unwrap(),
            RotationEvent::Abort(abort)
        );
    }

    #[test]
    fn proposal_id_covers_the_signature() {
        let (signed, key) = signed_proposal();
        let signer = key.verifying_key().to_bytes();
        signed.verify(&signer).unwrap();

        let id = signed.id().unwrap();
        assert_eq!(
            Rotation::new(signed.clone(), 3, 0, 0)
                .unwrap()
                .proposal_id(),
            id
        );

        // Same body, different signer: different id. Same signed proposal:
        // stable id.
        let mut other_signature = signed.clone();
        other_signature
            .sign(&SigningKey::from_bytes(&[0x71; 32]))
            .unwrap();
        assert_ne!(other_signature.id().unwrap(), id);
        assert_eq!(signed.id().unwrap(), id);

        // A rewrite under the same signature is a different proposal.
        let mut rewritten = signed.clone();
        rewritten.reason = "other reason".into();
        assert_ne!(rewritten.id().unwrap(), id);
        assert!(rewritten.verify(&signer).is_err());
    }

    #[test]
    fn proposal_wire_form_round_trips_with_and_without_sig() {
        let (signed, _key) = signed_proposal();
        assert_eq!(
            RotationProposal::from_bytes(&signed.to_bytes().unwrap()).unwrap(),
            signed
        );
        let unsigned = proposal();
        assert_eq!(
            RotationProposal::from_bytes(&unsigned.to_bytes().unwrap()).unwrap(),
            unsigned
        );
    }
}
