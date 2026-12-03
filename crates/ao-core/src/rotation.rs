//! Access point rotation: the local phase machine.
//!
//! Rotation changes which access points a room delegates, never who peers with
//! whom, and never involves handing over a secret — access points hold no room
//! key and are not the only copy. The phases are borrowed from etcd learner
//! and Raft joint consensus:
//!
//! ```text
//! proposed -> learner -> joint -> switched
//!                     \-> rolled_back (joint timeout)
//! ```
//!
//! One node at a time: a proposal swaps exactly one access point. The caller
//! feeds observations; nothing here invents wire formats — proposals and
//! readiness reports ride kind=17 events defined by the deployment.

use std::collections::{HashMap, HashSet};

/// Joint phase timeout: past this, the room falls back to the old set.
pub const JOINT_TIMEOUT_SECS: u64 = 72 * 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationProposal {
    pub version: u64,
    pub room_id: [u8; 32],
    pub old_set: Vec<[u8; 32]>,
    pub new_set: Vec<[u8; 32]>,
    pub reason: String,
    /// After this timestamp the proposal is void.
    pub deadline: u64,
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
        }
    }
}

impl std::error::Error for ProposalError {}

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
    /// Both sets must stamp; clock started at `since`.
    Joint { since: u64 },
    /// New set only, from `epoch` onward.
    Switched { epoch: u64 },
    /// Joint timed out; old set is authoritative again.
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
        }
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
        Ok(Self {
            proposal,
            k,
            phase: Phase::Proposed,
            base_epoch,
            ready: HashMap::new(),
            acked: HashSet::new(),
        })
    }

    pub fn proposal(&self) -> &RotationProposal {
        &self.proposal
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
        Ok(())
    }

    /// Timeout check; rolls back to the old set. Call periodically.
    pub fn tick(&mut self, now: u64) -> &Phase {
        if let Phase::Joint { since } = self.phase {
            if now >= since + JOINT_TIMEOUT_SECS {
                self.phase = Phase::RolledBack;
            }
        }
        &self.phase
    }

    /// Atomic switch: the new epoch must advance past the base epoch.
    pub fn switch(&mut self, new_epoch: u64) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Joint { .. }) {
            return Err(Error::WrongPhase { expected: "joint" });
        }
        if new_epoch <= self.base_epoch {
            return Err(Error::EpochNotAdvanced);
        }
        self.phase = Phase::Switched { epoch: new_epoch };
        Ok(())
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
    fn joint_times_out_back_to_old_set() {
        let mut r = joint_ready();
        r.enter_joint(100).unwrap();
        assert_eq!(
            r.tick(100 + JOINT_TIMEOUT_SECS - 1),
            &Phase::Joint { since: 100 }
        );
        assert_eq!(r.tick(100 + JOINT_TIMEOUT_SECS), &Phase::RolledBack);
        assert_eq!(r.quorum_requirement(), QuorumRequirement::Old);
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
}
