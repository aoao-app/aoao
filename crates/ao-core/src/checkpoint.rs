//! Checkpoints and rollback / split-view detection (protocol-00 §7.3).
//!
//! A checkpoint is an `(tree_size, root, epoch, scope)` payload carried by a
//! kind=12 event; the event signature is what makes it attributable. This
//! module only models the payload and the state a peer must keep to judge
//! later checkpoints from the same writer:
//!
//!   * a smaller `tree_size` than already seen in the same scope is a rollback
//!   * an equal `tree_size` with a different root is a split view,
//!   * a larger `tree_size` must be accompanied by a consistency proof.
//!
//! Scopes are never compared with each other: a room log and a direct-chat log
//! hold different event sets, so their sizes say nothing about one another.

use std::collections::HashMap;

use crate::cbor::{self, Value};
use crate::merkle;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub tree_size: u64,
    /// RFC 9162 Merkle root over the writer's log.
    pub root: [u8; 32],
    pub epoch: u64,
    /// Room id for a room checkpoint; all-zero for a direct chat or global.
    pub scope: [u8; 32],
}

impl Checkpoint {
    pub fn new(tree_size: u64, root: [u8; 32], epoch: u64, scope: [u8; 32]) -> Self {
        Self {
            tree_size,
            root,
            epoch,
            scope,
        }
    }

    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.tree_size)),
            (1, Value::Bytes(self.root.to_vec())),
            (2, Value::Uint(self.epoch)),
            (3, Value::Bytes(self.scope.to_vec())),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, cbor::Error> {
        let tree_size = v
            .get(0)
            .and_then(Value::as_uint)
            .ok_or(cbor::Error::UnsupportedType("checkpoint.tree_size"))?;
        let root: [u8; 32] = v
            .get(1)
            .and_then(Value::as_bytes)
            .ok_or(cbor::Error::UnsupportedType("checkpoint.root"))?
            .try_into()
            .map_err(|_| cbor::Error::UnsupportedType("checkpoint.root length"))?;
        let epoch = v
            .get(2)
            .and_then(Value::as_uint)
            .ok_or(cbor::Error::UnsupportedType("checkpoint.epoch"))?;
        let scope: [u8; 32] = v
            .get(3)
            .and_then(Value::as_bytes)
            .ok_or(cbor::Error::UnsupportedType("checkpoint.scope"))?
            .try_into()
            .map_err(|_| cbor::Error::UnsupportedType("checkpoint.scope length"))?;
        Ok(Self {
            tree_size,
            root,
            epoch,
            scope,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// New tree_size is below the highest already observed.
    Rollback { known: u64, seen: u64 },
    /// Same tree_size, different root.
    SplitView {
        tree_size: u64,
        known: [u8; 32],
        seen: [u8; 32],
    },
    /// tree_size grew but the consistency proof did not hold.
    BadConsistency { first: u64, second: u64 },
    /// A consistency proof is required when tree_size grows.
    MissingConsistency { first: u64, second: u64 },
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rejection::Rollback { known, seen } => {
                write!(f, "rollback: tree_size {seen} < known {known}")
            }
            Rejection::SplitView { tree_size, .. } => {
                write!(f, "split view at tree_size {tree_size}")
            }
            Rejection::BadConsistency { first, second } => {
                write!(f, "bad consistency proof {first} -> {second}")
            }
            Rejection::MissingConsistency { first, second } => {
                write!(f, "missing consistency proof {first} -> {second}")
            }
        }
    }
}

/// Per-writer checkpoint state, kept separately for every scope.
///
/// Root history is kept for every size seen; a node may prune old entries,
/// but must keep at least the largest size and its root. State from one scope
/// never informs another: a checkpoint is judged only against the writer's
/// own history in the same scope.
#[derive(Clone, Debug, Default)]
pub struct Tracker {
    scopes: HashMap<[u8; 32], ScopeState>,
}

#[derive(Clone, Debug, Default)]
struct ScopeState {
    max_size: u64,
    roots: HashMap<u64, [u8; 32]>,
}

impl Tracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn max_size(&self, scope: &[u8; 32]) -> u64 {
        self.scopes.get(scope).map_or(0, |state| state.max_size)
    }

    pub fn root_at(&self, scope: &[u8; 32], size: u64) -> Option<[u8; 32]> {
        self.scopes
            .get(scope)
            .and_then(|state| state.roots.get(&size).copied())
    }

    /// Judge a checkpoint that arrives without a consistency proof.
    ///
    /// Growth without a proof cannot be judged here; use
    /// [`Tracker::observe_update`] for that.
    pub fn observe(&mut self, cp: &Checkpoint) -> Result<(), Rejection> {
        self.scopes.entry(cp.scope).or_default().observe(cp)
    }

    /// Judge a checkpoint that grows the tree and comes with a consistency
    /// proof from the previous maximum size in the same scope.
    pub fn observe_update(&mut self, cp: &Checkpoint, proof: &[[u8; 32]]) -> Result<(), Rejection> {
        self.scopes
            .entry(cp.scope)
            .or_default()
            .observe_update(cp, proof)
    }
}

impl ScopeState {
    fn observe(&mut self, cp: &Checkpoint) -> Result<(), Rejection> {
        if cp.tree_size < self.max_size {
            return Err(Rejection::Rollback {
                known: self.max_size,
                seen: cp.tree_size,
            });
        }
        if let Some(known) = self.roots.get(&cp.tree_size) {
            if *known != cp.root {
                return Err(Rejection::SplitView {
                    tree_size: cp.tree_size,
                    known: *known,
                    seen: cp.root,
                });
            }
            return Ok(());
        }
        if cp.tree_size > self.max_size && !self.roots.is_empty() {
            return Err(Rejection::MissingConsistency {
                first: self.max_size,
                second: cp.tree_size,
            });
        }
        self.record(cp);
        Ok(())
    }

    fn observe_update(&mut self, cp: &Checkpoint, proof: &[[u8; 32]]) -> Result<(), Rejection> {
        if cp.tree_size < self.max_size {
            return Err(Rejection::Rollback {
                known: self.max_size,
                seen: cp.tree_size,
            });
        }
        if cp.tree_size == self.max_size {
            return self.observe(cp);
        }
        let Some(prev_root) = self.roots.get(&self.max_size).copied() else {
            // First checkpoint in this scope.
            self.record(cp);
            return Ok(());
        };
        if !merkle::verify_consistency(self.max_size, cp.tree_size, proof, &prev_root, &cp.root) {
            return Err(Rejection::BadConsistency {
                first: self.max_size,
                second: cp.tree_size,
            });
        }
        self.record(cp);
        Ok(())
    }

    fn record(&mut self, cp: &Checkpoint) {
        self.roots.insert(cp.tree_size, cp.root);
        self.max_size = self.max_size.max(cp.tree_size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cp(size: u64, root: [u8; 32]) -> Checkpoint {
        Checkpoint::new(size, root, 0, SCOPE)
    }

    const SCOPE: [u8; 32] = [0x11; 32];

    #[test]
    fn payload_roundtrip() {
        let c = cp(42, [3; 32]);
        assert_eq!(Checkpoint::from_bytes(&c.to_bytes().unwrap()).unwrap(), c);
        assert_eq!(
            c.to_value().get(3).and_then(Value::as_bytes),
            Some(&c.scope[..])
        );
    }

    #[test]
    fn scopes_are_judged_separately() {
        let mut t = Tracker::new();
        t.observe(&cp(10, [1; 32])).unwrap();
        // A smaller size in another scope is not a rollback of this one.
        let other = Checkpoint::new(9, [2; 32], 0, [0x22; 32]);
        t.observe(&other).unwrap();
        assert_eq!(t.max_size(&SCOPE), 10);
        assert_eq!(t.max_size(&other.scope), 9);
        assert_eq!(t.root_at(&SCOPE, 9), None);
    }

    #[test]
    fn rollback_is_rejected() {
        let mut t = Tracker::new();
        t.observe(&cp(10, [1; 32])).unwrap();
        assert!(matches!(
            t.observe(&cp(9, [1; 32])),
            Err(Rejection::Rollback { .. })
        ));
    }

    #[test]
    fn split_view_is_detected_at_equal_size() {
        let mut t = Tracker::new();
        t.observe(&cp(10, [1; 32])).unwrap();
        assert!(matches!(
            t.observe(&cp(10, [2; 32])),
            Err(Rejection::SplitView { .. })
        ));
    }

    #[test]
    fn growth_needs_consistency() {
        let mut t = Tracker::new();
        t.observe(&cp(10, [1; 32])).unwrap();
        assert!(matches!(
            t.observe(&cp(20, [2; 32])),
            Err(Rejection::MissingConsistency { .. })
        ));

        let tree = crate::merkle::Tree::from_data(
            &(0..20u32)
                .map(|i| i.to_le_bytes().to_vec())
                .collect::<Vec<_>>(),
        );
        let first_root =
            crate::merkle::mth(&(0..10).map(|i| tree.leaf(i).unwrap()).collect::<Vec<_>>());
        let mut t = Tracker::new();
        t.observe(&cp(10, first_root)).unwrap();
        let proof = tree.consistency_proof(10).unwrap();
        t.observe_update(&cp(20, tree.root()), &proof).unwrap();
        assert_eq!(t.max_size(&SCOPE), 20);
    }

    #[test]
    fn bad_consistency_is_rejected() {
        let tree = crate::merkle::Tree::from_data(
            &(0..8)
                .map(|i| [i as u8])
                .collect::<Vec<[u8; 1]>>()
                .iter()
                .map(|b| b.to_vec())
                .collect::<Vec<_>>(),
        );
        let first_root =
            crate::merkle::mth(&(0..4).map(|i| tree.leaf(i).unwrap()).collect::<Vec<_>>());
        let mut t = Tracker::new();
        t.observe(&cp(4, first_root)).unwrap();
        let mut proof = tree.consistency_proof(4).unwrap();
        proof[0][0] ^= 1;
        assert!(matches!(
            t.observe_update(&cp(8, tree.root()), &proof),
            Err(Rejection::BadConsistency { .. })
        ));
    }
}
