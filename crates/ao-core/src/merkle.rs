//! RFC 9162 Merkle tree: leaf/interior hashing, inclusion and consistency
//! proofs, and verification.
//!
//! The tree here is rebuilt from the full leaf list. That is adequate for
//! tests, vectors and nodes with small logs; a production log should keep an
//! incremental frontier; do not hand-roll the incremental tree in production.

use sha2::{Digest, Sha256};

/// Leaf hash: SHA-256(0x00 || data) (RFC 9162 §2.1.1).
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

/// Interior hash: SHA-256(0x01 || left || right).
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// MTH over a slice of already-computed leaf hashes.
pub fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = largest_pow2_below(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// The largest power of two strictly smaller than `n` (n >= 2).
fn largest_pow2_below(n: usize) -> usize {
    debug_assert!(n >= 2);
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// An append-only log of leaf hashes.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    leaves: Vec<[u8; 32]>,
}

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_data(items: &[Vec<u8>]) -> Self {
        let mut t = Tree::new();
        for item in items {
            t.append(item);
        }
        t
    }

    pub fn append(&mut self, data: &[u8]) -> usize {
        self.leaves.push(leaf_hash(data));
        self.leaves.len() - 1
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn leaf(&self, index: usize) -> Option<[u8; 32]> {
        self.leaves.get(index).copied()
    }

    pub fn root(&self) -> [u8; 32] {
        mth(&self.leaves)
    }

    /// Inclusion path for `index` (RFC 9162 §2.1.3.1: PATH(index, D[n])).
    pub fn inclusion_proof(&self, index: usize) -> Option<Vec<[u8; 32]>> {
        if index >= self.leaves.len() {
            return None;
        }
        Some(path(index, &self.leaves))
    }

    /// Consistency proof between the first `first` leaves and the whole tree
    /// (RFC 9162 §2.1.4.1: PROOF(first, D[n])).
    pub fn consistency_proof(&self, first: usize) -> Option<Vec<[u8; 32]>> {
        if first == 0 || first > self.leaves.len() {
            return None;
        }
        if first == self.leaves.len() {
            return Some(Vec::new());
        }
        Some(subproof(first, &self.leaves, true))
    }
}

/// PATH(m, D_n) from RFC 9162 §2.1.3.1.
///
/// Note the boundary conditions differ from consistency's SUBPROOF: a leaf at
/// index `k` is the first leaf of the right subtree, so the split is `m < k`,
/// not `m <= k`. Getting this wrong yields proofs that never verify.
fn path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n == 1 {
        return Vec::new();
    }
    let k = largest_pow2_below(n);
    let mut out = if m < k {
        path(m, &leaves[..k])
    } else {
        path(m - k, &leaves[k..])
    };
    out.push(if m < k {
        mth(&leaves[k..])
    } else {
        mth(&leaves[..k])
    });
    out
}

/// SUBPROOF(m, D[n], b) from RFC 9162 §2.1.4.1 (consistency proofs).
fn subproof(m: usize, leaves: &[[u8; 32]], b: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        return if b { Vec::new() } else { vec![mth(leaves)] };
    }
    let k = largest_pow2_below(n);
    let mut out = if m <= k {
        subproof(m, &leaves[..k], b)
    } else {
        subproof(m - k, &leaves[k..], false)
    };
    out.push(if m <= k {
        mth(&leaves[k..])
    } else {
        mth(&leaves[..k])
    });
    out
}

/// Verify an inclusion proof (RFC 9162 §2.1.3.2).
pub fn verify_inclusion(
    leaf: &[u8; 32],
    index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if index >= tree_size {
        return false;
    }
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    for p in path {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// Verify a consistency proof (RFC 9162 §2.1.4.2).
pub fn verify_consistency(
    first: u64,
    second: u64,
    path: &[[u8; 32]],
    first_root: &[u8; 32],
    second_root: &[u8; 32],
) -> bool {
    if first == 0 || first > second {
        return false;
    }
    if first == second {
        return path.is_empty() && first_root == second_root;
    }
    if path.is_empty() {
        return false;
    }
    let mut nodes: Vec<[u8; 32]> = Vec::with_capacity(path.len() + 1);
    if first.is_power_of_two() {
        nodes.push(*first_root);
    }
    nodes.extend_from_slice(path);

    let mut fn_ = first - 1;
    let mut sn = second - 1;
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let mut fr = nodes[0];
    let mut sr = nodes[0];
    for c in &nodes[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    fr == *first_root && sr == *second_root && sn == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(n: usize) -> Tree {
        Tree::from_data(
            &(0..n)
                .map(|i| format!("leaf-{i}").into_bytes())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn empty_tree_root_is_hash_of_empty_string() {
        assert_eq!(
            tree(0).root(),
            <[u8; 32]>::try_from(Sha256::digest([]).as_slice()).unwrap()
        );
    }

    #[test]
    fn inclusion_holds_for_all_sizes_and_indices() {
        for n in 1..=33 {
            let t = tree(n);
            let root = t.root();
            for i in 0..n {
                let path = t.inclusion_proof(i).unwrap();
                assert!(
                    verify_inclusion(&t.leaf(i).unwrap(), i as u64, n as u64, &path, &root),
                    "inclusion failed n={n} i={i}"
                );
            }
        }
    }

    #[test]
    fn consistency_holds_for_all_size_pairs() {
        for n in 1..=33 {
            let t = tree(n);
            let root_n = t.root();
            for m in 1..n {
                let path = t.consistency_proof(m).unwrap();
                assert!(
                    verify_consistency(m as u64, n as u64, &path, &mth_prefix(&t, m), &root_n),
                    "consistency failed m={m} n={n}"
                );
            }
        }
    }

    fn mth_prefix(t: &Tree, m: usize) -> [u8; 32] {
        let leaves: Vec<[u8; 32]> = (0..m).map(|i| t.leaf(i).unwrap()).collect();
        mth(&leaves)
    }

    #[test]
    fn consistency_fails_against_a_rewritten_history() {
        let t = tree(20);
        let path = t.consistency_proof(9).unwrap();
        let good = mth_prefix(&t, 9);
        let mut bad = good;
        bad[0] ^= 1;
        assert!(!verify_consistency(9, 20, &path, &bad, &t.root()));
    }

    #[test]
    fn inclusion_fails_on_wrong_index_or_root() {
        let t = tree(10);
        let path = t.inclusion_proof(4).unwrap();
        let leaf = t.leaf(4).unwrap();
        let root = t.root();
        assert!(verify_inclusion(&leaf, 4, 10, &path, &root));
        assert!(!verify_inclusion(&leaf, 5, 10, &path, &root));
        let mut wrong = root;
        wrong[31] ^= 1;
        assert!(!verify_inclusion(&leaf, 4, 10, &path, &wrong));
    }
}
