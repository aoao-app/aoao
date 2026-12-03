//! Range-based set reconciliation (protocol-00 §8.2).
//!
//! Record key is `(writer, seq)` sorted by writer bytes then seq. A range
//! fingerprint is the XOR of per-record SHA-256 digests: order-independent,
//! deterministic, and cheap to merge as a range splits.
//!
//! What is here is the index and the narrowing algorithm, with an explicit
//! round counter so tests can assert the O(log n) behaviour. The wire format
//! (request/response frames over ao/room/0) belongs to ao-transport.

use sha2::{Digest, Sha256};

pub type WriterId = [u8; 32];
pub type EventId = [u8; 32];

/// Default threshold: small ranges are compared by sending the records.
pub const THRESHOLD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub writer: WriterId,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub key: Key,
    pub id: EventId,
}

/// A sorted index over `(writer, seq) -> event id`.
#[derive(Clone, Debug, Default)]
pub struct Index {
    entries: Vec<Entry>,
}

impl Index {
    /// Build from entries in any order.
    pub fn new(mut entries: Vec<Entry>) -> Self {
        entries.sort_by_key(|e| e.key);
        entries.dedup_by(|a, b| a.key == b.key);
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// XOR of per-record digests over `[lo, hi)`.
    pub fn fingerprint(&self, lo: usize, hi: usize) -> [u8; 32] {
        let mut acc = [0u8; 32];
        for e in &self.entries[lo..hi] {
            let h = record_digest(&e.key);
            for i in 0..32 {
                acc[i] ^= h[i];
            }
        }
        acc
    }

    pub fn full_fingerprint(&self) -> [u8; 32] {
        self.fingerprint(0, self.entries.len())
    }

    pub fn get(&self, key: &Key) -> Option<EventId> {
        self.entries
            .binary_search_by(|e| e.key.cmp(key))
            .ok()
            .map(|i| self.entries[i].id)
    }

    /// First index whose key is >= `key`.
    fn lower_bound(&self, key: &Key, from: usize, to: usize) -> usize {
        let mut lo = from;
        let mut hi = to;
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &self.entries[mid].key < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
}

pub fn record_digest(key: &Key) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(key.writer);
    h.update(key.seq.to_be_bytes());
    h.finalize().into()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    /// Records we hold and the peer does not.
    pub only_local: Vec<Entry>,
    /// Records the peer holds and we do not.
    pub only_remote: Vec<Entry>,
    /// Simulated protocol rounds (one per range probe).
    pub rounds: usize,
    /// Records sent in terminal leaves (the actual traffic of the exchange).
    pub records_sent: usize,
}

/// Reconcile two indexes as if exchanging fingerprints over a link, locally.
///
/// Recursion mirrors the interactive protocol: equal fingerprints prune a
/// range in one round; ranges at or below [`THRESHOLD`] exchange records.
pub fn reconcile(local: &Index, remote: &Index) -> Diff {
    let mut diff = Diff::default();
    walk(local, 0, local.len(), remote, 0, remote.len(), &mut diff);
    diff.only_local.sort_by_key(|e| e.key);
    diff.only_remote.sort_by_key(|e| e.key);
    diff
}

#[allow(clippy::too_many_arguments)]
fn walk(
    local: &Index,
    llo: usize,
    lhi: usize,
    remote: &Index,
    rlo: usize,
    rhi: usize,
    out: &mut Diff,
) {
    if local.fingerprint(llo, lhi) == remote.fingerprint(rlo, rhi) {
        return;
    }
    out.rounds += 1;

    let llen = lhi - llo;
    let rlen = rhi - rlo;
    if llen <= THRESHOLD && rlen <= THRESHOLD {
        exchange(&local.entries[llo..lhi], &remote.entries[rlo..rhi], out);
        return;
    }

    // Split on the local midpoint key; both sides cut at the same key so the
    // two halves describe the same key interval.
    let pivot = if llen > THRESHOLD {
        local.entries[llo + llen / 2].key
    } else if rlen > 0 {
        remote.entries[rlo + rlen / 2].key
    } else {
        return;
    };
    let lmid = local.lower_bound(&pivot, llo, lhi);
    let rmid = remote.lower_bound(&pivot, rlo, rhi);
    walk(local, llo, lmid, remote, rlo, rmid, out);
    walk(local, lmid, lhi, remote, rmid, rhi, out);
}

fn exchange(local: &[Entry], remote: &[Entry], out: &mut Diff) {
    out.records_sent += local.len() + remote.len();
    let (mut i, mut j) = (0usize, 0usize);
    while i < local.len() && j < remote.len() {
        match local[i].key.cmp(&remote[j].key) {
            std::cmp::Ordering::Less => {
                out.only_local.push(local[i].clone());
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.only_remote.push(remote[j].clone());
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    out.only_local.extend_from_slice(&local[i..]);
    out.only_remote.extend_from_slice(&remote[j..]);
}

/// Apply a diff to a local index: add what the peer has, drop nothing.
pub fn merge(local: &mut Index, diff: &Diff) {
    let mut entries = local.entries.clone();
    for e in &diff.only_remote {
        entries.push(e.clone());
    }
    *local = Index::new(entries);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(w: u8, s: u64) -> Key {
        Key {
            writer: [w; 32],
            seq: s,
        }
    }

    fn entry(w: u8, s: u64) -> Entry {
        Entry {
            key: key(w, s),
            id: record_digest(&key(w, s)),
        }
    }

    fn index(writers: u8, per: u64) -> Index {
        let mut v = Vec::new();
        for w in 0..writers {
            for s in 0..per {
                v.push(entry(w, s));
            }
        }
        Index::new(v)
    }

    #[test]
    fn sorting_and_lookup() {
        let idx = Index::new(vec![entry(2, 1), entry(0, 5), entry(0, 1)]);
        let keys: Vec<(u8, u64)> = idx
            .entries()
            .iter()
            .map(|e| (e.key.writer[0], e.key.seq))
            .collect();
        assert_eq!(keys, vec![(0, 1), (0, 5), (2, 1)]);
        assert!(idx.get(&key(0, 5)).is_some());
        assert!(idx.get(&key(9, 0)).is_none());
    }

    #[test]
    fn fingerprint_is_order_independent_and_sensitive() {
        let a = Index::new(vec![entry(1, 0), entry(1, 1)]);
        let b = Index::new(vec![entry(1, 1), entry(1, 0)]);
        assert_eq!(a.full_fingerprint(), b.full_fingerprint());
        let c = Index::new(vec![entry(1, 0), entry(1, 2)]);
        assert_ne!(a.full_fingerprint(), c.full_fingerprint());
    }

    #[test]
    fn identical_sets_cost_zero_rounds() {
        let a = index(4, 100);
        let b = index(4, 100);
        let d = reconcile(&a, &b);
        assert!(d.only_local.is_empty() && d.only_remote.is_empty());
        assert_eq!(d.rounds, 0);
    }

    #[test]
    fn one_missing_record_is_found_cheaply() {
        let a = index(4, 100); // 400 records
        let mut v: Vec<Entry> = a.entries().to_vec();
        v.retain(|e| !(e.key.writer[0] == 2 && e.key.seq == 50));
        let b = Index::new(v);
        let d = reconcile(&a, &b);
        assert_eq!(d.only_local, vec![entry(2, 50)]);
        assert!(d.only_remote.is_empty());
        // O(log n) rounds, not O(n).
        assert!(d.rounds <= 20, "rounds = {}", d.rounds);
    }

    #[test]
    fn merge_converges_both_ways() {
        let a = index(3, 10);
        let mut v = a.entries().to_vec();
        v.push(entry(7, 0));
        v.push(entry(7, 1));
        let b = Index::new(v);
        let d = reconcile(&a, &b);
        assert_eq!(d.only_remote.len(), 2);
        let mut a2 = a.clone();
        merge(&mut a2, &d);
        assert_eq!(reconcile(&a2, &b).rounds, 0);
    }

    #[test]
    fn empty_side_sends_everything() {
        let a = Index::new(vec![]);
        let b = index(2, 3);
        let d = reconcile(&a, &b);
        assert_eq!(d.only_remote.len(), 6);
        assert!(d.only_local.is_empty());
    }

    #[test]
    fn writer_order_is_bytewise() {
        let idx = Index::new(vec![entry(255, 0), entry(1, 0)]);
        assert_eq!(idx.entries()[0].key.writer[0], 1);
        assert_eq!(idx.entries()[1].key.writer[0], 255);
    }
}
