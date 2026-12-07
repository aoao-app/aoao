//! Deterministic linearization of a causal event DAG (protocol-00 §16 G10,
//! decision 70).
//!
//! Events reference the latest `(writer, seq)` pair they had seen, so the
//! `parents` field forms a causal DAG. Display order is a topological order of
//! that DAG; events with no causal relation are ordered by the bytewise
//! lexicographic key `(writer, seq)` so every node computes the same sequence.
//!
//! Ordering purely by `(writer, seq)` is wrong: it may put a reply before the
//! message it answers. Equally, every valid topological order is stable only
//! because the concurrent ready set is broken by the same key.
//!
//! Missing parents do not panic and do not abort ordering. Events that cannot
//! be placed causally (because a referenced parent is absent from the input,
//! or because they descend from such an event) are appended at the end in key
//! order, and [`linearize_report`] reports that state. A genuine cycle, which
//! cannot occur in a valid causal log, is reported as [`Status::Cycle`].

use std::collections::{BTreeSet, HashMap};

use crate::event::{Decoded, EventRef};

/// Whether the returned order covers the whole input causally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Every event was placed and every parent reference resolved.
    Complete,
    /// At least one parent reference is absent from the input. The affected
    /// events are appended at the end in `(writer, seq)` order.
    MissingParents,
    /// No missing references were found, but some events could not be placed:
    /// the input is not a DAG (a cycle). Appended at the end in key order.
    Cycle,
}

/// A linearization plus the evidence needed to decide whether it is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Linearization {
    /// Event ids in display order.
    pub ids: Vec<[u8; 32]>,
    pub status: Status,
    /// Parent references that were absent from the input, sorted and
    /// deduplicated. Empty when `status` is `Complete` or `Cycle`.
    pub missing: Vec<EventRef>,
    /// Ids appended after the causally placed prefix, in key order.
    pub unresolved: Vec<[u8; 32]>,
}

impl Linearization {
    /// True when every event was placed causally.
    pub fn is_complete(&self) -> bool {
        self.status == Status::Complete
    }
}

/// Canonical display order for a set of decoded events.
///
/// The returned ids are stable across peers that hold the same events. See
/// [`linearize_report`] when the caller must distinguish a complete order from
/// one that ended with unresolved events.
pub fn linearize(events: &[Decoded]) -> Vec<[u8; 32]> {
    linearize_report(events).ids
}

/// Linearize and report whether any parent reference was missing.
///
/// Duplicate `(writer, seq)` keys are kept once (the first occurrence); a log
/// cannot contain two different events under one key, and a duplicate delivery
/// of the same event should not change the order.
pub fn linearize_report(events: &[Decoded]) -> Linearization {
    struct Node {
        writer: [u8; 32],
        seq: u64,
        id: [u8; 32],
        children: Vec<usize>,
        indegree: usize,
        has_missing_parent: bool,
    }

    let mut nodes: Vec<Node> = Vec::with_capacity(events.len());
    let mut by_key: HashMap<([u8; 32], u64), usize> = HashMap::with_capacity(events.len());
    for event in events {
        let key = (event.event.writer, event.event.seq);
        if by_key.contains_key(&key) {
            continue;
        }
        by_key.insert(key, nodes.len());
        nodes.push(Node {
            writer: event.event.writer,
            seq: event.event.seq,
            id: event.id,
            children: Vec::new(),
            indegree: 0,
            has_missing_parent: false,
        });
    }

    let mut missing: Vec<EventRef> = Vec::new();
    let mut seen_missing: BTreeSet<([u8; 32], u64)> = BTreeSet::new();
    for event in events {
        let key = (event.event.writer, event.event.seq);
        let Some(&index) = by_key.get(&key) else {
            // Duplicate key skipped above; it cannot contribute new edges.
            continue;
        };
        let mut seen_parents: BTreeSet<([u8; 32], u64)> = BTreeSet::new();
        for parent in &event.event.parents {
            // A repeated parent adds one causal edge, not several.
            if !seen_parents.insert((parent.writer, parent.seq)) {
                continue;
            }
            match by_key.get(&(parent.writer, parent.seq)) {
                Some(&parent_index) if parent_index != index => {
                    nodes[parent_index].children.push(index);
                    nodes[index].indegree += 1;
                }
                Some(_) => {
                    // Self-reference: not a valid causal edge. Treat it as a
                    // cycle rather than silently accepting it.
                    nodes[index].has_missing_parent = true;
                }
                None => {
                    nodes[index].has_missing_parent = true;
                    if seen_missing.insert((parent.writer, parent.seq)) {
                        missing.push(EventRef {
                            writer: parent.writer,
                            seq: parent.seq,
                        });
                    }
                }
            }
        }
    }

    // Ready set ordered by (writer bytes, seq, id). `id` is the final term so
    // two nodes with the same key (only possible through a malformed log)
    // still order deterministically.
    let mut ready: BTreeSet<([u8; 32], u64, [u8; 32], usize)> = BTreeSet::new();
    for (index, node) in nodes.iter().enumerate() {
        if node.indegree == 0 && !node.has_missing_parent {
            ready.insert((node.writer, node.seq, node.id, index));
        }
    }

    let mut placed = vec![false; nodes.len()];
    let mut ids: Vec<[u8; 32]> = Vec::with_capacity(nodes.len());
    while let Some((_, _, _, index)) = ready.pop_first() {
        if placed[index] {
            continue;
        }
        placed[index] = true;
        ids.push(nodes[index].id);
        let children = nodes[index].children.clone();
        for child in children {
            if nodes[child].indegree > 0 {
                nodes[child].indegree -= 1;
            }
            if nodes[child].indegree == 0 && !nodes[child].has_missing_parent && !placed[child] {
                let n = &nodes[child];
                ready.insert((n.writer, n.seq, n.id, child));
            }
        }
    }

    // Unplaced events are tainted by a missing parent or form a cycle. Append
    // them in the canonical key order, which also preserves same-writer seq
    // order when the taint came from a missing parent.
    let mut unresolved_nodes: Vec<usize> = (0..nodes.len()).filter(|&i| !placed[i]).collect();
    unresolved_nodes.sort_by_key(|&a| (nodes[a].writer, nodes[a].seq, nodes[a].id));
    let mut unresolved: Vec<[u8; 32]> = Vec::with_capacity(unresolved_nodes.len());
    for index in unresolved_nodes {
        unresolved.push(nodes[index].id);
    }
    ids.extend_from_slice(&unresolved);

    let status = if !missing.is_empty() {
        Status::MissingParents
    } else if !unresolved.is_empty() {
        Status::Cycle
    } else {
        Status::Complete
    };
    missing.sort_by_key(|r| (r.writer, r.seq));

    Linearization {
        ids,
        status,
        missing,
        unresolved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Event;

    fn decoded(writer: u8, seq: u64, parents: Vec<EventRef>) -> Decoded {
        let event = Event {
            version: 1,
            writer: [writer; 32],
            seq,
            parents,
            kind: 0,
            payload: vec![writer ^ seq as u8],
            client_time: 0,
            scope: [0; 32],
            device_cert: Vec::new(),
            sig: [0; 64],
        };
        let unsigned = event.unsigned_bytes().unwrap();
        let id = event.id().unwrap();
        Decoded {
            event,
            unsigned,
            id,
            author: [0; 32],
        }
    }

    fn reference(writer: u8, seq: u64) -> EventRef {
        EventRef {
            writer: [writer; 32],
            seq,
        }
    }

    #[test]
    fn causal_chain_is_ordered_parent_first() {
        let events = vec![
            decoded(1, 2, vec![reference(1, 1)]),
            decoded(1, 0, vec![]),
            decoded(1, 1, vec![reference(1, 0)]),
        ];
        let order = linearize(&events);
        assert_eq!(
            order,
            vec![events[1].id, events[2].id, events[0].id],
            "a child must follow its parent even when it sorts lower"
        );
    }

    #[test]
    fn concurrent_events_tie_break_by_writer_then_seq() {
        // Writer 0x02 with seq 0 is concurrent with writer 0x01 with seq 5.
        // The writer byte is the primary key, so 0x01 comes first despite the
        // larger seq.
        let low_writer = decoded(1, 5, vec![]);
        let high_writer = decoded(2, 0, vec![]);
        let order = linearize(&[high_writer.clone(), low_writer.clone()]);
        assert_eq!(order, vec![low_writer.id, high_writer.id]);

        // Same writer, concurrent-looking entries still order by seq.
        let a = decoded(7, 9, vec![]);
        let b = decoded(7, 1, vec![]);
        assert_eq!(linearize(&[a.clone(), b.clone()]), vec![b.id, a.id]);
    }

    #[test]
    fn missing_parent_is_appended_and_reported() {
        let rooted = decoded(1, 0, vec![]);
        let orphan = decoded(2, 0, vec![reference(9, 4)]);
        let descendant = decoded(2, 1, vec![reference(2, 0)]);
        let report = linearize_report(&[orphan.clone(), descendant.clone(), rooted.clone()]);
        assert_eq!(
            report.ids,
            vec![rooted.id, orphan.id, descendant.id],
            "the tainted subtree is appended after causally placed events"
        );
        assert_eq!(report.status, Status::MissingParents);
        assert!(!report.is_complete());
        assert_eq!(report.missing, vec![reference(9, 4)]);
        assert_eq!(report.unresolved, vec![orphan.id, descendant.id]);
    }

    #[test]
    fn same_writer_consecutive_events_stay_in_seq_order() {
        let events = vec![
            decoded(3, 0, vec![]),
            decoded(3, 1, vec![reference(3, 0)]),
            decoded(3, 2, vec![reference(3, 1)]),
            decoded(3, 3, vec![reference(3, 2)]),
        ];
        let order = linearize(&events);
        let seqs: Vec<u64> = order
            .iter()
            .map(|id| {
                events
                    .iter()
                    .find(|e| &e.id == id)
                    .expect("id came from the input")
                    .event
                    .seq
            })
            .collect();
        assert_eq!(seqs, vec![0, 1, 2, 3]);
        assert!(order.iter().all(|id| events
            .iter()
            .find(|e| &e.id == id)
            .expect("id came from the input")
            .event
            .writer
            == [3; 32]));
    }

    #[test]
    fn empty_and_single_event_inputs_are_complete() {
        assert!(linearize_report(&[]).is_complete());
        let one = decoded(4, 0, vec![]);
        let report = linearize_report(std::slice::from_ref(&one));
        assert_eq!(report.ids, vec![one.id]);
        assert_eq!(report.status, Status::Complete);
    }
}
