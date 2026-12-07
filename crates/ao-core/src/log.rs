//! Per-writer append-only logs (protocol-00 §5.3–§5.5).
//!
//! Rules encoded here, all of them decidable from local state:
//!
//!   * `seq` starts at 0 and increments by exactly one per writer; a jump is a
//!     gap, not an error state — the caller backfills and retries.
//!   * two different events with the same `(writer, seq)` is a fork. The writer
//!     is quarantined: no further event from it is applied, and the caller is
//!     expected to publish the evidence (§5.3).
//!   * re-sending an event that is already stored is a silent no-op (§5.4).
//!   * `parents` must already be local when the event is applied (§5.1).
//!
//! Signatures are not checked here; callers pass [`event::Decoded`] values that
//! already went through [`event::decode_and_verify`].

use std::collections::HashMap;

use crate::event::{Decoded, Event};

pub type WriterId = [u8; 32];
pub type EventId = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Appended at the next expected seq.
    Applied,
    /// Already stored, identical id: state unchanged.
    Duplicate,
    /// `seq` is ahead of the local log; backfill up to `expected` first.
    Gap { expected: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// Same (writer, seq), different event id.
    Fork {
        writer: WriterId,
        seq: u64,
        stored: EventId,
        seen: EventId,
    },
    /// The writer already produced a fork; it stays quarantined.
    WriterQuarantined { writer: WriterId },
    /// A parent reference is not in this log.
    MissingParent { writer: WriterId, seq: u64 },
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rejection::Fork { seq, .. } => write!(f, "fork at seq {seq}"),
            Rejection::WriterQuarantined { .. } => write!(f, "writer is quarantined"),
            Rejection::MissingParent { seq, .. } => write!(f, "missing parent seq {seq}"),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct WriterLog {
    entries: Vec<Option<Entry>>,
    quarantined: bool,
}

#[derive(Clone, Debug)]
struct Entry {
    id: EventId,
    event: Event,
}

/// All per-writer logs held by one node.
#[derive(Clone, Debug, Default)]
pub struct Store {
    writers: HashMap<WriterId, WriterLog>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one verified event.
    pub fn accept(&mut self, decoded: &Decoded) -> Result<Outcome, Rejection> {
        let event = &decoded.event;
        let id = decoded.id;
        let writer = event.writer;

        if self.is_quarantined(&writer) {
            return Err(Rejection::WriterQuarantined { writer });
        }

        let expected = self.head(&writer);
        if event.seq > expected {
            return Ok(Outcome::Gap { expected });
        }
        if event.seq < expected {
            // Logs have no holes below the head, so this lookup cannot be None.
            let stored = self
                .id_at(&writer, event.seq)
                .expect("logs have no holes below the head");
            if stored == id {
                return Ok(Outcome::Duplicate);
            }
            // Quarantine the writer: it produced two events at one seq (§5.3).
            // The writer was seen by the head lookup above.
            self.writers
                .get_mut(&writer)
                .expect("writer was seen by the head lookup")
                .quarantined = true;
            return Err(Rejection::Fork {
                writer,
                seq: event.seq,
                stored,
                seen: id,
            });
        }

        // Parents must already exist locally (§5.1).
        for parent in &event.parents {
            if self.head(&parent.writer) <= parent.seq {
                return Err(Rejection::MissingParent {
                    writer: parent.writer,
                    seq: parent.seq,
                });
            }
        }

        self.writers
            .entry(writer)
            .or_default()
            .entries
            .push(Some(Entry {
                id,
                event: event.clone(),
            }));
        Ok(Outcome::Applied)
    }

    pub fn get(&self, writer: &WriterId, seq: u64) -> Option<&Event> {
        self.writers
            .get(writer)?
            .entries
            .get(seq as usize)?
            .as_ref()
            .map(|e| &e.event)
    }

    pub fn id_at(&self, writer: &WriterId, seq: u64) -> Option<EventId> {
        self.writers
            .get(writer)?
            .entries
            .get(seq as usize)?
            .as_ref()
            .map(|e| e.id)
    }

    /// Next seq expected from `writer` (0 if unknown).
    pub fn head(&self, writer: &WriterId) -> u64 {
        self.writers
            .get(writer)
            .map(|w| w.entries.len() as u64)
            .unwrap_or(0)
    }

    pub fn is_quarantined(&self, writer: &WriterId) -> bool {
        self.writers
            .get(writer)
            .map(|w| w.quarantined)
            .unwrap_or(false)
    }

    pub fn writers(&self) -> impl Iterator<Item = &WriterId> {
        self.writers.keys()
    }

    pub fn len(&self) -> usize {
        self.writers.values().map(|w| w.entries.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EventRef;
    use ed25519_dalek::SigningKey;

    fn cert_for(device_seed: u8, identity_seed: u8) -> Vec<u8> {
        use crate::identity::DeviceCert;
        let device = SigningKey::from_bytes(&[device_seed; 32]);
        let mut c = DeviceCert {
            identity_pub: [0; 32],
            device_pub: device.verifying_key().to_bytes(),
            scope: 0,
            not_before: 0,
            not_after: u64::MAX,
            sig: [0; 64],
        };
        c.sign(&SigningKey::from_bytes(&[identity_seed; 32]))
            .unwrap();
        c.to_bytes().unwrap()
    }

    fn make(seed: u8, seq: u64, parents: Vec<EventRef>) -> Decoded {
        let mut ev = Event {
            version: 1,
            writer: [0; 32],
            seq,
            parents,
            kind: 0,
            payload: vec![],
            client_time: 0,
            scope: [0; 32],
            device_cert: cert_for(seed, 200),
            sig: [0; 64],
        };
        ev.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
        crate::event::decode_and_verify(&ev.to_bytes().unwrap()).unwrap()
    }

    #[test]
    fn appends_in_order() {
        let mut s = Store::new();
        let a = make(1, 0, vec![]);
        assert_eq!(s.accept(&a).unwrap(), Outcome::Applied);
        assert_eq!(s.accept(&make(1, 1, vec![])).unwrap(), Outcome::Applied);
        assert_eq!(s.head(&a.event.writer), 2);
    }

    #[test]
    fn gap_is_reported_and_backfill_works() {
        let mut s = Store::new();
        let a0 = make(1, 0, vec![]);
        let a1 = make(1, 1, vec![]);
        let a2 = make(1, 2, vec![]);
        s.accept(&a0).unwrap();
        assert_eq!(s.accept(&a2).unwrap(), Outcome::Gap { expected: 1 });
        s.accept(&a1).unwrap();
        assert_eq!(s.accept(&a2).unwrap(), Outcome::Applied);
    }

    #[test]
    fn duplicate_is_silent_noop() {
        let mut s = Store::new();
        let a = make(1, 0, vec![]);
        s.accept(&a).unwrap();
        let len = s.len();
        assert_eq!(s.accept(&a).unwrap(), Outcome::Duplicate);
        assert_eq!(s.len(), len);
    }

    #[test]
    fn fork_is_detected_and_writer_quarantined() {
        let mut s = Store::new();
        let a0 = make(1, 0, vec![]);
        s.accept(&a0).unwrap();
        // Different event, same (writer, seq).
        let mut b0 = a0.event.clone();
        b0.payload = vec![0x01];
        b0.sign(&SigningKey::from_bytes(&[1u8; 32])).unwrap();
        let b0 = crate::event::decode_and_verify(&b0.to_bytes().unwrap()).unwrap();
        assert!(matches!(s.accept(&b0), Err(Rejection::Fork { .. })));
        assert!(s.is_quarantined(&a0.event.writer));
        assert!(matches!(
            s.accept(&make(1, 1, vec![])),
            Err(Rejection::WriterQuarantined { .. })
        ));
        // The original entry is untouched.
        assert_eq!(
            s.get(&a0.event.writer, 0).unwrap().payload,
            a0.event.payload
        );
    }

    #[test]
    fn missing_parent_is_rejected_without_advancing() {
        let mut s = Store::new();
        let a = make(1, 0, vec![]);
        s.accept(&a).unwrap();
        let b = make(
            2,
            0,
            vec![EventRef {
                writer: [3; 32],
                seq: 0,
            }],
        );
        assert!(matches!(s.accept(&b), Err(Rejection::MissingParent { .. })));
        assert_eq!(s.head(&b.event.writer), 0);
    }

    #[test]
    fn parent_crosses_writers() {
        let mut s = Store::new();
        let a = make(1, 0, vec![]);
        s.accept(&a).unwrap();
        let b = make(
            2,
            0,
            vec![EventRef {
                writer: a.event.writer,
                seq: 0,
            }],
        );
        assert_eq!(s.accept(&b).unwrap(), Outcome::Applied);
    }
}
