//! finalize payloads and quorum tracking (protocol-00 §7.1–§7.2).
//!
//! A finalize is an ordinary kind=11 event signed by an access point's device
//! key. The payload never carries a signature of its own: attribution comes
//! from the event. Callers must therefore verify that the event writer's
//! device certificate belongs to `ap_id` before calling [`Quorum::record`];
//! this module only counts distinct `ap_id`s, which is what the spec requires.
//!
//! Field 4 lets one stamp cover a batch of events (§16 G13). Batch stamps only
//! reduce the k-fold amplification; they do not change what solidifying means:
//! each event in the batch independently earns that access point's vote.

use std::collections::HashMap;
use std::collections::HashSet;

use crate::cbor::{self, Value};
use crate::identity::DeviceCert;
use crate::quorum as quorum_of;
use crate::treaty::Treaty;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizePayload {
    /// The event being stamped.
    pub event_id: [u8; 32],
    /// Room epoch at the time of stamping.
    pub epoch: u64,
    /// The access point's log Merkle root when it stamped.
    pub seen_root: [u8; 32],
    pub ap_id: [u8; 32],
    /// Field 4: other events confirmed by the same stamp (§7.1, batch stamps).
    ///
    /// Empty is the normal case and is omitted from the encoding, so a
    /// single-event stamp is byte-identical to a payload that predates batch.
    /// Field 0 stays the primary event; [`Self::stamped_events`] is what
    /// counting uses.
    pub batch: Vec<[u8; 32]>,
}

impl FinalizePayload {
    pub fn to_value(&self) -> Value {
        let mut entries = vec![
            (0, Value::Bytes(self.event_id.to_vec())),
            (1, Value::Uint(self.epoch)),
            (2, Value::Bytes(self.seen_root.to_vec())),
            (3, Value::Bytes(self.ap_id.to_vec())),
        ];
        if !self.batch.is_empty() {
            entries.push((
                4,
                Value::Array(
                    self.batch
                        .iter()
                        .map(|id| Value::Bytes(id.to_vec()))
                        .collect(),
                ),
            ));
        }
        Value::int_map(entries)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, cbor::Error> {
        Ok(Self {
            event_id: fixed32(v.get(0).ok_or(missing("event_id"))?)?,
            epoch: v.get(1).and_then(Value::as_uint).ok_or(missing("epoch"))?,
            seen_root: fixed32(v.get(2).ok_or(missing("seen_root"))?)?,
            ap_id: fixed32(v.get(3).ok_or(missing("ap_id"))?)?,
            batch: batch_list(v.get(4))?,
        })
    }

    /// Every event this stamp covers: field 0 first, then the batch entries in
    /// encoded order, with duplicates dropped (§7.2).
    ///
    /// One stamp is one vote per event, so a payload that repeats an id in its
    /// batch still counts once for that id.
    pub fn stamped_events(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(self.batch.len() + 1);
        out.push(self.event_id);
        for id in &self.batch {
            if !out.contains(id) {
                out.push(*id);
            }
        }
        out
    }
}

fn missing(field: &'static str) -> cbor::Error {
    cbor::Error::UnsupportedType(field)
}

/// Field 4 is optional: an absent key is an empty batch, which is how payloads
/// written before batch stamps decode. A present batch must be an array of
/// 32-byte strings — anything else is a malformed payload, not a tolerant one,
/// because silently dropping entries would lose votes an AP meant to cast.
fn batch_list(v: Option<&Value>) -> Result<Vec<[u8; 32]>, cbor::Error> {
    let Some(value) = v else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .ok_or(cbor::Error::UnsupportedType("batch"))?;
    items.iter().map(fixed32).collect()
}

fn fixed32(v: &Value) -> Result<[u8; 32], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("expected 32 bytes"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("expected 32 bytes"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StampError {
    /// Device certificate invalid, expired, or not bound to the writer.
    Cert(crate::identity::Error),
    /// Certificate belongs to a different identity than the claimed ap_id.
    WrongAp,
    /// ap_id is not one of the room's delegated access points.
    NotInTreaty,
}

impl std::fmt::Display for StampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StampError::Cert(e) => write!(f, "device certificate: {e}"),
            StampError::WrongAp => write!(f, "certificate identity is not the claimed ap_id"),
            StampError::NotInTreaty => write!(f, "ap_id is not delegated by this room"),
        }
    }
}

impl std::error::Error for StampError {}

/// Check that a finalize event really came from the access point it names.
///
/// Binding chain: device certificate is signed by the access point identity
/// (`cert.identity_pub == payload.ap_id`), the certificate names the signing
/// device (`cert.device_pub == event.writer`), and the access point must be in
/// the room's treaty. All three are required (§7.2).
pub fn verify_stamp(
    payload: &FinalizePayload,
    writer: &[u8; 32],
    cert: &DeviceCert,
    now: u64,
    treaty: &Treaty,
) -> Result<(), StampError> {
    cert.verify(writer, now).map_err(StampError::Cert)?;
    if cert.identity_pub != payload.ap_id {
        return Err(StampError::WrongAp);
    }
    if !treaty
        .access_points
        .iter()
        .any(|d| d.ap_id == payload.ap_id)
    {
        return Err(StampError::NotInTreaty);
    }
    Ok(())
}

/// Tracks which access points stamped which events.
#[derive(Clone, Debug)]
pub struct Quorum {
    k: u64,
    votes: HashMap<[u8; 32], HashSet<[u8; 32]>>,
}

impl Quorum {
    /// `k` is the number of access points in the room treaty.
    pub fn new(k: u64) -> Self {
        Self {
            k,
            votes: HashMap::new(),
        }
    }

    /// Required number of distinct stamps.
    pub fn threshold(&self) -> u64 {
        quorum_of(self.k)
    }

    /// Record one finalize. Returns the current distinct count for the
    /// payload's primary event (field 0).
    ///
    /// A batch stamp casts one vote for every event it covers, so each id from
    /// [`FinalizePayload::stamped_events`] gets the `ap_id` counted once — a
    /// duplicate inside the batch, or a batch that repeats field 0, changes
    /// nothing. Recording the same `ap_id` twice does not increase any count
    /// (§7.2).
    pub fn record(&mut self, p: &FinalizePayload) -> usize {
        let ids = p.stamped_events();
        let mut primary = 0;
        for id in &ids {
            let set = self.votes.entry(*id).or_default();
            set.insert(p.ap_id);
            if id == &p.event_id {
                primary = set.len();
            }
        }
        primary
    }

    pub fn count(&self, event_id: &[u8; 32]) -> usize {
        self.votes.get(event_id).map(HashSet::len).unwrap_or(0)
    }

    /// True once `quorum(k)` distinct access points have stamped (§7.2).
    pub fn solidified(&self, event_id: &[u8; 32]) -> bool {
        self.count(event_id) as u64 >= self.threshold()
    }

    /// Access points that stamped this event, in no particular order.
    pub fn voters(&self, event_id: &[u8; 32]) -> impl Iterator<Item = &[u8; 32]> {
        self.votes.get(event_id).into_iter().flatten()
    }

    pub fn forget(&mut self, event_id: &[u8; 32]) {
        self.votes.remove(event_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::treaty::{ApDecl, JoinPolicy, Member, Misc, JOIN_OPEN, ROLE_OWNER};
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn treaty_with_ap(ap: [u8; 32]) -> Treaty {
        let owner = key(9).verifying_key().to_bytes();
        let mut t = Treaty {
            version: 0,
            room_id: [0; 32],
            owner,
            epoch: 0,
            members: vec![Member {
                identity: owner,
                role: ROLE_OWNER,
                joined_at: 0,
                invited_by: owner,
            }],
            access_points: vec![ApDecl {
                ap_id: ap,
                announcement_id: [0xb1; 32],
            }],
            join_policy: JoinPolicy {
                mode: JOIN_OPEN,
                approvers: vec![],
                link_ttl: 1,
                max_pending: 1,
                apply_ttl: 1,
                on_close: 0,
            },
            orgs: vec![],
            misc: Misc {
                media_threshold_bytes: 1,
                report_recipients: vec![],
                name: String::new(),
            },
            sig: [0; 64],
        };
        t.seal_genesis().unwrap();
        t.sign(&key(9)).unwrap();
        t
    }

    fn cert_for(ap_seed: u8, device_seed: u8) -> (DeviceCert, [u8; 32]) {
        let device_pub = key(device_seed).verifying_key().to_bytes();
        let mut cert = DeviceCert {
            identity_pub: [0; 32],
            device_pub,
            scope: 0,
            not_before: 100,
            not_after: 200,
            sig: [0; 64],
        };
        cert.sign(&key(ap_seed)).unwrap();
        (cert, device_pub)
    }

    #[test]
    fn stamp_binding_happy_path() {
        let ap = key(1).verifying_key().to_bytes();
        let (cert, device) = cert_for(1, 2);
        let treaty = treaty_with_ap(ap);
        let p = FinalizePayload {
            event_id: [0x77; 32],
            epoch: 0,
            seen_root: [0; 32],
            ap_id: ap,
            batch: vec![],
        };
        assert!(verify_stamp(&p, &device, &cert, 150, &treaty).is_ok());
    }

    #[test]
    fn stamp_rejects_other_ap_and_foreign_ap() {
        let ap = key(1).verifying_key().to_bytes();
        let treaty = treaty_with_ap(ap);
        let (cert, device) = cert_for(3, 2); // signed by a different identity
        let p = FinalizePayload {
            event_id: [0x77; 32],
            epoch: 0,
            seen_root: [0; 32],
            ap_id: ap,
            batch: vec![],
        };
        assert_eq!(
            verify_stamp(&p, &device, &cert, 150, &treaty).unwrap_err(),
            StampError::WrongAp
        );

        // Right certificate, but the AP is not delegated by this room.
        let (cert2, device2) = cert_for(1, 4);
        let treaty2 = treaty_with_ap([0xee; 32]);
        assert_eq!(
            verify_stamp(&p, &device2, &cert2, 150, &treaty2).unwrap_err(),
            StampError::NotInTreaty
        );
    }

    #[test]
    fn stamp_rejects_wrong_writer_and_expired_cert() {
        let ap = key(1).verifying_key().to_bytes();
        let treaty = treaty_with_ap(ap);
        let (cert, device) = cert_for(1, 2);
        let p = FinalizePayload {
            event_id: [0x77; 32],
            epoch: 0,
            seen_root: [0; 32],
            ap_id: ap,
            batch: vec![],
        };
        let other_writer = key(5).verifying_key().to_bytes();
        assert!(matches!(
            verify_stamp(&p, &other_writer, &cert, 150, &treaty),
            Err(StampError::Cert(_))
        ));
        assert!(matches!(
            verify_stamp(&p, &device, &cert, 201, &treaty),
            Err(StampError::Cert(_))
        ));
    }

    fn f(event: u8, ap: u8) -> FinalizePayload {
        FinalizePayload {
            event_id: [event; 32],
            epoch: 1,
            seen_root: [0; 32],
            ap_id: [ap; 32],
            batch: vec![],
        }
    }

    fn f_batch(event: u8, ap: u8, batch: Vec<[u8; 32]>) -> FinalizePayload {
        FinalizePayload {
            batch,
            ..f(event, ap)
        }
    }

    #[test]
    fn payload_roundtrip() {
        let p = f(1, 2);
        assert_eq!(
            FinalizePayload::from_bytes(&p.to_bytes().unwrap()).unwrap(),
            p
        );
    }

    #[test]
    fn empty_batch_encodes_like_a_pre_batch_payload() {
        let p = f(1, 2);
        // Field 4 is omitted when empty, so the encoding is byte-for-byte what
        // an implementation that predates batch stamps writes.
        let v = p.to_value();
        assert!(v.get(4).is_none());
        assert_eq!(v.as_map().unwrap().len(), 4);
        // An explicit empty array decodes to the same payload.
        let entries = match p.to_value() {
            Value::Map(entries) => entries,
            _ => unreachable!(),
        };
        let mut with_key = entries;
        with_key.push((Value::Uint(4), Value::Array(vec![])));
        assert_eq!(
            FinalizePayload::from_value(&Value::Map(with_key)).unwrap(),
            p
        );
        assert_eq!(p.stamped_events(), vec![[1u8; 32]]);
    }

    #[test]
    fn batch_roundtrips_and_expands_in_order() {
        let p = f_batch(1, 2, vec![[2; 32], [3; 32]]);
        let bytes = p.to_bytes().unwrap();
        assert_eq!(FinalizePayload::from_bytes(&bytes).unwrap(), p);
        assert_eq!(
            p.stamped_events(),
            vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            "primary first, then batch order"
        );
    }

    #[test]
    fn batch_repeating_its_primary_or_itself_expands_once() {
        let p = f_batch(1, 2, vec![[1; 32], [2; 32], [1; 32], [2; 32]]);
        assert_eq!(p.stamped_events(), vec![[1u8; 32], [2u8; 32]]);
    }

    #[test]
    fn quorum_counts_every_batched_event_once() {
        let mut q = Quorum::new(3);
        assert_eq!(q.threshold(), 2);
        let p = f_batch(1, 10, vec![[2; 32], [3; 32]]);
        assert_eq!(q.record(&p), 1, "return is the primary event's count");
        assert_eq!(q.count(&[2; 32]), 1);
        assert_eq!(q.count(&[3; 32]), 1);
        assert!(!q.solidified(&[3; 32]));

        // The same AP in the same batch changes nothing.
        q.record(&p);
        assert_eq!(q.count(&[2; 32]), 1);

        // A second AP stamps the same batch.
        q.record(&f_batch(1, 11, vec![[2; 32], [3; 32]]));
        assert_eq!(q.count(&[1; 32]), 2);
        assert_eq!(q.count(&[2; 32]), 2);
        assert_eq!(q.count(&[3; 32]), 2);
        assert!(q.solidified(&[3; 32]));
    }

    #[test]
    fn batch_with_duplicates_counts_each_ap_once() {
        let mut q = Quorum::new(3);
        let p = f_batch(1, 10, vec![[2; 32], [2; 32], [2; 32]]);
        q.record(&p);
        assert_eq!(q.count(&[2; 32]), 1);
        q.record(&f_batch(1, 10, vec![[2; 32]]));
        assert_eq!(q.count(&[2; 32]), 1, "same ap, same event, once");
    }

    #[test]
    fn quorum_without_batch_behaves_as_before() {
        let mut q = Quorum::new(3);
        assert_eq!(q.record(&f(1, 10)), 1);
        assert_eq!(q.record(&f(1, 10)), 1);
        assert!(!q.solidified(&[1; 32]));
        assert_eq!(q.record(&f(1, 11)), 2);
        assert!(q.solidified(&[1; 32]));
        assert_eq!(q.count(&[2; 32]), 0, "no unrelated events were touched");
    }

    #[test]
    fn quorum_requires_distinct_ap_ids() {
        let mut q = Quorum::new(3);
        assert_eq!(q.threshold(), 2);
        assert!(!q.solidified(&[1; 32]));
        q.record(&f(1, 10));
        assert!(!q.solidified(&[1; 32]));
        q.record(&f(1, 10));
        assert_eq!(q.count(&[1; 32]), 1, "same ap counts once");
        assert!(!q.solidified(&[1; 32]));
        q.record(&f(1, 11));
        assert!(q.solidified(&[1; 32]));
        q.record(&f(1, 12));
        assert_eq!(q.count(&[1; 32]), 3);
    }

    #[test]
    fn votes_are_per_event() {
        let mut q = Quorum::new(3);
        q.record(&f(1, 10));
        q.record(&f(1, 11));
        q.record(&f(2, 10));
        assert!(q.solidified(&[1; 32]));
        assert!(!q.solidified(&[2; 32]));
    }

    #[test]
    fn threshold_matches_spec_for_all_k() {
        for (k, expect) in [(3u64, 2u64), (5, 3), (7, 4), (9, 5)] {
            assert_eq!(Quorum::new(k).threshold(), expect);
        }
    }
}
