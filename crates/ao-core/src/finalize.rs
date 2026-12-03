//! finalize payloads and quorum tracking (protocol-00 §7.1–§7.2).
//!
//! A finalize is an ordinary kind=11 event signed by an access point's device
//! key. The payload never carries a signature of its own: attribution comes
//! from the event. Callers must therefore verify that the event writer's
//! device certificate belongs to `ap_id` before calling [`Quorum::record`];
//! this module only counts distinct `ap_id`s, which is what the spec requires.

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
}

impl FinalizePayload {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.event_id.to_vec())),
            (1, Value::Uint(self.epoch)),
            (2, Value::Bytes(self.seen_root.to_vec())),
            (3, Value::Bytes(self.ap_id.to_vec())),
        ])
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
        })
    }
}

fn missing(field: &'static str) -> cbor::Error {
    cbor::Error::UnsupportedType(field)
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

    /// Record one finalize. Returns the current distinct count for the event.
    /// Recording the same `ap_id` twice does not increase the count (§7.2).
    pub fn record(&mut self, p: &FinalizePayload) -> usize {
        let set = self.votes.entry(p.event_id).or_default();
        set.insert(p.ap_id);
        set.len()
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
