//! Invite grant and join approval payloads (protocol-00 §10.3–§10.4).
//!
//! The access point never decides a join by itself. An owner or admin writes
//! `invite_grant` (kind 6) into the room log, and an approver writes
//! `join_approve` (kind 8); the access point caches the former and waits for
//! the latter before letting anybody in (§10.2). Both payloads are small fixed
//! maps, so they are shared wire types: every access point must parse them
//! identically.
//!
//! Neither payload carries a signature field. They ride ordinary signed
//! events, and the event signature covers the canonical payload bytes; the
//! grant repeats its issuer so an access point can check the author is the
//! identity the grant names. Keeping the signature out of the payload is what
//! lets the log carry the authorization without a second signing step.

use crate::cbor::{self, Value};

/// kind=6 `invite_grant` (§10.3).
pub const KIND_INVITE_GRANT: u64 = 6;
/// kind=8 `join_approve` (§10.4).
pub const KIND_JOIN_APPROVE: u64 = 8;
/// kind=9 `join_reject`: the same payload shape as an approval (`request_id`
/// only); the kind is the decision. Kept as a constant so a writer cannot
/// silently use kind 8 for a rejection.
pub const KIND_JOIN_REJECT: u64 = 9;

/// `invite_grant` payload (§10.3):
///
/// ```text
/// { 0: token_hash, 1: kind, 2: role_hint, 3: expires_at, 4: max_uses,
///   5: issuer }
/// ```
///
/// `issuer` is the room identity that signed the event; an access point
/// re-checks it against the event author so a grant cannot name somebody else
/// as its source. Field 5 is a public key, not a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteGrant {
    pub token_hash: [u8; 32],
    pub kind: u64,
    pub role_hint: u64,
    pub expires_at: u64,
    pub max_uses: u64,
    pub issuer: [u8; 32],
}

impl InviteGrant {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.token_hash.to_vec())),
            (1, Value::Uint(self.kind)),
            (2, Value::Uint(self.role_hint)),
            (3, Value::Uint(self.expires_at)),
            (4, Value::Uint(self.max_uses)),
            (5, Value::Bytes(self.issuer.to_vec())),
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
            token_hash: fixed32(v.get(0).ok_or(missing("token_hash"))?)?,
            kind: v.get(1).and_then(Value::as_uint).ok_or(missing("kind"))?,
            role_hint: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(missing("role_hint"))?,
            expires_at: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(missing("expires_at"))?,
            max_uses: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(missing("max_uses"))?,
            issuer: fixed32(v.get(5).ok_or(missing("issuer"))?)?,
        })
    }

    /// A grant is usable until `expires_at`; `0` means no expiry.
    pub fn valid_at(&self, now: u64) -> bool {
        self.expires_at == 0 || now < self.expires_at
    }
}

/// `join_approve` payload (§10.4): the request id only.
///
/// The event signature by an approver is what makes it authoritative — a bare
/// payload proves nothing, and the request id alone cannot be forged into an
/// admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinApprove {
    pub request_id: [u8; 32],
}

impl JoinApprove {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![(0, Value::Bytes(self.request_id.to_vec()))])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, cbor::Error> {
        Ok(Self {
            request_id: fixed32(v.get(0).ok_or(missing("request_id"))?)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> InviteGrant {
        InviteGrant {
            token_hash: [0x44; 32],
            kind: 1,
            role_hint: 2,
            expires_at: 1_767_225_600,
            max_uses: 1,
            issuer: [0xaa; 32],
        }
    }

    #[test]
    fn grant_roundtrip_and_field_numbers() {
        let g = grant();
        let bytes = g.to_bytes().unwrap();
        assert_eq!(InviteGrant::from_bytes(&bytes).unwrap(), g);

        let v = cbor::decode(&bytes).unwrap();
        assert_eq!(v.as_map().unwrap().len(), 6, "fields 0..=5");
        assert_eq!(v.get(0).and_then(Value::as_bytes), Some(&[0x44u8; 32][..]));
        assert_eq!(v.get(1).and_then(Value::as_uint), Some(1));
        assert_eq!(v.get(2).and_then(Value::as_uint), Some(2));
        assert_eq!(v.get(3).and_then(Value::as_uint), Some(1_767_225_600));
        assert_eq!(v.get(4).and_then(Value::as_uint), Some(1));
        assert_eq!(v.get(5).and_then(Value::as_bytes), Some(&[0xaau8; 32][..]));
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            [
                "a6",             // map(6)
                "005820",         // key 0, bstr(32)
                &"44".repeat(32), // token_hash
                "0101",           // kind = 1
                "0202",           // role_hint = 2
                "031a6955b900",   // expires_at = 1_767_225_600
                "0401",           // max_uses = 1
                "055820",         // key 5, bstr(32)
                &"aa".repeat(32), // issuer
            ]
            .concat()
        );
    }

    #[test]
    fn grant_valid_until_expiry_zero_means_never() {
        let mut g = grant();
        assert!(g.valid_at(1_767_225_599));
        assert!(!g.valid_at(1_767_225_600));
        g.expires_at = 0;
        assert!(g.valid_at(u64::MAX));
    }

    #[test]
    fn approve_roundtrip_and_field_numbers() {
        let a = JoinApprove {
            request_id: [0x55; 32],
        };
        let bytes = a.to_bytes().unwrap();
        assert_eq!(JoinApprove::from_bytes(&bytes).unwrap(), a);
        let v = cbor::decode(&bytes).unwrap();
        assert_eq!(v.as_map().unwrap().len(), 1, "field 0 only");
        assert_eq!(v.get(0).and_then(Value::as_bytes), Some(&[0x55u8; 32][..]));
    }

    #[test]
    fn unknown_fields_are_ignored() {
        // Forward compatibility: a later revision may add fields; the ones we
        // know still parse.
        let g = grant();
        let entries = match g.to_value() {
            Value::Map(entries) => entries,
            _ => unreachable!(),
        };
        let mut extended = entries;
        extended.push((Value::Uint(9), Value::Uint(1)));
        assert_eq!(
            InviteGrant::from_value(&Value::Map(extended)).unwrap(),
            g,
            "extra keys do not disturb the known ones"
        );
    }

    #[test]
    fn missing_fields_are_rejected() {
        let short = Value::int_map(vec![(0, Value::Bytes(vec![0; 32]))]);
        assert!(InviteGrant::from_value(&short).is_err());
        assert!(JoinApprove::from_value(&short).is_ok());
        let bad = Value::int_map(vec![(0, Value::Bytes(vec![0; 16]))]);
        assert!(JoinApprove::from_value(&bad).is_err());
    }
}
