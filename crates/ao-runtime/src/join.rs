//! Invite presentation, approval and rejection as they appear on the wire and
//! in the room log (protocol-00 §10.2–§10.4, decision 72).
//!
//! The access point never decides a join by itself. It verifies that a token
//! was granted by an owner or admin (`invite_grant`, kind 6), caches the
//! presentation, and waits for the owner's `join_approve` (kind 8) to arrive in
//! the room log. `join_request`/`join_approve` payloads are small and fixed, so
//! they are parsed here rather than in `ao-core`: they are access-point
//! behaviour, not shared wire types.

use ao_core::cbor::{self, Value};

/// Cached presentation states, mirrored in the `join_pending.state` column.
pub const PENDING: u64 = 0;
pub const APPROVED: u64 = 1;
pub const REJECTED: u64 = 2;

/// `invite_grant` payload (§10.3). `issuer` is the room identity that signed
/// the event; the access point re-checks it against the event author so a
/// grant cannot name somebody else as its source.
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
    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&Value::int_map(vec![
            (0, Value::Bytes(self.token_hash.to_vec())),
            (1, Value::Uint(self.kind)),
            (2, Value::Uint(self.role_hint)),
            (3, Value::Uint(self.expires_at)),
            (4, Value::Uint(self.max_uses)),
            (5, Value::Bytes(self.issuer.to_vec())),
        ]))
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let v = cbor::decode(bytes).ok()?;
        Some(Self {
            token_hash: hash32(v.get(0)?)?,
            kind: v.get(1)?.as_uint()?,
            role_hint: v.get(2)?.as_uint()?,
            expires_at: v.get(3)?.as_uint()?,
            max_uses: v.get(4)?.as_uint()?,
            issuer: hash32(v.get(5)?)?,
        })
    }

    /// A grant is usable until `expires_at`; `0` means no expiry.
    pub fn valid_at(&self, now: u64) -> bool {
        self.expires_at == 0 || now < self.expires_at
    }
}

/// `join_approve` payload (§10.4): the request id only. The event signature by
/// an approver is what makes it authoritative — a bare payload proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinApprove {
    pub request_id: [u8; 32],
}

impl JoinApprove {
    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&Value::int_map(vec![(
            0,
            Value::Bytes(self.request_id.to_vec()),
        )]))
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let v = cbor::decode(bytes).ok()?;
        Some(Self {
            request_id: hash32(v.get(0)?)?,
        })
    }
}

/// `join_reject` payload (kind 9): same shape as an approval.
pub fn reject_request_id(bytes: &[u8]) -> Option<[u8; 32]> {
    cbor::decode(bytes).ok().and_then(|v| hash32(v.get(0)?))
}

/// `invite_revoke` payload (kind 10): the token hash being withdrawn.
pub fn revoked_token_hash(bytes: &[u8]) -> Option<[u8; 32]> {
    cbor::decode(bytes).ok().and_then(|v| hash32(v.get(0)?))
}

fn hash32(v: &Value) -> Option<[u8; 32]> {
    v.as_bytes()?.try_into().ok()
}
