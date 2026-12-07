//! Invite presentation, approval and rejection as they appear on the wire and
//! in the room log (protocol-00 §10.2–§10.4, decision 72).
//!
//! The access point never decides a join by itself. It verifies that a token
//! was granted by an owner or admin (`invite_grant`, kind 6), caches the
//! presentation, and waits for the owner's `join_approve` (kind 8) to arrive in
//! the room log. The two structured payloads are shared wire types, so their
//! canonical codec lives in [`ao_core::join`]; this module only keeps the
//! access-point-side cache states and the two tiny payloads that are not
//! shared (kind 9/10).

pub use ao_core::join::{InviteGrant, JoinApprove};

use ao_core::cbor::{self, Value};

/// Cached presentation states, mirrored in the `join_pending.state` column.
pub const PENDING: u64 = 0;
pub const APPROVED: u64 = 1;
pub const REJECTED: u64 = 2;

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
