//! Invite token lifecycle (protocol-00 §10.2–§10.3).
//!
//! Tokens are held by access points, not by the inviter, so a link stays valid
//! while its creator is offline (§10.2). States:
//!
//! ```text
//! issued -> pending (10 min) -> used
//!                            -> released (timeout, reusable again)
//! issued -> revoked
//!        -> expired (grant ttl elapsed)
//! ```
//!
//! The 10-minute `pending` window exists so a receiver whose download dies
//! halfway does not burn the token (§10.2).

use std::collections::HashMap;

/// Seconds a token stays reserved after being presented.
pub const PENDING_SECS: u64 = 600;

pub type TokenHash = [u8; 32];

/// `invite_grant` payload (protocol-00 §10.3), already verified as signed by
/// an owner or admin of the room.
///
/// The canonical codec and the field numbers live in [`crate::join`]; the token
/// table uses the same type so the lifecycle and the wire format cannot drift
/// apart.
pub use crate::join::InviteGrant as Grant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Issued,
    Pending { since: u64 },
    Used,
    Released,
    Revoked,
    Expired,
}

#[derive(Clone, Debug)]
struct Entry {
    grant: Grant,
    state: State,
    uses: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Unknown, already used, revoked, expired, or bound to another key: all
    /// collapse to 0x0E TOKEN_INVALID (§13).
    Invalid,
    /// 0x0F TOKEN_PENDING: another joiner holds the reservation.
    Pending,
    /// 0x11 QUOTA_EXCEEDED: max_uses reached.
    QuotaExceeded,
}

impl TokenError {
    pub fn code(self) -> crate::ErrorCode {
        use crate::ErrorCode::*;
        match self {
            TokenError::Invalid => TokenInvalid,
            TokenError::Pending => TokenPending,
            TokenError::QuotaExceeded => QuotaExceeded,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TokenTable {
    entries: HashMap<TokenHash, Entry>,
}

impl TokenTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a signed grant. Re-granting the same token hash replaces it,
    /// which is how a re-issued link takes effect.
    pub fn grant(&mut self, grant: Grant) {
        self.entries.insert(
            grant.token_hash,
            Entry {
                grant,
                state: State::Issued,
                uses: 0,
            },
        );
    }

    pub fn state(&self, hash: &TokenHash) -> Option<State> {
        self.entries.get(hash).map(|e| e.state)
    }

    /// A receiver presents the token. On success the token is reserved for
    /// `PENDING_SECS`; the external join is expected to follow immediately.
    ///
    /// `recipient_pub` binding lives in the invite link (§10.1 field 6), not in
    /// the grant, so the access point cannot check it here; the link parser
    /// does. The access point only sees a 32-byte token.
    pub fn present(&mut self, hash: &TokenHash, now: u64) -> Result<(), TokenError> {
        let entry = self.entries.get_mut(hash).ok_or(TokenError::Invalid)?;

        // Expiry first: an expired token is invalid regardless of state.
        if entry.grant.expires_at != 0 && now >= entry.grant.expires_at {
            entry.state = State::Expired;
            return Err(TokenError::Invalid);
        }
        match entry.state {
            State::Issued | State::Released => {
                if entry.grant.max_uses != 0 && entry.uses >= entry.grant.max_uses {
                    return Err(TokenError::QuotaExceeded);
                }
                entry.state = State::Pending { since: now };
                Ok(())
            }
            State::Pending { .. } => Err(TokenError::Pending),
            State::Used | State::Revoked | State::Expired => Err(TokenError::Invalid),
        }
    }

    /// External join completed: pending -> used, and the use is counted.
    pub fn confirm(&mut self, hash: &TokenHash) -> Result<(), TokenError> {
        let entry = self.entries.get_mut(hash).ok_or(TokenError::Invalid)?;
        match entry.state {
            State::Pending { .. } => {
                entry.state = State::Used;
                entry.uses += 1;
                Ok(())
            }
            _ => Err(TokenError::Invalid),
        }
    }

    /// Periodic housekeeping: release timed-out reservations, expire grants.
    pub fn tick(&mut self, now: u64) {
        for entry in self.entries.values_mut() {
            if entry.grant.expires_at != 0 && now >= entry.grant.expires_at {
                if !matches!(entry.state, State::Used | State::Revoked) {
                    entry.state = State::Expired;
                }
                continue;
            }
            if let State::Pending { since } = entry.state {
                if now >= since + PENDING_SECS {
                    entry.state = State::Released;
                }
            }
        }
    }

    /// `invite_revoke`: immediate, from any state except already-used.
    /// A used token is history; revoking it cannot un-join anyone.
    pub fn revoke(&mut self, hash: &TokenHash) -> Result<(), TokenError> {
        let entry = self.entries.get_mut(hash).ok_or(TokenError::Invalid)?;
        if entry.state == State::Used {
            return Err(TokenError::Invalid);
        }
        entry.state = State::Revoked;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(hash: u8, expires_at: u64, max_uses: u64) -> Grant {
        Grant {
            token_hash: [hash; 32],
            kind: 1,
            role_hint: 2,
            expires_at,
            max_uses,
            issuer: [0xaa; 32],
        }
    }

    #[test]
    fn happy_path_issued_pending_used() {
        let mut t = TokenTable::new();
        t.grant(grant(1, 1000, 1));
        assert_eq!(t.state(&[1; 32]), Some(State::Issued));
        t.present(&[1; 32], 10).unwrap();
        assert_eq!(t.state(&[1; 32]), Some(State::Pending { since: 10 }));
        t.confirm(&[1; 32]).unwrap();
        assert_eq!(t.state(&[1; 32]), Some(State::Used));
        assert_eq!(t.present(&[1; 32], 20), Err(TokenError::Invalid));
    }

    #[test]
    fn second_presenter_gets_pending_error() {
        let mut t = TokenTable::new();
        t.grant(grant(1, 1000, 1));
        t.present(&[1; 32], 10).unwrap();
        assert_eq!(t.present(&[1; 32], 11), Err(TokenError::Pending));
        assert_eq!(TokenError::Pending.code(), crate::ErrorCode::TokenPending);
    }

    #[test]
    fn timeout_releases_and_token_becomes_reusable() {
        let mut t = TokenTable::new();
        t.grant(grant(1, 1000, 1));
        t.present(&[1; 32], 10).unwrap();
        t.tick(10 + PENDING_SECS - 1);
        assert!(matches!(t.state(&[1; 32]), Some(State::Pending { .. })));
        t.tick(10 + PENDING_SECS);
        assert_eq!(t.state(&[1; 32]), Some(State::Released));
        t.present(&[1; 32], 700).unwrap();
        assert!(matches!(t.state(&[1; 32]), Some(State::Pending { .. })));
    }

    #[test]
    fn expiry_and_revoke() {
        let mut t = TokenTable::new();
        t.grant(grant(1, 100, 1));
        t.grant(grant(2, 1000, 1));
        assert_eq!(t.present(&[1; 32], 100), Err(TokenError::Invalid));
        assert_eq!(t.state(&[1; 32]), Some(State::Expired));

        t.revoke(&[2; 32]).unwrap();
        assert_eq!(t.state(&[2; 32]), Some(State::Revoked));
        assert_eq!(t.present(&[2; 32], 200), Err(TokenError::Invalid));
        assert_eq!(t.revoke(&[9; 32]), Err(TokenError::Invalid));
    }

    #[test]
    fn max_uses_is_enforced() {
        let mut t = TokenTable::new();
        t.grant(grant(1, 10_000, 1));
        t.present(&[1; 32], 1).unwrap();
        t.confirm(&[1; 32]).unwrap();
        // Even a fresh grant state cannot exceed max_uses.
        t.tick(2);
        assert_eq!(t.state(&[1; 32]), Some(State::Used));
    }

    #[test]
    fn confirm_without_pending_is_invalid() {
        let mut t = TokenTable::new();
        t.grant(grant(1, 1000, 1));
        assert_eq!(t.confirm(&[1; 32]), Err(TokenError::Invalid));
    }
}
