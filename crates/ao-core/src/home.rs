//! Home access point bookkeeping (protocol-00 §10.6).
//!
//! An access point keeps, privately:
//!   * which identities chose it as a home AP (attachment table),
//!   * migration pointers left by members that moved away.
//!
//! Both are private: the table is a social graph and MUST NOT be published,
//! queried in bulk, or written into any event. Reachability answers are a bare
//! yes/no; the answer's truthfulness is the access point's own reputation.

use std::collections::HashMap;

use crate::cbor::{self, Value};
use crate::credentials::{Attachment, Redirect};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentEntry {
    pub ap_id: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub contact_digest: Option<[u8; 32]>,
}

impl AttachmentEntry {
    pub fn is_valid_at(&self, now: u64) -> bool {
        now <= self.expires_at
    }
}

#[derive(Clone, Debug, Default)]
pub struct AttachmentTable {
    by_member: HashMap<[u8; 32], AttachmentEntry>,
}

impl AttachmentTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an attachment that names this access point.
    pub fn register(
        &mut self,
        attachment: &Attachment,
        self_ap_id: &[u8; 32],
        now: u64,
    ) -> Result<(), AttachmentError> {
        attachment
            .verify(now)
            .map_err(|_| AttachmentError::BadCredential)?;
        if &attachment.ap_id != self_ap_id {
            return Err(AttachmentError::WrongAp);
        }
        self.by_member.insert(
            attachment.member,
            AttachmentEntry {
                ap_id: attachment.ap_id,
                issued_at: attachment.issued_at,
                expires_at: attachment.expires_at,
                contact_digest: attachment.contact_digest,
            },
        );
        Ok(())
    }

    /// Entry for `member`, or `None` if absent or expired.
    pub fn lookup(&self, member: &[u8; 32], now: u64) -> Option<&AttachmentEntry> {
        self.by_member.get(member).filter(|e| e.is_valid_at(now))
    }

    /// Reachability answer: yes/no only (§10.6).
    pub fn answers(&self, member: &[u8; 32], now: u64) -> bool {
        self.lookup(member, now).is_some()
    }

    /// Drop expired entries. Never exposed as a listing.
    pub fn prune(&mut self, now: u64) {
        self.by_member.retain(|_, e| e.is_valid_at(now));
    }

    pub fn len(&self) -> usize {
        self.by_member.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_member.is_empty()
    }

    /// Remove a member's attachment (they moved, or it was revoked).
    pub fn remove(&mut self, member: &[u8; 32]) -> bool {
        self.by_member.remove(member).is_some()
    }

    /// Restore an entry during startup replay. Skips signature and window
    /// checks by design: the credential was verified when it was first
    /// accepted, and replay must work after the fact.
    pub fn insert_unchecked(&mut self, attachment: &Attachment) {
        self.by_member.insert(
            attachment.member,
            AttachmentEntry {
                ap_id: attachment.ap_id,
                issued_at: attachment.issued_at,
                expires_at: attachment.expires_at,
                contact_digest: attachment.contact_digest,
            },
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttachmentError {
    /// Signature invalid or attachment outside its validity window.
    BadCredential,
    /// Attachment names a different access point.
    WrongAp,
    /// The storage backend refused the write.
    Internal(String),
}

impl std::fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttachmentError::BadCredential => write!(f, "invalid or expired attachment"),
            AttachmentError::WrongAp => write!(f, "attachment is for a different access point"),
            AttachmentError::Internal(e) => write!(f, "storage: {e}"),
        }
    }
}

impl std::error::Error for AttachmentError {}

/// `query = { 0: pubkey }`, `reply = { 0: bool }` (§10.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachabilityQuery {
    pub identity: [u8; 32],
}

impl ReachabilityQuery {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![(0, Value::Bytes(self.identity.to_vec()))])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            identity: v
                .get(0)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("identity"))?
                .try_into()
                .map_err(|_| cbor::Error::UnsupportedType("identity length"))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachabilityReply {
    pub present: bool,
}

impl ReachabilityReply {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![(0, Value::Bool(self.present))])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            present: matches!(v.get(0), Some(Value::Bool(true))),
        })
    }
}

/// Migration pointers held at the old access point.
#[derive(Clone, Debug, Default)]
pub struct RedirectBook {
    by_member: HashMap<[u8; 32], Redirect>,
}

impl RedirectBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, redirect: &Redirect, now: u64) -> Result<(), AttachmentError> {
        redirect
            .verify(now)
            .map_err(|_| AttachmentError::BadCredential)?;
        self.by_member.insert(redirect.member, redirect.clone());
        Ok(())
    }

    /// Pointer for `member`, or `None` if absent or past its window.
    pub fn lookup(&self, member: &[u8; 32], now: u64) -> Option<&Redirect> {
        self.by_member
            .get(member)
            .filter(|r| now >= r.issued_at && now <= r.expires_at)
    }

    pub fn prune(&mut self, now: u64) {
        self.by_member
            .retain(|_, r| now >= r.issued_at && now <= r.expires_at);
    }

    pub fn len(&self) -> usize {
        self.by_member.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_member.is_empty()
    }

    /// Restore a pointer during startup replay; window is not re-checked.
    pub fn insert_unchecked(&mut self, redirect: &Redirect) {
        self.by_member.insert(redirect.member, redirect.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn attachment(member_seed: u8, ap: [u8; 32]) -> Attachment {
        let mut a = Attachment {
            version: 0,
            member: [0; 32],
            ap_id: ap,
            issued_at: 100,
            expires_at: 1000,
            contact_digest: None,
            sig: [0; 64],
        };
        a.sign(&key(member_seed)).unwrap();
        a
    }

    #[test]
    fn register_and_answer() {
        let ap = [0xaa; 32];
        let a = attachment(1, ap);
        let member = a.member;
        let mut t = AttachmentTable::new();
        t.register(&a, &ap, 200).unwrap();
        assert!(t.answers(&member, 200));
        assert!(!t.answers(&[0xbb; 32], 200));
        // Expired: no longer reachable, still pruned later.
        assert!(!t.answers(&member, 1001));
        t.prune(1001);
        assert!(t.is_empty());
    }

    #[test]
    fn wrong_ap_and_bad_signature_rejected() {
        let ap = [0xaa; 32];
        let a = attachment(1, ap);
        let mut t = AttachmentTable::new();
        assert_eq!(
            t.register(&a, &[0xbb; 32], 200).unwrap_err(),
            AttachmentError::WrongAp
        );

        let mut bad = a.clone();
        bad.sig[0] ^= 1;
        assert_eq!(
            t.register(&bad, &ap, 200).unwrap_err(),
            AttachmentError::BadCredential
        );
    }

    #[test]
    fn reachability_wire_format() {
        let q = ReachabilityQuery { identity: [7; 32] };
        assert_eq!(
            ReachabilityQuery::from_bytes(&q.to_bytes().unwrap()).unwrap(),
            q
        );
        let yes = ReachabilityReply { present: true };
        let no = ReachabilityReply { present: false };
        assert!(
            ReachabilityReply::from_bytes(&yes.to_bytes().unwrap())
                .unwrap()
                .present
        );
        assert!(
            !ReachabilityReply::from_bytes(&no.to_bytes().unwrap())
                .unwrap()
                .present
        );
    }

    #[test]
    fn redirect_window() {
        let mut r = Redirect {
            version: 0,
            member: [0; 32],
            new_ap_endpoint: vec![vec![1; 32]],
            issued_at: 100,
            expires_at: 200,
            sig: [0; 64],
        };
        r.sign(&key(2)).unwrap();
        let member = r.member;
        let mut book = RedirectBook::new();
        book.put(&r, 150).unwrap();
        assert!(book.lookup(&member, 150).is_some());
        assert!(book.lookup(&member, 201).is_none());
        assert!(book.lookup(&[0xee; 32], 150).is_none());

        // Expired pointer cannot be inserted.
        let mut old = r.clone();
        old.expires_at = 120;
        old.sign(&key(2)).unwrap();
        assert_eq!(
            book.put(&old, 150).unwrap_err(),
            AttachmentError::BadCredential
        );
    }
}
