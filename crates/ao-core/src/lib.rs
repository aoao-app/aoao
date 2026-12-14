//! aoao protocol core.
//!
//! Wire format is defined by `docs/protocol-00.md`. This crate deliberately
//! has no policy: it implements the parts every implementation must agree on
//! byte for byte — deterministic CBOR, event signing and ids, the RFC 9162
//! Merkle log with inclusion/consistency proofs, and checkpoint judgement.

pub mod blob;
pub mod cbor;
pub mod checkpoint;
pub mod credentials;
pub mod event;
pub mod finalize;
pub mod hint;
pub mod home;
pub mod identity;
pub mod invite;
pub mod join;
pub mod log;
pub mod media;
pub mod merkle;
pub mod order;
pub mod peer;
pub mod policy;
pub mod profile;
pub mod rbsr;
pub mod receipt;
pub mod report;
pub mod room;
pub mod rotation;
pub mod session;
pub mod token;
pub mod treaty;
pub mod wire;

pub use cbor::Value;
pub use event::{Decoded, Event, EventRef};
pub use log::Store;

/// Errors defined by protocol-00 §13. Only the codes this crate can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    BadEncoding = 0x01,
    BadSignature = 0x02,
    BadCert = 0x03,
    SeqGap = 0x04,
    SeqFork = 0x05,
    UnknownWriter = 0x06,
    NotMember = 0x07,
    RoleDenied = 0x08,
    OwnerRequired = 0x09,
    LastOwner = 0x0a,
    DelegateProtected = 0x0b,
    EpochMismatch = 0x0c,
    CommitConflict = 0x0d,
    TokenInvalid = 0x0e,
    TokenPending = 0x0f,
    ApprovalRequired = 0x10,
    QuotaExceeded = 0x11,
    Archived = 0x12,
    UnsupportedKind = 0x13,
    BlobHashMismatch = 0x14,
    Unreachable = 0x15,
    NoPeer = 0x16,
    NotAttached = 0x17,
    ApBlocked = 0x18,
    /// HTTP entry proof (§2.2): missing, bad signature, body hash mismatch,
    /// or clock skew outside the window.
    BadProof = 0x19,
    /// HTTP entry ticket (§2.2): expired or invalid; re-challenge.
    TicketExpired = 0x1a,
    /// A media upload chunk arrived out of order: it skipped bytes the access
    /// point never received, ran past the declared total, or repeated an offset
    /// with different bytes (§2.4/§9.3). Nothing is stored; the sender restarts
    /// the object. Distinct from `0x14` so a sender can tell "my transfer broke"
    /// from "this access point does not hold the object".
    BlobChunkGap = 0x1b,
}

impl ErrorCode {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// quorum(k) = floor(k/2) + 1 (protocol-00 §7.2).
pub const fn quorum(k: u64) -> u64 {
    k / 2 + 1
}

/// Object hash for media: BLAKE3 over the plaintext (protocol-00 §4.4).
pub fn object_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorum_values_from_spec() {
        assert_eq!(quorum(3), 2);
        assert_eq!(quorum(5), 3);
        assert_eq!(quorum(7), 4);
        assert_eq!(quorum(9), 5);
    }
}
