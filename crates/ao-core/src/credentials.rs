//! Credentials: attachment (home AP) and redirect (migration pointer)
//! (protocol-00 §10.6).
//!
//! Credentials prove a private relationship. They never enter a log, are never
//! synced, and no third party can verify them; only the member and the access
//! point they were given to see them. Publishing an attachment table is
//! publishing a social graph.

use crate::cbor::{self, Value};
use crate::identity::verify;
use ed25519_dalek::{Signer, SigningKey};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    Expired,
    NotYetValid,
}

impl From<cbor::Error> for Error {
    fn from(e: cbor::Error) -> Self {
        Error::Encoding(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Encoding(e) => write!(f, "bad encoding: {e}"),
            Error::BadField(n) => write!(f, "bad or missing field: {n}"),
            Error::BadSignature => write!(f, "bad signature"),
            Error::Expired => write!(f, "credential expired"),
            Error::NotYetValid => write!(f, "credential not yet valid"),
        }
    }
}

impl std::error::Error for Error {}

/// "This access point is my home AP." Kept only by that access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub version: u64,
    pub member: [u8; 32],
    pub ap_id: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    /// Optional hash of the member's current contact card.
    pub contact_digest: Option<[u8; 32]>,
    pub sig: [u8; 64],
}

impl Attachment {
    pub fn unsigned_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Uint(self.version)),
            (1, Value::Bytes(self.member.to_vec())),
            (2, Value::Bytes(self.ap_id.to_vec())),
            (3, Value::Uint(self.issued_at)),
            (4, Value::Uint(self.expires_at)),
        ];
        if let Some(d) = self.contact_digest {
            entries.push((5, Value::Bytes(d.to_vec())));
        }
        Value::int_map(entries)
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(6), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            member: fixed32(v.get(1).ok_or(Error::BadField("member"))?)?,
            ap_id: fixed32(v.get(2).ok_or(Error::BadField("ap_id"))?)?,
            issued_at: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("issued_at"))?,
            expires_at: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("expires_at"))?,
            contact_digest: match v.get(5) {
                None => None,
                Some(x) => Some(fixed32(x).map_err(|_| Error::BadField("contact_digest"))?),
            },
            sig: fixed64(v.get(6).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn sign(&mut self, member: &SigningKey) -> Result<(), Error> {
        self.member = member.verifying_key().to_bytes();
        self.sig = member.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self, now: u64) -> Result<(), Error> {
        if now > self.expires_at {
            return Err(Error::Expired);
        }
        verify(&self.member, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }
}

/// "I have moved; deliver here instead." Only meaningful during the migration
/// window (30 days recommended) left at the old access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redirect {
    pub version: u64,
    pub member: [u8; 32],
    pub new_ap_endpoint: Vec<Vec<u8>>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub sig: [u8; 64],
}

impl Redirect {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.member.to_vec())),
            (
                2,
                Value::Array(
                    self.new_ap_endpoint
                        .iter()
                        .cloned()
                        .map(Value::Bytes)
                        .collect(),
                ),
            ),
            (3, Value::Uint(self.issued_at)),
            (4, Value::Uint(self.expires_at)),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(5), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            member: fixed32(v.get(1).ok_or(Error::BadField("member"))?)?,
            new_ap_endpoint: v
                .get(2)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("new_ap_endpoint"))?
                .iter()
                .map(|e| {
                    e.as_bytes()
                        .map(|b| b.to_vec())
                        .ok_or(Error::BadField("new_ap_endpoint entry"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            issued_at: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("issued_at"))?,
            expires_at: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("expires_at"))?,
            sig: fixed64(v.get(5).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn sign(&mut self, member: &SigningKey) -> Result<(), Error> {
        self.member = member.verifying_key().to_bytes();
        self.sig = member.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self, now: u64) -> Result<(), Error> {
        if now < self.issued_at {
            return Err(Error::NotYetValid);
        }
        if now > self.expires_at {
            return Err(Error::Expired);
        }
        verify(&self.member, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte value"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte value"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("64-byte signature"))?
        .try_into()
        .map_err(|_| Error::BadField("64-byte signature"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn attachment() -> Attachment {
        Attachment {
            version: 0,
            member: [0; 32],
            ap_id: [0xaa; 32],
            issued_at: 100,
            expires_at: 1000,
            contact_digest: None,
            sig: [0; 64],
        }
    }

    #[test]
    fn attachment_roundtrip_and_expiry() {
        let mut a = attachment();
        a.sign(&key(1)).unwrap();
        assert_eq!(a.member, key(1).verifying_key().to_bytes());
        assert!(a.verify(500).is_ok());
        assert!(matches!(a.verify(1001), Err(Error::Expired)));

        let round = Attachment::from_bytes(&a.to_bytes().unwrap()).unwrap();
        assert_eq!(round, a);

        let mut with_digest = a.clone();
        with_digest.contact_digest = Some([7; 32]);
        // Digest is inside the signature domain: changing it invalidates.
        assert!(matches!(with_digest.verify(500), Err(Error::BadSignature)));
        with_digest.sign(&key(1)).unwrap();
        assert!(with_digest.verify(500).is_ok());
    }

    #[test]
    fn redirect_roundtrip_and_window() {
        let mut r = Redirect {
            version: 0,
            member: [0; 32],
            new_ap_endpoint: vec![vec![1; 32], vec![2; 32]],
            issued_at: 100,
            expires_at: 100 + 30 * 86_400,
            sig: [0; 64],
        };
        r.sign(&key(2)).unwrap();
        assert!(r.verify(200).is_ok());
        assert!(matches!(r.verify(99), Err(Error::NotYetValid)));
        assert!(matches!(
            r.verify(100 + 30 * 86_400 + 1),
            Err(Error::Expired)
        ));

        let round = Redirect::from_bytes(&r.to_bytes().unwrap()).unwrap();
        assert_eq!(round, r);
    }
}
