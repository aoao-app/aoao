//! Media manifests (protocol-00 §9).
//!
//! Media never travels as part of history: a message carries a manifest with a
//! BLAKE3 content address, a key reference, and an ordered list of sources.
//! Everything here is wire format plus the two rules that are decidable from
//! the manifest alone: an OSS source must expire, and objects above the
//! configured threshold may not advertise an OSS source at all.

use crate::cbor::{self, Value};

pub const SOURCE_PEER: u64 = 0;
pub const SOURCE_DELEGATE: u64 = 1;
pub const SOURCE_OSS: u64 = 2;

/// Nonce length for ChaCha20-Poly1305; fixed in this draft (§9.1 field 5).
pub const NONCE_LEN: u64 = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    /// OSS source with expires == 0.
    OssSourceWithoutExpiry,
    /// Object at or above the threshold advertises OSS.
    OssSourceTooLarge {
        size: u64,
        threshold: u64,
    },
    BadSourceType(u64),
    BadNonceLength(u64),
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
            Error::OssSourceWithoutExpiry => write!(f, "oss source without expiry"),
            Error::OssSourceTooLarge { size, threshold } => {
                write!(
                    f,
                    "object of {size} bytes (threshold {threshold}) may not use oss"
                )
            }
            Error::BadSourceType(t) => write!(f, "bad source type {t}"),
            Error::BadNonceLength(n) => write!(f, "nonce length {n}, expected {NONCE_LEN}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// 0 = peer (endpoint id), 1 = delegate (ap_id), 2 = oss (URL).
    pub kind: u64,
    pub addr: Vec<u8>,
    /// 0 = never expires; OSS sources must be non-zero.
    pub expires: u64,
}

impl Source {
    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.kind)),
            (1, Value::Bytes(self.addr.clone())),
            (2, Value::Uint(self.expires)),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let kind = v
            .get(0)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("source.type"))?;
        if kind > SOURCE_OSS {
            return Err(Error::BadSourceType(kind));
        }
        Ok(Self {
            kind,
            addr: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(Error::BadField("source.addr"))?
                .to_vec(),
            expires: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("source.expires"))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// object_hash = BLAKE3(plaintext).
    pub object_hash: [u8; 32],
    pub size: u64,
    pub mime: String,
    /// Reference to the per-object key; the key itself rides in MLS ciphertext.
    pub key_id: [u8; 32],
    /// Sources in priority order: peer -> delegate -> oss.
    pub sources: Vec<Source>,
    pub nonce_len: u64,
}

impl Manifest {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.object_hash.to_vec())),
            (1, Value::Uint(self.size)),
            (2, Value::Text(self.mime.clone())),
            (3, Value::Bytes(self.key_id.to_vec())),
            (
                4,
                Value::Array(self.sources.iter().map(Source::to_value).collect()),
            ),
            (5, Value::Uint(self.nonce_len)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let m = Self {
            object_hash: fixed32(v.get(0).ok_or(Error::BadField("object_hash"))?)?,
            size: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("size"))?,
            mime: v
                .get(2)
                .and_then(Value::as_text)
                .ok_or(Error::BadField("mime"))?
                .to_string(),
            key_id: fixed32(v.get(3).ok_or(Error::BadField("key_id"))?)?,
            sources: v
                .get(4)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("sources"))?
                .iter()
                .map(Source::from_value)
                .collect::<Result<Vec<_>, _>>()?,
            nonce_len: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("nonce_len"))?,
        };
        m.validate(u64::MAX)?;
        Ok(m)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    /// Rules that need the room's media threshold (§9.3).
    pub fn validate(&self, media_threshold_bytes: u64) -> Result<(), Error> {
        if self.nonce_len != NONCE_LEN {
            return Err(Error::BadNonceLength(self.nonce_len));
        }
        for s in &self.sources {
            if s.kind == SOURCE_OSS {
                if s.expires == 0 {
                    return Err(Error::OssSourceWithoutExpiry);
                }
                if self.size >= media_threshold_bytes {
                    return Err(Error::OssSourceTooLarge {
                        size: self.size,
                        threshold: media_threshold_bytes,
                    });
                }
            }
        }
        Ok(())
    }

    /// Sources worth trying, in the order they are listed, dropping OSS
    /// entries that are past `now`.
    pub fn fetch_order(&self, now: u64) -> Vec<&Source> {
        self.sources
            .iter()
            .filter(|s| s.expires == 0 || s.expires > now)
            .collect()
    }

    /// Verify downloaded bytes against the content address (§9.3).
    pub fn verify_object(&self, plaintext: &[u8]) -> bool {
        crate::object_hash(plaintext) == self.object_hash
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte value"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte value"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(size: u64, sources: Vec<Source>) -> Manifest {
        Manifest {
            object_hash: [0; 32],
            size,
            mime: "image/png".into(),
            key_id: [1; 32],
            sources,
            nonce_len: NONCE_LEN,
        }
    }

    fn oss(expires: u64) -> Source {
        Source {
            kind: SOURCE_OSS,
            addr: b"https://example/o".to_vec(),
            expires,
        }
    }

    #[test]
    fn roundtrip() {
        let m = manifest(
            1024,
            vec![
                Source {
                    kind: SOURCE_PEER,
                    addr: vec![1; 32],
                    expires: 0,
                },
                oss(1000),
            ],
        );
        let back = Manifest::from_bytes(&m.to_bytes().unwrap()).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn oss_must_expire() {
        let m = manifest(1024, vec![oss(0)]);
        assert_eq!(
            m.validate(64 * 1024 * 1024),
            Err(Error::OssSourceWithoutExpiry)
        );
    }

    #[test]
    fn large_objects_may_not_use_oss() {
        let m = manifest(64 * 1024 * 1024, vec![oss(1000)]);
        assert!(matches!(
            m.validate(64 * 1024 * 1024),
            Err(Error::OssSourceTooLarge { .. })
        ));
        // Just below the threshold is fine.
        let m = manifest(64 * 1024 * 1024 - 1, vec![oss(1000)]);
        assert!(m.validate(64 * 1024 * 1024).is_ok());
    }

    #[test]
    fn fetch_order_is_listed_order_and_drops_expired() {
        let m = manifest(
            10,
            vec![
                Source {
                    kind: SOURCE_PEER,
                    addr: vec![1; 32],
                    expires: 0,
                },
                oss(500),
            ],
        );
        let order = m.fetch_order(100);
        assert_eq!(order.len(), 2);
        assert_eq!(order[0].kind, SOURCE_PEER);
        let order = m.fetch_order(500);
        assert_eq!(order.len(), 1);
        assert_eq!(order[0].kind, SOURCE_PEER);
    }

    #[test]
    fn object_hash_uses_blake3() {
        let data = b"hello";
        let mut m = manifest(5, vec![]);
        m.object_hash = crate::object_hash(data);
        assert!(m.verify_object(data));
        assert!(!m.verify_object(b"hellO"));
    }

    #[test]
    fn nonce_length_is_fixed() {
        let mut m = manifest(1, vec![]);
        m.nonce_len = 16;
        assert!(matches!(m.validate(1), Err(Error::BadNonceLength(16))));
    }
}
