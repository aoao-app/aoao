//! Receipts and typing signals (kind=4).
//!
//! Decision: delivered/read receipts are durable facts and therefore events
//! (kind=4); typing indicators are ephemeral signals that never enter a log.
//! Mixing them would write a handful of events per keystroke into an
//! append-only log that every member must replicate, and would let a typing
//! indicator outlive the conversation.
//!
//! A receipt is one event covering one or more previously seen events, so
//! "read up to here" is a single entry rather than one per message.

use ed25519_dalek::{Signer, SigningKey};

use crate::cbor::{self, Value};
use crate::event::EventRef;
use crate::identity::verify;

pub const RECEIPT_DELIVERED: u64 = 0;
pub const RECEIPT_READ: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    EmptyTargets,
    BadReceiptKind(u64),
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
            Error::EmptyTargets => write!(f, "receipt covers no events"),
            Error::BadReceiptKind(k) => write!(f, "bad receipt kind {k}"),
        }
    }
}

impl std::error::Error for Error {}

/// `receipt_payload`, carried by a kind=4 event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// 0 = delivered, 1 = read.
    pub kind: u64,
    /// Events being acknowledged; at least one.
    pub targets: Vec<EventRef>,
    pub at: u64,
    /// Which device produced the receipt (multi-device accounts).
    pub device: Option<[u8; 32]>,
    pub sig: [u8; 64],
}

impl Receipt {
    pub fn unsigned_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Uint(self.kind)),
            (
                1,
                Value::Array(
                    self.targets
                        .iter()
                        .map(|t| {
                            Value::int_map(vec![
                                (0, Value::Bytes(t.writer.to_vec())),
                                (1, Value::Uint(t.seq)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (2, Value::Uint(self.at)),
        ];
        if let Some(d) = self.device {
            entries.push((3, Value::Bytes(d.to_vec())));
        }
        Value::int_map(entries)
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.kind != RECEIPT_DELIVERED && self.kind != RECEIPT_READ {
            return Err(Error::BadReceiptKind(self.kind));
        }
        if self.targets.is_empty() {
            return Err(Error::EmptyTargets);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(4), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let r = Self {
            kind: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("kind"))?,
            targets: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("targets"))?
                .iter()
                .map(|t| {
                    Ok(EventRef {
                        writer: fixed32(t.get(0).ok_or(Error::BadField("target.writer"))?)?,
                        seq: t
                            .get(1)
                            .and_then(Value::as_uint)
                            .ok_or(Error::BadField("target.seq"))?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
            at: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("at"))?,
            device: match v.get(3) {
                None => None,
                Some(d) => Some(fixed32(d).map_err(|_| Error::BadField("device"))?),
            },
            sig: fixed64(v.get(4).ok_or(Error::BadField("sig"))?)?,
        };
        r.validate()?;
        Ok(r)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn sign(&mut self, device: &SigningKey) -> Result<(), Error> {
        self.sig = device.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// `writer` is the device key that signed this receipt, from the enclosing
    /// event; the receipt itself does not repeat it.
    pub fn verify(&self, writer: &[u8; 32]) -> Result<(), Error> {
        self.validate()?;
        verify(writer, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }
}

/// Typing signal: transport-only, unsigned, never stored, never in a log.
///
/// The QUIC connection is already mutually authenticated, so a signature would
/// add nothing; the signal is worth exactly as much as a keystroke.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Typing {
    pub room_id: [u8; 32],
    pub member: [u8; 32],
    pub at: u64,
}

impl Typing {
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.room_id.to_vec())),
            (1, Value::Bytes(self.member.to_vec())),
            (2, Value::Uint(self.at)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            room_id: fixed32_cbor(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
            member: fixed32_cbor(v.get(1).ok_or(cbor::Error::UnsupportedType("member"))?)?,
            at: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("at"))?,
        })
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte value"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte value"))
}

fn fixed32_cbor(v: &Value) -> Result<[u8; 32], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("32-byte value"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("32-byte value"))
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

    #[test]
    fn read_receipt_covers_many_and_verifies() {
        let mut r = Receipt {
            kind: RECEIPT_READ,
            targets: vec![
                EventRef {
                    writer: [1; 32],
                    seq: 3,
                },
                EventRef {
                    writer: [1; 32],
                    seq: 4,
                },
            ],
            at: 100,
            device: Some([0xdd; 32]),
            sig: [0; 64],
        };
        r.sign(&key(5)).unwrap();
        assert!(r.verify(&key(5).verifying_key().to_bytes()).is_ok());
        assert!(r.verify(&key(6).verifying_key().to_bytes()).is_err());
        let round = Receipt::from_bytes(&r.to_bytes().unwrap()).unwrap();
        assert_eq!(round, r);
    }

    #[test]
    fn rejects_bad_kind_and_empty_targets() {
        let mut r = Receipt {
            kind: 2,
            targets: vec![EventRef {
                writer: [1; 32],
                seq: 0,
            }],
            at: 0,
            device: None,
            sig: [0; 64],
        };
        assert!(matches!(r.validate(), Err(Error::BadReceiptKind(2))));

        r.kind = RECEIPT_DELIVERED;
        r.targets.clear();
        assert!(matches!(r.validate(), Err(Error::EmptyTargets)));
    }

    #[test]
    fn typing_roundtrip_and_no_signature() {
        let t = Typing {
            room_id: [1; 32],
            member: [2; 32],
            at: 5,
        };
        let bytes = t.to_bytes().unwrap();
        assert_eq!(Typing::from_bytes(&bytes).unwrap(), t);
        // Three fields, unsigned: the map has exactly 3 entries.
        let v = cbor::decode(&bytes).unwrap();
        assert_eq!(v.as_map().unwrap().len(), 3);
    }
}
