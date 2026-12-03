//! Abuse reports.
//!
//! Decision: a report carries references, a category, and the reporter's own
//! words — never the reported content. Group chat is end-to-end encrypted and
//! the platform cannot read it, so including "the original" would mean the
//! reporter pasting ciphertext the recipient cannot decrypt, or pasting
//! plaintext that nobody can verify came from the accused. Reporting metadata
//! only is the honest option; the recipient treaty field `report_recipients`
//! (§6.1) says who receives it.

use ed25519_dalek::{Signer, SigningKey};

use crate::cbor::{self, Value};
use crate::event::EventRef;
use crate::identity::verify;

pub const CATEGORY_SPAM: u64 = 0;
pub const CATEGORY_ABUSE: u64 = 1;
pub const CATEGORY_ILLEGAL: u64 = 2;
pub const CATEGORY_OTHER: u64 = 3;

/// Reporter-authored text is capped; it is not a place to dump content.
pub const MAX_DETAIL_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    BadCategory(u64),
    EmptyTargets,
    DetailTooLong(usize),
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
            Error::BadCategory(c) => write!(f, "bad category {c}"),
            Error::EmptyTargets => write!(f, "report names no events"),
            Error::DetailTooLong(n) => write!(f, "detail is {n} bytes, max {MAX_DETAIL_BYTES}"),
        }
    }
}

impl std::error::Error for Error {}

/// Signed by the reporter; delivered only to `report_recipients`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub room_id: [u8; 32],
    pub reporter: [u8; 32],
    /// Events complained about. No content, no decryptable payload.
    pub targets: Vec<EventRef>,
    pub category: u64,
    /// Optional free text written by the reporter.
    pub detail: Option<String>,
    pub at: u64,
    pub sig: [u8; 64],
}

impl Report {
    pub fn unsigned_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Bytes(self.room_id.to_vec())),
            (1, Value::Bytes(self.reporter.to_vec())),
            (
                2,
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
            (3, Value::Uint(self.category)),
            (5, Value::Uint(self.at)),
        ];
        if let Some(d) = &self.detail {
            entries.push((4, Value::Text(d.clone())));
        }
        Value::int_map(entries)
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.category > CATEGORY_OTHER {
            return Err(Error::BadCategory(self.category));
        }
        if self.targets.is_empty() {
            return Err(Error::EmptyTargets);
        }
        if let Some(d) = &self.detail {
            if d.len() > MAX_DETAIL_BYTES {
                return Err(Error::DetailTooLong(d.len()));
            }
        }
        Ok(())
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
        let r = Self {
            room_id: fixed32(v.get(0).ok_or(Error::BadField("room_id"))?)?,
            reporter: fixed32(v.get(1).ok_or(Error::BadField("reporter"))?)?,
            targets: v
                .get(2)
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
            category: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("category"))?,
            detail: match v.get(4) {
                None => None,
                Some(d) => Some(d.as_text().ok_or(Error::BadField("detail"))?.to_string()),
            },
            at: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("at"))?,
            sig: fixed64(v.get(6).ok_or(Error::BadField("sig"))?)?,
        };
        r.validate()?;
        Ok(r)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn sign(&mut self, reporter: &SigningKey) -> Result<(), Error> {
        self.reporter = reporter.verifying_key().to_bytes();
        self.sig = reporter.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self) -> Result<(), Error> {
        self.validate()?;
        verify(&self.reporter, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }

    /// Who may receive this report for a given treaty.
    pub fn recipients_are_members(
        &self,
        recipients: &[[u8; 32]],
        is_member: impl Fn(&[u8; 32]) -> bool,
    ) -> bool {
        !recipients.is_empty() && recipients.iter().all(is_member)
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

    fn report() -> Report {
        Report {
            room_id: [1; 32],
            reporter: [0; 32],
            targets: vec![EventRef {
                writer: [2; 32],
                seq: 9,
            }],
            category: CATEGORY_SPAM,
            detail: None,
            at: 100,
            sig: [0; 64],
        }
    }

    #[test]
    fn signs_and_roundtrips_without_content() {
        let mut r = report();
        r.detail = Some("重复广告".into());
        r.sign(&key(3)).unwrap();
        assert!(r.verify().is_ok());
        let bytes = r.to_bytes().unwrap();
        let back = Report::from_bytes(&bytes).unwrap();
        assert_eq!(back, r);
        // The only payload bytes are the reporter's own text.
        assert!(!back.detail.as_ref().unwrap().is_empty());
        assert_eq!(back.targets.len(), 1);
    }

    #[test]
    fn limits_and_categories() {
        let mut r = report();
        r.category = 9;
        assert!(matches!(r.validate(), Err(Error::BadCategory(9))));
        r.category = CATEGORY_OTHER;
        r.targets.clear();
        assert!(matches!(r.validate(), Err(Error::EmptyTargets)));
        r.targets.push(EventRef {
            writer: [2; 32],
            seq: 0,
        });
        r.detail = Some("x".repeat(MAX_DETAIL_BYTES + 1));
        assert!(matches!(r.validate(), Err(Error::DetailTooLong(_))));
    }

    #[test]
    fn recipients_must_be_members() {
        let r = report();
        let members = [[0xaa; 32], [0xbb; 32]];
        assert!(r.recipients_are_members(&members, |id| members.contains(id)));
        assert!(!r.recipients_are_members(&members, |_| false));
        assert!(!r.recipients_are_members(&[], |_| true));
    }
}
