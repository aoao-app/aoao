//! Signed events (protocol-00 §5.1) and their identifiers (§4.4).
//!
//! An event is a CBOR map with integer keys 0..7. The signature covers the
//! deterministic encoding of the event with key 7 removed, *including any
//! unknown keys the writer put in*, so that forward-compatible extensions
//! stay verifiable. Verification therefore works on the received map, not on
//! a re-typed structure.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::cbor::{self, Value};

pub const EVENT_VERSION: u64 = 1;

/// A reference to another writer's event: (writer, seq).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRef {
    pub writer: [u8; 32],
    pub seq: u64,
}

impl EventRef {
    /// Canonical encoding of one reference. Also what a quoted message carries
    /// in its content payload (§5.2), so the same two fields identify a log row
    /// and a quote target.
    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.writer.to_vec())),
            (1, Value::Uint(self.seq)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let writer = fixed32(v.get(0).ok_or(Error::BadField("parents.writer"))?)?;
        let seq = v
            .get(1)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("parents.seq"))?;
        Ok(EventRef { writer, seq })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub version: u64,
    /// Device public key whose log this event belongs to.
    pub writer: [u8; 32],
    /// Strictly increasing within one writer's log, starting at 0.
    pub seq: u64,
    /// Latest seq seen from other writers when this event was written.
    pub parents: Vec<EventRef>,
    pub kind: u64,
    /// Kind-specific CBOR bytes, opaque at this layer.
    pub payload: Vec<u8>,
    /// Display only; MUST NOT be used for ordering (§5.5).
    pub client_time: u64,
    /// room_id or session_id this event belongs to; all-zero for AP-global
    /// events (ap_announcement / ap_peer / ap_unpeer). Signed (§5.1 v1).
    pub scope: [u8; 32],
    /// Canonical DeviceCert bytes proving writer belongs to an identity.
    /// Signed (§5.1 v1); gives offline author verification.
    pub device_cert: Vec<u8>,
    pub sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    UnknownVersion(u64),
    BadSignature,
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
            Error::BadField(name) => write!(f, "bad or missing field: {name}"),
            Error::UnknownVersion(v) => write!(f, "unknown event version {v}"),
            Error::BadSignature => write!(f, "bad signature"),
        }
    }
}

impl std::error::Error for Error {}

/// An event decoded from the wire, with the exact bytes the signature covers.
#[derive(Clone, Debug)]
pub struct Decoded {
    pub event: Event,
    /// Deterministic encoding of the received map minus key 7.
    pub unsigned: Vec<u8>,
    /// SHA-256(unsigned).
    pub id: [u8; 32],
    /// Identity that owns `writer`, filled by `decode_and_verify`.
    pub author: [u8; 32],
}

impl Event {
    /// The structure without the signature field (§4.3).
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.writer.to_vec())),
            (2, Value::Uint(self.seq)),
            (
                3,
                Value::Array(self.parents.iter().map(EventRef::to_value).collect()),
            ),
            (4, Value::Uint(self.kind)),
            (5, Value::Bytes(self.payload.clone())),
            (6, Value::Uint(self.client_time)),
            (8, Value::Bytes(self.scope.to_vec())),
            (9, Value::Bytes(self.device_cert.clone())),
        ])
    }

    pub fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.writer.to_vec())),
            (2, Value::Uint(self.seq)),
            (
                3,
                Value::Array(self.parents.iter().map(EventRef::to_value).collect()),
            ),
            (4, Value::Uint(self.kind)),
            (5, Value::Bytes(self.payload.clone())),
            (6, Value::Uint(self.client_time)),
            (7, Value::Bytes(self.sig.to_vec())),
            (8, Value::Bytes(self.scope.to_vec())),
            (9, Value::Bytes(self.device_cert.clone())),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    /// SHA-256 of the unsigned encoding; excludes the signature (§4.4).
    pub fn id(&self) -> Result<[u8; 32], Error> {
        let unsigned = self.unsigned_bytes()?;
        Ok(sha256(&unsigned))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    /// Sign in place: sets `writer` and `sig`, leaving the rest untouched.
    /// `device_cert` MUST already be set to the certificate for this device.
    pub fn sign(&mut self, signer: &SigningKey) -> Result<(), Error> {
        self.writer = signer.verifying_key().to_bytes();
        let unsigned = self.unsigned_bytes()?;
        self.sig = signer.sign(&unsigned).to_bytes();
        Ok(())
    }

    /// Verify the embedded certificate binds `writer` to an identity (§5.1 v1).
    /// The certificate time window is NOT checked here: historical events must
    /// stay verifiable after the device certificate expires. Time windows are a
    /// handshake check only (§3.2).
    pub fn author_identity(&self) -> Result<[u8; 32], Error> {
        let cert = crate::identity::DeviceCert::from_bytes(&self.device_cert)
            .map_err(|_| Error::BadField("device_cert"))?;
        cert.verify_signature()
            .map_err(|_| Error::BadField("device_cert signature"))?;
        if cert.device_pub != self.writer {
            return Err(Error::BadField("device_cert does not match writer"));
        }
        Ok(cert.identity_pub)
    }
}

impl Decoded {
    pub fn verify_signature(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.event.writer) else {
            return false;
        };
        let sig = Signature::from_bytes(&self.event.sig);
        key.verify_strict(&self.unsigned, &sig).is_ok()
    }
}

/// Decode without checking the signature. Rejects structures that are not
/// deterministically encoded, wrong versions, and missing or mistyped fields.
pub fn decode(bytes: &[u8]) -> Result<Decoded, Error> {
    let v = cbor::decode(bytes)?;
    let entries = v
        .as_map()
        .ok_or(Error::BadField("event is not a map"))?
        .to_vec();

    let version = v
        .get(0)
        .and_then(Value::as_uint)
        .ok_or(Error::BadField("version"))?;
    if version != EVENT_VERSION {
        return Err(Error::UnknownVersion(version));
    }
    let writer = fixed32(v.get(1).ok_or(Error::BadField("writer"))?)?;
    let seq = v
        .get(2)
        .and_then(Value::as_uint)
        .ok_or(Error::BadField("seq"))?;
    let parents = v
        .get(3)
        .and_then(Value::as_array)
        .ok_or(Error::BadField("parents"))?
        .iter()
        .map(EventRef::from_value)
        .collect::<Result<Vec<_>, _>>()?;
    let kind = v
        .get(4)
        .and_then(Value::as_uint)
        .ok_or(Error::BadField("kind"))?;
    let payload = v
        .get(5)
        .and_then(Value::as_bytes)
        .ok_or(Error::BadField("payload"))?
        .to_vec();
    let client_time = v
        .get(6)
        .and_then(Value::as_uint)
        .ok_or(Error::BadField("client_time"))?;
    let sig = fixed64(v.get(7).ok_or(Error::BadField("sig"))?)?;
    let scope = fixed32(v.get(8).ok_or(Error::BadField("scope"))?)?;
    let device_cert = v
        .get(9)
        .and_then(Value::as_bytes)
        .ok_or(Error::BadField("device_cert"))?
        .to_vec();
    // Structural check only; the certificate signature is verified against the
    // event signature domain by `verify_binding`.
    crate::identity::DeviceCert::from_bytes(&device_cert)
        .map_err(|_| Error::BadField("device_cert"))?;

    let event = Event {
        version,
        writer,
        seq,
        parents,
        kind,
        payload,
        client_time,
        scope,
        device_cert,
        sig,
    };

    // Signature domain: the received map without key 7, re-encoded
    // deterministically. Unknown keys survive this step.
    let unsigned_value = Value::Map(
        entries
            .into_iter()
            .filter(|(k, _)| !matches!(k, Value::Uint(7)))
            .collect(),
    );
    let unsigned = cbor::to_bytes(&unsigned_value)?;
    let id = sha256(&unsigned);

    Ok(Decoded {
        event,
        unsigned,
        id,
        author: [0u8; 32],
    })
}

/// Decode, verify the writer's signature, and verify that the embedded device
/// certificate binds the writer to an identity.
pub fn decode_and_verify(bytes: &[u8]) -> Result<Decoded, Error> {
    let mut d = decode(bytes)?;
    if !d.verify_signature() {
        return Err(Error::BadSignature);
    }
    d.author = d.event.author_identity()?;
    Ok(d)
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    let b = v.as_bytes().ok_or(Error::BadField("32-byte key"))?;
    b.try_into().map_err(|_| Error::BadField("32-byte key"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], Error> {
    let b = v.as_bytes().ok_or(Error::BadField("64-byte signature"))?;
    b.try_into()
        .map_err(|_| Error::BadField("64-byte signature"))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn cert_for(device_seed: u8, identity_seed: u8, now: u64) -> Vec<u8> {
        use crate::identity::DeviceCert;
        let device = key(device_seed);
        let mut c = DeviceCert {
            identity_pub: [0; 32],
            device_pub: device.verifying_key().to_bytes(),
            scope: 0,
            not_before: now.saturating_sub(100),
            not_after: now + 100,
            sig: [0; 64],
        };
        c.sign(&key(identity_seed)).unwrap();
        c.to_bytes().unwrap()
    }

    fn sample() -> Event {
        Event {
            version: 1,
            writer: [0; 32],
            seq: 7,
            parents: vec![EventRef {
                writer: [9; 32],
                seq: 3,
            }],
            kind: 0,
            payload: vec![0xa0],
            client_time: 1_767_225_600,
            scope: [3; 32],
            device_cert: cert_for(7, 9, 1_767_225_600),
            sig: [0; 64],
        }
    }

    #[test]
    fn roundtrip_and_signature() {
        let mut ev = sample();
        ev.sign(&key(7)).unwrap();
        let bytes = ev.to_bytes().unwrap();
        let d = decode_and_verify(&bytes).unwrap();
        assert_eq!(d.event, ev);
        assert_eq!(d.event.writer, key(7).verifying_key().to_bytes());
        assert_eq!(d.id, ev.id().unwrap());
    }

    #[test]
    fn id_excludes_signature() {
        let mut ev = sample();
        ev.sign(&key(7)).unwrap();
        let id_signed = ev.id().unwrap();
        let mut unsigned = ev.clone();
        unsigned.sig = [0u8; 64];
        assert_eq!(id_signed, unsigned.id().unwrap());
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let mut ev = sample();
        ev.sign(&key(7)).unwrap();
        let mut bytes = ev.to_bytes().unwrap();
        let idx = bytes.len() - 70;
        bytes[idx] ^= 1;
        assert!(decode_and_verify(&bytes).is_err());
    }

    #[test]
    fn unknown_keys_are_covered_by_signature() {
        let mut ev = sample();
        ev.sign(&key(7)).unwrap();
        let mut v = ev.to_value();
        if let Value::Map(entries) = &mut v {
            entries.push((Value::Uint(99), Value::Text("x".into())));
        }
        let bytes = cbor::to_bytes(&v).unwrap();
        // Signature was made without key 99, so verification must fail.
        assert!(matches!(
            decode_and_verify(&bytes),
            Err(Error::BadSignature)
        ));

        // Signing the extended structure makes it verifiable and keeps the
        // unknown key in the signature domain.
        let unsigned = {
            let Value::Map(entries) = &v else {
                unreachable!()
            };
            let filtered = Value::Map(
                entries
                    .iter()
                    .filter(|(k, _)| !matches!(k, Value::Uint(7)))
                    .cloned()
                    .collect(),
            );
            cbor::to_bytes(&filtered).unwrap()
        };
        let sig = key(7).sign(&unsigned);
        if let Value::Map(entries) = &mut v {
            for (k, val) in entries.iter_mut() {
                if matches!(k, Value::Uint(7)) {
                    *val = Value::Bytes(sig.to_bytes().to_vec());
                }
            }
        }
        let bytes = cbor::to_bytes(&v).unwrap();
        let d = decode_and_verify(&bytes).unwrap();
        assert_eq!(d.event.kind, 0);
    }

    #[test]
    fn seq_gap_and_parent_order_are_preserved() {
        let mut ev = sample();
        ev.parents = vec![
            EventRef {
                writer: [1; 32],
                seq: 0,
            },
            EventRef {
                writer: [2; 32],
                seq: 5,
            },
        ];
        ev.sign(&key(7)).unwrap();
        let d = decode_and_verify(&ev.to_bytes().unwrap()).unwrap();
        assert_eq!(d.event.parents, ev.parents);
    }

    #[test]
    fn author_is_derived_from_embedded_certificate() {
        let mut ev = sample();
        ev.sign(&key(7)).unwrap();
        let d = decode_and_verify(&ev.to_bytes().unwrap()).unwrap();
        assert_eq!(d.author, key(9).verifying_key().to_bytes());
        assert_eq!(d.event.scope, [3; 32]);
    }

    #[test]
    fn certificate_for_a_different_device_is_rejected() {
        let mut ev = sample();
        ev.device_cert = cert_for(8, 9, 1_767_225_600);
        ev.sign(&key(7)).unwrap();
        assert!(matches!(
            decode_and_verify(&ev.to_bytes().unwrap()),
            Err(Error::BadField("device_cert does not match writer"))
        ));
    }

    #[test]
    fn expired_certificate_still_verifies_historical_event() {
        let mut ev = sample();
        ev.device_cert = cert_for(7, 9, 1_000);
        ev.sign(&key(7)).unwrap();
        assert!(decode_and_verify(&ev.to_bytes().unwrap()).is_ok());
    }
}
