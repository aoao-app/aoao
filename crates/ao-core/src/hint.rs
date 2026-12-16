//! Endpoint hints: the address hint every entity hands out (§2.1).
//!
//! An endpoint hint is a self-signed, expiring pointer: `{id, addrs, http,
//! issued_at, expires_at, sig}`. The id is the signer's own public key, so a
//! member device signs its device key and an access point signs its ap_id.
//! Hints are private objects distributed by relationship (contact cards,
//! `ap_peer`), never published.

use crate::cbor::{self, Value};
use crate::credentials::Error;
use crate::identity::verify;
use ed25519_dalek::{Signer, SigningKey};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointHint {
    pub version: u64,
    pub id: [u8; 32],
    /// Direct dial addresses as `ip:port`.
    pub addrs: Vec<String>,
    /// Plaintext HTTP entry URLs (`http(s)://host[:port]`), TLS terminated by
    /// the HTTPS reverse proxy in front of the access point (§2.2).
    pub http: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Delivery retention this access point announces, in seconds (§6.2).
    /// Absent means "not announced".
    pub retention: Option<u64>,
    pub sig: [u8; 64],
}

impl EndpointHint {
    pub fn unsigned_value(&self) -> Value {
        let mut out = Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.id.to_vec())),
            (
                2,
                Value::Array(self.addrs.iter().cloned().map(Value::Text).collect()),
            ),
            (
                3,
                Value::Array(self.http.iter().cloned().map(Value::Text).collect()),
            ),
            (4, Value::Uint(self.issued_at)),
            (5, Value::Uint(self.expires_at)),
        ]);
        if let Some(r) = self.retention {
            if let Value::Map(ref mut entries) = out {
                entries.push((Value::Uint(7), Value::Uint(r)));
            }
        }
        out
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
            id: fixed32(v.get(1).ok_or(Error::BadField("id"))?)?,
            addrs: text_list(v.get(2).ok_or(Error::BadField("addrs"))?)?,
            http: text_list(v.get(3).ok_or(Error::BadField("http"))?)?,
            issued_at: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("issued_at"))?,
            expires_at: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("expires_at"))?,
            retention: v.get(7).and_then(Value::as_uint),
            sig: fixed64(v.get(6).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    /// Sign with the key whose public half is `id` (self-signed hint).
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), Error> {
        if key.verifying_key().to_bytes() != self.id {
            return Err(Error::BadField("id"));
        }
        self.sig = key.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self, now: u64) -> Result<(), Error> {
        if now < self.issued_at {
            return Err(Error::NotYetValid);
        }
        if now > self.expires_at {
            return Err(Error::Expired);
        }
        verify(&self.id, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }

    pub fn expired(&self, now: u64) -> bool {
        now > self.expires_at
    }
}

/// A name a human can read for endpoint bytes: a hint, the `id@addrs` dial
/// form, an HTTP URL or a bare `ip:port`.
///
/// The id is a public key, not text: decoding those 32 bytes as text produces
/// mojibake (and a key whose bytes happen to be valid UTF-8 would silently read
/// as garbage). Binary forms are therefore named by the first 8 bytes of the id
/// in hex, and the `@addrs` tail — which really is text — is kept as it is.
pub fn label(bytes: &[u8]) -> String {
    if bytes.len() == 32 || (bytes.len() > 32 && bytes[32] == b'@') {
        let mut out = String::with_capacity(24);
        for byte in bytes.iter().take(8) {
            out.push_str(&format!("{byte:02x}"));
        }
        if bytes.len() > 33 {
            out.push('@');
            out.push_str(&String::from_utf8_lossy(&bytes[33..]));
        }
        return out;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => text.to_string(),
        _ => bytes.iter().take(8).map(|b| format!("{b:02x}")).collect(),
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    let b = v.as_bytes().ok_or(Error::BadField("bytes"))?;
    if b.len() != 32 {
        return Err(Error::BadField("id length"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

fn fixed64(v: &Value) -> Result<[u8; 64], Error> {
    let b = v.as_bytes().ok_or(Error::BadField("bytes"))?;
    if b.len() != 64 {
        return Err(Error::BadField("sig length"));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(b);
    Ok(out)
}

fn text_list(v: &Value) -> Result<Vec<String>, Error> {
    v.as_array()
        .ok_or(Error::BadField("array"))?
        .iter()
        .map(|e| {
            e.as_text()
                .map(str::to_string)
                .ok_or(Error::BadField("address entry"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn hint_round_trips_and_verifies() {
        let mut hint = EndpointHint {
            version: 0,
            id: key(7).verifying_key().to_bytes(),
            addrs: vec!["203.0.113.7:7000".into()],
            http: vec!["https://ap.example.com".into()],
            issued_at: 100,
            expires_at: 200,
            retention: None,
            sig: [0; 64],
        };
        hint.sign(&key(7)).unwrap();
        let bytes = hint.to_bytes().unwrap();
        let round = EndpointHint::from_bytes(&bytes).unwrap();
        assert_eq!(round, hint);
        round.verify(150).unwrap();
        assert!(round.expired(250));
        assert_eq!(round.verify(250), Err(Error::Expired));
    }

    #[test]
    fn hint_rejects_a_foreign_signer_and_tampering() {
        let mut hint = EndpointHint {
            version: 0,
            id: key(7).verifying_key().to_bytes(),
            addrs: vec!["203.0.113.7:7000".into()],
            http: vec![],
            issued_at: 0,
            expires_at: 100,
            retention: None,
            sig: [0; 64],
        };
        // A hint must be signed by the key it names.
        assert_eq!(hint.sign(&key(8)), Err(Error::BadField("id")));

        hint.sign(&key(7)).unwrap();
        let mut tampered = hint.clone();
        tampered.addrs = vec!["203.0.113.9:7000".into()];
        assert_eq!(tampered.verify(50), Err(Error::BadSignature));
    }

    #[test]
    fn label_names_ids_in_hex_and_keeps_text_forms() {
        let id = key(7).verifying_key().to_bytes();
        let hex: String = id.iter().take(8).map(|b| format!("{b:02x}")).collect();
        // A 32-byte id is a key, never text.
        assert_eq!(label(&id), hex);
        assert!(label(&id).chars().all(|c| c.is_ascii_hexdigit()));

        // Dial form: the addresses after the id are text and stay readable.
        let mut dial = id.to_vec();
        dial.push(b'@');
        dial.extend_from_slice(b"203.0.113.7:7000");
        assert_eq!(label(&dial), format!("{hex}@203.0.113.7:7000"));

        // Text forms are passed through untouched.
        assert_eq!(
            label(b"https://home-lab.aoao.app"),
            "https://home-lab.aoao.app"
        );
        assert_eq!(label(b"10.42.0.5:7000"), "10.42.0.5:7000");

        // A longer blob that is not a dial form never leaks raw bytes either.
        let mut blob = id.to_vec();
        blob.extend_from_slice(&[0x00, 0xff, 0xfe]);
        assert_eq!(label(&blob), hex);
    }
}
