//! Identity: bech32 addresses, device certificates, key rotation
//! (protocol-00 §3).
//!
//! The identity key is offline; devices carry certificates signed by it. A
//! connection is accepted only with a valid certificate whose device key is
//! the transport endpoint id — there is no "warn only" path (§3.2).

use bech32::{FromBase32, ToBase32, Variant};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::cbor::{self, Value};

/// Human-readable prefix of an identity address (§3.1).
pub const HRP: &str = "ao";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    BadAddress(&'static str),
    NotYetValid,
    Expired,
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
            Error::BadAddress(r) => write!(f, "bad address: {r}"),
            Error::NotYetValid => write!(f, "certificate not yet valid"),
            Error::Expired => write!(f, "certificate expired"),
        }
    }
}

impl std::error::Error for Error {}

/// bech32 address of an identity public key: `ao1…`.
pub fn address(pubkey: &[u8; 32]) -> String {
    bech32::encode(HRP, pubkey.to_base32(), Variant::Bech32)
        .expect("HRP is a valid constant; encoding cannot fail")
}

/// Parse an address, rejecting wrong HRP, wrong payload length, and bech32m.
pub fn parse_address(s: &str) -> Result<[u8; 32], Error> {
    let (hrp, data, variant) = bech32::decode(s).map_err(|_| Error::BadAddress("checksum"))?;
    if hrp != HRP {
        return Err(Error::BadAddress("hrp"));
    }
    if variant != Variant::Bech32 {
        return Err(Error::BadAddress("variant"));
    }
    let bytes = Vec::<u8>::from_base32(&data).map_err(|_| Error::BadAddress("payload"))?;
    bytes
        .try_into()
        .map_err(|_| Error::BadAddress("payload length"))
}

/// First 4 bytes of a public key in hex; shown next to every address so people
/// can compare out loud (§3.1).
pub fn fingerprint(pubkey: &[u8; 32]) -> String {
    pubkey[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub identity_pub: [u8; 32],
    pub device_pub: [u8; 32],
    /// Reserved, currently 0.
    pub scope: u64,
    pub not_before: u64,
    pub not_after: u64,
    pub sig: [u8; 64],
}

impl DeviceCert {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.identity_pub.to_vec())),
            (1, Value::Bytes(self.device_pub.to_vec())),
            (2, Value::Uint(self.scope)),
            (3, Value::Uint(self.not_before)),
            (4, Value::Uint(self.not_after)),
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

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            identity_pub: fixed32(v.get(0).ok_or(Error::BadField("identity_pub"))?)?,
            device_pub: fixed32(v.get(1).ok_or(Error::BadField("device_pub"))?)?,
            scope: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("scope"))?,
            not_before: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("not_before"))?,
            not_after: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("not_after"))?,
            sig: fixed64(v.get(5).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn sign(&mut self, identity: &SigningKey) -> Result<(), Error> {
        self.identity_pub = identity.verifying_key().to_bytes();
        self.sig = identity.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify_signature(&self) -> Result<(), Error> {
        verify(&self.identity_pub, &self.unsigned_bytes()?, &self.sig)
    }

    /// Full check for a handshake: signature, time window, and transport
    /// binding. A member device binds through `device_pub` (the endpoint id is
    /// the device key); an access point binds through `identity_pub` (its
    /// endpoint id is the ap_id, while finalize events are signed by a derived
    /// device key). Either binding is accepted; neither is a warning path.
    pub fn verify(&self, endpoint_id: &[u8; 32], now: u64) -> Result<(), Error> {
        if self.scope != 0 {
            return Err(Error::BadField("scope"));
        }
        self.verify_signature()?;
        if now < self.not_before {
            return Err(Error::NotYetValid);
        }
        if now > self.not_after {
            return Err(Error::Expired);
        }
        if &self.device_pub != endpoint_id && &self.identity_pub != endpoint_id {
            return Err(Error::BadField("certificate does not bind endpoint id"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub old_identity: [u8; 32],
    pub new_identity: [u8; 32],
    pub effective_epoch: u64,
    pub sig_old: [u8; 64],
    pub sig_new: [u8; 64],
}

impl Rotation {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.old_identity.to_vec())),
            (1, Value::Bytes(self.new_identity.to_vec())),
            (2, Value::Uint(self.effective_epoch)),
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
        entries.push((Value::Uint(3), Value::Bytes(self.sig_old.to_vec())));
        entries.push((Value::Uint(4), Value::Bytes(self.sig_new.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            old_identity: fixed32(v.get(0).ok_or(Error::BadField("old_identity"))?)?,
            new_identity: fixed32(v.get(1).ok_or(Error::BadField("new_identity"))?)?,
            effective_epoch: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("effective_epoch"))?,
            sig_old: fixed64(v.get(3).ok_or(Error::BadField("sig_old"))?)?,
            sig_new: fixed64(v.get(4).ok_or(Error::BadField("sig_new"))?)?,
        })
    }

    /// Both sides sign; a one-sided rotation is a hijack attempt (§3.3).
    pub fn sign(&mut self, old: &SigningKey, new: &SigningKey) -> Result<(), Error> {
        self.old_identity = old.verifying_key().to_bytes();
        self.new_identity = new.verifying_key().to_bytes();
        let msg = self.unsigned_bytes()?;
        self.sig_old = old.sign(&msg).to_bytes();
        self.sig_new = new.sign(&msg).to_bytes();
        Ok(())
    }

    pub fn verify(&self) -> Result<(), Error> {
        let msg = self.unsigned_bytes()?;
        verify(&self.old_identity, &msg, &self.sig_old)?;
        verify(&self.new_identity, &msg, &self.sig_new)
    }
}

pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(pubkey).map_err(|_| Error::BadSignature)?;
    key.verify_strict(msg, &Signature::from_bytes(sig))
        .map_err(|_| Error::BadSignature)
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("32-byte key"))?
        .try_into()
        .map_err(|_| Error::BadField("32-byte key"))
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
    fn address_roundtrip_and_prefix() {
        let a = address(&key(1).verifying_key().to_bytes());
        assert!(a.starts_with("ao1"));
        assert_eq!(
            parse_address(&a).unwrap(),
            key(1).verifying_key().to_bytes()
        );
        assert_eq!(a.len(), 61, "hrp 'ao' + 32 bytes + bech32 checksum");
    }

    #[test]
    fn address_rejects_wrong_hrp_and_garbage() {
        let bytes = key(1).verifying_key().to_bytes();
        let wrong = bech32::encode("kb", bytes.to_base32(), Variant::Bech32).unwrap();
        assert!(matches!(
            parse_address(&wrong),
            Err(Error::BadAddress("hrp"))
        ));
        assert!(parse_address("ao1qqqq").is_err());
        let flipped = {
            let mut s = address(&bytes);
            let last = s.pop().unwrap();
            s.push(if last == 'q' { 'p' } else { 'q' });
            s
        };
        assert!(matches!(
            parse_address(&flipped),
            Err(Error::BadAddress("checksum"))
        ));
    }

    #[test]
    fn device_cert_binds_endpoint_and_time() {
        let mut cert = DeviceCert {
            identity_pub: [0; 32],
            device_pub: key(2).verifying_key().to_bytes(),
            scope: 0,
            not_before: 100,
            not_after: 200,
            sig: [0; 64],
        };
        cert.sign(&key(1)).unwrap();
        assert_eq!(cert.identity_pub, key(1).verifying_key().to_bytes());
        assert!(cert.verify(&cert.device_pub, 150).is_ok());
        assert!(matches!(
            cert.verify(&cert.device_pub, 99),
            Err(Error::NotYetValid)
        ));
        assert!(matches!(
            cert.verify(&cert.device_pub, 201),
            Err(Error::Expired)
        ));
        let other = key(3).verifying_key().to_bytes();
        assert!(cert.verify(&other, 150).is_err());

        let round = DeviceCert::from_bytes(&cert.to_bytes().unwrap()).unwrap();
        assert_eq!(round, cert);
        assert!(round.verify(&round.device_pub, 150).is_ok());
    }

    #[test]
    fn rotation_needs_both_signatures() {
        let (old, new) = (key(4), key(5));
        let mut rot = Rotation {
            old_identity: [0; 32],
            new_identity: [0; 32],
            effective_epoch: 3,
            sig_old: [0; 64],
            sig_new: [0; 64],
        };
        rot.sign(&old, &new).unwrap();
        assert!(rot.verify().is_ok());

        // Only one side signed: reject.
        let mut one_sided = rot.clone();
        one_sided.sig_new = [0; 64];
        assert!(matches!(one_sided.verify(), Err(Error::BadSignature)));

        let round = Rotation::from_bytes(&rot.to_bytes().unwrap()).unwrap();
        assert_eq!(round, rot);
    }

    #[test]
    fn fingerprint_is_first_four_bytes() {
        let pk = [0x01, 0x02, 0x03, 0x04, 0xff];
        let mut full = [0u8; 32];
        full[..5].copy_from_slice(&pk);
        assert_eq!(fingerprint(&full), "01020304");
    }
}
