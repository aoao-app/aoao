//! Access-point peering: `ap_invite`, `ap_peer`, `ap_unpeer` (§10.5).
//!
//! Peering is a bilateral relationship between two access points, not a
//! network-wide membership. The invite is signed by the inviter; the peer
//! record is self-signed and carries the signer's endpoint hint, so the other
//! side can dial it without any global directory.
//!
//! Wire shapes (CBOR, integer keys):
//!
//!   ap_invite = {0 version, 1 inviter_ap, 2 invitee_ap, 3 expires_at,
//!                4 max_uses, 5 nonce, 6 sig}
//!   ap_peer   = {0 version, 1 ap_id, 2 hint (bstr), 3 issued_at, 4 sig}
//!   ap_unpeer = {0 version, 1 ap_id, 2 issued_at, 3 sig}
//!
//! `invitee_ap` all zero means an open invite that any access point may use;
//! `max_uses` = 0 means no limit. Use counting is the receiver's job.

use crate::cbor::{self, Value};
use crate::credentials::Error;
use crate::hint::EndpointHint;
use crate::identity::verify;
use crate::invite::{b64url_decode, b64url_encode};
use ed25519_dalek::{Signer, SigningKey};

pub const LINK_PREFIX: &str = "api1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApInvite {
    pub version: u64,
    pub inviter_ap: [u8; 32],
    /// All zero: usable by any access point.
    pub invitee_ap: [u8; 32],
    pub expires_at: u64,
    /// 0: unlimited.
    pub max_uses: u64,
    pub nonce: [u8; 32],
    pub sig: [u8; 64],
}

impl ApInvite {
    pub fn new(
        inviter: &SigningKey,
        invitee_ap: [u8; 32],
        expires_at: u64,
        max_uses: u64,
        nonce: [u8; 32],
    ) -> Self {
        let mut invite = Self {
            version: 0,
            inviter_ap: inviter.verifying_key().to_bytes(),
            invitee_ap,
            expires_at,
            max_uses,
            nonce,
            sig: [0; 64],
        };
        invite.sign(inviter);
        invite
    }

    fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.inviter_ap.to_vec())),
            (2, Value::Bytes(self.invitee_ap.to_vec())),
            (3, Value::Uint(self.expires_at)),
            (4, Value::Uint(self.max_uses)),
            (5, Value::Bytes(self.nonce.to_vec())),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn sign(&mut self, inviter: &SigningKey) {
        let msg = self.unsigned_bytes().expect("invite fields encode");
        self.sig = inviter.sign(&msg).to_bytes();
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(6), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            inviter_ap: fixed32(v.get(1).ok_or(Error::BadField("inviter_ap"))?)?,
            invitee_ap: fixed32(v.get(2).ok_or(Error::BadField("invitee_ap"))?)?,
            expires_at: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("expires_at"))?,
            max_uses: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("max_uses"))?,
            nonce: fixed32(v.get(5).ok_or(Error::BadField("nonce"))?)?,
            sig: fixed64(v.get(6).ok_or(Error::BadField("sig"))?)?,
        })
    }

    /// Signature and expiry only; the caller checks `invitee_ap` and uses.
    pub fn verify(&self, now: u64) -> Result<(), Error> {
        if now > self.expires_at {
            return Err(Error::Expired);
        }
        verify(&self.inviter_ap, &self.unsigned_bytes()?, &self.sig)
            .map_err(|_| Error::BadSignature)
    }

    pub fn is_open(&self) -> bool {
        self.invitee_ap == [0u8; 32]
    }

    /// `api1` + base64url without padding.
    pub fn to_link(&self) -> Result<String, Error> {
        Ok(format!("{LINK_PREFIX}{}", b64url_encode(&self.to_bytes()?)))
    }

    pub fn from_link(link: &str) -> Result<Self, Error> {
        let body = link
            .strip_prefix(LINK_PREFIX)
            .ok_or(Error::BadField("link prefix"))?;
        let bytes = b64url_decode(body).ok_or(Error::BadField("link base64"))?;
        Self::from_bytes(&bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApPeer {
    pub version: u64,
    pub ap_id: [u8; 32],
    pub hint: EndpointHint,
    pub issued_at: u64,
    pub sig: [u8; 64],
}

impl ApPeer {
    pub fn new(identity: &SigningKey, hint: EndpointHint, issued_at: u64) -> Result<Self, Error> {
        let mut peer = Self {
            version: 0,
            ap_id: identity.verifying_key().to_bytes(),
            hint,
            issued_at,
            sig: [0; 64],
        };
        peer.sign(identity)?;
        Ok(peer)
    }

    fn unsigned_value(&self) -> Result<Value, Error> {
        Ok(Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.ap_id.to_vec())),
            (2, Value::Bytes(self.hint.to_bytes()?)),
            (3, Value::Uint(self.issued_at)),
        ]))
    }

    pub fn sign(&mut self, identity: &SigningKey) -> Result<(), Error> {
        if identity.verifying_key().to_bytes() != self.ap_id {
            return Err(Error::BadField("ap_id"));
        }
        if self.hint.id != self.ap_id {
            return Err(Error::BadField("hint id"));
        }
        self.sig = identity
            .sign(&cbor::to_bytes(&self.unsigned_value()?)?)
            .to_bytes();
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value()? {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(4), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let hint_bytes = v
            .get(2)
            .and_then(Value::as_bytes)
            .ok_or(Error::BadField("hint"))?;
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            ap_id: fixed32(v.get(1).ok_or(Error::BadField("ap_id"))?)?,
            hint: EndpointHint::from_bytes(hint_bytes)?,
            issued_at: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("issued_at"))?,
            sig: fixed64(v.get(4).ok_or(Error::BadField("sig"))?)?,
        })
    }

    /// Outer signature, hint self-signature and hint expiry.
    pub fn verify(&self, now: u64) -> Result<(), Error> {
        if self.hint.id != self.ap_id {
            return Err(Error::BadField("hint id"));
        }
        verify(
            &self.ap_id,
            &cbor::to_bytes(&self.unsigned_value()?)?,
            &self.sig,
        )
        .map_err(|_| Error::BadSignature)?;
        self.hint.verify(now)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApUnpeer {
    pub version: u64,
    pub ap_id: [u8; 32],
    pub issued_at: u64,
    pub sig: [u8; 64],
}

impl ApUnpeer {
    pub fn new(identity: &SigningKey, issued_at: u64) -> Self {
        let mut unpeer = Self {
            version: 0,
            ap_id: identity.verifying_key().to_bytes(),
            issued_at,
            sig: [0; 64],
        };
        unpeer.sig = identity
            .sign(&cbor::to_bytes(&unpeer.unsigned_value()).expect("unpeer fields encode"))
            .to_bytes();
        unpeer
    }

    fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.ap_id.to_vec())),
            (2, Value::Uint(self.issued_at)),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = match self.unsigned_value() {
            Value::Map(e) => e,
            _ => unreachable!(),
        };
        entries.push((Value::Uint(3), Value::Bytes(self.sig.to_vec())));
        Ok(cbor::to_bytes(&Value::Map(entries))?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            ap_id: fixed32(v.get(1).ok_or(Error::BadField("ap_id"))?)?,
            issued_at: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("issued_at"))?,
            sig: fixed64(v.get(3).ok_or(Error::BadField("sig"))?)?,
        })
    }

    pub fn verify(&self) -> Result<(), Error> {
        verify(
            &self.ap_id,
            &cbor::to_bytes(&self.unsigned_value())?,
            &self.sig,
        )
        .map_err(|_| Error::BadSignature)
    }
}

fn fixed32(v: &Value) -> Result<[u8; 32], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("bytes"))?
        .try_into()
        .map_err(|_| Error::BadField("32 bytes"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], Error> {
    v.as_bytes()
        .ok_or(Error::BadField("bytes"))?
        .try_into()
        .map_err(|_| Error::BadField("64 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn hint(id: [u8; 32], key: &SigningKey) -> EndpointHint {
        let mut h = EndpointHint {
            version: 0,
            id,
            addrs: vec!["203.0.113.9:7000".into()],
            http: vec!["https://ap.example".into()],
            issued_at: 100,
            expires_at: 1000,
            retention: None,
            sig: [0; 64],
        };
        h.sign(key).unwrap();
        h
    }

    #[test]
    fn invite_roundtrips_and_links() {
        let inviter = key(1);
        let invite = ApInvite::new(&inviter, [0; 32], 500, 0, [9; 32]);
        invite.verify(400).unwrap();
        let link = invite.to_link().unwrap();
        assert!(link.starts_with("api1"));
        assert_eq!(ApInvite::from_link(&link).unwrap(), invite);
        assert!(invite.verify(600).is_err());
    }

    #[test]
    fn invite_rejects_a_foreign_signer() {
        let mut invite = ApInvite::new(&key(1), [2; 32], 500, 1, [9; 32]);
        invite.inviter_ap = key(3).verifying_key().to_bytes();
        assert_eq!(invite.verify(400), Err(Error::BadSignature));
    }

    #[test]
    fn peer_record_carries_and_verifies_the_hint() {
        let identity = key(7);
        let id = identity.verifying_key().to_bytes();
        let record = ApPeer::new(&identity, hint(id, &identity), 200).unwrap();
        record.verify(300).unwrap();
        assert_eq!(
            ApPeer::from_bytes(&record.to_bytes().unwrap()).unwrap(),
            record
        );

        // A hint whose id differs from ap_id is rejected.
        let other = key(8);
        let bad = ApPeer {
            version: 0,
            ap_id: id,
            hint: hint(other.verifying_key().to_bytes(), &other),
            issued_at: 200,
            sig: [0; 64],
        };
        assert!(bad.verify(300).is_err());
    }

    #[test]
    fn unpeer_roundtrip_and_signature() {
        let identity = key(5);
        let u = ApUnpeer::new(&identity, 300);
        assert_eq!(ApUnpeer::from_bytes(&u.to_bytes().unwrap()).unwrap(), u);
        u.verify().unwrap();

        let mut tampered = u.clone();
        tampered.issued_at = 301;
        assert!(tampered.verify().is_err());
    }
}
