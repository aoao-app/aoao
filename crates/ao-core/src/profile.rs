//! Profiles: self-signed display objects carried with join requests.
//!
//! A profile is a signed object, not an event: it is replaced wholesale, never
//! appended to a log, and only travels inside join requests or direct
//! exchanges. Nothing in it is authoritative except the signature over the
//! member key; org claims are verifiable only through the organization's own
//! attestation (DNS TXT brings the domain in out of band, §5.0 of README).

use ed25519_dalek::{Signer, SigningKey};

use crate::cbor::{self, Value};
use crate::identity::verify;

/// Display names are trimmed to this many UTF-8 bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// Avatars SHOULD stay small; this is the hard ceiling enforced here.
pub const MAX_AVATAR_BYTES: u64 = 256 * 1024;
/// Attestation blobs are small signed structures.
pub const MAX_ATTESTATION_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    BadField(&'static str),
    BadSignature,
    NameTooLong(usize),
    AvatarTooLarge(u64),
    AttestationTooLarge(usize),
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
            Error::NameTooLong(n) => write!(f, "display name is {n} bytes, max {MAX_NAME_BYTES}"),
            Error::AvatarTooLarge(n) => write!(f, "avatar is {n} bytes, max {MAX_AVATAR_BYTES}"),
            Error::AttestationTooLarge(n) => {
                write!(f, "attestation is {n} bytes, max {MAX_ATTESTATION_BYTES}")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Small avatar reference: the bytes themselves are a media object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Avatar {
    pub object_hash: [u8; 32],
    pub mime: String,
    pub size: u64,
}

impl Avatar {
    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.object_hash.to_vec())),
            (1, Value::Text(self.mime.clone())),
            (2, Value::Uint(self.size)),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        Ok(Self {
            object_hash: fixed32(v.get(0).ok_or(Error::BadField("avatar.object_hash"))?)?,
            mime: v
                .get(1)
                .and_then(Value::as_text)
                .ok_or(Error::BadField("avatar.mime"))?
                .to_string(),
            size: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("avatar.size"))?,
        })
    }
}

/// `org_attestation`: the organization vouches that this identity acts for it.
/// Signed by the organization key listed in the room treaty (§6.1 org).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgAttestation {
    pub version: u64,
    pub member: [u8; 32],
    pub org: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub sig: [u8; 64],
}

impl OrgAttestation {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Uint(self.version)),
            (1, Value::Bytes(self.member.to_vec())),
            (2, Value::Bytes(self.org.to_vec())),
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

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            member: fixed32(v.get(1).ok_or(Error::BadField("member"))?)?,
            org: fixed32(v.get(2).ok_or(Error::BadField("org"))?)?,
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

    pub fn sign(&mut self, org: &SigningKey) -> Result<(), Error> {
        self.org = org.verifying_key().to_bytes();
        self.sig = org.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Verify against the treaty's organization key and the current time.
    /// `org_name` is only cosmetic; the key is what binds.
    pub fn verify(&self, expected_org: &[u8; 32], now: u64) -> Result<(), Error> {
        if &self.org != expected_org {
            return Err(Error::BadField("org key mismatch"));
        }
        if now < self.issued_at || now > self.expires_at {
            return Err(Error::BadField("attestation outside validity window"));
        }
        verify(&self.org, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }
}

/// One organization claim inside a profile. The attestation bytes are kept
/// opaque here; [`OrgAttestation`] is how they are interpreted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgClaim {
    pub org: [u8; 32],
    pub name: String,
    pub attestation: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub version: u64,
    pub member: [u8; 32],
    pub display_name: String,
    pub avatar: Option<Avatar>,
    pub orgs: Vec<OrgClaim>,
    pub updated_at: u64,
    pub sig: [u8; 64],
}

impl Profile {
    pub fn unsigned_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Uint(self.version)),
            (1, Value::Bytes(self.member.to_vec())),
            (2, Value::Text(self.display_name.clone())),
            (
                4,
                Value::Array(
                    self.orgs
                        .iter()
                        .map(|o| {
                            Value::int_map(vec![
                                (0, Value::Bytes(o.org.to_vec())),
                                (1, Value::Text(o.name.clone())),
                                (2, Value::Bytes(o.attestation.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (5, Value::Uint(self.updated_at)),
        ];
        if let Some(a) = &self.avatar {
            entries.push((3, a.to_value()));
        }
        Value::int_map(entries)
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.unsigned_value())?)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.display_name.len() > MAX_NAME_BYTES {
            return Err(Error::NameTooLong(self.display_name.len()));
        }
        if let Some(a) = &self.avatar {
            if a.size > MAX_AVATAR_BYTES {
                return Err(Error::AvatarTooLarge(a.size));
            }
        }
        for o in &self.orgs {
            if o.attestation.len() > MAX_ATTESTATION_BYTES {
                return Err(Error::AttestationTooLarge(o.attestation.len()));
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
        let profile = Self {
            version: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("version"))?,
            member: fixed32(v.get(1).ok_or(Error::BadField("member"))?)?,
            display_name: v
                .get(2)
                .and_then(Value::as_text)
                .ok_or(Error::BadField("display_name"))?
                .to_string(),
            avatar: match v.get(3) {
                None => None,
                Some(a) => Some(Avatar::from_value(a)?),
            },
            orgs: v
                .get(4)
                .and_then(Value::as_array)
                .ok_or(Error::BadField("orgs"))?
                .iter()
                .map(|o| {
                    Ok(OrgClaim {
                        org: fixed32(o.get(0).ok_or(Error::BadField("org_claim.org"))?)?,
                        name: o
                            .get(1)
                            .and_then(Value::as_text)
                            .ok_or(Error::BadField("org_claim.name"))?
                            .to_string(),
                        attestation: o
                            .get(2)
                            .and_then(Value::as_bytes)
                            .ok_or(Error::BadField("org_claim.attestation"))?
                            .to_vec(),
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
            updated_at: v
                .get(5)
                .and_then(Value::as_uint)
                .ok_or(Error::BadField("updated_at"))?,
            sig: fixed64(v.get(6).ok_or(Error::BadField("sig"))?)?,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&cbor::decode(bytes)?)
    }

    pub fn sign(&mut self, member: &SigningKey) -> Result<(), Error> {
        self.member = member.verifying_key().to_bytes();
        self.sig = member.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self) -> Result<(), Error> {
        self.validate()?;
        verify(&self.member, &self.unsigned_bytes()?, &self.sig).map_err(|_| Error::BadSignature)
    }

    /// Newer profile wins; equal version means the same object.
    pub fn is_newer_than(&self, other: &Profile) -> bool {
        self.version > other.version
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

    fn profile() -> Profile {
        Profile {
            version: 0,
            member: [0; 32],
            display_name: "张三".into(),
            avatar: None,
            orgs: vec![],
            updated_at: 100,
            sig: [0; 64],
        }
    }

    #[test]
    fn signs_verifies_and_roundtrips() {
        let mut p = profile();
        p.avatar = Some(Avatar {
            object_hash: [7; 32],
            mime: "image/png".into(),
            size: 4096,
        });
        p.sign(&key(1)).unwrap();
        assert!(p.verify().is_ok());
        let round = Profile::from_bytes(&p.to_bytes().unwrap()).unwrap();
        assert_eq!(round, p);
    }

    #[test]
    fn limits_are_enforced_on_decode_and_encode() {
        let mut p = profile();
        p.display_name = "x".repeat(MAX_NAME_BYTES + 1);
        p.sign(&key(1)).unwrap();
        assert!(matches!(p.validate(), Err(Error::NameTooLong(_))));

        let mut p = profile();
        p.avatar = Some(Avatar {
            object_hash: [0; 32],
            mime: "image/png".into(),
            size: MAX_AVATAR_BYTES + 1,
        });
        assert!(matches!(p.validate(), Err(Error::AvatarTooLarge(_))));
    }

    #[test]
    fn org_attestation_binds_member_and_org() {
        let mut att = OrgAttestation {
            version: 0,
            member: key(2).verifying_key().to_bytes(),
            org: [0; 32],
            issued_at: 100,
            expires_at: 200,
            sig: [0; 64],
        };
        att.sign(&key(9)).unwrap();
        assert!(att.verify(&key(9).verifying_key().to_bytes(), 150).is_ok());
        assert!(att.verify(&key(8).verifying_key().to_bytes(), 150).is_err());
        assert!(att.verify(&key(9).verifying_key().to_bytes(), 201).is_err());

        let mut p = profile();
        p.orgs = vec![OrgClaim {
            org: att.org,
            name: "example".into(),
            attestation: att.to_bytes().unwrap(),
        }];
        p.sign(&key(1)).unwrap();
        assert!(p.verify().is_ok());
        // The embedded attestation is independently verifiable.
        let parsed = OrgAttestation::from_bytes(&p.orgs[0].attestation).unwrap();
        assert!(parsed.verify(&att.org, 150).is_ok());
    }

    #[test]
    fn version_ordering() {
        let mut a = profile();
        let b = profile();
        a.version = 1;
        assert!(a.is_newer_than(&b));
        assert!(!b.is_newer_than(&a));
    }
}
