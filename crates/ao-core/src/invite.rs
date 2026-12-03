//! Invite links: `aoi1` + base64url(canonical CBOR) (protocol-00 §10.1).
//!
//! The link carries only what is needed to find the room: the room id, up to
//! three entry access points, and a one-time token. Everything else (treaty,
//! GroupInfo, ratchet tree) is fetched from an access point after the token is
//! presented, which is what keeps the link under ~260 characters.

use crate::cbor::{self, Value};

/// base64url without padding (RFC 4648 §5). Hand-rolled: one alphabet, no
/// dependency, and padding is rejected rather than tolerated.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be zero padding of less than a full byte.
    if bits >= 6 || (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

pub const LINK_PREFIX: &str = "aoi1";
/// Soft limit from §10.1; QR codes stay scannable below this. Measured:
/// three 32-byte endpoints + room id + token + hint = 264 chars.
pub const TARGET_LEN: usize = 280;
/// Maximum entry access points in a link (§10.1).
pub const MAX_ENTRY_APS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding(cbor::Error),
    /// Not an `aoi1…` string.
    BadPrefix,
    BadBase64,
    BadField(&'static str),
    /// link.kind outside 1..=3.
    BadKind(u64),
    TooManyApEndpoints(usize),
    /// A one-time token is exactly 32 bytes.
    BadTokenLength(usize),
    RoomIdNotZeroForContact,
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
            Error::BadPrefix => write!(f, "not an aoi1 link"),
            Error::BadBase64 => write!(f, "bad base64url payload"),
            Error::BadField(n) => write!(f, "bad or missing field: {n}"),
            Error::BadKind(k) => write!(f, "bad invite kind {k}"),
            Error::TooManyApEndpoints(n) => write!(f, "{n} entry access points (max 3)"),
            Error::BadTokenLength(n) => write!(f, "token is {n} bytes, expected 32"),
            Error::RoomIdNotZeroForContact => {
                write!(f, "contact link must use an all-zero room id")
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub version: u64,
    /// 1 = one-time, 2 = room link, 3 = contact.
    pub kind: u64,
    pub room_id: [u8; 32],
    /// Entry access points (endpoint hints), not the invitee's home AP.
    pub ap_endpoints: Vec<Vec<u8>>,
    pub token: Vec<u8>,
    pub expires_at: u64,
    /// Optional binding: only this key may use the token.
    pub recipient_pub: Option<[u8; 32]>,
    /// First 8 bytes of the inviter's public key.
    pub inviter_hint: [u8; 8],
    /// Optional organizational attestation (opaque at this layer).
    pub org_attestation: Option<Vec<u8>>,
    pub relay_hint: Option<String>,
}

impl Invite {
    pub fn to_value(&self) -> Value {
        let mut entries = vec![
            (0u64, Value::Uint(self.version)),
            (1, Value::Uint(self.kind)),
            (2, Value::Bytes(self.room_id.to_vec())),
            (
                3,
                Value::Array(
                    self.ap_endpoints
                        .iter()
                        .cloned()
                        .map(Value::Bytes)
                        .collect(),
                ),
            ),
            (4, Value::Bytes(self.token.clone())),
            (5, Value::Uint(self.expires_at)),
            (7, Value::Bytes(self.inviter_hint.to_vec())),
        ];
        if let Some(pk) = self.recipient_pub {
            entries.push((6, Value::Bytes(pk.to_vec())));
        }
        if let Some(att) = &self.org_attestation {
            entries.push((8, Value::Bytes(att.clone())));
        }
        if let Some(relay) = &self.relay_hint {
            entries.push((9, Value::Text(relay.clone())));
        }
        Value::int_map(entries)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(cbor::to_bytes(&self.to_value())?)
    }

    /// Structural checks shared by encoding and decoding.
    pub fn validate(&self) -> Result<(), Error> {
        if !(1..=3).contains(&self.kind) {
            return Err(Error::BadKind(self.kind));
        }
        if self.token.len() != 32 {
            return Err(Error::BadTokenLength(self.token.len()));
        }
        if self.ap_endpoints.len() > MAX_ENTRY_APS {
            return Err(Error::TooManyApEndpoints(self.ap_endpoints.len()));
        }
        if self.kind == 3 && self.room_id != [0u8; 32] {
            return Err(Error::RoomIdNotZeroForContact);
        }
        Ok(())
    }

    /// `aoi1` + base64url without padding.
    pub fn to_link(&self) -> Result<String, Error> {
        self.validate()?;
        let bytes = self.canonical_bytes()?;
        Ok(format!("{LINK_PREFIX}{}", b64url_encode(&bytes)))
    }

    pub fn from_link(link: &str) -> Result<Self, Error> {
        let payload = link.strip_prefix(LINK_PREFIX).ok_or(Error::BadPrefix)?;
        let bytes = b64url_decode(payload).ok_or(Error::BadBase64)?;
        Self::from_value(&cbor::decode(&bytes)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let version = v
            .get(0)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("version"))?;
        let kind = v
            .get(1)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("kind"))?;
        if !(1..=3).contains(&kind) {
            return Err(Error::BadKind(kind));
        }
        let room_id: [u8; 32] = v
            .get(2)
            .and_then(Value::as_bytes)
            .ok_or(Error::BadField("room_id"))?
            .try_into()
            .map_err(|_| Error::BadField("room_id length"))?;
        let ap_endpoints = v
            .get(3)
            .and_then(Value::as_array)
            .ok_or(Error::BadField("ap_endpoints"))?
            .iter()
            .map(|e| {
                e.as_bytes()
                    .map(|b| b.to_vec())
                    .ok_or(Error::BadField("ap_endpoints entry"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ap_endpoints.len() > MAX_ENTRY_APS {
            return Err(Error::TooManyApEndpoints(ap_endpoints.len()));
        }
        let token = v
            .get(4)
            .and_then(Value::as_bytes)
            .ok_or(Error::BadField("token"))?
            .to_vec();
        if token.len() != 32 {
            return Err(Error::BadTokenLength(token.len()));
        }
        let expires_at = v
            .get(5)
            .and_then(Value::as_uint)
            .ok_or(Error::BadField("expires_at"))?;
        let recipient_pub = match v.get(6) {
            None => None,
            Some(x) => Some(
                x.as_bytes()
                    .ok_or(Error::BadField("recipient_pub"))?
                    .try_into()
                    .map_err(|_| Error::BadField("recipient_pub length"))?,
            ),
        };
        let inviter_hint: [u8; 8] = v
            .get(7)
            .and_then(Value::as_bytes)
            .ok_or(Error::BadField("inviter_hint"))?
            .try_into()
            .map_err(|_| Error::BadField("inviter_hint length"))?;
        let org_attestation = match v.get(8) {
            None => None,
            Some(x) => Some(
                x.as_bytes()
                    .ok_or(Error::BadField("org_attestation"))?
                    .to_vec(),
            ),
        };
        let relay_hint = match v.get(9) {
            None => None,
            Some(x) => Some(
                x.as_text()
                    .ok_or(Error::BadField("relay_hint"))?
                    .to_string(),
            ),
        };
        Ok(Self {
            version,
            kind,
            room_id,
            ap_endpoints,
            token,
            expires_at,
            recipient_pub,
            inviter_hint,
            org_attestation,
            relay_hint,
        })
        .and_then(|inv: Invite| {
            inv.validate()?;
            Ok(inv)
        })
    }

    /// True if the recipient key is allowed to use this link.
    pub fn admits(&self, identity: &[u8; 32]) -> bool {
        match &self.recipient_pub {
            None => true,
            Some(bound) => bound == identity,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Invite {
        Invite {
            version: 0,
            kind: 1,
            room_id: [0x11; 32],
            ap_endpoints: vec![vec![0xaa; 32], vec![0xbb; 32], vec![0xcc; 32]],
            token: vec![0x77; 32],
            expires_at: 1_767_225_600,
            recipient_pub: None,
            inviter_hint: [1, 2, 3, 4, 5, 6, 7, 8],
            org_attestation: None,
            relay_hint: None,
        }
    }

    #[test]
    fn link_roundtrip() {
        let inv = sample();
        let link = inv.to_link().unwrap();
        assert!(link.starts_with("aoi1"));
        assert_eq!(Invite::from_link(&link).unwrap(), inv);
    }

    #[test]
    fn three_access_points_fit_in_target_length() {
        let inv = sample();
        let link = inv.to_link().unwrap();
        assert!(
            link.len() <= TARGET_LEN,
            "link is {} chars, target {TARGET_LEN}",
            link.len()
        );
    }

    #[test]
    fn optional_fields_change_length_but_parse() {
        let mut inv = sample();
        inv.recipient_pub = Some([0x99; 32]);
        inv.org_attestation = Some(vec![0x55; 8]);
        inv.relay_hint = Some("relay.example".into());
        let link = inv.to_link().unwrap();
        let back = Invite::from_link(&link).unwrap();
        assert_eq!(back, inv);
        assert!(back.admits(&[0x99; 32]));
        assert!(!back.admits(&[0x98; 32]));
    }

    #[test]
    fn rejects_bad_prefix_base64_and_fields() {
        assert!(matches!(Invite::from_link("xyz"), Err(Error::BadPrefix)));
        assert!(matches!(
            Invite::from_link("aoi1!!!!"),
            Err(Error::BadBase64)
        ));

        let mut inv = sample();
        inv.token = vec![0; 31];
        assert!(matches!(inv.to_link(), Err(Error::BadTokenLength(31))));

        let mut inv = sample();
        inv.ap_endpoints.push(vec![0xdd; 32]);
        assert!(matches!(inv.to_link(), Err(Error::TooManyApEndpoints(4))));

        let mut inv = sample();
        inv.kind = 9;
        assert!(matches!(inv.to_link(), Err(Error::BadKind(9))));
    }

    #[test]
    fn contact_link_requires_zero_room_id() {
        let mut inv = sample();
        inv.kind = 3;
        assert!(matches!(inv.to_link(), Err(Error::RoomIdNotZeroForContact)));
        inv.room_id = [0u8; 32];
        assert!(inv.to_link().is_ok());
    }

    #[test]
    fn rejects_non_canonical_encoding() {
        // Hand-encode an unsorted map; the CBOR decoder must reject it.
        let raw = [0xa2u8, 0x01, 0x01, 0x00, 0x00];
        let link = format!("{LINK_PREFIX}{}", b64url_encode(&raw));
        assert!(matches!(Invite::from_link(&link), Err(Error::Encoding(_))));
    }
}
