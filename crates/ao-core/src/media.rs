//! Media manifests (protocol-00 §9).
//!
//! Media never travels as part of history: a message carries a manifest with a
//! BLAKE3 content address, a key reference, and an ordered list of sources.
//! Everything here is wire format plus the two rules that are decidable from
//! the manifest alone: an OSS source must expire, and objects above the
//! configured threshold may not advertise an OSS source at all.

use crate::cbor::{self, Value};
use crate::event::EventRef;
use chacha20poly1305::aead::Aead;

pub const SOURCE_PEER: u64 = 0;
pub const SOURCE_DELEGATE: u64 = 1;
pub const SOURCE_OSS: u64 = 2;

/// Nonce length for ChaCha20-Poly1305; fixed in this draft (§9.1 field 5).
pub const NONCE_LEN: u64 = 12;

/// Poly1305 tag length, as sealed by ChaCha20-Poly1305 (§9.2).
pub const TAG_LEN: u64 = 16;

/// Bytes by which sealing grows a plaintext object: the nonce travels with the
/// ciphertext and the tag is appended (`nonce || ciphertext`), so a stored
/// object is exactly this much larger than its plaintext.
pub const SEALED_SIZE_OVERHEAD: u64 = NONCE_LEN + TAG_LEN;

/// Largest stored media object, in bytes: the ciphertext an access point keeps
/// under one content address. This is the `media_threshold_bytes` default —
/// objects above it may not advertise an OSS source (§9.1/§9.3) — and it is the
/// number chunked transfer (§2.4) exists to make reachable: one object travels
/// as `ceil(size / BLOB_CHUNK_BYTES)` frames.
pub const MAX_MEDIA_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Largest plaintext object a client may seal and send: the stored-object cap
/// minus the sealing overhead, so a legal plaintext never produces a ciphertext
/// the access point has to refuse.
pub const MAX_MEDIA_PLAINTEXT_BYTES: u64 = MAX_MEDIA_OBJECT_BYTES - SEALED_SIZE_OVERHEAD;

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
    /// AEAD failed: tampered ciphertext, wrong key, or a truncated blob.
    Crypto(&'static str),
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
            Error::Crypto(what) => write!(f, "media crypto: {what}"),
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

/// MLS exporter label for media key wrapping (§9.2). Room media derives its
/// wrap key from `Group::exporter` with this label; sessions, which have no MLS
/// group, derive one from the session's two identities (see
/// [`session_media_key`]).
pub const MEDIA_KEY_LABEL: &str = "aoao media key";

/// Label of the key that seals a profile avatar object (§3.5). See
/// [`avatar_media_key`] for why an avatar's key is derived rather than wrapped.
pub const AVATAR_KEY_LABEL: &str = "aoao avatar key";

/// kind=0 payload map keys (§9.1). An event without key 1 is a text message
/// and byte-compatible with the pre-media format, whose payload was the raw
/// UTF-8 text.
pub const CONTENT_TEXT: u64 = 0;
pub const CONTENT_MANIFEST: u64 = 1;
pub const CONTENT_KEY_BLOB: u64 = 2;
/// Forward attribution: the display name the forwarder saw on the original
/// message, so a receiver can render 「转发自 X」. Plaintext the forwarder
/// chose — the original author never signed it, so it is a hint, never an
/// identity claim.
pub const CONTENT_FORWARD_FROM: u64 = 3;
/// Quoted message: an `event_ref` (writer, seq) naming the event this one
/// answers. Key 4 rather than 3-only because keys 0..2 are already the media
/// block; the forward attribution took 3.
pub const CONTENT_QUOTE: u64 = 4;

/// Epoch prefix of a wrapped object key, big endian seconds-free counter.
const WRAP_EPOCH_LEN: usize = 8;
/// epoch(8) + nonce(12) + AEAD(object key, tag included).
const KEY_BLOB_LEN: usize = WRAP_EPOCH_LEN + NONCE_LEN as usize + 32 + 16;

/// One message body: text, optionally a media manifest plus the wrapped
/// object key that unwraps it. The manifest and key ride inside the MLS
/// ciphertext, so only members learn what the message carries.
///
/// Two conversation actions ride here as well (§5.2): a `quote` naming the
/// event this message answers, and `forward_from`, the display name of the
/// original author on a forwarded copy. Both are additive — a payload without
/// them encodes exactly as it did before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentPayload {
    pub text: String,
    pub manifest: Option<Manifest>,
    /// Wrapped object key ([`wrap_object_key`]); present iff `manifest` is.
    pub key_blob: Option<Vec<u8>>,
    /// Event this message quotes, if any: (writer, seq) in the log it came
    /// from. Receivers resolve it locally and degrade to 「原消息不可用」 when
    /// the row is absent; nothing about the body depends on it.
    pub quote: Option<EventRef>,
    /// Original author's display name on a forwarded message. The forward is a
    /// brand-new event signed by the forwarder; this string is their claim
    /// about where the text came from, not a signature.
    pub forward_from: Option<String>,
}

impl ContentPayload {
    pub fn text(text: &str) -> Self {
        Self {
            text: text.to_string(),
            manifest: None,
            key_blob: None,
            quote: None,
            forward_from: None,
        }
    }

    pub fn with_media(text: &str, manifest: Manifest, key_blob: Vec<u8>) -> Self {
        Self {
            text: text.to_string(),
            manifest: Some(manifest),
            key_blob: Some(key_blob),
            quote: None,
            forward_from: None,
        }
    }

    /// Mark this message as answering `quote` (a reply).
    pub fn with_quote(mut self, quote: EventRef) -> Self {
        self.quote = Some(quote);
        self
    }

    /// Mark this message as a forward of something `from` wrote.
    pub fn with_forward_from(mut self, from: &str) -> Self {
        let from = from.trim();
        self.forward_from = (!from.is_empty()).then(|| from.to_string());
        self
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut entries = vec![(CONTENT_TEXT, Value::Text(self.text.clone()))];
        if let Some(manifest) = &self.manifest {
            entries.push((CONTENT_MANIFEST, Value::Bytes(manifest.to_bytes()?)));
            let key_blob = self
                .key_blob
                .as_ref()
                .ok_or(Error::BadField("content.key_blob"))?;
            entries.push((CONTENT_KEY_BLOB, Value::Bytes(key_blob.clone())));
        }
        if let Some(from) = &self.forward_from {
            if !from.is_empty() {
                entries.push((CONTENT_FORWARD_FROM, Value::Text(from.clone())));
            }
        }
        if let Some(quote) = &self.quote {
            entries.push((CONTENT_QUOTE, quote.to_value()));
        }
        Ok(cbor::to_bytes(&Value::int_map(entries))?)
    }

    /// Decode either form. A payload that is not a content map is an event
    /// written before media existed: its bytes are the text.
    ///
    /// A quote that cannot be decoded is dropped instead of failing the whole
    /// body: an unreadable reference must never cost the reader the message.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        if let Ok(v) = cbor::decode(bytes) {
            if let Some(text) = v.get(CONTENT_TEXT).and_then(Value::as_text) {
                let manifest = v
                    .get(CONTENT_MANIFEST)
                    .and_then(Value::as_bytes)
                    .and_then(|b| Manifest::from_bytes(b).ok());
                let key_blob = v.get(CONTENT_KEY_BLOB).and_then(Value::as_bytes);
                let quote = v
                    .get(CONTENT_QUOTE)
                    .and_then(|q| EventRef::from_value(q).ok());
                let forward_from = v
                    .get(CONTENT_FORWARD_FROM)
                    .and_then(Value::as_text)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                return Self {
                    text: text.to_string(),
                    manifest,
                    key_blob: key_blob.map(<[u8]>::to_vec),
                    quote,
                    forward_from,
                };
            }
        }
        Self {
            text: legacy_text(bytes),
            manifest: None,
            key_blob: None,
            quote: None,
            forward_from: None,
        }
    }
}

/// The text of a legacy (pre-media) body: the payload bytes themselves.
///
/// A body that is not a content map is only text if it reads as text. Arbitrary
/// bytes — a foreign writer's binary kind=0 payload, a truncated object — are
/// left as an empty text rather than lossily decoded: U+FFFD is not a message,
/// and every display path renders this field as-is (the desktop message bubble
/// included, via `ContentPayload::from_bytes(body).text`).
///
/// Whitespace controls count as text: a legacy line may legitimately be
/// multi-line, and dropping it would lose a real message. Any other control
/// character is the signature of a binary payload.
fn legacy_text(bytes: &[u8]) -> String {
    fn is_text(text: &str) -> bool {
        !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    }
    match std::str::from_utf8(bytes) {
        Ok(text) if is_text(text) => text.to_string(),
        _ => String::new(),
    }
}

/// Text of a kind=0 payload in either form, for display paths that only need
/// the message line.
pub fn content_text(bytes: &[u8]) -> String {
    ContentPayload::from_bytes(bytes).text
}

/// Encrypt one object with its per-object key: returns `nonce || ciphertext`.
/// The nonce travels with the object so a storage provider only ever sees
/// opaque bytes (§9.2).
pub fn seal_object(
    key: &[u8; 32],
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN as usize],
) -> Result<Vec<u8>, Error> {
    let cipher = chacha(key);
    let sealed = cipher
        .encrypt(nonce.into(), plaintext)
        .map_err(|_| Error::Crypto("object encryption failed"))?;
    let mut out = Vec::with_capacity(nonce.len() + sealed.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt a `nonce || ciphertext` object; a tampered byte fails authentication.
pub fn open_object(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce_len = NONCE_LEN as usize;
    if blob.len() <= nonce_len {
        return Err(Error::Crypto("object blob shorter than nonce"));
    }
    let (nonce, sealed) = blob.split_at(nonce_len);
    chacha(key)
        .decrypt(nonce.into(), sealed)
        .map_err(|_| Error::Crypto("object authentication failed"))
}

/// Wrap a per-object key with the scope's exporter secret (§9.2):
/// `epoch || nonce || AEAD(object_key)`. The epoch prefix lets a receiver pick
/// the exporter secret of the epoch the message was sent in, not the current
/// one.
pub fn wrap_object_key(
    wrap_key: &[u8; 32],
    epoch: u64,
    object_key: &[u8; 32],
    nonce: &[u8; NONCE_LEN as usize],
) -> Result<Vec<u8>, Error> {
    let sealed = chacha(wrap_key)
        .encrypt(nonce.into(), object_key.as_slice())
        .map_err(|_| Error::Crypto("key wrapping failed"))?;
    let mut out = Vec::with_capacity(KEY_BLOB_LEN);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Undo [`wrap_object_key`]: returns the object key and the epoch it was
/// wrapped in, so the caller can pick the matching exporter secret.
pub fn unwrap_object_key(wrap_key: &[u8; 32], key_blob: &[u8]) -> Result<([u8; 32], u64), Error> {
    if key_blob.len() != KEY_BLOB_LEN {
        return Err(Error::Crypto("wrapped key has the wrong length"));
    }
    let (epoch, rest) = key_blob.split_at(WRAP_EPOCH_LEN);
    let epoch = u64::from_be_bytes(epoch.try_into().expect("8 bytes"));
    let (nonce, sealed) = rest.split_at(NONCE_LEN as usize);
    let opened = chacha(wrap_key)
        .decrypt(nonce.into(), sealed)
        .map_err(|_| Error::Crypto("key unwrapping failed"))?;
    let key: [u8; 32] = opened
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("unwrapped key has the wrong length"))?;
    Ok((key, epoch))
}

/// Reference stored in the manifest: the hash of the object key, not the key.
pub fn key_id(object_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aoao media key id");
    hasher.update(object_key);
    *hasher.finalize().as_bytes()
}

/// Wrap key for a direct session, which has no MLS group (§9.2). Both sides
/// derive it from the session's two identities; a session's own messages are
/// plaintext, so this only keeps blob stores from reading the object.
pub fn session_media_key(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = blake3::Hasher::new();
    hasher.update(MEDIA_KEY_LABEL.as_bytes());
    hasher.update(lo);
    hasher.update(hi);
    *hasher.finalize().as_bytes()
}

/// Key that seals a profile avatar object (§3.5).
///
/// An avatar reference carries `object_hash`, `mime` and `size` only — there is
/// no key_blob field — so the key cannot travel with the reference. It is
/// derived instead from the owner's member key and the object hash, both of
/// which the profile already carries: a reader holding the profile derives it,
/// and one object can serve every contact without a second upload (an address
/// keeps the first ciphertext it was given, §9.3, so per-recipient keys would
/// fight over the same address).
///
/// This is obfuscation, not confidentiality, and §9.2 documents the same
/// posture for `session_media_key`: the inputs are public values, so anything
/// that can see them can derive the key. What it does buy is the §9.3 rule that
/// a store only ever holds opaque bytes: an access point cannot read an avatar
/// without a profile that names its owner.
pub fn avatar_media_key(member: &[u8; 32], object_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AVATAR_KEY_LABEL.as_bytes());
    hasher.update(member);
    hasher.update(object_hash);
    *hasher.finalize().as_bytes()
}

/// Wrap key for a room that has no MLS group (a plaintext room written before
/// sealing, or a test room). Every member derives the same key from the room
/// id; such a room's messages are plaintext anyway, so this only keeps blob
/// stores from reading the object.
pub fn room_media_key(room_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MEDIA_KEY_LABEL.as_bytes());
    hasher.update(room_id);
    *hasher.finalize().as_bytes()
}

fn chacha(key: &[u8; 32]) -> chacha20poly1305::ChaCha20Poly1305 {
    use chacha20poly1305::KeyInit;
    chacha20poly1305::ChaCha20Poly1305::new(key.into())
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

    #[test]
    fn content_payload_roundtrips_text_and_media() {
        let text_only = ContentPayload::text("hi");
        let back = ContentPayload::from_bytes(&text_only.to_bytes().unwrap());
        assert_eq!(back, text_only);
        assert!(back.manifest.is_none());

        let data = b"png bytes";
        let mut m = manifest(data.len() as u64, vec![]);
        m.object_hash = crate::object_hash(data);
        let object_key = [9u8; 32];
        let key_blob = wrap_object_key(&[7u8; 32], 3, &object_key, &[1u8; 12]).unwrap();
        for text in ["", "caption"] {
            let p = ContentPayload::with_media(text, m.clone(), key_blob.clone());
            let back = ContentPayload::from_bytes(&p.to_bytes().unwrap());
            assert_eq!(back, p);
            assert_eq!(back.manifest.as_ref().unwrap().object_hash, m.object_hash);
        }
    }

    #[test]
    fn legacy_text_payload_decodes_unchanged() {
        let bytes = "原始文本 hello".as_bytes();
        let p = ContentPayload::from_bytes(bytes);
        assert_eq!(p.text, "原始文本 hello");
        assert!(p.manifest.is_none());
        assert!(p.quote.is_none());
        assert!(p.forward_from.is_none());
        assert_eq!(content_text(bytes), "原始文本 hello");
        // A legacy line may be multi-line: whitespace is not binary.
        let multi = "第一行\n第二行\t\n";
        assert_eq!(ContentPayload::from_bytes(multi.as_bytes()).text, multi);
    }

    /// A body that is not text must not become text: the lossy string used to
    /// reach the message bubble of every client, U+FFFD and all.
    #[test]
    fn a_body_that_is_not_text_decodes_to_no_text() {
        for bytes in [
            // Invalid UTF-8: the old decode produced one U+FFFD per bad byte.
            vec![0xff, 0xfe, 0xfd, 0xfc],
            // Ciphertext-shaped: high bytes and NULs.
            vec![0xa3, 0x00, 0x80, 0x01, 0xff],
            // Valid UTF-8, but control characters: not a message line.
            vec![0x00, 0x01, 0x02],
            b"hi\x07there".to_vec(),
        ] {
            let lossy = String::from_utf8_lossy(&bytes);
            let p = ContentPayload::from_bytes(&bytes);
            assert!(
                p.text.is_empty(),
                "binary body decoded as text: {:?} (lossy would be {lossy:?})",
                p.text
            );
            assert!(!p.text.contains(char::REPLACEMENT_CHARACTER));
            assert!(p.manifest.is_none());
            assert!(p.quote.is_none());
        }
    }

    #[test]
    fn quoted_payload_roundtrips() {
        let quote = EventRef {
            writer: [0x11; 32],
            seq: 42,
        };
        let p = ContentPayload::text("同意").with_quote(quote.clone());
        let bytes = p.to_bytes().unwrap();
        let back = ContentPayload::from_bytes(&bytes);
        assert_eq!(back.text, "同意");
        assert_eq!(back.quote, Some(quote));
        assert!(back.forward_from.is_none());
        // The reference is a nested event_ref map at key 4, not an opaque blob.
        let map = cbor::decode(&bytes).unwrap();
        assert_eq!(
            EventRef::from_value(map.get(CONTENT_QUOTE).unwrap()).unwrap(),
            EventRef {
                writer: [0x11; 32],
                seq: 42
            }
        );
    }

    #[test]
    fn forwarded_payload_roundtrips() {
        let p = ContentPayload::text("原文").with_forward_from("张三");
        let back = ContentPayload::from_bytes(&p.to_bytes().unwrap());
        assert_eq!(back.text, "原文");
        assert_eq!(back.forward_from.as_deref(), Some("张三"));
        assert!(back.quote.is_none());
        // A forward carries no reference to the original event: it is a new
        // event with its own writer and seq (§5.2).
        let map = cbor::decode(&p.to_bytes().unwrap()).unwrap();
        assert!(map.get(CONTENT_QUOTE).is_none());
        assert_eq!(
            map.get(CONTENT_FORWARD_FROM).and_then(Value::as_text),
            Some("张三")
        );
        // An empty name is not encoded at all.
        let bare = ContentPayload::text("原文").with_forward_from("  ");
        let map = cbor::decode(&bare.to_bytes().unwrap()).unwrap();
        assert!(map.get(CONTENT_FORWARD_FROM).is_none());
    }

    #[test]
    fn quote_and_media_coexist() {
        let data = b"png bytes";
        let mut m = manifest(data.len() as u64, vec![]);
        m.object_hash = crate::object_hash(data);
        let key_blob = wrap_object_key(&[7u8; 32], 3, &[9u8; 32], &[1u8; 12]).unwrap();
        let quote = EventRef {
            writer: [0x22; 32],
            seq: 7,
        };
        let p = ContentPayload::with_media("看图", m.clone(), key_blob.clone())
            .with_quote(quote.clone())
            .with_forward_from("李四");
        let back = ContentPayload::from_bytes(&p.to_bytes().unwrap());
        assert_eq!(back.quote, Some(quote));
        assert_eq!(back.forward_from.as_deref(), Some("李四"));
        assert_eq!(back.manifest.as_ref().unwrap().object_hash, m.object_hash);
        assert_eq!(back.key_blob, Some(key_blob));
    }

    /// A malformed reference costs the quote, never the body.
    #[test]
    fn malformed_quote_degrades_to_plain_text() {
        let bytes = cbor::to_bytes(&Value::int_map(vec![
            (CONTENT_TEXT, Value::Text("正文还在".into())),
            (CONTENT_QUOTE, Value::Bytes(vec![1, 2, 3])),
            (CONTENT_FORWARD_FROM, Value::Uint(9)),
        ]))
        .unwrap();
        let p = ContentPayload::from_bytes(&bytes);
        assert_eq!(p.text, "正文还在");
        assert!(p.quote.is_none());
        assert!(p.forward_from.is_none());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = [3u8; 32];
        let nonce = [4u8; 12];
        let mut sealed = seal_object(&key, b"hello world", &nonce).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(matches!(open_object(&key, &sealed), Err(Error::Crypto(_))));
        // Wrong key fails too, and a truncated blob never panics.
        let mut good = seal_object(&key, b"hello world", &nonce).unwrap();
        good.truncate(12);
        assert!(matches!(open_object(&key, &good), Err(Error::Crypto(_))));
        assert!(matches!(
            open_object(&[5u8; 32], &sealed),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn wrapped_key_roundtrips_with_epoch() {
        let wrap_key = [6u8; 32];
        let object_key = [8u8; 32];
        let blob = wrap_object_key(&wrap_key, 42, &object_key, &[2u8; 12]).unwrap();
        assert_eq!(blob.len(), KEY_BLOB_LEN);
        let (back, epoch) = unwrap_object_key(&wrap_key, &blob).unwrap();
        assert_eq!(back, object_key);
        assert_eq!(epoch, 42);
        let mut tampered = blob.clone();
        tampered[KEY_BLOB_LEN - 1] ^= 1;
        assert!(matches!(
            unwrap_object_key(&wrap_key, &tampered),
            Err(Error::Crypto(_))
        ));
        assert_eq!(key_id(&object_key), key_id(&object_key));
        assert_ne!(key_id(&object_key), object_key);
    }

    #[test]
    fn session_media_key_is_order_independent() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(session_media_key(&a, &b), session_media_key(&b, &a));
        assert_eq!(session_media_key(&a, &a), session_media_key(&a, &a));
    }

    #[test]
    fn avatar_media_key_binds_owner_and_object() {
        let member = [7u8; 32];
        let one = avatar_media_key(&member, &crate::object_hash(b"one"));
        assert_eq!(one, avatar_media_key(&member, &crate::object_hash(b"one")));
        // A different object under the same owner is a different key, so §9.2's
        // "never seal two objects with one key" holds by construction.
        assert_ne!(one, avatar_media_key(&member, &crate::object_hash(b"two")));
        // And a different owner cannot open somebody else's avatar object.
        assert_ne!(
            one,
            avatar_media_key(&[8u8; 32], &crate::object_hash(b"one"))
        );
        let mut nonce = [0u8; NONCE_LEN as usize];
        nonce[0] = 9;
        let sealed = seal_object(&one, b"avatar bytes", &nonce).unwrap();
        assert_eq!(open_object(&one, &sealed).unwrap(), b"avatar bytes");
        assert!(open_object(
            &avatar_media_key(&[8u8; 32], &crate::object_hash(b"one")),
            &sealed
        )
        .is_err());
    }
}
