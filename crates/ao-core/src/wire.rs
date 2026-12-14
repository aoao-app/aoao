//! Framed transport messages (protocol-00 §2.4 framing).
//!
//! Message shapes and u32-length framing are part of the protocol, not of any
//! transport, so they live here with the rest of the wire format. Transports
//! (iroh QUIC, HTTP, TCP harness, in-memory) only carry these bytes.

use crate::cbor::{self, Value};
use crate::rbsr::{Entry, Key};
use crate::receipt::Typing;
use sha2::{Digest, Sha256};

pub const HELLO: u64 = 0;
pub const PUSH: u64 = 1;
pub const PUSH_ACK: u64 = 2;
pub const PULL: u64 = 3;
pub const PULL_REPLY: u64 = 4;
pub const ERROR: u64 = 5;
/// Push events into a room log (group chat). Body: [`RoomPush`].
pub const ROOM_PUSH: u64 = 6;
/// Pull room events after the given cursors. Body: [`RoomPull`]; reply uses
/// [`PULL_REPLY`].
pub const ROOM_PULL: u64 = 7;
/// Ask whether an access point is a peer of another. Body: [`PeerQuery`];
/// reply body: [`PeerReply`].
pub const PEER_QUERY: u64 = 8;
pub const PEER_REPLY: u64 = 9;

/// Peering (§10.5): invite presentation, peer confirmation with a hint, unpeer.
pub const AP_INVITE: u64 = 10;
pub const AP_PEER: u64 = 11;
pub const AP_UNPEER: u64 = 12;
/// Reflexive UDP address observation: the access point answers with the
/// source address it sees on this QUIC connection.
pub const OBSERVE: u64 = 13;
pub const OBSERVE_REPLY: u64 = 14;
/// Confirms inbox deliveries up to the caller's cursors. Body: [`PullAck`];
/// reply body: [`PullAckReply`].
pub const PULL_ACK: u64 = 15;
pub const PULL_ACK_REPLY: u64 = 16;
/// Ask a room's checkpoint (tree_size, root, epoch) without pulling events.
/// Body: [`RoomHead`]; reply body: [`RoomHeadReply`]. Used to pick one source
/// before draining cursors (§11.3).
pub const ROOM_HEAD: u64 = 20;
pub const ROOM_HEAD_REPLY: u64 = 21;
/// RBSR range description exchange (decision 71). Body: [`Reconcile`].
pub const RECONCILE: u64 = 24;
pub const RECONCILE_REPLY: u64 = 25;
/// Token presentation for an approval-mode join (§10.4). Body: [`Join`];
/// reply body: [`JoinReply`].
pub const JOIN: u64 = 26;
pub const JOIN_REPLY: u64 = 27;
/// Access-point-to-access-point room catch-up (decision 73). Body:
/// [`RoomSync`]; reply body: [`RoomSyncReply`].
pub const ROOM_SYNC: u64 = 28;
pub const ROOM_SYNC_REPLY: u64 = 29;
/// Owner-side query for a room's cached join presentations (§10.4). Body:
/// [`PendingJoins`]; reply body: [`PendingJoinsReply`]. Read-only and
/// idempotent: it reports the access point's cache, never decides anything.
pub const PENDING_JOINS: u64 = 30;
pub const PENDING_JOINS_REPLY: u64 = 31;
/// Store one media object on an access point (§9.3). Body: [`BlobPut`];
/// reply body: [`BlobReply`] with no data.
pub const BLOB_PUT: u64 = 32;
/// Fetch one media object by content address. Body: [`BlobGet`]; reply body:
/// [`BlobReply`] with the stored bytes, or error `0x14` when unknown.
pub const BLOB_GET: u64 = 33;
pub const BLOB_REPLY: u64 = 34;
/// Typing indicator (§5.6). Body: [`TypingNotice`]; reply body:
/// [`TypingAck`]. Ephemeral: an access point forwards it to the recipients'
/// queues and stores nothing — no event, no journal, no inbox row.
pub const TYPING: u64 = 35;
/// The same shape as [`TYPING`], meaning "stopped typing".
pub const TYPING_STOP: u64 = 36;
pub const TYPING_ACK: u64 = 37;

/// §2.4 caps one frame at 8 MiB, measured on the encoded frame — the CBOR map
/// `{0: kind, 1: body}` with its length prefix — not on the body alone.
/// `ao-transport::MAX_FRAME` is the transport-side copy of this number; a test
/// keeps the two equal.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: u64,
    /// CBOR-encoded body; opaque at the framing layer.
    pub body: Vec<u8>,
}

impl Frame {
    pub fn new(kind: u64, body: Value) -> Result<Self, cbor::Error> {
        Ok(Self {
            kind,
            body: cbor::to_bytes(&body)?,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&Value::int_map(vec![
            (0, Value::Uint(self.kind)),
            (1, Value::Bytes(self.body.clone())),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, cbor::Error> {
        let v = cbor::decode(bytes)?;
        Ok(Self {
            kind: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("frame.kind"))?,
            body: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("frame.body"))?
                .to_vec(),
        })
    }
}

/// Handshake: the device certificate, verified against the access point's
/// clock. On QUIC the endpoint id is already authenticated by the transport;
/// here the certificate is the whole story.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub device_cert: Vec<u8>,
}

impl Hello {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            HELLO,
            Value::int_map(vec![(0, Value::Bytes(self.device_cert.clone()))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            device_cert: v
                .get(0)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("hello.device_cert"))?
                .to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Push {
    /// Identity the events are addressed to.
    pub recipient: [u8; 32],
    /// Raw encoded events.
    pub events: Vec<Vec<u8>>,
}

impl Push {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PUSH,
            Value::int_map(vec![
                (0, Value::Bytes(self.recipient.to_vec())),
                (
                    1,
                    Value::Array(self.events.iter().cloned().map(Value::Bytes).collect()),
                ),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            recipient: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("recipient"))?)?,
            events: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(cbor::Error::UnsupportedType("events"))?
                .iter()
                .map(|e| {
                    e.as_bytes()
                        .map(|b| b.to_vec())
                        .ok_or(cbor::Error::UnsupportedType("event entry"))
                })
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushAck {
    /// (writer, seq) of events stored.
    pub accepted: Vec<([u8; 32], u64)>,
    /// Error codes for rejected events (§13).
    pub rejected: Vec<u64>,
    /// Migration pointer when the recipient has moved (§10.6).
    pub redirect: Option<Vec<u8>>,
}

impl PushAck {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        let mut entries = vec![
            (
                0u64,
                Value::Array(
                    self.accepted
                        .iter()
                        .map(|(w, s)| Value::Array(vec![Value::Bytes(w.to_vec()), Value::Uint(*s)]))
                        .collect(),
                ),
            ),
            (
                1,
                Value::Array(self.rejected.iter().map(|c| Value::Uint(*c)).collect()),
            ),
        ];
        if let Some(r) = &self.redirect {
            entries.push((2, Value::Bytes(r.clone())));
        }
        Frame::new(PUSH_ACK, Value::int_map(entries))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            accepted: v
                .get(0)
                .and_then(Value::as_array)
                .ok_or(cbor::Error::UnsupportedType("accepted"))?
                .iter()
                .map(|pair| {
                    let arr = pair
                        .as_array()
                        .ok_or(cbor::Error::UnsupportedType("accepted pair"))?;
                    Ok((
                        fixed32(&arr[0])?,
                        arr[1]
                            .as_uint()
                            .ok_or(cbor::Error::UnsupportedType("accepted seq"))?,
                    ))
                })
                .collect::<Result<Vec<_>, cbor::Error>>()?,
            rejected: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(cbor::Error::UnsupportedType("rejected"))?
                .iter()
                .map(|c| {
                    c.as_uint()
                        .ok_or(cbor::Error::UnsupportedType("rejected code"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            redirect: match v.get(2) {
                None => None,
                Some(r) => Some(
                    r.as_bytes()
                        .ok_or(cbor::Error::UnsupportedType("redirect"))?
                        .to_vec(),
                ),
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pull {
    pub recipient: [u8; 32],
    /// (writer, next seq) the receiver already has.
    pub cursors: Vec<([u8; 32], u64)>,
}

impl Pull {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PULL,
            Value::int_map(vec![
                (0, Value::Bytes(self.recipient.to_vec())),
                (
                    1,
                    Value::Array(
                        self.cursors
                            .iter()
                            .map(|(w, s)| {
                                Value::Array(vec![Value::Bytes(w.to_vec()), Value::Uint(*s)])
                            })
                            .collect(),
                    ),
                ),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            recipient: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("recipient"))?)?,
            cursors: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(cbor::Error::UnsupportedType("cursors"))?
                .iter()
                .map(|pair| {
                    let arr = pair
                        .as_array()
                        .ok_or(cbor::Error::UnsupportedType("cursor pair"))?;
                    Ok((
                        fixed32(&arr[0])?,
                        arr[1]
                            .as_uint()
                            .ok_or(cbor::Error::UnsupportedType("cursor seq"))?,
                    ))
                })
                .collect::<Result<Vec<_>, cbor::Error>>()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullReply {
    pub events: Vec<Vec<u8>>,
    /// §5.6 typing signals queued for this recipient, as
    /// `(frame kind, canonical typing_signal bytes)`. Ephemeral by contract:
    /// the access point keeps them only until the next pull or a short TTL,
    /// never in storage. Empty for every pull that brought no typing.
    pub typing: Vec<(u64, Vec<u8>)>,
}

impl PullReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        let events = Value::Array(self.events.iter().cloned().map(Value::Bytes).collect());
        let mut entries = vec![(0u64, events)];
        if !self.typing.is_empty() {
            entries.push((
                1,
                Value::Array(
                    self.typing
                        .iter()
                        .map(|(kind, bytes)| {
                            Value::int_map(vec![
                                (0, Value::Uint(*kind)),
                                (1, Value::Bytes(bytes.clone())),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        Frame::new(PULL_REPLY, Value::int_map(entries))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        let events = v
            .get(0)
            .and_then(Value::as_array)
            .ok_or(cbor::Error::UnsupportedType("events"))?
            .iter()
            .map(|e| {
                e.as_bytes()
                    .map(|b| b.to_vec())
                    .ok_or(cbor::Error::UnsupportedType("event entry"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Field 1 is optional so a client of an older access point still
        // decodes its replies; an empty or absent list means no typing.
        let typing = match v.get(1).and_then(Value::as_array) {
            Some(items) => items
                .iter()
                .map(|item| {
                    let kind = item
                        .get(0)
                        .and_then(Value::as_uint)
                        .ok_or(cbor::Error::UnsupportedType("typing entry kind"))?;
                    let bytes = item
                        .get(1)
                        .and_then(Value::as_bytes)
                        .ok_or(cbor::Error::UnsupportedType("typing entry bytes"))?
                        .to_vec();
                    Ok((kind, bytes))
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        Ok(Self { events, typing })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullAck {
    /// Identity whose deliveries are being confirmed. Must match the
    /// authenticated identity; an access point refuses forged confirmations.
    pub recipient: [u8; 32],
    /// `(writer, next seq)` the receiver has processed. Every delivery with
    /// that writer and a lower seq is marked delivered.
    pub cursors: Vec<([u8; 32], u64)>,
}

impl PullAck {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PULL_ACK,
            Value::int_map(vec![
                (0, Value::Bytes(self.recipient.to_vec())),
                (1, cursors_value(&self.cursors)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            recipient: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("recipient"))?)?,
            cursors: cursors_from(v.get(1))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullAckReply {
    /// Delivery rows marked delivered by this confirmation.
    pub acked: u64,
}

impl PullAckReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PULL_ACK_REPLY,
            Value::int_map(vec![(0, Value::Uint(self.acked))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            acked: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("acked"))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorReply {
    pub code: u64,
    pub redirect: Option<Vec<u8>>,
}

impl ErrorReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        let mut entries = vec![(0u64, Value::Uint(self.code))];
        if let Some(r) = &self.redirect {
            entries.push((1, Value::Bytes(r.clone())));
        }
        Frame::new(ERROR, Value::int_map(entries))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            code: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("code"))?,
            redirect: match v.get(1) {
                None => None,
                Some(r) => Some(
                    r.as_bytes()
                        .ok_or(cbor::Error::UnsupportedType("redirect"))?
                        .to_vec(),
                ),
            },
        })
    }
}

/// Push events into one room. The optional treaty carries the genesis (or a
/// revision) so an access point can join a room it has never seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomPush {
    pub room_id: [u8; 32],
    pub treaty: Option<Vec<u8>>,
    pub events: Vec<Vec<u8>>,
}

impl RoomPush {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        let mut entries = vec![
            (0u64, Value::Bytes(self.room_id.to_vec())),
            (
                1,
                Value::Array(self.events.iter().cloned().map(Value::Bytes).collect()),
            ),
        ];
        if let Some(t) = &self.treaty {
            entries.push((2, Value::Bytes(t.clone())));
        }
        Frame::new(ROOM_PUSH, Value::int_map(entries))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
            events: bytes_array(v.get(1), "room events")?,
            treaty: match v.get(2) {
                None => None,
                Some(t) => Some(
                    t.as_bytes()
                        .ok_or(cbor::Error::UnsupportedType("treaty"))?
                        .to_vec(),
                ),
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomPull {
    pub room_id: [u8; 32],
    /// (writer, next seq) the receiver already has.
    pub cursors: Vec<([u8; 32], u64)>,
}

impl RoomPull {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            ROOM_PULL,
            Value::int_map(vec![
                (0, Value::Bytes(self.room_id.to_vec())),
                (1, cursors_value(&self.cursors)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
            cursors: cursors_from(v.get(1))?,
        })
    }
}

/// A room checkpoint as the access point currently sees it (§11.3). The client
/// asks every source first, then drains only the one with the largest
/// `tree_size`; the remaining sources then return just the gap its cursors left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHead {
    pub room_id: [u8; 32],
}

impl RoomHead {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            ROOM_HEAD,
            Value::int_map(vec![(0, Value::Bytes(self.room_id.to_vec()))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHeadReply {
    /// Merkle tree size of this access point's room log.
    pub tree_size: u64,
    /// Merkle root (§7.3).
    pub root: [u8; 32],
    /// Treaty epoch the log is at.
    pub epoch: u64,
}

impl RoomHeadReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            ROOM_HEAD_REPLY,
            Value::int_map(vec![
                (0, Value::Uint(self.tree_size)),
                (1, Value::Bytes(self.root.to_vec())),
                (2, Value::Uint(self.epoch)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            tree_size: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("tree_size"))?,
            root: fixed32(v.get(1).ok_or(cbor::Error::UnsupportedType("root"))?)?,
            epoch: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("epoch"))?,
        })
    }
}

/// Hand an attachment or a migration pointer to an access point (§10.6).
/// Both are credentials: private to the member–AP pair, never logged, never
/// synced. `kind` 0 = attachment, 1 = redirect.
pub const CREDENTIAL: u64 = 22;
pub const CREDENTIAL_REPLY: u64 = 23;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub kind: u64,
    /// Canonical bytes of the credential object.
    pub body: Vec<u8>,
}

impl Credential {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            CREDENTIAL,
            Value::int_map(vec![
                (0, Value::Uint(self.kind)),
                (1, Value::Bytes(self.body.clone())),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            kind: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("credential kind"))?,
            body: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("credential body"))?
                .to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialReply {
    /// How long the access point will honour the credential.
    pub expires_at: u64,
}

impl CredentialReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            CREDENTIAL_REPLY,
            Value::int_map(vec![(0, Value::Uint(self.expires_at))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            expires_at: v
                .get(0)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("expires_at"))?,
        })
    }
}

/// Is this access point a peer of `ap_id`? Answered only to peers (§10.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerQuery {
    pub ap_id: [u8; 32],
}

impl PeerQuery {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PEER_QUERY,
            Value::int_map(vec![(0, Value::Bytes(self.ap_id.to_vec()))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            ap_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("ap_id"))?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerReply {
    pub peer: bool,
}

impl PeerReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PEER_REPLY,
            Value::int_map(vec![(0, Value::Bool(self.peer))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        match v.get(0) {
            Some(Value::Bool(peer)) => Ok(Self { peer: *peer }),
            _ => Err(cbor::Error::UnsupportedType("peer")),
        }
    }
}

/// An opaque payload carried by a peering frame: the CBOR bytes of
/// `ao_core::peer::{ApInvite, ApPeer, ApUnpeer}`. Keeping the envelope opaque
/// lets the wire layer stay independent of the credential shapes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEnvelope {
    pub payload: Vec<u8>,
}

impl PeerEnvelope {
    pub fn to_frame(&self, kind: u64) -> Result<Frame, cbor::Error> {
        Frame::new(
            kind,
            Value::int_map(vec![(0, Value::Bytes(self.payload.clone()))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            payload: v
                .get(0)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("payload"))?
                .to_vec(),
        })
    }
}

/// Empty request: asks the access point for the reflexive address it sees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observe;

impl Observe {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(OBSERVE, Value::int_map(vec![]))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        match v {
            Value::Map(_) => Ok(Self),
            _ => Err(cbor::Error::UnsupportedType("observe")),
        }
    }
}

/// The source address the access point saw on this QUIC connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObserveReply {
    pub addr: String,
}

impl ObserveReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            OBSERVE_REPLY,
            Value::int_map(vec![(0, Value::Text(self.addr.clone()))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            addr: v
                .get(0)
                .and_then(Value::as_text)
                .ok_or(cbor::Error::UnsupportedType("addr"))?
                .to_string(),
        })
    }
}

fn bytes_array(v: Option<&Value>, what: &'static str) -> Result<Vec<Vec<u8>>, cbor::Error> {
    v.and_then(Value::as_array)
        .ok_or(cbor::Error::UnsupportedType(what))?
        .iter()
        .map(|e| {
            e.as_bytes()
                .map(|b| b.to_vec())
                .ok_or(cbor::Error::UnsupportedType(what))
        })
        .collect()
}

fn cursors_value(cursors: &[([u8; 32], u64)]) -> Value {
    Value::Array(
        cursors
            .iter()
            .map(|(w, s)| Value::Array(vec![Value::Bytes(w.to_vec()), Value::Uint(*s)]))
            .collect(),
    )
}

fn cursors_from(v: Option<&Value>) -> Result<Vec<([u8; 32], u64)>, cbor::Error> {
    v.and_then(Value::as_array)
        .ok_or(cbor::Error::UnsupportedType("cursors"))?
        .iter()
        .map(|pair| {
            let arr = pair
                .as_array()
                .ok_or(cbor::Error::UnsupportedType("cursor pair"))?;
            Ok((
                fixed32(&arr[0])?,
                arr[1]
                    .as_uint()
                    .ok_or(cbor::Error::UnsupportedType("cursor seq"))?,
            ))
        })
        .collect()
}

fn fixed32(v: &Value) -> Result<[u8; 32], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("32-byte value"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("32-byte value"))
}

fn fixed16(v: &Value) -> Result<[u8; 16], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("16-byte value"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("16-byte value"))
}

fn fixed64(v: &Value) -> Result<[u8; 64], cbor::Error> {
    v.as_bytes()
        .ok_or(cbor::Error::UnsupportedType("64-byte signature"))?
        .try_into()
        .map_err(|_| cbor::Error::UnsupportedType("64-byte signature"))
}

// ---------------------------------------------------------------------------
// RBSR range reconciliation (decision 71)

pub const RECONCILE_SKIP: u64 = 0;
pub const RECONCILE_FINGERPRINT: u64 = 1;
pub const RECONCILE_IDLIST: u64 = 2;

/// One range description in a `RECONCILE` or `RECONCILE_REPLY` frame.
///
/// `upper` is the range's upper bound in the `(writer, seq)` key space. Ranges
/// are listed in ascending upper-bound order and the lower bound of each is
/// the previous range's upper (the first range starts below every key).
/// `payload` depends on `mode`: empty for skip, a 16-byte fingerprint for
/// [`RECONCILE_FINGERPRINT`], and the canonical id list produced by
/// [`crate::rbsr::encode_idlist`] for [`RECONCILE_IDLIST`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub upper: Key,
    pub mode: u64,
    pub payload: Vec<u8>,
}

impl Range {
    pub fn skip(upper: Key) -> Self {
        Self {
            upper,
            mode: RECONCILE_SKIP,
            payload: Vec::new(),
        }
    }

    pub fn fingerprint(upper: Key, fingerprint: [u8; crate::rbsr::FINGERPRINT_LEN]) -> Self {
        Self {
            upper,
            mode: RECONCILE_FINGERPRINT,
            payload: fingerprint.to_vec(),
        }
    }

    pub fn idlist(upper: Key, entries: &[Entry]) -> Result<Self, cbor::Error> {
        Ok(Self {
            upper,
            mode: RECONCILE_IDLIST,
            payload: crate::rbsr::encode_idlist(entries)?,
        })
    }

    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, key_value(&self.upper)),
            (1, Value::Uint(self.mode)),
            (2, Value::Bytes(self.payload.clone())),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, cbor::Error> {
        let upper = key_from_value(
            v.get(0)
                .ok_or(cbor::Error::UnsupportedType("range.upper"))?,
        )?;
        let mode = v
            .get(1)
            .and_then(Value::as_uint)
            .ok_or(cbor::Error::UnsupportedType("range.mode"))?;
        let payload = v
            .get(2)
            .and_then(Value::as_bytes)
            .ok_or(cbor::Error::UnsupportedType("range.payload"))?
            .to_vec();
        match mode {
            RECONCILE_SKIP if !payload.is_empty() => {
                return Err(cbor::Error::UnsupportedType("range.skip payload"))
            }
            RECONCILE_FINGERPRINT if payload.len() != crate::rbsr::FINGERPRINT_LEN => {
                return Err(cbor::Error::UnsupportedType("range.fingerprint length"))
            }
            RECONCILE_SKIP | RECONCILE_FINGERPRINT | RECONCILE_IDLIST => {}
            _ => return Err(cbor::Error::UnsupportedType("range.mode")),
        }
        Ok(Self {
            upper,
            mode,
            payload,
        })
    }
}

fn range_list_value(ranges: &[Range]) -> Value {
    Value::Array(ranges.iter().map(Range::to_value).collect())
}

fn range_list_from(v: Option<&Value>) -> Result<Vec<Range>, cbor::Error> {
    v.and_then(Value::as_array)
        .ok_or(cbor::Error::UnsupportedType("ranges"))?
        .iter()
        .map(Range::from_value)
        .collect()
}

fn key_value(key: &Key) -> Value {
    Value::int_map(vec![
        (0, Value::Bytes(key.writer.to_vec())),
        (1, Value::Uint(key.seq)),
    ])
}

fn key_from_value(v: &Value) -> Result<Key, cbor::Error> {
    Ok(Key {
        writer: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("key.writer"))?)?,
        seq: v
            .get(1)
            .and_then(Value::as_uint)
            .ok_or(cbor::Error::UnsupportedType("key.seq"))?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reconcile {
    pub ranges: Vec<Range>,
    /// Room the ranges are drawn from (§8.2, §16 G11). AP-to-AP reconciliation
    /// is always room-scoped, so a server needs it to pick the index; a
    /// member-driven exchange that names no room omits it (field 1 absent).
    pub room_id: Option<[u8; 32]>,
}

impl Reconcile {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        let mut fields = vec![(0, range_list_value(&self.ranges))];
        if let Some(room_id) = self.room_id {
            fields.push((1, Value::Bytes(room_id.to_vec())));
        }
        Frame::new(RECONCILE, Value::int_map(fields))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            ranges: range_list_from(v.get(0))?,
            room_id: v.get(1).map(fixed32).transpose()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileReply {
    pub ranges: Vec<Range>,
}

impl ReconcileReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            RECONCILE_REPLY,
            Value::int_map(vec![(0, range_list_value(&self.ranges))]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            ranges: range_list_from(v.get(0))?,
        })
    }
}

// ---------------------------------------------------------------------------
// Token presentation and approval-mode join (§10.4)

/// join_request response states. `pending` is the normal outcome of presenting
/// a token in approval mode; the approval itself is an owner/approver-signed
/// events (§5.2 kinds 8/9), not this frame.
pub const JOIN_PENDING: u64 = 0;
pub const JOIN_APPROVED: u64 = 1;
pub const JOIN_REJECTED: u64 = 2;

/// `request_id = SHA-256(room_id || requester || token_hash)` (§10.4). The
/// same requester presenting the same token at different access points gets
/// the same id, so the owner can approve exactly one request.
pub fn join_request_id(
    room_id: &[u8; 32],
    requester: &[u8; 32],
    token_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(room_id);
    h.update(requester);
    h.update(token_hash);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Join {
    pub room_id: [u8; 32],
    pub token_hash: [u8; 32],
    pub requester: [u8; 32],
    /// Self-signed profile event bytes describing the applicant.
    pub profile: Vec<u8>,
}

impl Join {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            JOIN,
            Value::int_map(vec![
                (0, Value::Bytes(self.room_id.to_vec())),
                (1, Value::Bytes(self.token_hash.to_vec())),
                (2, Value::Bytes(self.requester.to_vec())),
                (3, Value::Bytes(self.profile.clone())),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("join.room_id"))?,
            )?,
            token_hash: fixed32(
                v.get(1)
                    .ok_or(cbor::Error::UnsupportedType("join.token_hash"))?,
            )?,
            requester: fixed32(
                v.get(2)
                    .ok_or(cbor::Error::UnsupportedType("join.requester"))?,
            )?,
            profile: v
                .get(3)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("join.profile"))?
                .to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinReply {
    /// One of `JOIN_PENDING`, `JOIN_APPROVED`, `JOIN_REJECTED`.
    pub state: u64,
    pub request_id: [u8; 32],
    /// Canonical signed treaty bytes from genesis to the newest revision, in
    /// version order (§8.3, §16 G9). Only an approved reply carries it; a
    /// pending or rejected one leaves it empty, and so does an access point
    /// that does not hold the whole history.
    pub policy_chain: Vec<Vec<u8>>,
}

impl JoinReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        if self.state > JOIN_REJECTED {
            return Err(cbor::Error::UnsupportedType("join_reply.state"));
        }
        let mut body = vec![
            (0, Value::Uint(self.state)),
            (1, Value::Bytes(self.request_id.to_vec())),
        ];
        if !self.policy_chain.is_empty() {
            body.push((
                2,
                Value::Array(
                    self.policy_chain
                        .iter()
                        .map(|raw| Value::Bytes(raw.clone()))
                        .collect(),
                ),
            ));
        }
        Frame::new(JOIN_REPLY, Value::int_map(body))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        let state = v
            .get(0)
            .and_then(Value::as_uint)
            .ok_or(cbor::Error::UnsupportedType("join_reply.state"))?;
        if state > JOIN_REJECTED {
            return Err(cbor::Error::UnsupportedType("join_reply.state"));
        }
        Ok(Self {
            state,
            request_id: fixed32(
                v.get(1)
                    .ok_or(cbor::Error::UnsupportedType("join_reply.request_id"))?,
            )?,
            policy_chain: match v.get(2) {
                None => Vec::new(),
                Some(items) => items
                    .as_array()
                    .ok_or(cbor::Error::UnsupportedType("join_reply.policy_chain"))?
                    .iter()
                    .map(|raw| {
                        raw.as_bytes()
                            .map(<[u8]>::to_vec)
                            .ok_or(cbor::Error::UnsupportedType("join_reply.policy_chain"))
                    })
                    .collect::<Result<Vec<_>, cbor::Error>>()?,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Pending join presentations, owner view (§10.4)

/// One cached presentation as frame 30/31 carries it.
///
/// `profile` is the applicant's self-signed profile bytes exactly as presented
/// in the JOIN frame; a reader parses and verifies them itself, and an
/// unparseable profile does not invalidate the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingJoinRow {
    pub request_id: [u8; 32],
    pub requester: [u8; 32],
    pub token_hash: [u8; 32],
    pub profile: Vec<u8>,
    pub created_at: u64,
    /// 0 = pending, 1 = approved, 2 = rejected (as cached by the AP).
    pub state: u64,
}

impl PendingJoinRow {
    fn to_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.request_id.to_vec())),
            (1, Value::Bytes(self.requester.to_vec())),
            (2, Value::Bytes(self.token_hash.to_vec())),
            (3, Value::Bytes(self.profile.clone())),
            (4, Value::Uint(self.created_at)),
            (5, Value::Uint(self.state)),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, cbor::Error> {
        let state = v
            .get(5)
            .and_then(Value::as_uint)
            .ok_or(cbor::Error::UnsupportedType("pending_join.state"))?;
        if state > JOIN_REJECTED {
            return Err(cbor::Error::UnsupportedType("pending_join.state"));
        }
        Ok(Self {
            request_id: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("pending_join.request_id"))?,
            )?,
            requester: fixed32(
                v.get(1)
                    .ok_or(cbor::Error::UnsupportedType("pending_join.requester"))?,
            )?,
            token_hash: fixed32(
                v.get(2)
                    .ok_or(cbor::Error::UnsupportedType("pending_join.token_hash"))?,
            )?,
            profile: v
                .get(3)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("pending_join.profile"))?
                .to_vec(),
            created_at: v
                .get(4)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("pending_join.created_at"))?,
            state,
        })
    }
}

/// `pending_joins` request (frame 30): `{ 0: room_id, 1: limit? }`.
///
/// `limit` is a hint, not a promise: an access point MAY cap the answer lower
/// than asked. Only the room owner may issue it; any other identity gets
/// `OwnerRequired` (0x09).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingJoins {
    pub room_id: [u8; 32],
    pub limit: Option<u64>,
}

impl PendingJoins {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        let mut entries = vec![(0u64, Value::Bytes(self.room_id.to_vec()))];
        if let Some(l) = self.limit {
            entries.push((1, Value::Uint(l)));
        }
        Frame::new(PENDING_JOINS, Value::int_map(entries))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("pending_joins.room_id"))?,
            )?,
            limit: match v.get(1) {
                None => None,
                Some(l) => Some(
                    l.as_uint()
                        .ok_or(cbor::Error::UnsupportedType("pending_joins.limit"))?,
                ),
            },
        })
    }
}

/// `pending_joins_reply` (frame 31): `{ 0: room_id, 1: [* PendingJoinRow] }`.
/// `room_id` repeats the request's so a reply cannot be paired with another
/// room's query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingJoinsReply {
    pub room_id: [u8; 32],
    pub rows: Vec<PendingJoinRow>,
}

impl PendingJoinsReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PENDING_JOINS_REPLY,
            Value::int_map(vec![
                (0, Value::Bytes(self.room_id.to_vec())),
                (
                    1,
                    Value::Array(self.rows.iter().map(PendingJoinRow::to_value).collect()),
                ),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("pending_joins_reply.room_id"))?,
            )?,
            rows: v
                .get(1)
                .and_then(Value::as_array)
                .ok_or(cbor::Error::UnsupportedType("pending_joins_reply.rows"))?
                .iter()
                .map(PendingJoinRow::from_value)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Access-point room catch-up (decision 73)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomSync {
    pub room_id: [u8; 32],
    /// `(writer, next seq)` already held by the requester.
    pub cursors: Vec<([u8; 32], u64)>,
}

impl RoomSync {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            ROOM_SYNC,
            Value::int_map(vec![
                (0, Value::Bytes(self.room_id.to_vec())),
                (1, cursors_value(&self.cursors)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
            cursors: cursors_from(v.get(1))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomSyncReply {
    pub room_id: [u8; 32],
    /// Raw encoded events beyond the requester's cursors.
    pub events: Vec<Vec<u8>>,
}

impl RoomSyncReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            ROOM_SYNC_REPLY,
            Value::int_map(vec![
                (0, Value::Bytes(self.room_id.to_vec())),
                (1, bytes_array_value(&self.events)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            room_id: fixed32(v.get(0).ok_or(cbor::Error::UnsupportedType("room_id"))?)?,
            events: bytes_array(v.get(1), "room events")?,
        })
    }
}

fn bytes_array_value(events: &[Vec<u8>]) -> Value {
    Value::Array(events.iter().cloned().map(Value::Bytes).collect())
}

// ---------------------------------------------------------------------------
// HTTP entry possession proof (§2.2)

/// One fresh challenge; the client answers with a PROOF bound to `nonce`.
pub const CHALLENGE: u64 = 17;
/// A short-lived AP-signed ticket; the client still signs every request.
pub const TICKET: u64 = 18;
/// The client's proof of holding the device key.
pub const PROOF: u64 = 19;

pub const PROOF_DOMAIN: &str = "ao/http-possession/v1";
pub const CHALLENGE_TTL: u64 = 30;
pub const TICKET_TTL: u64 = 300;
pub const CLOCK_SKEW: u64 = 120;

/// `PROOF.ref_kind` values.
pub const REF_NONCE: u64 = 0;
pub const REF_TICKET: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: [u8; 32],
    pub expires_at: u64,
    pub ap_time: u64,
    pub ap_id: [u8; 32],
    /// AP signature over the canonical map {0..3} (decision 77 / §16 G12).
    /// Closing this gap makes HTTP server identity verifiable instead of TOFU.
    pub sig: [u8; 64],
}

impl Challenge {
    pub fn new(nonce: [u8; 32], now: u64, ap_id: [u8; 32]) -> Self {
        Self {
            nonce,
            expires_at: now + CHALLENGE_TTL,
            ap_time: now,
            ap_id,
            sig: [0; 64],
        }
    }

    /// Signature domain: fields 0..3, excluding `sig` (field 5).
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.nonce.to_vec())),
            (1, Value::Uint(self.expires_at)),
            (2, Value::Uint(self.ap_time)),
            (3, Value::Bytes(self.ap_id.to_vec())),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.unsigned_value())
    }

    /// Sign with the AP identity key whose public half is `ap_id`.
    pub fn sign(&mut self, ap: &ed25519_dalek::SigningKey) -> Result<(), cbor::Error> {
        use ed25519_dalek::Signer;
        if ap.verifying_key().to_bytes() != self.ap_id {
            return Err(cbor::Error::UnsupportedType("challenge.ap_id"));
        }
        self.sig = ap.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Verify the AP binding and signature. The caller checks `expires_at`
    /// against its own clock; this method only answers "did this AP sign it?".
    pub fn verify(&self, ap_id: &[u8; 32]) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey};
        if &self.ap_id != ap_id {
            return false;
        }
        let Ok(bytes) = self.unsigned_bytes() else {
            return false;
        };
        VerifyingKey::from_bytes(ap_id)
            .and_then(|key| key.verify_strict(&bytes, &Signature::from_bytes(&self.sig)))
            .is_ok()
    }

    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            CHALLENGE,
            Value::int_map(vec![
                (0, Value::Bytes(self.nonce.to_vec())),
                (1, Value::Uint(self.expires_at)),
                (2, Value::Uint(self.ap_time)),
                (3, Value::Bytes(self.ap_id.to_vec())),
                (5, Value::Bytes(self.sig.to_vec())),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            nonce: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("challenge.nonce"))?,
            )?,
            expires_at: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("challenge.expires_at"))?,
            ap_time: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("challenge.ap_time"))?,
            ap_id: fixed32(
                v.get(3)
                    .ok_or(cbor::Error::UnsupportedType("challenge.ap_id"))?,
            )?,
            sig: fixed64(
                v.get(5)
                    .ok_or(cbor::Error::UnsupportedType("challenge.sig"))?,
            )?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub ticket_id: [u8; 16],
    pub device_pub: [u8; 32],
    pub expires_at: u64,
    pub ap_id: [u8; 32],
    pub sig: [u8; 64],
}

impl Ticket {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Bytes(self.ticket_id.to_vec())),
            (1, Value::Bytes(self.device_pub.to_vec())),
            (2, Value::Uint(self.expires_at)),
            (3, Value::Bytes(self.ap_id.to_vec())),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.unsigned_value())
    }

    pub fn sign(&mut self, ap: &ed25519_dalek::SigningKey) -> Result<(), cbor::Error> {
        use ed25519_dalek::Signer;
        self.sig = ap.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Signature, AP binding, device binding and expiry.
    pub fn verify(&self, ap_id: &[u8; 32], device_pub: &[u8; 32], now: u64) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey};
        if &self.ap_id != ap_id || &self.device_pub != device_pub || now > self.expires_at {
            return false;
        }
        let Ok(bytes) = self.unsigned_bytes() else {
            return false;
        };
        VerifyingKey::from_bytes(ap_id)
            .and_then(|k| k.verify_strict(&bytes, &Signature::from_bytes(&self.sig)))
            .is_ok()
    }

    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            TICKET,
            Value::int_map(vec![
                (0, Value::Bytes(self.ticket_id.to_vec())),
                (1, Value::Bytes(self.device_pub.to_vec())),
                (2, Value::Uint(self.expires_at)),
                (3, Value::Bytes(self.ap_id.to_vec())),
                (4, Value::Bytes(self.sig.to_vec())),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            ticket_id: fixed16(v.get(0).ok_or(cbor::Error::UnsupportedType("ticket.id"))?)?,
            device_pub: fixed32(
                v.get(1)
                    .ok_or(cbor::Error::UnsupportedType("ticket.device"))?,
            )?,
            expires_at: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("ticket.expires_at"))?,
            ap_id: fixed32(
                v.get(3)
                    .ok_or(cbor::Error::UnsupportedType("ticket.ap_id"))?,
            )?,
            sig: fixed64(v.get(4).ok_or(cbor::Error::UnsupportedType("ticket.sig"))?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub ref_kind: u64,
    pub reference: Vec<u8>,
    pub timestamp: u64,
    pub body_hash: [u8; 32],
    pub sig: [u8; 64],
}

impl Proof {
    pub fn unsigned_value(&self) -> Value {
        Value::int_map(vec![
            (0, Value::Text(PROOF_DOMAIN.to_string())),
            (1, Value::Uint(self.ref_kind)),
            (2, Value::Bytes(self.reference.clone())),
            (3, Value::Uint(self.timestamp)),
            (4, Value::Bytes(self.body_hash.to_vec())),
        ])
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, cbor::Error> {
        cbor::to_bytes(&self.unsigned_value())
    }

    pub fn sign(&mut self, device: &ed25519_dalek::SigningKey) -> Result<(), cbor::Error> {
        use ed25519_dalek::Signer;
        self.sig = device.sign(&self.unsigned_bytes()?).to_bytes();
        Ok(())
    }

    /// Domain, clock window and signature. `now` is the AP clock.
    pub fn verify(&self, device_pub: &[u8; 32], now: u64) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey};
        if self.ref_kind != REF_NONCE && self.ref_kind != REF_TICKET {
            return false;
        }
        let unsigned = self.unsigned_value();
        let Some(domain) = unsigned.get(0).and_then(Value::as_text) else {
            return false;
        };
        if domain != PROOF_DOMAIN {
            return false;
        }
        if self.timestamp.abs_diff(now) > CLOCK_SKEW {
            return false;
        }
        let Ok(bytes) = self.unsigned_bytes() else {
            return false;
        };
        VerifyingKey::from_bytes(device_pub)
            .and_then(|k| k.verify_strict(&bytes, &Signature::from_bytes(&self.sig)))
            .is_ok()
    }

    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            PROOF,
            Value::int_map(vec![
                (0, Value::Text(PROOF_DOMAIN.to_string())),
                (1, Value::Uint(self.ref_kind)),
                (2, Value::Bytes(self.reference.clone())),
                (3, Value::Uint(self.timestamp)),
                (4, Value::Bytes(self.body_hash.to_vec())),
                (5, Value::Bytes(self.sig.to_vec())),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            ref_kind: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("proof.ref_kind"))?,
            reference: v
                .get(2)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("proof.reference"))?
                .to_vec(),
            timestamp: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("proof.timestamp"))?,
            body_hash: fixed32(
                v.get(4)
                    .ok_or(cbor::Error::UnsupportedType("proof.body_hash"))?,
            )?,
            sig: fixed64(v.get(5).ok_or(cbor::Error::UnsupportedType("proof.sig"))?)?,
        })
    }
}

/// One §2.4 chunk of a media object (§9.3): the content address, one slice of
/// the opaque ciphertext, and where that slice sits in the whole object.
///
/// An object larger than one frame travels as a sequence of these at contiguous
/// offsets; the access point assembles them and stores nothing until the chunk
/// with `last` set arrives, so an interrupted upload is never readable. The
/// access point cannot verify the address — it is over the plaintext and the
/// bytes are ciphertext — so a wrong object is caught by the reader's BLAKE3
/// check, never here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPut {
    pub object_hash: [u8; 32],
    /// This chunk's slice of the ciphertext, at most
    /// [`crate::blob::BLOB_CHUNK_BYTES`].
    pub body: Vec<u8>,
    /// Byte offset of this chunk inside the whole object.
    pub offset: u64,
    /// Size of the whole ciphertext object; identical in every chunk of it.
    pub total: u64,
    /// This chunk completes the object: `offset + body.len() == total`.
    pub last: bool,
}

impl BlobPut {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            BLOB_PUT,
            Value::int_map(vec![
                (0, Value::Bytes(self.object_hash.to_vec())),
                (1, Value::Bytes(self.body.clone())),
                (2, Value::Uint(self.offset)),
                (3, Value::Uint(self.total)),
                (4, Value::Bool(self.last)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        if f.kind != BLOB_PUT {
            return Err(cbor::Error::UnsupportedType("blob_put.kind"));
        }
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            object_hash: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("blob_put.object_hash"))?,
            )?,
            body: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("blob_put.body"))?
                .to_vec(),
            offset: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("blob_put.offset"))?,
            total: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("blob_put.total"))?,
            last: match v
                .get(4)
                .ok_or(cbor::Error::UnsupportedType("blob_put.last"))?
            {
                Value::Bool(b) => *b,
                _ => return Err(cbor::Error::UnsupportedType("blob_put.last")),
            },
        })
    }
}

/// Fetch one chunk of a media object by content address (§9.3). `offset` is the
/// position the caller still needs: a fetch starts at 0 and continues from
/// `offset + chunk length` until a reply says `last`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobGet {
    pub object_hash: [u8; 32],
    pub offset: u64,
}

impl BlobGet {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            BLOB_GET,
            Value::int_map(vec![
                (0, Value::Bytes(self.object_hash.to_vec())),
                (1, Value::Uint(self.offset)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        if f.kind != BLOB_GET {
            return Err(cbor::Error::UnsupportedType("blob_get.kind"));
        }
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            object_hash: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("blob_get.object_hash"))?,
            )?,
            offset: v
                .get(1)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("blob_get.offset"))?,
        })
    }
}

/// Answer to both blob frames: the address, the chunk that answers a GET and,
/// for a PUT, the echoed chunk coordinates with an empty body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobReply {
    pub object_hash: [u8; 32],
    pub body: Vec<u8>,
    /// Offset this chunk starts at: the requested offset for a GET, the echoed
    /// chunk offset for a PUT.
    pub offset: u64,
    /// Size of the whole stored object.
    pub total: u64,
    /// This chunk ends the object.
    pub last: bool,
}

impl BlobReply {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            BLOB_REPLY,
            Value::int_map(vec![
                (0, Value::Bytes(self.object_hash.to_vec())),
                (1, Value::Bytes(self.body.clone())),
                (2, Value::Uint(self.offset)),
                (3, Value::Uint(self.total)),
                (4, Value::Bool(self.last)),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        if f.kind != BLOB_REPLY {
            return Err(cbor::Error::UnsupportedType("blob_reply.kind"));
        }
        let v = cbor::decode(&f.body)?;
        Ok(Self {
            object_hash: fixed32(
                v.get(0)
                    .ok_or(cbor::Error::UnsupportedType("blob_reply.object_hash"))?,
            )?,
            body: v
                .get(1)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("blob_reply.body"))?
                .to_vec(),
            offset: v
                .get(2)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("blob_reply.offset"))?,
            total: v
                .get(3)
                .and_then(Value::as_uint)
                .ok_or(cbor::Error::UnsupportedType("blob_reply.total"))?,
            last: match v
                .get(4)
                .ok_or(cbor::Error::UnsupportedType("blob_reply.last"))?
            {
                Value::Bool(b) => *b,
                _ => return Err(cbor::Error::UnsupportedType("blob_reply.last")),
            },
        })
    }
}

/// §5.6 typing signal on the wire: the `typing_signal` bytes plus the people it
/// is meant for.
///
/// The recipient list is explicit and mandatory: a direct-message scope is
/// `session_id = SHA-256(min(a,b) || max(a,b))` and cannot be reversed, so an
/// access point has no other way to tell whose pull should receive the signal.
/// A room scope needs no list to *route*, but the same list states who must be
/// members, so one frame shape serves both.
///
/// Nothing here is signed. The connection is already mutually authenticated
/// (§3.2), the signal is worth a keystroke, and it never outlives the
/// conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypingNotice {
    /// [`TYPING`] or [`TYPING_STOP`]; also the frame kind.
    pub kind: u64,
    pub signal: Typing,
    /// Identities whose clients should see this. The sender is never one.
    pub to: Vec<[u8; 32]>,
}

impl TypingNotice {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(
            self.kind,
            Value::int_map(vec![
                (0, Value::Bytes(self.signal.to_bytes()?)),
                (
                    1,
                    Value::Array(
                        self.to
                            .iter()
                            .map(|k| Value::Bytes(k.to_vec()))
                            .collect::<Vec<_>>(),
                    ),
                ),
            ]),
        )
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        if f.kind != TYPING && f.kind != TYPING_STOP {
            return Err(cbor::Error::UnsupportedType("typing.kind"));
        }
        let v = cbor::decode(&f.body)?;
        let signal = Typing::from_bytes(
            v.get(0)
                .and_then(Value::as_bytes)
                .ok_or(cbor::Error::UnsupportedType("typing.signal"))?,
        )?;
        let to = v
            .get(1)
            .and_then(Value::as_array)
            .ok_or(cbor::Error::UnsupportedType("typing.to"))?
            .iter()
            .map(fixed32)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            kind: f.kind,
            signal,
            to,
        })
    }
}

/// Answer to [`TypingNotice`]: the access point queued (or dropped) the signal.
/// A rejection is an `ERROR` frame instead.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TypingAck;

impl TypingAck {
    pub fn to_frame(&self) -> Result<Frame, cbor::Error> {
        Frame::new(TYPING_ACK, Value::int_map(vec![]))
    }

    pub fn from_frame(f: &Frame) -> Result<Self, cbor::Error> {
        if f.kind != TYPING_ACK {
            return Err(cbor::Error::UnsupportedType("typing_ack.kind"));
        }
        Ok(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_frames_roundtrip() {
        let put = BlobPut {
            object_hash: [7; 32],
            body: vec![1, 2, 3],
            offset: 4,
            total: 7,
            last: true,
        };
        let frame = BlobPut::from_frame(&put.to_frame().unwrap()).unwrap();
        assert_eq!(frame, put);

        let get = BlobGet {
            object_hash: [8; 32],
            offset: 4096,
        };
        assert_eq!(BlobGet::from_frame(&get.to_frame().unwrap()).unwrap(), get);

        let reply = BlobReply {
            object_hash: [7; 32],
            body: vec![1, 2, 3],
            offset: 4,
            total: 7,
            last: true,
        };
        assert_eq!(
            BlobReply::from_frame(&reply.to_frame().unwrap()).unwrap(),
            reply
        );
    }

    #[test]
    fn frame_roundtrip() {
        let f = Hello {
            device_cert: vec![1, 2, 3],
        }
        .to_frame()
        .unwrap();
        let bytes = f.encode().unwrap();
        assert_eq!(Frame::decode(&bytes).unwrap(), f);
        assert_eq!(
            Hello::from_frame(&Frame::decode(&bytes).unwrap()).unwrap(),
            Hello {
                device_cert: vec![1, 2, 3]
            }
        );
    }

    #[test]
    fn push_and_ack_roundtrip() {
        let p = Push {
            recipient: [9; 32],
            events: vec![vec![0xa0]],
        };
        let f = p.to_frame().unwrap();
        assert_eq!(Push::from_frame(&f).unwrap(), p);

        let a = PushAck {
            accepted: vec![([1; 32], 3)],
            rejected: vec![0x04],
            redirect: Some(vec![7; 5]),
        };
        let f = a.to_frame().unwrap();
        assert_eq!(PushAck::from_frame(&f).unwrap(), a);
    }

    #[test]
    fn pull_roundtrip() {
        let p = Pull {
            recipient: [9; 32],
            cursors: vec![([1; 32], 5)],
        };
        let f = p.to_frame().unwrap();
        assert_eq!(Pull::from_frame(&f).unwrap(), p);
        let r = PullReply {
            events: vec![vec![0xa0]],
            typing: Vec::new(),
        };
        let f = r.to_frame().unwrap();
        assert_eq!(PullReply::from_frame(&f).unwrap(), r);
    }

    #[test]
    fn pull_reply_carries_typing_and_tolerates_its_absence() {
        let signal = Typing {
            room_id: [4; 32],
            member: [5; 32],
            at: 17,
        };
        let r = PullReply {
            events: vec![vec![0xa0]],
            typing: vec![(TYPING, signal.to_bytes().unwrap())],
        };
        let f = r.to_frame().unwrap();
        assert_eq!(PullReply::from_frame(&f).unwrap(), r);

        // An access point that queues no typing omits the field entirely; a
        // client still decodes the page (older APs never send it).
        let bare = PullReply {
            events: vec![vec![0xa0]],
            typing: Vec::new(),
        };
        let f = bare.to_frame().unwrap();
        let v = cbor::decode(&f.body).unwrap();
        assert_eq!(v.as_map().unwrap().len(), 1);
        assert_eq!(PullReply::from_frame(&f).unwrap(), bare);
    }

    #[test]
    fn typing_frames_roundtrip_and_keep_three_field_signal() {
        let signal = Typing {
            room_id: [1; 32],
            member: [2; 32],
            at: 3,
        };
        let notice = TypingNotice {
            kind: TYPING,
            signal: signal.clone(),
            to: vec![[9; 32]],
        };
        let frame = notice.to_frame().unwrap();
        assert_eq!(frame.kind, TYPING);
        let back = TypingNotice::from_frame(&frame).unwrap();
        assert_eq!(back, notice);
        assert_eq!(back.signal, signal);
        // The signing domain is untouched: the signal itself stays three keys,
        // unsigned.
        let v = cbor::decode(&back.signal.to_bytes().unwrap()).unwrap();
        assert_eq!(v.as_map().unwrap().len(), 3);

        let stop = TypingNotice {
            kind: TYPING_STOP,
            signal,
            to: vec![[9; 32], [8; 32]],
        };
        let frame = stop.to_frame().unwrap();
        assert_eq!(frame.kind, TYPING_STOP);
        assert_eq!(TypingNotice::from_frame(&frame).unwrap(), stop);

        let ack = TypingAck;
        let frame = ack.to_frame().unwrap();
        assert_eq!(frame.kind, TYPING_ACK);
        assert_eq!(TypingAck::from_frame(&frame).unwrap(), TypingAck);
    }

    #[test]
    fn typing_frame_rejects_a_foreign_frame_kind() {
        let frame = Frame {
            kind: 34,
            body: cbor::to_bytes(&Value::int_map(vec![])).unwrap(),
        };
        assert!(TypingNotice::from_frame(&frame).is_err());
    }

    #[test]
    fn pull_ack_frames_roundtrip_and_are_stable() {
        let ack = PullAck {
            recipient: [9; 32],
            cursors: vec![([1; 32], 5)],
        };
        let frame = ack.to_frame().unwrap();
        assert_eq!(frame.kind, PULL_ACK);
        assert_eq!(PullAck::from_frame(&frame).unwrap(), ack);
        assert_eq!(
            hex(&frame.encode().unwrap()),
            "a2000f01584aa200582009090909090909090909090909090909090909090909090909090909090909090181825820010101010101010101010101010101010101010101010101010101010101010105",
            "PULL_ACK frame bytes are a wire-format vector; a change breaks peers"
        );

        let reply = PullAckReply { acked: 3 };
        let frame = reply.to_frame().unwrap();
        assert_eq!(frame.kind, PULL_ACK_REPLY);
        assert_eq!(PullAckReply::from_frame(&frame).unwrap(), reply);
        assert_eq!(
            hex(&frame.encode().unwrap()),
            "a200100143a10003",
            "PULL_ACK_REPLY frame bytes are a wire-format vector"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn peering_and_observe_frames_roundtrip() {
        let env = PeerEnvelope {
            payload: vec![1, 2, 3],
        };
        let f = env.to_frame(AP_PEER).unwrap();
        assert_eq!(f.kind, AP_PEER);
        assert_eq!(PeerEnvelope::from_frame(&f).unwrap(), env);

        let o = Observe.to_frame().unwrap();
        assert_eq!(Observe::from_frame(&o).unwrap(), Observe);

        let r = ObserveReply {
            addr: "198.51.100.7:41641".into(),
        };
        let f = r.to_frame().unwrap();
        assert_eq!(ObserveReply::from_frame(&f).unwrap(), r);
    }

    fn rbsr_key(writer: u8, seq: u64) -> crate::rbsr::Key {
        crate::rbsr::Key {
            writer: [writer; 32],
            seq,
        }
    }

    fn rbsr_entry(writer: u8, seq: u64) -> crate::rbsr::Entry {
        crate::rbsr::Entry {
            key: rbsr_key(writer, seq),
            id: crate::rbsr::record_digest(&rbsr_key(writer, seq)),
        }
    }

    #[test]
    fn reconcile_frames_roundtrip_all_modes() {
        let entries = vec![rbsr_entry(1, 0), rbsr_entry(2, 7)];
        let fingerprint = crate::rbsr::range_fingerprint(&entries);
        let ranges = vec![
            Range::skip(rbsr_key(1, 0)),
            Range::fingerprint(rbsr_key(1, 5), fingerprint),
            Range::idlist(rbsr_key(2, 7), &entries).unwrap(),
        ];
        let msg = Reconcile {
            ranges: ranges.clone(),
            room_id: Some([0x42; 32]),
        };
        let frame = msg.to_frame().unwrap();
        assert_eq!(frame.kind, RECONCILE);
        assert_eq!(Reconcile::from_frame(&frame).unwrap(), msg);

        let reply = ReconcileReply { ranges };
        let frame = reply.to_frame().unwrap();
        assert_eq!(frame.kind, RECONCILE_REPLY);
        assert_eq!(ReconcileReply::from_frame(&frame).unwrap(), reply);
    }

    #[test]
    fn reconcile_rejects_bad_mode_payloads() {
        let frame = Frame::new(
            RECONCILE,
            Value::int_map(vec![(
                0,
                Value::Array(vec![Value::int_map(vec![
                    (
                        0,
                        Value::int_map(vec![(0, Value::Bytes(vec![1; 32])), (1, Value::Uint(0))]),
                    ),
                    (1, Value::Uint(RECONCILE_SKIP)),
                    (2, Value::Bytes(vec![1])),
                ])]),
            )]),
        )
        .unwrap();
        assert!(Reconcile::from_frame(&frame).is_err());
    }

    #[test]
    fn join_frames_roundtrip_and_request_id_is_deterministic() {
        let join = Join {
            room_id: [0x11; 32],
            token_hash: [0x22; 32],
            requester: [0x33; 32],
            profile: vec![0xa0],
        };
        let frame = join.to_frame().unwrap();
        assert_eq!(frame.kind, JOIN);
        assert_eq!(Join::from_frame(&frame).unwrap(), join);

        let id = join_request_id(&join.room_id, &join.requester, &join.token_hash);
        assert_eq!(
            id,
            join_request_id(&join.room_id, &join.requester, &join.token_hash)
        );
        let reply = JoinReply {
            state: JOIN_PENDING,
            request_id: id,
            policy_chain: Vec::new(),
        };
        let frame = reply.to_frame().unwrap();
        assert_eq!(frame.kind, JOIN_REPLY);
        assert_eq!(JoinReply::from_frame(&frame).unwrap(), reply);
        // §16 G9: an approved reply may carry the treaty chain; a pending one
        // must not spend bytes on it.
        assert!(cbor::decode(&frame.body).unwrap().get(2).is_none());
        let chained = JoinReply {
            state: JOIN_APPROVED,
            request_id: id,
            policy_chain: vec![vec![0xa0], vec![0xa1]],
        };
        assert_eq!(
            JoinReply::from_frame(&chained.to_frame().unwrap()).unwrap(),
            chained
        );
        assert!(JoinReply {
            state: 3,
            request_id: id,
            policy_chain: Vec::new(),
        }
        .to_frame()
        .is_err());
    }

    #[test]
    fn room_sync_frames_roundtrip() {
        let sync = RoomSync {
            room_id: [0x44; 32],
            cursors: vec![([0x55; 32], 9)],
        };
        let frame = sync.to_frame().unwrap();
        assert_eq!(frame.kind, ROOM_SYNC);
        assert_eq!(RoomSync::from_frame(&frame).unwrap(), sync);

        let reply = RoomSyncReply {
            room_id: [0x44; 32],
            events: vec![vec![0xa0], vec![0xa1]],
        };
        let frame = reply.to_frame().unwrap();
        assert_eq!(frame.kind, ROOM_SYNC_REPLY);
        assert_eq!(RoomSyncReply::from_frame(&frame).unwrap(), reply);
    }

    #[test]
    fn pending_joins_frames_round_trip_and_pin_field_numbers() {
        let request = PendingJoins {
            room_id: [0x31; 32],
            limit: Some(50),
        };
        let frame = request.to_frame().unwrap();
        assert_eq!(frame.kind, PENDING_JOINS);
        assert_eq!(PendingJoins::from_frame(&frame).unwrap(), request);

        let without_limit = PendingJoins {
            room_id: [0x31; 32],
            limit: None,
        };
        let frame = without_limit.to_frame().unwrap();
        let v = cbor::decode(&frame.body).unwrap();
        assert_eq!(v.as_map().unwrap().len(), 1, "limit is optional");
        assert_eq!(PendingJoins::from_frame(&frame).unwrap(), without_limit);

        let reply = PendingJoinsReply {
            room_id: [0x31; 32],
            rows: vec![
                PendingJoinRow {
                    request_id: [0x41; 32],
                    requester: [0x42; 32],
                    token_hash: [0x43; 32],
                    profile: vec![0xa0],
                    created_at: 1_767_225_600,
                    state: JOIN_PENDING,
                },
                PendingJoinRow {
                    request_id: [0x51; 32],
                    requester: [0x52; 32],
                    token_hash: [0x53; 32],
                    profile: vec![0xa1, 0x00],
                    created_at: 1_767_225_601,
                    state: JOIN_APPROVED,
                },
            ],
        };
        let frame = reply.to_frame().unwrap();
        assert_eq!(frame.kind, PENDING_JOINS_REPLY);
        assert_eq!(PendingJoinsReply::from_frame(&frame).unwrap(), reply);

        // A state outside 0..=2 is not a cached presentation.
        let mut bad = reply.rows[0].clone();
        bad.state = 3;
        let frame = PendingJoinsReply {
            room_id: [0x31; 32],
            rows: vec![bad],
        }
        .to_frame()
        .unwrap();
        assert!(PendingJoinsReply::from_frame(&frame).is_err());
    }

    #[test]
    fn challenge_signs_and_verifies() {
        let ap = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let ap_id = ap.verifying_key().to_bytes();
        let mut challenge = Challenge::new([0x33; 32], 1_767_225_600, ap_id);
        assert!(
            !challenge.verify(&ap_id),
            "unsigned challenge must not verify"
        );
        challenge.sign(&ap).unwrap();
        assert!(challenge.verify(&ap_id));
        assert!(!challenge.verify(&[0x12; 32]), "wrong AP must not verify");

        let frame = challenge.to_frame().unwrap();
        assert_eq!(frame.kind, CHALLENGE);
        assert_eq!(Challenge::from_frame(&frame).unwrap(), challenge);

        let mut tampered = challenge.clone();
        tampered.ap_time += 1;
        assert!(!tampered.verify(&ap_id));
    }

    #[test]
    fn challenge_rejects_signing_with_a_different_key() {
        let ap = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]);
        let mut challenge = Challenge::new([0x33; 32], 1_000, ap.verifying_key().to_bytes());
        assert!(challenge.sign(&other).is_err());
    }
}
