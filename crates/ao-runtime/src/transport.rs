//! Wire abstraction: everything a client needs from a transport is "send one
//! hello+push and read the reply" and "send one hello+pull and read the reply".
//!
//! Two implementations: [`TcpWire`] (the loopback harness) and
//! [`crate::iroh::IrohWire`] (QUIC with three ALPNs).

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use ao_core::identity::DeviceCert;

use crate::net::{read_frame, write_frame};
use crate::wire::{
    self, BlobGet, BlobPut, BlobReply, Credential, CredentialReply, Frame, Hello, Join, JoinReply,
    PeerQuery, PendingJoins, PendingJoinsReply, Pull, PullAck, Push, Reconcile, ReconcileReply,
    RoomHead, RoomHeadReply, RoomPull, RoomPush, RoomSync, RoomSyncReply, TypingAck, TypingNotice,
};

/// Room push acknowledgement: accepted (writer, seq) pairs and reject codes.
pub type RoomAck = (Vec<([u8; 32], u64)>, Vec<u64>);

/// What one pull reply carries: events plus the ephemeral typing signals the
/// access point had queued for this caller (§5.6).
///
/// Typing never rides in an event, so a pull is the only place a receiver can
/// learn it; the signals are dropped by the access point after one delivery or
/// a short TTL, whichever comes first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PullPage {
    pub events: Vec<Vec<u8>>,
    /// `(frame kind, canonical typing_signal bytes)`; kind is 35 or 36.
    pub typing: Vec<(u64, Vec<u8>)>,
}

/// Synchronous transport surface. It carries already-built frames, so the
/// protocol logic in [`crate::Client`] is identical on both transports.
/// Result of one push attempt, including the access point's reject codes so the
/// client can show "unreachable / refused / retry" instead of a bare failure.
#[derive(Clone, Debug, Default)]
pub struct PushOutcome {
    /// Any event was accepted, or the access point already had it.
    pub delivered: bool,
    /// Migration pointer returned with a NotAttached rejection.
    pub redirect: Option<Vec<u8>>,
    /// Per-event reject codes from the PushAck (0x04 seq gap, 0x02 bad
    /// signature, ...).
    pub rejected: Vec<u64>,
    /// Connection-level error frame code (0x17 NotAttached, 0x18 blocked, ...).
    pub code: Option<u64>,
}

pub trait Wire: Send + Sync {
    /// `(delivered, redirect)` exactly as the client counts it.
    fn push(&self, endpoint: &[u8], cert: &DeviceCert, push: &Push) -> io::Result<PushOutcome>;

    /// Events returned for the caller's cursors.
    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<PullPage>;

    /// Confirm inbox deliveries up to the caller's cursors; returns how many
    /// delivery rows the access point marked for the first time.
    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64>;

    /// Push events into a room log: `(accepted (writer, seq), rejected codes)`.
    fn room_push(&self, endpoint: &[u8], cert: &DeviceCert, push: &RoomPush)
        -> io::Result<RoomAck>;

    /// Room events after the caller's cursors.
    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<PullPage>;

    /// Hand one ephemeral typing signal to an access point (§5.6, frames
    /// 35/36). The access point queues it for the recipients and stores
    /// nothing; a refusal is an error frame.
    fn typing(&self, endpoint: &[u8], cert: &DeviceCert, notice: &TypingNotice) -> io::Result<()>;

    /// Room checkpoint (tree_size, root, epoch) without pulling events (§11.3).
    fn room_head(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> io::Result<RoomHeadReply>;

    /// RBSR probe over a room log (§8.2, §16 G11): one fingerprint per range.
    fn reconcile(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &Reconcile,
    ) -> io::Result<ReconcileReply>;

    /// Access-point room catch-up (§16 G8): the peer's log past our cursors.
    fn room_sync(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &RoomSync,
    ) -> io::Result<RoomSyncReply>;

    /// Submit an attachment or migration pointer (§10.6).
    fn credential(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        cred: &Credential,
    ) -> io::Result<CredentialReply>;

    /// Ask an access point whether it is a peer of `ap_id` (§10.7).
    fn peer_query(&self, endpoint: &[u8], cert: &DeviceCert, query: &PeerQuery)
        -> io::Result<bool>;

    /// Room owner's view of one access point's pending join queue (§10.4).
    /// Read-only; the access point answers `OwnerRequired` for anybody else.
    fn pending_joins(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> io::Result<PendingJoinsReply>;

    /// Present an invite token (§10.4, frame 26/27). An access point answers
    /// `pending` (cached for an approver), `approved` (with the treaty chain,
    /// §8.3) or `rejected`; none of those makes the presenter a member.
    fn join(&self, endpoint: &[u8], cert: &DeviceCert, join: &Join) -> io::Result<JoinReply>;

    /// Store one §2.4 chunk of a media object on an access point (§9.3, frame
    /// 32). Callers split the object with `ao_core::blob::BlobPut::chunks`.
    fn blob_put(&self, endpoint: &[u8], cert: &DeviceCert, put: &BlobPut) -> io::Result<()>;

    /// Fetch one §2.4 chunk of a media object by content address (§9.3, frame
    /// 33/34). An access point that does not hold it answers `0x14`; an offset
    /// past the stored size answers `0x1b`.
    fn blob_get(&self, endpoint: &[u8], cert: &DeviceCert, get: &BlobGet) -> io::Result<BlobReply>;
}

/// TCP endpoint bytes are the `ip:port` text form used by the harness.
pub fn endpoint_bytes(addr: SocketAddr) -> Vec<u8> {
    addr.to_string().into_bytes()
}

pub fn parse_endpoint(bytes: &[u8]) -> Option<SocketAddr> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub struct TcpWire;

impl TcpWire {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TcpWire {
    fn default() -> Self {
        Self::new()
    }
}

impl Wire for TcpWire {
    fn push(&self, endpoint: &[u8], cert: &DeviceCert, push: &Push) -> io::Result<PushOutcome> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = push
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_push_reply(&reply)
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<PullPage> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = pull
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_reply(&reply)
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = ack
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull ack"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_ack_reply(&reply)
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = push
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room push"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_room_ack(&reply)
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<PullPage> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = pull
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room pull"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_reply(&reply)
    }

    fn typing(&self, endpoint: &[u8], cert: &DeviceCert, notice: &TypingNotice) -> io::Result<()> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = notice
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "typing"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_typing_ack(&reply)
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = query
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer query"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_peer_reply(&reply)
    }

    fn room_head(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> io::Result<RoomHeadReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = head
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room head"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_room_head_reply(&reply)
    }

    fn reconcile(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &Reconcile,
    ) -> io::Result<ReconcileReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = req
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reconcile"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_reconcile_reply(&reply)
    }

    fn room_sync(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &RoomSync,
    ) -> io::Result<RoomSyncReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = req
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room sync"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_room_sync_reply(&reply)
    }

    fn credential(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        cred: &Credential,
    ) -> io::Result<CredentialReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = cred
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "credential"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_credential_reply(&reply)
    }

    fn pending_joins(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> io::Result<PendingJoinsReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = request
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pending joins"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pending_joins_reply(&reply)
    }

    fn join(&self, endpoint: &[u8], cert: &DeviceCert, join: &Join) -> io::Result<JoinReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = join
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "join"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_join_reply(&reply)
    }

    fn blob_put(&self, endpoint: &[u8], cert: &DeviceCert, put: &BlobPut) -> io::Result<()> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = put
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob put"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_blob_put_reply(&reply)
    }

    fn blob_get(&self, endpoint: &[u8], cert: &DeviceCert, get: &BlobGet) -> io::Result<BlobReply> {
        let mut stream = connect(endpoint, cert)?;
        let bytes = get
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob get"))?;
        write_frame(&mut stream, &bytes)?;
        let reply = Frame::decode(&read_frame(&mut stream)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_blob_reply(&reply)
    }
}

/// One hello frame over an already-established stream.
pub fn hello_bytes(cert: &DeviceCert) -> io::Result<Vec<u8>> {
    Hello {
        device_cert: cert
            .to_bytes()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cert"))?,
    }
    .to_frame()
    .and_then(|f| f.encode())
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "hello"))
}

/// Reply semantics shared by both transports.
pub fn parse_push_reply(reply: &Frame) -> io::Result<PushOutcome> {
    match reply.kind {
        wire::PUSH_ACK => {
            let ack = wire::PushAck::from_frame(reply)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ack"))?;
            // An ACK with nothing accepted and nothing rejected means the
            // access point already had this exact event: idempotent success.
            Ok(PushOutcome {
                delivered: !ack.accepted.is_empty() || ack.rejected.is_empty(),
                redirect: ack.redirect,
                rejected: ack.rejected,
                code: None,
            })
        }
        wire::ERROR => {
            let err = wire::ErrorReply::from_frame(reply)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "error reply"))?;
            Ok(PushOutcome {
                delivered: false,
                redirect: err.redirect,
                rejected: vec![err.code],
                code: Some(err.code),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        )),
    }
}

pub fn parse_pull_reply(reply: &Frame) -> io::Result<PullPage> {
    if reply.kind != wire::PULL_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    wire::PullReply::from_frame(reply)
        .map(|r| PullPage {
            events: r.events,
            typing: r.typing,
        })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull reply"))
}

/// Typing acknowledgement (§5.6, frame 37). A refusal arrives as an `ERROR`
/// frame and is reported with its code.
pub fn parse_typing_ack(reply: &Frame) -> io::Result<()> {
    if let Some(code) = error_code_of(reply) {
        return Err(rejection(code));
    }
    TypingAck::from_frame(reply)
        .map(|_| ())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "typing ack"))
}

pub fn parse_pull_ack_reply(reply: &Frame) -> io::Result<u64> {
    if reply.kind != wire::PULL_ACK_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    wire::PullAckReply::from_frame(reply)
        .map(|r| r.acked)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull ack reply"))
}

/// Room push reply: accepted (writer, seq) pairs and rejected error codes.
pub fn parse_room_ack(reply: &Frame) -> io::Result<RoomAck> {
    match reply.kind {
        wire::PUSH_ACK => {
            let ack = wire::PushAck::from_frame(reply)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ack"))?;
            Ok((ack.accepted, ack.rejected))
        }
        wire::ERROR => Err(io::Error::other("room rejected")),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        )),
    }
}

pub fn parse_peer_reply(reply: &Frame) -> io::Result<bool> {
    if reply.kind != wire::PEER_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    wire::PeerReply::from_frame(reply)
        .map(|r| r.peer)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer reply"))
}

/// Room checkpoint reply (§11.3).
pub fn parse_room_head_reply(reply: &Frame) -> io::Result<RoomHeadReply> {
    if reply.kind != wire::ROOM_HEAD_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    RoomHeadReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room head reply"))
}

/// RBSR probe reply (§8.2, §16 G11).
pub fn parse_reconcile_reply(reply: &Frame) -> io::Result<ReconcileReply> {
    if reply.kind != wire::RECONCILE_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    ReconcileReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reconcile reply"))
}

/// Access-point room catch-up reply (§16 G8).
pub fn parse_room_sync_reply(reply: &Frame) -> io::Result<RoomSyncReply> {
    if reply.kind != wire::ROOM_SYNC_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    RoomSyncReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room sync reply"))
}

/// Credential submission reply (§10.6).
pub fn parse_credential_reply(reply: &Frame) -> io::Result<CredentialReply> {
    if reply.kind != wire::CREDENTIAL_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    CredentialReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "credential reply"))
}

/// Pending-join query reply (§10.4, frame 31).
pub fn parse_pending_joins_reply(reply: &Frame) -> io::Result<PendingJoinsReply> {
    if reply.kind != wire::PENDING_JOINS_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    PendingJoinsReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pending joins reply"))
}

/// Join presentation reply (§10.4, frame 27).
pub fn parse_join_reply(reply: &Frame) -> io::Result<JoinReply> {
    if reply.kind != wire::JOIN_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    JoinReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "join reply"))
}

/// Turn an access point error frame into an `io::Error` that names the code.
/// A media fetch answers `0x14` for an object it does not hold.
pub fn error_code_of(reply: &Frame) -> Option<u64> {
    if reply.kind != wire::ERROR {
        return None;
    }
    wire::ErrorReply::from_frame(reply).ok().map(|e| e.code)
}

/// The access point answered §13 with an error code.
///
/// A refusal is a definite answer, not a transport failure: it carries a code
/// the caller can name, and it travels as this type so the carrier policy can
/// report `TransportError::Rejected` instead of folding the answer into the
/// "no carrier answered" bucket — which sends the reader chasing the network
/// while the access point was in fact saying exactly what was wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejected(pub u64);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "access point rejected: 0x{:02x}", self.0)
    }
}

impl std::error::Error for Rejected {}

/// The `io::Error` every wire returns for a §13 refusal, so one type (not a
/// message string) carries the code from the frame layer to the carrier policy.
pub fn rejection(code: u64) -> io::Error {
    io::Error::other(Rejected(code))
}

/// Blob put acknowledgement (§9.3, frame 34): the object address back, no body.
pub fn parse_blob_put_reply(reply: &Frame) -> io::Result<()> {
    if let Some(code) = error_code_of(reply) {
        return Err(rejection(code));
    }
    if reply.kind != wire::BLOB_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    BlobReply::from_frame(reply)
        .map(|_| ())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob put reply"))
}

/// Blob fetch reply (§9.3, frame 34): one stored chunk, with the offset it sits
/// at, the object's total size and whether it ended the object.
pub fn parse_blob_reply(reply: &Frame) -> io::Result<BlobReply> {
    if let Some(code) = error_code_of(reply) {
        return Err(rejection(code));
    }
    if reply.kind != wire::BLOB_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    BlobReply::from_frame(reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob reply"))
}

fn connect(ep: &[u8], cert: &DeviceCert) -> io::Result<TcpStream> {
    let addr = parse_endpoint(ep)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad endpoint"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    write_frame(&mut stream, &hello_bytes(cert)?)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ErrorReply;

    fn error_frame(code: u64) -> Frame {
        ErrorReply {
            code,
            redirect: None,
        }
        .to_frame()
        .expect("error frame")
    }

    fn blob_reply_frame() -> Frame {
        BlobReply {
            object_hash: [7; 32],
            body: vec![1, 2, 3],
            offset: 0,
            total: 3,
            last: true,
        }
        .to_frame()
        .expect("blob reply frame")
    }

    fn rejection_code(err: &io::Error) -> Option<u64> {
        err.get_ref()?
            .downcast_ref::<Rejected>()
            .map(|rejected| rejected.0)
    }

    /// The code is what separates "unsupported frame" (0x13) from "bad proof"
    /// (0x19), so it has to survive the trip to the caller.
    #[test]
    fn a_refusal_carries_the_access_point_code() {
        let err = parse_blob_put_reply(&error_frame(0x13)).expect_err("refused");
        assert_eq!(rejection_code(&err), Some(0x13));
        assert_eq!(err.to_string(), "access point rejected: 0x13");

        let err = parse_typing_ack(&error_frame(0x0e)).expect_err("refused");
        assert_eq!(rejection_code(&err), Some(0x0e));
    }

    /// The success path still parses: a stored chunk is not mistaken for a
    /// refusal.
    #[test]
    fn a_stored_chunk_is_not_a_refusal() {
        assert!(parse_blob_put_reply(&blob_reply_frame()).is_ok());
        let reply = parse_blob_reply(&blob_reply_frame()).expect("chunk parses");
        assert_eq!((reply.offset, reply.total, reply.body.len()), (0, 3, 3));
        assert!(parse_typing_ack(&TypingAck.to_frame().expect("typing ack")).is_ok());
    }

    /// A reply of the wrong kind is a framing error, not a refusal.
    #[test]
    fn a_wrong_kind_is_not_a_refusal() {
        let err = parse_blob_put_reply(&TypingAck.to_frame().expect("typing ack"))
            .expect_err("wrong kind");
        assert_eq!(rejection_code(&err), None);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
