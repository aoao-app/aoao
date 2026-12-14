//! Native transport: adapts `RoutingWire` (iroh QUIC, HTTP fallback) to the
//! core's `Transport` trait, with carrier selection and error classification
//! in one place.
//!
//! Routing order is fixed by the protocol (§11.3): QUIC direct first, then the
//! HTTP entry. `RoutingWire` picks a carrier from the endpoint bytes, so this
//! adapter tries the QUIC form and the HTTP URLs explicitly.

use std::io;
use std::time::Duration;

use ao_client_core::host::{
    Endpoint, PullPage, PushReply, RoomAck, Transport, TransportError, TransportResult,
};
use ao_core::identity::DeviceCert;
use ao_core::wire::{
    BlobGet, BlobPut, BlobReply, Credential, CredentialReply, Join, JoinReply, PeerQuery,
    PendingJoins, PendingJoinsReply, Pull, PullAck, Push, RoomHead, RoomHeadReply, RoomPull,
    RoomPush, TypingNotice,
};
use ao_runtime::{RoutingWire, Wire};
use ed25519_dalek::SigningKey;

/// Media objects are bulk transfers: one object fetch gets a wider deadline
/// than a control frame, and the caller decides trust by hashing afterwards.
const BLOB_TIMEOUT: Duration = Duration::from_secs(30);

pub struct NativeTransport {
    wire: RoutingWire,
}

impl NativeTransport {
    /// `device` is the same key the client puts in its `DeviceCert` (§3.2).
    pub fn new(device: &SigningKey) -> io::Result<Self> {
        Ok(Self {
            wire: RoutingWire::new(device)?,
        })
    }

    /// QUIC dial bytes: 32-byte id, or `id@ip:port,...` when the hint carried
    /// direct addresses. `None` when the hint has no identity to dial.
    fn iroh_bytes(ep: &Endpoint) -> Option<Vec<u8>> {
        let id = ep.ap_id?;
        let mut out = id.to_vec();
        let addrs: Vec<&str> = ep.addrs.iter().map(String::as_str).collect();
        if !addrs.is_empty() {
            out.push(b'@');
            out.extend_from_slice(addrs.join(",").as_bytes());
        }
        Some(out)
    }

    fn carriers(ep: &Endpoint) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(bytes) = Self::iroh_bytes(ep) {
            out.push(bytes);
        }
        for url in &ep.http {
            out.push(url.as_bytes().to_vec());
        }
        out
    }

    fn with_carriers<T>(
        &self,
        ep: &Endpoint,
        f: impl Fn(&[u8]) -> io::Result<T>,
    ) -> TransportResult<T> {
        let carriers = Self::carriers(ep);
        if carriers.is_empty() {
            return Err(TransportError::Unreachable);
        }
        let mut errors: Vec<String> = Vec::new();
        let mut fatal: Option<TransportError> = None;
        for carrier in carriers {
            // Pin the expected AP identity for HTTP carriers before the first
            // request, so CHALLENGE is verified instead of trusted (§16 G12).
            if let Some(ap_id) = ep.ap_id {
                self.wire.pin_ap(&carrier, ap_id);
            }
            match f(&carrier) {
                Ok(value) => return Ok(value),
                Err(e) => {
                    // A failed carrier does not condemn the others: a hint with
                    // only an id often cannot dial QUIC (no direct addresses),
                    // while its HTTP entry works. Record the error and keep
                    // trying; a malformed reply from one carrier is still worth
                    // reporting if every carrier fails.
                    errors.push(format!("{}: {e}", String::from_utf8_lossy(&carrier)));
                    let classified = classify(e);
                    if matches!(classified, TransportError::Fatal(_)) && fatal.is_none() {
                        fatal = Some(classified);
                    }
                }
            }
        }
        if let Some(fatal) = fatal {
            return Err(fatal);
        }
        // Name every carrier that failed: "unreachable" alone cannot tell a
        // dead QUIC path from a TLS or proxy problem on the HTTP one.
        Err(TransportError::Fatal(format!(
            "no carrier answered ({})",
            errors.join("; ")
        )))
    }
}

fn classify(e: io::Error) -> TransportError {
    match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            TransportError::Fatal(e.to_string())
        }
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {
            TransportError::Transient
        }
        _ => TransportError::Unreachable,
    }
}

impl Transport for NativeTransport {
    fn push(&self, ep: &Endpoint, cert: &DeviceCert, push: &Push) -> TransportResult<PushReply> {
        self.with_carriers(ep, |bytes| self.wire.push(bytes, cert, push))
            .map(|out| PushReply {
                delivered: out.delivered,
                accepted: Vec::new(),
                rejected: out.rejected,
                redirect: out.redirect,
            })
    }

    fn pull(&self, ep: &Endpoint, cert: &DeviceCert, pull: &Pull) -> TransportResult<PullPage> {
        self.with_carriers(ep, |bytes| self.wire.pull(bytes, cert, pull))
            .map(|page| PullPage {
                events: page.events,
                typing: page.typing,
            })
    }

    fn pull_ack(&self, ep: &Endpoint, cert: &DeviceCert, ack: &PullAck) -> TransportResult<u64> {
        self.with_carriers(ep, |bytes| self.wire.pull_ack(bytes, cert, ack))
    }

    fn typing(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        notice: &TypingNotice,
    ) -> TransportResult<()> {
        self.with_carriers(ep, |bytes| self.wire.typing(bytes, cert, notice))
    }

    fn room_push(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> TransportResult<RoomAck> {
        self.with_carriers(ep, |bytes| self.wire.room_push(bytes, cert, push))
            .map(|(accepted, rejected)| RoomAck { accepted, rejected })
    }

    fn room_pull(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> TransportResult<PullPage> {
        self.with_carriers(ep, |bytes| self.wire.room_pull(bytes, cert, pull))
            .map(|page| PullPage {
                events: page.events,
                typing: page.typing,
            })
    }

    fn peer_query(&self, ep: &Endpoint, cert: &DeviceCert, q: &PeerQuery) -> TransportResult<bool> {
        self.with_carriers(ep, |bytes| self.wire.peer_query(bytes, cert, q))
    }

    fn room_head(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> TransportResult<RoomHeadReply> {
        self.with_carriers(ep, |bytes| self.wire.room_head(bytes, cert, head))
    }

    fn credential(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        cred: &Credential,
    ) -> TransportResult<CredentialReply> {
        self.with_carriers(ep, |bytes| self.wire.credential(bytes, cert, cred))
    }

    fn pending_joins(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> TransportResult<PendingJoinsReply> {
        self.with_carriers(ep, |bytes| self.wire.pending_joins(bytes, cert, request))
    }

    fn join(&self, ep: &Endpoint, cert: &DeviceCert, join: &Join) -> TransportResult<JoinReply> {
        self.with_carriers(ep, |bytes| self.wire.join(bytes, cert, join))
    }

    fn blob_put(&self, ep: &Endpoint, cert: &DeviceCert, put: &BlobPut) -> TransportResult<()> {
        self.with_carriers(ep, |bytes| self.wire.blob_put(bytes, cert, put))
    }

    fn blob_get(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        get: &BlobGet,
    ) -> TransportResult<BlobReply> {
        self.with_carriers(ep, |bytes| self.wire.blob_get(bytes, cert, get))
    }

    fn fetch_url(&self, url: &str) -> TransportResult<Vec<u8>> {
        self.wire.fetch_url(url, BLOB_TIMEOUT).map_err(classify)
    }
}
