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

    /// QUIC dial bytes: `id@ip:port,...` for a hint that carried direct
    /// addresses, `None` for one that did not.
    ///
    /// Relaying is not part of the architecture (§1.4), so a bare endpoint id
    /// names no path this client could dial: offering it as a carrier only adds
    /// a guaranteed "No addressing information available" failure to every
    /// error message.
    fn iroh_bytes(ep: &Endpoint) -> Option<Vec<u8>> {
        let id = ep.ap_id?;
        if ep.addrs.is_empty() {
            return None;
        }
        let mut out = id.to_vec();
        out.push(b'@');
        out.extend_from_slice(ep.addrs.join(",").as_bytes());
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
            // The hint names no path at all: no direct address (relaying is out
            // of the architecture) and no HTTP entry. Say so, instead of a bare
            // "unreachable" that reads like a network fault to wait out.
            return Err(TransportError::Fatal(
                "the access point advertised no address to dial".into(),
            ));
        }
        let mut errors: Vec<String> = Vec::new();
        let mut fatal: Option<TransportError> = None;
        let mut rejected: Option<u64> = None;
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
                    errors.push(format!("{}: {e}", ao_core::hint::label(&carrier)));
                    match classify(e) {
                        TransportError::Fatal(what) if fatal.is_none() => {
                            fatal = Some(TransportError::Fatal(what));
                        }
                        TransportError::Rejected(code) if rejected.is_none() => {
                            rejected = Some(code);
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(fatal) = fatal {
            return Err(fatal);
        }
        // An access point that refused the frame answered: reporting the code
        // beats "no carrier answered", which points the reader at the network
        // while the access point said exactly what was wrong.
        if let Some(code) = rejected {
            return Err(TransportError::Rejected(code));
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
    // A §13 refusal is an answer, not a transport failure: keep its code so the
    // caller can name it instead of filing it under "no carrier answered".
    if let Some(rejected) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ao_runtime::Rejected>())
    {
        return TransportError::Rejected(rejected.0);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use ao_core::ErrorCode;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// One access point's hint, as `Endpoint::from_hint` builds it.
    fn endpoint(addrs: &[&str], http: &[&str]) -> Endpoint {
        let id = key(9).verifying_key().to_bytes();
        Endpoint {
            ap_id: Some(id),
            bytes: id.to_vec(),
            addrs: addrs.iter().map(|a| a.to_string()).collect(),
            http: http.iter().map(|u| u.to_string()).collect(),
        }
    }

    fn transport() -> NativeTransport {
        NativeTransport::new(&key(3)).expect("a client endpoint binds")
    }

    #[test]
    fn an_address_less_hint_offers_only_its_http_entry() {
        // §1.4 has no relay, so a hint that carries no direct address has no
        // QUIC path: dialling the bare id can only produce "No addressing
        // information available" and bury the carrier that can answer.
        let carriers = NativeTransport::carriers(&endpoint(&[], &["https://ap.example.com"]));
        assert_eq!(carriers, vec![b"https://ap.example.com".to_vec()]);
    }

    #[test]
    fn a_hint_with_direct_addresses_offers_quic_before_http() {
        let carriers = NativeTransport::carriers(&endpoint(
            &["203.0.113.9:7000", "198.51.100.4:7000"],
            &["https://ap.example.com"],
        ));
        let mut quic = key(9).verifying_key().to_bytes().to_vec();
        quic.push(b'@');
        quic.extend_from_slice(b"203.0.113.9:7000,198.51.100.4:7000");
        assert_eq!(carriers, vec![quic, b"https://ap.example.com".to_vec()]);
    }

    #[test]
    fn a_hint_with_no_path_at_all_says_so() {
        let err = transport()
            .with_carriers(&endpoint(&[], &[]), |_| Ok("unused"))
            .expect_err("nothing to dial");
        assert_eq!(
            err,
            TransportError::Fatal("the access point advertised no address to dial".into())
        );
    }

    #[test]
    fn a_carrier_that_never_answers_is_named_by_carrier() {
        let err = transport()
            .with_carriers(
                &endpoint(&[], &["https://ap.example.com", "http://10.0.0.5:8080"]),
                |_| -> io::Result<String> { Err(io::Error::other("connection refused")) },
            )
            .expect_err("no carrier answered");
        let text = err.to_string();
        assert!(text.contains("no carrier answered"), "{text}");
        assert!(
            text.contains("https://ap.example.com: connection refused"),
            "the first carrier must be named: {text}"
        );
        assert!(
            text.contains("http://10.0.0.5:8080: connection refused"),
            "the second carrier must be named: {text}"
        );
    }

    #[test]
    fn a_refusal_is_reported_as_a_rejection_not_as_unreachable() {
        // The access point answered §13: that is an answer, and its code is the
        // only thing that tells "unsupported frame" from "bad proof".
        let err = transport()
            .with_carriers(
                &endpoint(&[], &["https://ap.example.com"]),
                |_| -> io::Result<String> {
                    Err(ao_runtime::rejection(
                        ErrorCode::UnsupportedKind.as_u8() as u64
                    ))
                },
            )
            .expect_err("the access point refused");
        assert_eq!(err, TransportError::Rejected(0x13));
        assert_eq!(err.to_string(), "rejected 0x13");
    }

    #[test]
    fn the_first_carrier_that_answers_wins() {
        let seen = std::sync::Mutex::new(Vec::new());
        let out = transport()
            .with_carriers(&endpoint(&[], &["https://ap.example.com"]), |bytes| {
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(bytes).into_owned());
                Ok("answered")
            })
            .expect("the carrier answers");
        assert_eq!(out, "answered");
        assert_eq!(
            seen.into_inner().unwrap(),
            vec!["https://ap.example.com".to_string()]
        );
    }
}
