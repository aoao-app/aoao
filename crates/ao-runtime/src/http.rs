//! Plaintext HTTP entry and client (§2.2).
//!
//! The HTTP entry carries exactly the same §2.4 frames as the QUIC path: one
//! hello frame followed by one or more request frames, length-prefixed into a
//! single POST body. TLS is terminated by the HTTPS reverse proxy in front of
//! this port (Ingress controller, nginx, Caddy, …);
//! the access point never holds a public certificate.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ao_core::identity::DeviceCert;
use ao_core::ErrorCode;
use ao_transport::{decode_frames, encode_frames, MAX_FRAME};
use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha2::{Digest, Sha256};

use crate::iroh::IrohAp;
use crate::transport::{
    hello_bytes, parse_credential_reply, parse_join_reply, parse_peer_reply,
    parse_pending_joins_reply, parse_pull_ack_reply, parse_pull_reply, parse_push_reply,
    parse_reconcile_reply, parse_room_ack, parse_room_head_reply, parse_room_sync_reply,
    PushOutcome, RoomAck, Wire,
};
use crate::wire::{
    Challenge, Credential, CredentialReply, Frame, Join, JoinReply, PeerQuery, PendingJoins,
    PendingJoinsReply, Proof, Pull, PullAck, Push, Reconcile, ReconcileReply, RoomHead,
    RoomHeadReply, RoomPull, RoomPush, RoomSync, RoomSyncReply, Ticket, CHALLENGE, REF_NONCE,
    REF_TICKET, TICKET,
};

/// One POST is bounded by this many seconds (§2.4). The HTTP client has no
/// per-request deadline of its own, and a black-holed connection otherwise
/// holds the caller indefinitely. 5s covers the two round trips (challenge,
/// proof) behind an edge proxy; a dead path still gives up quickly.
pub const HTTP_TIMEOUT_SECS: u64 = 5;
/// DNS/TCP/TLS establishment bound; separate from the per-request deadline.
pub const CONNECT_TIMEOUT_SECS: u64 = 3;

/// Start the HTTP entry and return the address it bound (port 0 gets a real
/// port back). Same `handle_request` path as the QUIC server.
pub fn spawn_http(addr: SocketAddr, ap: Arc<IrohAp>) -> io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("ao: http runtime: {e}");
                return;
            }
        };
        rt.block_on(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("ao: http listener: {e}");
                    return;
                }
            };
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                let io = TokioIo::new(stream);
                let ap = ap.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let ap = ap.clone();
                        async move { handle_http(req, ap).await }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
    });
    Ok(local)
}

async fn handle_http(
    req: Request<Incoming>,
    ap: Arc<IrohAp>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() != Method::POST {
        return Ok(Response::builder()
            .status(hyper::StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    let body = match req.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => Bytes::new(),
    };
    let out = ap.handle_frames(&body);
    Ok(Response::builder()
        .status(hyper::StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/aoao")
        .body(Full::new(Bytes::from(out)))
        .unwrap())
}

/// Client-side HTTP wire. `endpoint` is the access point's HTTP URL (the
/// `http` field of its endpoint hint), not an iroh endpoint id.
///
/// The connector handles both `http://` and `https://`: production entries sit
/// behind an HTTPS reverse proxy, and the AP itself only speaks plaintext.
type HttpClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

pub struct HttpWire {
    rt: tokio::runtime::Runtime,
    client: HttpClient,
    device: SigningKey,
    ticket: Mutex<Option<Ticket>>,
    /// AP clock minus local clock, seconds; learned from `CHALLENGE.ap_time`.
    skew: Mutex<i64>,
    /// Expected AP identity per HTTP endpoint (URL bytes), fed from endpoint
    /// hints. Without it HTTP identity is TOFU (decision 77 / §16 G12).
    pins: Mutex<HashMap<Vec<u8>, [u8; 32]>>,
}

impl HttpWire {
    /// `device` is the key whose public half the certificate names.
    pub fn new(device: &SigningKey) -> io::Result<Self> {
        // iroh and hyper-rustls may enable different crypto backends; pick one
        // process-wide provider before any TLS client is built.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        // The per-request timeout below only starts after a connection exists.
        // `HttpConnector` defaults to no connect timeout, so DNS and TCP
        // establishment could hang well past it; bound that phase separately.
        let mut tcp = hyper_util::client::legacy::connect::HttpConnector::new();
        tcp.set_connect_timeout(Some(Duration::from_secs(CONNECT_TIMEOUT_SECS)));
        tcp.enforce_http(false);
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        Ok(Self {
            rt: tokio::runtime::Runtime::new()?,
            client: hyper_util::client::legacy::Client::builder(TokioExecutor::new())
                // No idle pooling: behind an edge proxy (Cloudflare, nginx) the
                // pooled connection is often closed between our challenge POST
                // and the proof POST, and a stale write hangs until the request
                // timeout. A fresh connection per POST is cheap at this rate.
                .pool_max_idle_per_host(0)
                .build(connector),
            device: device.clone(),
            ticket: Mutex::new(None),
            skew: Mutex::new(0),
            pins: Mutex::new(HashMap::new()),
        })
    }

    /// Record which AP a HTTP endpoint is expected to answer as. Endpoint hints
    /// carry `ap_id`; the client pins it before the first request so a proxy or
    /// impostor answering on that URL is rejected at CHALLENGE.
    pub fn pin_ap(&self, endpoint: &[u8], ap_id: [u8; 32]) {
        self.pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(endpoint.to_vec(), ap_id);
    }

    fn check_pinned(&self, endpoint: &[u8], challenge: &Challenge) -> io::Result<()> {
        let expected = self
            .pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint)
            .copied();
        if let Some(ap_id) = expected {
            if !challenge.verify(&ap_id) {
                let got: String = challenge.ap_id.iter().map(|b| format!("{b:02x}")).collect();
                let want: String = ap_id.iter().map(|b| format!("{b:02x}")).collect();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("challenge is not signed by the expected access point (want {want} got {got} ap_time {} expires {})", challenge.ap_time, challenge.expires_at),
                ));
            }
        }
        Ok(())
    }

    fn post(&self, endpoint: &[u8], frames: Vec<Vec<u8>>) -> io::Result<Vec<Vec<u8>>> {
        let url = std::str::from_utf8(endpoint)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "http endpoint"))?
            .to_string();
        let body = encode_frames(&frames);
        self.rt.block_on(async move {
            let req = Request::post(&url)
                .header(hyper::header::CONTENT_TYPE, "application/aoao")
                // Some reverse proxies (Cloudflare bot rules) drop requests
                // without a user agent; name the client explicitly.
                .header(hyper::header::USER_AGENT, "aoao-client/0.0")
                .body(Full::new(Bytes::from(body)))
                .map_err(io::Error::other)?;
            // Bound one POST end to end: a black-holed connection would
            // otherwise keep this caller until the OS gives up, which is what
            // froze the desktop UI (§2.4 has no reply deadline of its own).
            let exchange = async move {
                let resp = self.client.request(req).await.map_err(io::Error::other)?;
                let bytes = resp
                    .into_body()
                    .collect()
                    .await
                    .map_err(io::Error::other)?
                    .to_bytes();
                decode_frames(&bytes, MAX_FRAME).map_err(io::Error::other)
            };
            tokio::time::timeout(Duration::from_secs(HTTP_TIMEOUT_SECS), exchange)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http timeout"))?
        })
    }

    fn local_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn ap_now(&self) -> u64 {
        let skew = *self.skew.lock().unwrap_or_else(|e| e.into_inner());
        (Self::local_now() + skew).max(0) as u64
    }

    fn valid_ticket(&self) -> Option<Ticket> {
        let t = self
            .ticket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        (self.ap_now() < t.expires_at).then_some(t)
    }

    /// One HELLO-only POST earns a challenge (§2.2).
    fn request_challenge(&self, endpoint: &[u8], cert: &DeviceCert) -> io::Result<Challenge> {
        let reply = self.post(endpoint, vec![hello_bytes(cert)?])?;
        let first = reply
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty challenge reply"))?;
        let frame = Frame::decode(first)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame"))?;
        if frame.kind != CHALLENGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "access point did not challenge",
            ));
        }
        let challenge = Challenge::from_frame(&frame).map_err(|e| {
            let body: String = frame.body.iter().map(|b| format!("{b:02x}")).collect();
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("challenge decode: {e} (body {body})"),
            )
        })?;
        self.check_pinned(endpoint, &challenge)?;
        *self.skew.lock().unwrap_or_else(|e| e.into_inner()) =
            challenge.ap_time as i64 - Self::local_now();
        Ok(challenge)
    }

    fn post_with_proof(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &[u8],
        ref_kind: u64,
        reference: Vec<u8>,
        ticket: Option<&Ticket>,
    ) -> io::Result<Frame> {
        let mut after: Vec<Vec<u8>> = Vec::new();
        if let Some(t) = ticket {
            let bytes = t
                .to_frame()
                .and_then(|f| f.encode())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ticket"))?;
            after.push(bytes);
        }
        after.push(request.to_vec());
        let body_hash: [u8; 32] = Sha256::digest(encode_frames(&after)).into();

        let mut proof = Proof {
            ref_kind,
            reference,
            timestamp: self.ap_now(),
            body_hash,
            sig: [0; 64],
        };
        proof
            .sign(&self.device)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "proof"))?;
        let proof = proof
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "proof"))?;

        let mut frames = vec![hello_bytes(cert)?, proof];
        frames.extend(after);
        let mut reply = self.post(endpoint, frames)?;

        // A ticket is the first reply frame; keep it and answer with the rest.
        if let Some(first) = reply.first() {
            if let Ok(frame) = Frame::decode(first) {
                if frame.kind == TICKET {
                    if let Ok(t) = Ticket::from_frame(&frame) {
                        *self.ticket.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
                    }
                    reply.remove(0);
                }
            }
        }

        let first = reply
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty reply"))?;
        let frame = Frame::decode(&first)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        if frame.kind == crate::wire::ERROR {
            if let Ok(err) = crate::wire::ErrorReply::from_frame(&frame) {
                if err.code == ErrorCode::TicketExpired.as_u8() as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ticket expired",
                    ));
                }
                // Surface the access point's code: "unexpected reply" hides
                // whether it was a bad proof, an unknown frame, or a quota.
                return Err(io::Error::other(format!(
                    "access point rejected: 0x{:02x}",
                    err.code
                )));
            }
        }
        Ok(frame)
    }

    fn exchange(&self, endpoint: &[u8], cert: &DeviceCert, request: &Frame) -> io::Result<Frame> {
        let request = request
            .encode()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame"))?;

        if let Some(t) = self.valid_ticket() {
            let reference = t.ticket_id.to_vec();
            match self.post_with_proof(endpoint, cert, &request, REF_TICKET, reference, Some(&t)) {
                Ok(reply) => return Ok(reply),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    *self.ticket.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                Err(e) => return Err(e),
            }
        }

        let challenge = self.request_challenge(endpoint, cert)?;
        self.post_with_proof(
            endpoint,
            cert,
            &request,
            REF_NONCE,
            challenge.nonce.to_vec(),
            None,
        )
    }
}

impl Wire for HttpWire {
    fn push(&self, endpoint: &[u8], cert: &DeviceCert, push: &Push) -> io::Result<PushOutcome> {
        let frame = push
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push"))?;
        parse_push_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<Vec<Vec<u8>>> {
        let frame = pull
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull"))?;
        parse_pull_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        let frame = ack
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull ack"))?;
        parse_pull_ack_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        let frame = push
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room push"))?;
        parse_room_ack(&self.exchange(endpoint, cert, &frame)?)
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<Vec<Vec<u8>>> {
        let frame = pull
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room pull"))?;
        parse_pull_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        let frame = query
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer query"))?;
        parse_peer_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn room_head(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> io::Result<RoomHeadReply> {
        let frame = head
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room head"))?;
        parse_room_head_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn credential(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        cred: &Credential,
    ) -> io::Result<CredentialReply> {
        let frame = cred
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "credential"))?;
        parse_credential_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn reconcile(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &Reconcile,
    ) -> io::Result<ReconcileReply> {
        let frame = req
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reconcile"))?;
        parse_reconcile_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn room_sync(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &RoomSync,
    ) -> io::Result<RoomSyncReply> {
        let frame = req
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room sync"))?;
        parse_room_sync_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn pending_joins(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> io::Result<PendingJoinsReply> {
        let frame = request
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pending joins"))?;
        parse_pending_joins_reply(&self.exchange(endpoint, cert, &frame)?)
    }

    fn join(&self, endpoint: &[u8], cert: &DeviceCert, join: &Join) -> io::Result<JoinReply> {
        let frame = join
            .to_frame()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "join"))?;
        parse_join_reply(&self.exchange(endpoint, cert, &frame)?)
    }
}
/// Routes each request by endpoint form: a text URL goes to the HTTP entry
/// (§2.2), anything else to the QUIC wire. A client that holds both hint forms
/// can use one wire and still try every path.
pub struct RoutingWire {
    iroh: crate::iroh::IrohWire,
    http: HttpWire,
}

impl RoutingWire {
    pub fn new(secret: &ed25519_dalek::SigningKey) -> io::Result<Self> {
        Ok(Self {
            iroh: crate::iroh::IrohWire::new(secret)?,
            http: HttpWire::new(secret)?,
        })
    }

    fn is_http(endpoint: &[u8]) -> bool {
        std::str::from_utf8(endpoint)
            .map(|s| s.starts_with("http://") || s.starts_with("https://"))
            .unwrap_or(false)
    }

    /// Pin the AP identity a HTTP endpoint must answer as (§16 G12). QUIC needs
    /// no pin: the endpoint id already is the AP identity.
    pub fn pin_ap(&self, endpoint: &[u8], ap_id: [u8; 32]) {
        if Self::is_http(endpoint) {
            self.http.pin_ap(endpoint, ap_id);
        }
    }
}

impl Wire for RoutingWire {
    fn push(&self, endpoint: &[u8], cert: &DeviceCert, push: &Push) -> io::Result<PushOutcome> {
        if Self::is_http(endpoint) {
            self.http.push(endpoint, cert, push)
        } else {
            self.iroh.push(endpoint, cert, push)
        }
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<Vec<Vec<u8>>> {
        if Self::is_http(endpoint) {
            self.http.pull(endpoint, cert, pull)
        } else {
            self.iroh.pull(endpoint, cert, pull)
        }
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        if Self::is_http(endpoint) {
            self.http.pull_ack(endpoint, cert, ack)
        } else {
            self.iroh.pull_ack(endpoint, cert, ack)
        }
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        if Self::is_http(endpoint) {
            self.http.room_push(endpoint, cert, push)
        } else {
            self.iroh.room_push(endpoint, cert, push)
        }
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<Vec<Vec<u8>>> {
        if Self::is_http(endpoint) {
            self.http.room_pull(endpoint, cert, pull)
        } else {
            self.iroh.room_pull(endpoint, cert, pull)
        }
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        if Self::is_http(endpoint) {
            self.http.peer_query(endpoint, cert, query)
        } else {
            self.iroh.peer_query(endpoint, cert, query)
        }
    }

    fn room_head(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> io::Result<RoomHeadReply> {
        if Self::is_http(endpoint) {
            self.http.room_head(endpoint, cert, head)
        } else {
            self.iroh.room_head(endpoint, cert, head)
        }
    }

    fn credential(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        cred: &Credential,
    ) -> io::Result<CredentialReply> {
        if Self::is_http(endpoint) {
            self.http.credential(endpoint, cert, cred)
        } else {
            self.iroh.credential(endpoint, cert, cred)
        }
    }

    fn reconcile(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &Reconcile,
    ) -> io::Result<ReconcileReply> {
        if Self::is_http(endpoint) {
            self.http.reconcile(endpoint, cert, req)
        } else {
            self.iroh.reconcile(endpoint, cert, req)
        }
    }

    fn room_sync(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &RoomSync,
    ) -> io::Result<RoomSyncReply> {
        if Self::is_http(endpoint) {
            self.http.room_sync(endpoint, cert, req)
        } else {
            self.iroh.room_sync(endpoint, cert, req)
        }
    }

    fn pending_joins(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> io::Result<PendingJoinsReply> {
        if Self::is_http(endpoint) {
            self.http.pending_joins(endpoint, cert, request)
        } else {
            self.iroh.pending_joins(endpoint, cert, request)
        }
    }

    fn join(&self, endpoint: &[u8], cert: &DeviceCert, join: &Join) -> io::Result<JoinReply> {
        if Self::is_http(endpoint) {
            self.http.join(endpoint, cert, join)
        } else {
            self.iroh.join(endpoint, cert, join)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn signed(ap: &SigningKey, ap_id: [u8; 32]) -> Challenge {
        let mut c = Challenge {
            nonce: [1; 32],
            expires_at: 100,
            ap_time: 50,
            ap_id,
            sig: [0; 64],
        };
        c.sign(ap).expect("sign");
        c
    }

    #[test]
    fn pinned_challenge_must_be_signed_by_that_access_point() {
        let wire = HttpWire::new(&key(7)).expect("wire");
        let ap = key(9);
        let ap_id = ap.verifying_key().to_bytes();
        let url = b"http://127.0.0.1:1/";

        // Unpinned endpoint: identity is still TOFU, nothing to compare.
        assert!(wire.check_pinned(url, &signed(&ap, ap_id)).is_ok());

        wire.pin_ap(url, ap_id);
        assert!(wire.check_pinned(url, &signed(&ap, ap_id)).is_ok());

        // A correctly signed challenge from a different AP is the wrong
        // endpoint: the pin binds URL -> identity, not just "some valid AP".
        // (Forging a signature under the pinned ap_id is not constructive.)
        let other = key(10);
        let other_id = other.verifying_key().to_bytes();
        assert!(wire.check_pinned(url, &signed(&other, other_id)).is_err());
    }
}
