//! iroh/QUIC runtime: the access point server and the client wire.
//!
//! Both sides reuse the Ed25519 key they already have:
//!   - access point: `ap.key` is the endpoint secret, so ap_id == endpoint id;
//!   - device: the device key is the endpoint secret, so the certificate's
//!     device_pub equals the endpoint id (§3.2).
//!
//! Protocol logic is untouched: [`ApCore::handle_request`] and the client's
//! push/pull accounting are the same code paths as the TCP harness.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ao_core::credentials::{Attachment, Redirect};
use ao_core::home::AttachmentError;
use ao_core::identity::DeviceCert;
use ao_core::peer::{ApInvite, ApPeer};
use ao_core::ErrorCode;
use ed25519_dalek::SigningKey;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr};
use sha2::{Digest, Sha256};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use crate::ap_core::{self, ApCore, RequestReply};
use crate::transport::{
    hello_bytes, parse_blob_put_reply, parse_blob_reply, parse_credential_reply, parse_join_reply,
    parse_peer_reply, parse_pending_joins_reply, parse_pull_ack_reply, parse_pull_reply,
    parse_push_reply, parse_reconcile_reply, parse_room_ack, parse_room_head_reply,
    parse_room_sync_reply, parse_typing_ack, PullPage, PushOutcome, RoomAck, Wire,
};
use crate::wire::{
    self, BlobGet, BlobPut, BlobReply, Credential, CredentialReply, Frame, Join, JoinReply,
    PeerEnvelope, PeerQuery, PendingJoins, PendingJoinsReply, Proof, Pull, PullAck, Push,
    Reconcile, ReconcileReply, RoomHead, RoomHeadReply, RoomPull, RoomPush, RoomSync,
    RoomSyncReply, Ticket, TypingNotice,
};

/// One client request/reply exchange is bounded by this many seconds (§2.4).
/// A half-open QUIC path otherwise hangs until the transport's idle timeout,
/// which is far longer than any UI cadence.
pub const REQUEST_TIMEOUT_SECS: u64 = 2;

/// Media objects are bulk transfers, not control frames: a 2 MiB object on a
/// slow path must not be cut off by the control deadline. Still bounded, so a
/// half-open path cannot hold the caller.
pub const BLOB_TIMEOUT_SECS: u64 = 30;

/// Length-prefix one encoded frame for an HTTP response body.
fn framed(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// A running access point on iroh.
pub struct IrohAp {
    pub ap_id: [u8; 32],
    endpoint: Endpoint,
    /// Address handed out in credentials and contact cards, built from
    /// `external` rather than from `Endpoint::addr()` (see
    /// [`ao_transport::advertised_addr`]).
    advertised: Vec<u8>,
    /// Inputs the discovery hint is rebuilt from on every request, so a
    /// long-running access point never hands out an expired hint.
    hint_key: SigningKey,
    hint_external: Vec<SocketAddr>,
    hint_http: Vec<String>,
    rt: Option<Runtime>,
    core: Arc<Mutex<ApCore>>,
    join: Option<JoinHandle<()>>,
}

impl IrohAp {
    /// `bind` is the UDP socket; `None` binds an ephemeral loopback port.
    ///
    /// `external` are public dial addresses (LoadBalancer / hostNetwork) that
    /// the bound sockets do not show; they are advertised to peers and put in
    /// credentials so members can connect directly. `http` are the published
    /// HTTP entry URLs, also handed out in the endpoint hint.
    pub fn start(
        identity: SigningKey,
        bind: Option<SocketAddr>,
        external: &[SocketAddr],
        http: &[String],
        data_dir: Option<PathBuf>,
        now_override: Option<u64>,
    ) -> io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let secret = ao_transport::secret_key(&identity.to_bytes());
        let endpoint = rt
            .block_on(ao_transport::bind_server(
                secret,
                &[
                    ao_transport::ALPN_ROOM,
                    ao_transport::ALPN_SESSION,
                    ao_transport::ALPN_BLOB,
                ],
                bind,
            ))
            .map_err(io::Error::other)?;
        let ap_id = identity.verifying_key().to_bytes();
        let hint_key = identity.clone();
        if !external.is_empty() {
            rt.block_on(async {
                for addr in external {
                    endpoint.add_external_addr(*addr).await;
                }
            });
        }
        let advertised = {
            let addr =
                ao_transport::advertised_addr(&endpoint, external).map_err(io::Error::other)?;
            ao_transport::encode_addr(&addr)
        };
        let mut core = ApCore::open(now_override, data_dir.clone())?;
        core.set_identity(identity.clone())
            .map_err(io::Error::other)?;
        core.set_own_hint(own_hint(&identity, &endpoint, external, http, core.now()))
            .map_err(io::Error::other)?;
        let core = Arc::new(Mutex::new(core));
        if data_dir.is_some() && now_override.is_none() {
            crate::ap_core::spawn_cleanup(&core);
        }

        let accept_ep = endpoint.clone();
        let accept_core = Arc::clone(&core);
        let join = rt.spawn(async move {
            while let Some(incoming) = ao_transport::accept(&accept_ep).await {
                match incoming {
                    Ok((conn, _alpn)) => {
                        let c = Arc::clone(&accept_core);
                        tokio::spawn(handle_conn(conn, c));
                    }
                    Err(e) => {
                        eprintln!("ao-ap: accept error {e}");
                        continue;
                    }
                }
            }
        });

        Ok(Self {
            ap_id,
            endpoint,
            advertised,
            hint_key,
            hint_external: external.to_vec(),
            hint_http: http.to_vec(),
            rt: Some(rt),
            core,
            join: Some(join),
        })
    }

    /// Current address: endpoint id plus whatever direct paths are known.
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Bytes for a contact card: the 32-byte id and the advertised direct
    /// addresses (external plus non-wildcard bound sockets).
    pub fn endpoint_bytes(&self) -> Vec<u8> {
        self.advertised.clone()
    }

    /// The signed endpoint hint this access point hands out (id, direct
    /// addresses, HTTP entries), as CBOR bytes.
    pub fn own_hint_bytes(&self) -> Option<Vec<u8>> {
        let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        core.own_hint().and_then(|h| h.to_bytes().ok())
    }

    /// The endpoint hint re-signed at the current AP clock.
    ///
    /// The startup hint and this one describe the same access point; only the
    /// validity window moves. Discovery (§10.1) serves this one, so an access
    /// point that has been up longer than the hint lifetime does not publish
    /// an expired document.
    pub fn fresh_hint(&self) -> ao_core::hint::EndpointHint {
        let now = self.core.lock().unwrap_or_else(|e| e.into_inner()).now();
        own_hint(
            &self.hint_key,
            &self.endpoint,
            &self.hint_external,
            &self.hint_http,
            now,
        )
    }

    /// Shared core, so a background task can reconcile without owning the
    /// access point (§16 G8).
    pub fn core(&self) -> Arc<Mutex<ApCore>> {
        Arc::clone(&self.core)
    }

    /// This access point's device key: the half its certificate names, and what
    /// an AP-to-AP client connection signs its hello with.
    pub fn device_key(&self) -> Option<SigningKey> {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ap_device()
            .cloned()
    }

    /// Endpoint id as 64 hex chars (what `ao-netcheck` and pod manifests use).
    pub fn endpoint_id_hex(&self) -> String {
        self.endpoint
            .id()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Present an `ap_invite` to another access point (§10.5).
    ///
    /// `inviter` is the inviter's endpoint bytes (`id@ip:port`). Returns the
    /// inviter's ap_id once both sides recorded each other.
    pub fn join_peer(&self, invite_link: &str, inviter: &[u8]) -> io::Result<[u8; 32]> {
        let invite = ApInvite::from_link(invite_link)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
        let invite_bytes = invite
            .to_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e}")))?;
        let (cert, own, now) = {
            let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            (
                core.ap_cert()
                    .cloned()
                    .ok_or_else(|| io::Error::other("access point has no certificate"))?,
                core.own_ap_peer()
                    .map_err(|_| io::Error::other("access point has no hint"))?,
                core.now(),
            )
        };
        self.rt.as_ref().expect("runtime alive").block_on(async {
            let addr = ao_transport::decode_addr(inviter).map_err(io::Error::other)?;
            let conn = ao_transport::connect(&self.endpoint, addr, ao_transport::ALPN_SESSION)
                .await
                .map_err(io::Error::other)?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
            ao_transport::write_frame(&mut send, &hello_bytes(&cert)?).await?;
            ao_transport::write_frame(&mut send, &envelope(crate::wire::AP_INVITE, invite_bytes)?)
                .await?;
            let reply = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await?;
            let frame = Frame::decode(&reply)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer reply"))?;
            if frame.kind != crate::wire::AP_PEER {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected ap_peer",
                ));
            }
            let env = PeerEnvelope::from_frame(&frame)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer envelope"))?;
            let record = ApPeer::from_bytes(&env.payload)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ap_peer"))?;
            record
                .verify(now)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ap_peer"))?;
            self.core
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add_peer_hint(record.hint.clone());
            // Answer with our own record so the inviter also gets our hint.
            ao_transport::write_frame(&mut send, &envelope(crate::wire::AP_PEER, own)?).await?;
            let _ = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await?;
            conn.close(0u32.into(), b"peer");
            Ok(record.ap_id)
        })
    }

    /// End a peering relationship (§10.5); either side may.
    pub fn unpeer(&self, peer: &[u8]) -> io::Result<()> {
        let (cert, record) = {
            let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            (
                core.ap_cert()
                    .cloned()
                    .ok_or_else(|| io::Error::other("access point has no certificate"))?,
                core.own_ap_unpeer()
                    .map_err(|_| io::Error::other("access point has no identity"))?,
            )
        };
        self.rt.as_ref().expect("runtime alive").block_on(async {
            let addr = ao_transport::decode_addr(peer).map_err(io::Error::other)?;
            let peer_id = *addr.id.as_bytes();
            let conn = ao_transport::connect(&self.endpoint, addr, ao_transport::ALPN_SESSION)
                .await
                .map_err(io::Error::other)?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
            ao_transport::write_frame(&mut send, &hello_bytes(&cert)?).await?;
            ao_transport::write_frame(&mut send, &envelope(crate::wire::AP_UNPEER, record)?)
                .await?;
            let _ = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await?;
            conn.close(0u32.into(), b"unpeer");
            self.core
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove_peer(&peer_id);
            Ok(())
        })
    }

    /// Direct IP paths this endpoint bound to.
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    pub fn attach(&self, att: &Attachment) -> Result<(), AttachmentError> {
        let mut c = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let ap_id = self.ap_id;
        c.attach(att, &ap_id)
    }

    /// Register another access point as a peer (§10.5).
    pub fn add_peer(&self, ap_id: [u8; 32]) {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add_peer(ap_id);
    }

    /// Serve one HTTP-entry body (§2.2): a hello frame, a proof frame, then
    /// request frames. A body without a proof only earns a challenge.
    pub fn handle_frames(&self, body: &[u8]) -> Vec<u8> {
        let frames = match ao_transport::decode_frames(body, ao_transport::MAX_FRAME) {
            Ok(f) => f,
            Err(_) => {
                return framed(
                    ap_core::error_frame(ErrorCode::BadEncoding.as_u8(), None).unwrap_or_default(),
                )
            }
        };
        let Some(first) = frames.first() else {
            return framed(
                ap_core::error_frame(ErrorCode::BadEncoding.as_u8(), None).unwrap_or_default(),
            );
        };
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let now = core.now();
        let (auth, _cert) = match ap_core::parse_hello(now, first) {
            Ok(x) => x,
            Err(code) => return framed(ap_core::error_frame(code, None).unwrap_or_default()),
        };

        // No proof: hand out a challenge and do not touch business frames.
        let proof_idx = frames
            .iter()
            .position(|raw| Frame::decode(raw).is_ok_and(|f| f.kind == wire::PROOF));
        let Some(idx) = proof_idx else {
            return match core.issue_challenge() {
                Ok(c) => framed(c.to_frame().and_then(|f| f.encode()).unwrap_or_default()),
                Err(code) => framed(ap_core::error_frame(code, None).unwrap_or_default()),
            };
        };
        if idx != 1 {
            return framed(
                ap_core::error_frame(ErrorCode::BadEncoding.as_u8(), None).unwrap_or_default(),
            );
        }

        let proof = match Frame::decode(&frames[idx]).and_then(|f| Proof::from_frame(&f)) {
            Ok(p) => p,
            Err(_) => {
                return framed(
                    ap_core::error_frame(ErrorCode::BadProof.as_u8(), None).unwrap_or_default(),
                )
            }
        };
        let after = &frames[idx + 1..];
        let body_hash: [u8; 32] = Sha256::digest(ao_transport::encode_frames(after)).into();

        // A ticket, when present, is the first frame after the proof.
        let mut business = after;
        let mut ticket = None;
        if let Some(raw) = after.first() {
            if let Ok(f) = Frame::decode(raw) {
                if f.kind == wire::TICKET {
                    ticket = Ticket::from_frame(&f).ok();
                    business = &after[1..];
                }
            }
        }

        let issued = match core.accept_proof(&auth, &proof, ticket.as_ref(), &body_hash) {
            Ok(t) => t,
            Err(code) => return framed(ap_core::error_frame(code, None).unwrap_or_default()),
        };

        let mut out = Vec::new();
        if let Some(t) = issued {
            if let Ok(bytes) = t.to_frame().and_then(|f| f.encode()) {
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(&bytes);
            }
        }
        for request in business {
            let (payload, close) = match core.handle_request(&auth, request) {
                RequestReply::Frame(b) => (b, false),
                RequestReply::Error(code) => match ap_core::error_frame(code, None) {
                    Ok(b) => (b, true),
                    Err(_) => break,
                },
            };
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            if close {
                break;
            }
        }
        out
    }

    /// Register a peer together with its endpoint hint (§10.5).
    pub fn add_peer_hint(&self, hint: ao_core::hint::EndpointHint) {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add_peer_hint(hint);
    }

    /// The endpoint hint this access point holds for a peer.
    pub fn peer_hint(&self, ap_id: &[u8; 32]) -> Option<ao_core::hint::EndpointHint> {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer_hint(ap_id)
            .cloned()
    }

    /// Room membership as this access point currently understands it.
    pub fn room_members(&self, room_id: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rooms()
            .get(room_id)
            .map(|r| r.treaty().members.iter().map(|m| m.identity).collect())
    }

    pub fn room_epoch(&self, room_id: &[u8; 32]) -> Option<u64> {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rooms()
            .get(room_id)
            .map(|r| r.epoch())
    }

    /// Import pre-placed ownership credentials (deployment convenience).
    ///
    /// A bundle shared by several access points carries one attachment per
    /// member and per access point; entries addressed to another access point
    /// are skipped, not fatal.
    pub fn attach_file(&self, path: &Path) -> io::Result<usize> {
        let list = crate::ap::load_attachments(path)?;
        let mut imported = 0;
        for att in &list {
            if att.ap_id != self.ap_id {
                continue;
            }
            self.attach(att)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            imported += 1;
        }
        Ok(imported)
    }

    pub fn leave_redirect(&self, r: &Redirect) -> Result<(), AttachmentError> {
        let mut c = self.core.lock().unwrap_or_else(|e| e.into_inner());
        c.leave_redirect(r)
    }

    /// Attachment expiry this access point holds for `member` (§10.6).
    pub fn attachment_expires(&self, member: &[u8; 32]) -> Option<u64> {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .attachment_expires(member)
    }

    pub fn drop_attachment(&self, member: &[u8; 32]) {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drop_attachment(member);
    }

    pub fn inbox_len(&self, member: &[u8; 32]) -> usize {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inbox_len(member)
    }

    /// Stop accepting and close the endpoint; the address becomes unreachable.
    pub fn stop(&mut self) {
        if let Some(rt) = self.rt.as_ref() {
            rt.block_on(async { self.endpoint.close().await });
        }
        if let Some(j) = self.join.take() {
            j.abort();
        }
    }
}

impl Drop for IrohAp {
    fn drop(&mut self) {
        if let Some(j) = self.join.take() {
            j.abort();
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

/// Endpoint hint lifetime: 30 days, then peers must refresh (§10.5).
const HINT_TTL: u64 = 30 * 86_400;

fn envelope(kind: u64, payload: Vec<u8>) -> io::Result<Vec<u8>> {
    PeerEnvelope { payload }
        .to_frame(kind)
        .and_then(|f| f.encode())
        .map_err(io::Error::other)
}

/// The hint an access point hands out in `ap_peer`: id, published UDP
/// addresses, HTTP entry URLs. Built from configuration so it does not depend
/// on a path having been established.
fn own_hint(
    identity: &SigningKey,
    endpoint: &Endpoint,
    external: &[SocketAddr],
    http: &[String],
    now: u64,
) -> ao_core::hint::EndpointHint {
    let mut addrs: Vec<String> = external.iter().map(|a| a.to_string()).collect();
    for socket in endpoint.bound_sockets() {
        if !socket.ip().is_unspecified() {
            addrs.push(socket.to_string());
        }
    }
    addrs.sort();
    addrs.dedup();
    let mut hint = ao_core::hint::EndpointHint {
        version: 0,
        id: identity.verifying_key().to_bytes(),
        addrs,
        http: http.to_vec(),
        issued_at: now,
        expires_at: now + HINT_TTL,
        // Announce the same window the retention job uses for deliveries.
        retention: Some(ao_storage::Retention::default().deliveries_days * 86_400),
        sig: [0; 64],
    };
    hint.sign(identity)
        .expect("hint id matches the signing key");
    hint
}

/// One QUIC connection carries many bidirectional streams (one per request);
/// accept them as they arrive so pooled client connections can be reused.
async fn handle_conn(conn: Connection, core: Arc<Mutex<ApCore>>) {
    loop {
        let Ok((send, recv)) = conn.accept_bi().await else {
            return;
        };
        let core = Arc::clone(&core);
        let stream_conn = conn.clone();
        tokio::spawn(async move { handle_stream(send, recv, core, stream_conn).await });
    }
}

async fn handle_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    core: Arc<Mutex<ApCore>>,
    conn: Connection,
) {
    let now = core.lock().unwrap_or_else(|e| e.into_inner()).now();
    eprintln!("ao-ap: stream opened");
    let Ok(first) = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await else {
        eprintln!("ao-ap: hello frame read failed");
        return;
    };
    let auth = match ap_core::verify_hello(now, &first, Some(*conn.remote_id().as_bytes())) {
        Ok(a) => a,
        Err(code) => {
            eprintln!("ao-ap: hello rejected code 0x{code:02x}");
            if let Ok(bytes) = ap_core::error_frame(code, None) {
                let _ = ao_transport::write_frame(&mut send, &bytes).await;
            }
            return;
        }
    };

    loop {
        let Ok(bytes) = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await else {
            return;
        };
        // Reflexive address observation (§2.1): answer with the source address
        // of this QUIC connection. Answered here, not in ApCore, because only
        // the socket layer knows it.
        if let Ok(frame) = Frame::decode(&bytes) {
            if frame.kind == crate::wire::OBSERVE {
                let remote =
                    conn.paths()
                        .iter()
                        .find(|p| p.is_ip())
                        .and_then(|p| match p.remote_addr() {
                            iroh::TransportAddr::Ip(addr) => Some(*addr),
                            _ => None,
                        });
                if let Some(remote) = remote {
                    let reply = crate::wire::ObserveReply {
                        addr: remote.to_string(),
                    }
                    .to_frame()
                    .and_then(|f| f.encode());
                    if let Ok(reply) = reply {
                        if ao_transport::write_frame(&mut send, &reply).await.is_err() {
                            return;
                        }
                        continue;
                    }
                }
            }
        }
        let reply = core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .handle_request(&auth, &bytes);
        let (payload, close) = match reply {
            RequestReply::Frame(b) => (b, false),
            RequestReply::Error(code) => {
                eprintln!("ao-ap: request rejected code 0x{code:02x}");
                match ap_core::error_frame(code, None) {
                    Ok(b) => (b, true),
                    Err(_) => return,
                }
            }
        };
        if ao_transport::write_frame(&mut send, &payload)
            .await
            .is_err()
            || close
        {
            return;
        }
    }
}

/// Client-side wire over QUIC. The endpoint secret is the device key.
/// Live connections keyed by (endpoint id, ALPN). One QUIC connection can
/// carry many streams, so repeated pushes to the same access point reuse it.
type ConnKey = ([u8; 32], Vec<u8>);
type ConnPool = std::sync::Mutex<HashMap<ConnKey, Connection>>;

pub struct IrohWire {
    rt: Runtime,
    endpoint: Endpoint,
    conns: ConnPool,
    connect_count: std::sync::atomic::AtomicUsize,
}

impl IrohWire {
    pub fn new(device: &SigningKey) -> io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let secret = ao_transport::secret_key(&device.to_bytes());
        let endpoint = rt
            .block_on(ao_transport::bind_client(secret))
            .map_err(io::Error::other)?;
        Ok(Self {
            rt,
            endpoint,
            conns: std::sync::Mutex::new(HashMap::new()),
            connect_count: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub fn endpoint_id(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }

    /// UDP sockets this client endpoint bound (the source of its NAT mapping).
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Ask an access point for the reflexive address it sees on this
    /// connection. Answered over QUIC only; the HTTP entry is TCP and cannot
    /// observe a UDP mapping.
    pub fn observe(&self, endpoint: &[u8], cert: &DeviceCert) -> io::Result<SocketAddr> {
        self.rt.block_on(async {
            // Same deadline as every other request path: one observation must
            // not outlive a UI cycle when the path is half-open.
            tokio::time::timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS), async {
                let addr = ao_transport::decode_addr(endpoint).map_err(io::Error::other)?;
                let conn = self.connection(addr, ao_transport::ALPN_SESSION).await?;
                let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
                ao_transport::write_frame(&mut send, &hello_bytes(cert)?).await?;
                let request = crate::wire::Observe
                    .to_frame()
                    .and_then(|f| f.encode())
                    .map_err(io::Error::other)?;
                ao_transport::write_frame(&mut send, &request).await?;
                let reply = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await?;
                let frame = Frame::decode(&reply)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "observe reply"))?;
                if frame.kind != crate::wire::OBSERVE_REPLY {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected observe_reply",
                    ));
                }
                let r = crate::wire::ObserveReply::from_frame(&frame)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "observe reply"))?;
                r.addr
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "observed address"))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "observe timeout"))?
        })
    }

    /// Send one QUIC packet toward a peer's address to create the NAT binding.
    /// Both sides calling `punch` at the same time is what opens a direct path;
    /// a successful punch is a normal connect that is closed immediately.
    pub fn punch(&self, endpoint: &[u8], timeout: Duration) -> io::Result<()> {
        self.rt.block_on(async {
            let addr = ao_transport::decode_addr(endpoint).map_err(io::Error::other)?;
            let conn = tokio::time::timeout(
                timeout,
                ao_transport::connect(&self.endpoint, addr, ao_transport::ALPN_SESSION),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "punch timeout"))?
            .map_err(io::Error::other)?;
            conn.close(0u32.into(), b"punch");
            Ok(())
        })
    }

    fn exchange(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        self.exchange_alpn(endpoint, cert, request, ao_transport::ALPN_SESSION)
    }

    /// One request/reply on the named ALPN. Media objects travel on
    /// `ao/blob/0` (§2.3); everything else on `ao/session/0`.
    fn exchange_alpn(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: Vec<u8>,
        alpn: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.exchange_alpn_timeout(endpoint, cert, request, alpn, REQUEST_TIMEOUT_SECS)
    }

    /// One request/reply on the named ALPN with an explicit deadline.
    fn exchange_alpn_timeout(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: Vec<u8>,
        alpn: &[u8],
        timeout_secs: u64,
    ) -> io::Result<Vec<u8>> {
        self.rt.block_on(async {
            let addr = ao_transport::decode_addr(endpoint).map_err(io::Error::other)?;
            let id = *addr.id.as_bytes();
            let conn = self.connection(addr, alpn).await?;
            // §2.4: one request/reply exchange is bounded. A half-open QUIC
            // path otherwise hangs until the transport's own idle timeout,
            // which is far longer than a UI cycle and would stall the caller.
            let result = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
                let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
                ao_transport::write_frame(&mut send, &hello_bytes(cert)?).await?;
                ao_transport::write_frame(&mut send, &request).await?;
                ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timeout"))?;
            if conn.close_reason().is_some() {
                self.conns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&(id, alpn.to_vec()));
            }
            result
        })
    }

    /// Reuse a live connection to the same endpoint and ALPN, or open one.
    async fn connection(&self, addr: EndpointAddr, alpn: &[u8]) -> io::Result<Connection> {
        let key = (*addr.id.as_bytes(), alpn.to_vec());
        {
            let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(conn) = conns.get(&key) {
                if conn.close_reason().is_none() {
                    return Ok(conn.clone());
                }
                conns.remove(&key);
            }
        }
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            ao_transport::connect(&self.endpoint, addr, alpn),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
        .map_err(io::Error::other)?;
        self.connect_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, conn.clone());
        Ok(conn)
    }

    /// QUIC connections opened so far (diagnostics/tests).
    pub fn connect_count(&self) -> usize {
        self.connect_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Wire for IrohWire {
    fn push(&self, endpoint: &[u8], cert: &DeviceCert, push: &Push) -> io::Result<PushOutcome> {
        let request = push
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_push_reply(&frame)
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<PullPage> {
        let request = pull
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_reply(&frame)
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        let request = ack
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull ack"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_ack_reply(&frame)
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        let request = push
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room push"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_room_ack(&frame)
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<PullPage> {
        let request = pull
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room pull"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_reply(&frame)
    }

    fn typing(&self, endpoint: &[u8], cert: &DeviceCert, notice: &TypingNotice) -> io::Result<()> {
        let request = notice
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "typing"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_typing_ack(&frame)
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        let request = query
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peer query"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_peer_reply(&frame)
    }

    fn room_head(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> io::Result<RoomHeadReply> {
        let request = head
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room head"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_room_head_reply(&frame)
    }

    fn credential(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        cred: &Credential,
    ) -> io::Result<CredentialReply> {
        let request = cred
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "credential"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_credential_reply(&frame)
    }

    fn reconcile(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &Reconcile,
    ) -> io::Result<ReconcileReply> {
        let request = req
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reconcile"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_reconcile_reply(&frame)
    }

    fn room_sync(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &RoomSync,
    ) -> io::Result<RoomSyncReply> {
        let request = req
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room sync"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_room_sync_reply(&frame)
    }

    fn pending_joins(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> io::Result<PendingJoinsReply> {
        let req = request
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pending joins"))?;
        let reply = self.exchange(endpoint, cert, req)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pending_joins_reply(&frame)
    }

    fn join(&self, endpoint: &[u8], cert: &DeviceCert, join: &Join) -> io::Result<JoinReply> {
        let req = join
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "join"))?;
        let reply = self.exchange(endpoint, cert, req)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_join_reply(&frame)
    }

    fn blob_put(&self, endpoint: &[u8], cert: &DeviceCert, put: &BlobPut) -> io::Result<()> {
        let req = put
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob put"))?;
        let reply = self.exchange_alpn_timeout(
            endpoint,
            cert,
            req,
            ao_transport::ALPN_BLOB,
            BLOB_TIMEOUT_SECS,
        )?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_blob_put_reply(&frame)
    }

    fn blob_get(&self, endpoint: &[u8], cert: &DeviceCert, get: &BlobGet) -> io::Result<BlobReply> {
        let req = get
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "blob get"))?;
        let reply = self.exchange_alpn_timeout(
            endpoint,
            cert,
            req,
            ao_transport::ALPN_BLOB,
            BLOB_TIMEOUT_SECS,
        )?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_blob_reply(&frame)
    }
}
