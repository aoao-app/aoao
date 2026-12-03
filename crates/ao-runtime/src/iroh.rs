//! iroh/QUIC runtime: the access point server and the client wire.
//!
//! Both sides reuse the Ed25519 key they already have:
//!   - access point: `ap.key` is the endpoint secret, so ap_id == endpoint id;
//!   - device: the device key is the endpoint secret, so the certificate's
//!     device_pub equals the endpoint id (§3.2).
//!
//! Protocol logic is untouched: [`ApCore::handle_request`] and the client's
//! push/pull accounting are the same code paths as the TCP harness.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ao_core::credentials::{Attachment, Redirect};
use ao_core::home::AttachmentError;
use ao_core::identity::DeviceCert;
use ed25519_dalek::SigningKey;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use crate::ap_core::{self, ApCore, RequestReply};
use crate::transport::{
    hello_bytes, parse_peer_reply, parse_pull_reply, parse_push_reply, parse_room_ack, RoomAck,
    Wire,
};
use crate::wire::{Frame, PeerQuery, Pull, Push, RoomPull, RoomPush};

/// A running access point on iroh.
pub struct IrohAp {
    pub ap_id: [u8; 32],
    endpoint: Endpoint,
    rt: Option<Runtime>,
    core: Arc<Mutex<ApCore>>,
    join: Option<JoinHandle<()>>,
}

impl IrohAp {
    /// `bind` is the UDP socket; `None` binds an ephemeral loopback port.
    pub fn start(
        identity: SigningKey,
        bind: Option<SocketAddr>,
        relays: &[String],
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
                &[ao_transport::ALPN_ROOM, ao_transport::ALPN_SESSION],
                bind,
                relays,
            ))
            .map_err(io::Error::other)?;
        let ap_id = identity.verifying_key().to_bytes();
        let mut core = ApCore::open(now_override, data_dir)?;
        core.set_identity(identity.clone())
            .map_err(io::Error::other)?;
        let core = Arc::new(Mutex::new(core));

        let accept_ep = endpoint.clone();
        let accept_core = Arc::clone(&core);
        let join = rt.spawn(async move {
            while let Some(incoming) = ao_transport::accept(&accept_ep).await {
                match incoming {
                    Ok((conn, _alpn)) => {
                        let c = Arc::clone(&accept_core);
                        tokio::spawn(handle_conn(conn, c));
                    }
                    Err(_) => continue,
                }
            }
        });

        Ok(Self {
            ap_id,
            endpoint,
            rt: Some(rt),
            core,
            join: Some(join),
        })
    }

    /// Current address: endpoint id plus whatever direct paths are known.
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Bytes for a contact card: the 32-byte id, with direct IPs appended
    /// when this endpoint bound to a known interface.
    pub fn endpoint_bytes(&self) -> Vec<u8> {
        ao_transport::encode_addr(&self.addr())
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
    pub fn stop(mut self) {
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

async fn handle_conn(conn: Connection, core: Arc<Mutex<ApCore>>) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let now = core.lock().unwrap_or_else(|e| e.into_inner()).now();
    let Ok(first) = ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await else {
        return;
    };
    let auth = match ap_core::verify_hello(now, &first) {
        Ok(a) => a,
        Err(code) => {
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
        let reply = core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .handle_request(&auth, &bytes);
        let (payload, close) = match reply {
            RequestReply::Frame(b) => (b, false),
            RequestReply::Error(code) => match ap_core::error_frame(code, None) {
                Ok(b) => (b, true),
                Err(_) => return,
            },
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
pub struct IrohWire {
    rt: Runtime,
    endpoint: Endpoint,
}

impl IrohWire {
    pub fn new(device: &SigningKey, relays: &[String]) -> io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let secret = ao_transport::secret_key(&device.to_bytes());
        let endpoint = rt
            .block_on(ao_transport::bind_client(secret, relays))
            .map_err(io::Error::other)?;
        Ok(Self { rt, endpoint })
    }

    pub fn endpoint_id(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }

    fn exchange(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        self.rt.block_on(async {
            let addr = ao_transport::decode_addr(endpoint).map_err(io::Error::other)?;
            let conn = tokio::time::timeout(
                Duration::from_secs(5),
                ao_transport::connect(&self.endpoint, addr, ao_transport::ALPN_SESSION),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
            .map_err(io::Error::other)?;
            let result = async {
                let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
                ao_transport::write_frame(&mut send, &hello_bytes(cert)?).await?;
                ao_transport::write_frame(&mut send, &request).await?;
                ao_transport::read_frame(&mut recv, ao_transport::MAX_FRAME).await
            }
            .await;
            conn.close(0u32.into(), b"done");
            result
        })
    }
}

impl Wire for IrohWire {
    fn push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &Push,
    ) -> io::Result<(bool, Option<Vec<u8>>)> {
        let request = push
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_push_reply(&frame)
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<Vec<Vec<u8>>> {
        let request = pull
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_reply(&frame)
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
    ) -> io::Result<Vec<Vec<u8>>> {
        let request = pull
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "room pull"))?;
        let reply = self.exchange(endpoint, cert, request)?;
        let frame = Frame::decode(&reply)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
        parse_pull_reply(&frame)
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
}
