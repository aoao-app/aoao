//! Endpoint helpers and §2.4 framing over QUIC streams.
//!
//! The endpoint id is the Ed25519 public key of the secret handed in, so an
//! access point reuses its `ap.key` (ap_id == endpoint id) and a device reuses
//! its device key (§3.2 requires the certificate's device_pub to equal the
//! endpoint id).

use std::io;
use std::net::SocketAddr;

use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

pub const ALPN_ROOM: &[u8] = b"ao/room/0";
pub const ALPN_SESSION: &[u8] = b"ao/session/0";
pub const ALPN_BLOB: &[u8] = b"ao/blob/0";

/// 8 MiB cap, as in §2.4.
pub const MAX_FRAME: usize = 8 * 1024 * 1024;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Endpoint secret from 32 raw bytes (the on-disk `ap.key` format).
pub fn secret_key(bytes: &[u8; 32]) -> SecretKey {
    SecretKey::from_bytes(bytes)
}

/// Access point side: bind with the given ALPNs.
///
/// Direct paths only: relaying is not part of the architecture. Peers reach
/// this endpoint at a published UDP address (or through the HTTP entry, §2.2).
pub async fn bind_server(
    secret: SecretKey,
    alpns: &[&[u8]],
    bind: Option<SocketAddr>,
) -> Result<Endpoint, Error> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .alpns(alpns.iter().map(|a| a.to_vec()).collect())
        .relay_mode(RelayMode::Disabled);
    if let Some(addr) = bind {
        builder = builder.bind_addr(addr)?;
    }
    Ok(builder.bind().await?)
}

/// Client side: no ALPNs needed, direct paths only.
pub async fn bind_client(secret: SecretKey) -> Result<Endpoint, Error> {
    Ok(Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?)
}

/// The address to advertise for this endpoint: its id, every external
/// (published) address and the non-wildcard sockets it bound to.
///
/// [`Endpoint::addr`] is only usable once a path is known; building the
/// advertised value from configuration keeps it independent of timing.
pub fn advertised_addr(ep: &Endpoint, external: &[SocketAddr]) -> Result<EndpointAddr, Error> {
    let mut addr = EndpointAddr::from(ep.id());
    for socket in external {
        addr = addr.with_ip_addr(*socket);
    }
    for socket in ep.bound_sockets() {
        // A wildcard bind (0.0.0.0:7000) is not a dialable address: writing it
        // into a credential makes peers try to reach themselves.
        if socket.ip().is_unspecified() {
            continue;
        }
        addr = addr.with_ip_addr(socket);
    }
    Ok(addr)
}

pub async fn connect(ep: &Endpoint, addr: EndpointAddr, alpn: &[u8]) -> Result<Connection, Error> {
    Ok(ep.connect(addr, alpn).await?)
}

/// One inbound connection: `(connection, negotiated alpn)`.
pub async fn accept(ep: &Endpoint) -> Option<Result<(Connection, Vec<u8>), Error>> {
    let incoming = ep.accept().await?;
    Some(match incoming.accept() {
        Ok(accepting) => accepting
            .await
            .map(|c| {
                let alpn = c.alpn().to_vec();
                (c, alpn)
            })
            .map_err(Into::into),
        Err(e) => Err(e.into()),
    })
}

/// Write one §2.4 frame: u32 length (network order) + payload.
pub async fn write_frame(send: &mut SendStream, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    send.write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .map_err(io::Error::other)?;
    send.write_all(payload).await.map_err(io::Error::other)
}

/// Read one §2.4 frame.
pub async fn read_frame(recv: &mut RecvStream, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(io::Error::other)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max.min(MAX_FRAME) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; n];
    recv.read_exact(&mut buf).await.map_err(io::Error::other)?;
    Ok(buf)
}

/// Parse a `{u32 BE length, payload}` frame sequence from a completed body.
/// The HTTP entry (§2.2) carries the same §2.4 frames as a QUIC stream.
pub fn decode_frames(body: &[u8], max: usize) -> io::Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        if body.len() - pos < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated frame header",
            ));
        }
        let n = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap()) as usize;
        if n > max.min(MAX_FRAME) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        pos += 4;
        if body.len() - pos < n {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated frame",
            ));
        }
        out.push(body[pos..pos + n].to_vec());
        pos += n;
    }
    Ok(out)
}

/// Encode a frame sequence into one body for the HTTP entry.
pub fn encode_frames(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frames.iter().map(|f| f.len() + 4).sum());
    for f in frames {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Encode an endpoint for `contact_card.home_ap_endpoints` / redirects.
///
/// The canonical form is the bare 32-byte endpoint id: address resolution is
/// the transport's job (§2.1). Known direct addresses are appended as
/// `@ip:port[,ip:port]` so a peer can skip discovery.
pub fn encode_addr(addr: &EndpointAddr) -> Vec<u8> {
    let mut out = addr.id.as_bytes().to_vec();
    let mut parts: Vec<String> = Vec::new();
    for a in &addr.addrs {
        if let iroh::TransportAddr::Ip(s) = a {
            parts.push(s.to_string());
        }
    }
    if !parts.is_empty() {
        out.push(b'@');
        out.extend_from_slice(parts.join(",").as_bytes());
    }
    out
}

/// Inverse of [`encode_addr`]. A bare 32-byte value means id-only.
pub fn decode_addr(bytes: &[u8]) -> Result<EndpointAddr, Error> {
    if bytes.len() < 32 {
        return Err("endpoint shorter than 32 bytes".into());
    }
    let id_bytes: [u8; 32] = bytes[..32].try_into().unwrap();
    let id = iroh::EndpointId::from_bytes(&id_bytes)
        .map_err(|e| -> Error { format!("bad endpoint id: {e}").into() })?;
    let mut addr = EndpointAddr::from(id);
    if bytes.len() > 32 {
        let rest = std::str::from_utf8(&bytes[32..])
            .map_err(|_| -> Error { "endpoint address is not utf8".into() })?;
        let list = rest.strip_prefix('@').unwrap_or(rest);
        for part in list.split(',').filter(|p| !p.is_empty()) {
            let ip: SocketAddr = part
                .parse()
                .map_err(|_| -> Error { format!("bad endpoint address {part}").into() })?;
            addr = addr.with_ip_addr(ip);
        }
    }
    Ok(addr)
}
