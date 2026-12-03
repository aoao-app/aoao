//! Endpoint helpers and §2.4 framing over QUIC streams.
//!
//! The endpoint id is the Ed25519 public key of the secret handed in, so an
//! access point reuses its `ap.key` (ap_id == endpoint id) and a device reuses
//! its device key (§3.2 requires the certificate's device_pub to equal the
//! endpoint id).

use std::io;
use std::net::SocketAddr;

use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey};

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

fn relay_mode(relays: &[String]) -> Result<RelayMode, Error> {
    if relays.is_empty() {
        return Ok(RelayMode::Disabled);
    }
    let map = RelayMap::try_from_iter(relays.iter().map(String::as_str))?;
    Ok(RelayMode::Custom(map))
}

/// Access point side: bind with the given ALPNs.
///
/// Empty `relays` means no relay (direct paths only); otherwise the endpoint
/// registers with the given relay URLs. A relay is a transport facility: it
/// neither signs nor learns the protocol (§1.4).
pub async fn bind_server(
    secret: SecretKey,
    alpns: &[&[u8]],
    bind: Option<SocketAddr>,
    relays: &[String],
) -> Result<Endpoint, Error> {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .alpns(alpns.iter().map(|a| a.to_vec()).collect())
        .relay_mode(relay_mode(relays)?);
    if let Some(addr) = bind {
        builder = builder.bind_addr(addr)?;
    }
    let ep = builder.bind().await?;
    if !relays.is_empty() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), ep.online()).await;
    }
    Ok(ep)
}

/// Client side: no ALPNs needed.
///
/// When relays are configured the endpoint also waits (briefly) until a relay
/// connection is up: a target given only as an endpoint id is resolved through
/// the relay, and `connect` fails immediately with "no addressing information"
/// if that connection is not established yet.
pub async fn bind_client(secret: SecretKey, relays: &[String]) -> Result<Endpoint, Error> {
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(relay_mode(relays)?)
        .bind()
        .await?;
    if !relays.is_empty() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), ep.online()).await;
    }
    Ok(ep)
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

/// Encode an endpoint for `contact_card.home_ap_endpoints` / redirects.
///
/// The canonical form is the bare 32-byte endpoint id: address resolution is
/// the transport's job (§2.1). Known direct addresses are appended as
/// `@ip:port[,ip:port]`; a relay is appended as `@relay=<url>`. Both let a peer
/// skip discovery — a relay entry is what makes an id-only target reachable
/// when no direct path exists.
pub fn encode_addr(addr: &EndpointAddr) -> Vec<u8> {
    let mut out = addr.id.as_bytes().to_vec();
    let mut parts: Vec<String> = Vec::new();
    for a in &addr.addrs {
        match a {
            iroh::TransportAddr::Ip(s) => parts.push(s.to_string()),
            iroh::TransportAddr::Relay(url) => parts.push(format!("relay={url}")),
            _ => {}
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
            if let Some(url) = part.strip_prefix("relay=") {
                let url: iroh::RelayUrl = url
                    .parse()
                    .map_err(|_| -> Error { format!("bad relay url {url}").into() })?;
                addr = addr.with_relay_url(url);
            } else {
                let ip: SocketAddr = part
                    .parse()
                    .map_err(|_| -> Error { format!("bad endpoint address {part}").into() })?;
                addr = addr.with_ip_addr(ip);
            }
        }
    }
    Ok(addr)
}
