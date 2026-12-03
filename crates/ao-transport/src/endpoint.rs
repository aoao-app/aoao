//! Endpoint helpers and §2.4 framing over QUIC streams.

use std::io;

use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr};

pub const ALPN_ROOM: &[u8] = b"ao/room/0";
pub const ALPN_SESSION: &[u8] = b"ao/session/0";
pub const ALPN_BLOB: &[u8] = b"ao/blob/0";

/// 8 MiB cap, as in §2.4.
pub const MAX_FRAME: usize = 8 * 1024 * 1024;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Access point side: bind with one or more ALPNs, relay disabled.
pub async fn bind_server(alpn: &[u8]) -> Result<Endpoint, Error> {
    Ok(Endpoint::builder(presets::Minimal)
        .alpns(vec![alpn.to_vec()])
        .bind()
        .await?)
}

/// Client side: no ALPNs needed, no relay.
pub async fn bind_client() -> Result<Endpoint, Error> {
    Ok(Endpoint::bind(presets::Minimal).await?)
}

pub async fn connect(ep: &Endpoint, addr: EndpointAddr, alpn: &[u8]) -> Result<Connection, Error> {
    Ok(ep.connect(addr, alpn).await?)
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
