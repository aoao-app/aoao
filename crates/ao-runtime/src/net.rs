//! Length-prefixed framing over a stream (protocol-00 §2.4 shape: u32 length
//! in network order + CBOR payload, 8 MiB cap).

use std::io::{self, Read, Write};
use std::net::TcpStream;

/// §2.4 cap, taken from the protocol crate so the TCP harness and the
/// QUIC/HTTP paths cannot drift apart. `ao-transport::MAX_FRAME` is the
/// transport-side copy; a test in `tests/m3_blob.rs` keeps the two equal.
pub const MAX_FRAME: usize = ao_core::wire::MAX_FRAME_BYTES;

pub fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

pub fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn frame_roundtrip_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let got = read_frame(&mut s).unwrap();
            write_frame(&mut s, &got).unwrap();
        });
        let mut c = TcpStream::connect(addr).unwrap();
        write_frame(&mut c, b"hello").unwrap();
        assert_eq!(read_frame(&mut c).unwrap(), b"hello");
        t.join().unwrap();
    }
}
