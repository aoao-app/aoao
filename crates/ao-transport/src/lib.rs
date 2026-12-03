//! aoao transport on iroh 1.x: QUIC endpoints with three ALPNs.
//!
//! iroh authenticates peers by endpoint id (an Ed25519 key) at the TLS layer;
//! the application then binds that device key to a member identity with the
//! device certificate in the first frame (protocol-00 §3.2). The §2.4 frame
//! shape (u32 length + CBOR) is unchanged from the TCP harness.

pub mod endpoint;

pub use endpoint::{
    bind_client, bind_server, connect, read_frame, write_frame, ALPN_BLOB, ALPN_ROOM, ALPN_SESSION,
};
