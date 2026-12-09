//! Access point discovery (§10.1 deployment convention).
//!
//! A user only types the access point's domain. The HTTP entry answers
//! `GET /.well-known/aoao/ap-hint` with the currently signed endpoint hint, so
//! the client can verify it and learn the real `ap_id` without a pasted hex
//! blob. Every other non-POST path keeps answering 405; the §2.4 POST path is
//! untouched.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ao_core::hint::EndpointHint;
use ao_runtime::http::{http_get, spawn_http, AP_HINT_PATH};
use ao_runtime::IrohAp;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_700_000_000;

fn start() -> (Arc<IrohAp>, SocketAddr) {
    // The published HTTP URL must name the port the entry binds, so reserve a
    // free port before starting the access point.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe");
    let addr = probe.local_addr().expect("probe addr");
    drop(probe);
    let ap = IrohAp::start(
        SigningKey::from_bytes(&[6u8; 32]),
        Some("127.0.0.1:0".parse().expect("udp addr")),
        &[],
        &[format!("http://{addr}")],
        None,
        Some(NOW),
    )
    .expect("bind quic loopback");
    let ap = Arc::new(ap);
    let bound = spawn_http(addr, Arc::clone(&ap)).expect("http entry");
    (ap, bound)
}

/// Raw HTTP/1.1 GET: the point is to talk to the entry without the crate's own
/// client, so the test proves the wire, not the helper.
fn raw_get(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read to close");
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status line");
    (status, buf[split + 4..].to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

/// Decode `{"hint":"<hex>","ap_id":"<hex>"}` the way a client would.
fn decode(body: &[u8]) -> (EndpointHint, String, String) {
    let json: serde_json::Value = serde_json::from_slice(body).expect("json body");
    let hint_hex = json
        .get("hint")
        .and_then(|v| v.as_str())
        .expect("hint string")
        .to_string();
    let ap_id = json
        .get("ap_id")
        .and_then(|v| v.as_str())
        .expect("ap_id string")
        .to_string();
    let bytes = unhex(&hint_hex).expect("hint is hex");
    let hint = EndpointHint::from_bytes(&bytes).expect("hint decodes");
    (hint, hint_hex, ap_id)
}

#[test]
fn discovery_serves_a_freshly_signed_hint() {
    let (ap, addr) = start();
    let (status, body) = raw_get(addr, AP_HINT_PATH);
    assert_eq!(status, 200, "discovery must answer 200");
    let (hint, hint_hex, ap_id) = decode(&body);

    assert_eq!(hint.id, ap.ap_id, "hint is signed by the access point");
    assert_eq!(hex(&hint.id), ap_id, "ap_id is the hint id in hex");
    assert_eq!(hint_hex.len(), hint.to_bytes().expect("encode").len() * 2);

    // The hint carries its own clock: verification uses issued_at, so a skewed
    // local clock cannot make the document look forged or expired.
    hint.verify(hint.issued_at)
        .expect("signature verifies at its own issue time");
    let ap_now = ap.core().lock().unwrap_or_else(|e| e.into_inner()).now();
    assert_eq!(hint.issued_at, ap_now, "signed at request time");
    assert_eq!(hint.expires_at, NOW + 30 * 86_400, "30 day window");
    assert_eq!(hint.http, vec![format!("http://{addr}")]);
    assert!(
        hint.addrs.iter().all(|a| a.starts_with("127.0.0.1:")),
        "only the loopback UDP socket is advertised: {:?}",
        hint.addrs
    );
}

#[test]
fn discovery_accepts_one_trailing_slash() {
    let (ap, addr) = start();
    let (status, body) = raw_get(addr, "/.well-known/aoao/ap-hint/");
    assert_eq!(status, 200);
    let (hint, _, _) = decode(&body);
    assert_eq!(hint.id, ap.ap_id);
}

#[test]
fn other_non_post_paths_stay_405() {
    let (_ap, addr) = start();
    for path in ["/", "/healthz", "/.well-known/aoao/other"] {
        let (status, _) = raw_get(addr, path);
        assert_eq!(status, 405, "GET {path} must stay METHOD_NOT_ALLOWED");
    }
}

#[test]
fn http_get_fetches_the_discovery_document() {
    let (ap, addr) = start();
    let url = format!("http://{addr}{AP_HINT_PATH}");
    let (status, body) = http_get(&url, Duration::from_secs(5)).expect("GET discovery");
    assert_eq!(status, 200);
    let (hint, _, _) = decode(&body);
    assert_eq!(hint.id, ap.ap_id);
}

#[test]
fn http_get_gives_up_on_a_black_holed_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let addr = listener.local_addr().expect("listener addr");
    std::thread::spawn(move || {
        // Accept, then never answer: the client's whole-request deadline has
        // to fire instead of waiting for the OS to give up.
        let _held = listener.accept();
        std::thread::sleep(Duration::from_secs(10));
    });
    let started = Instant::now();
    let err = http_get(
        &format!("http://{addr}{AP_HINT_PATH}"),
        Duration::from_millis(400),
    )
    .expect_err("black-holed GET must time out");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
    assert!(started.elapsed() < Duration::from_secs(5), "{err}");
}
