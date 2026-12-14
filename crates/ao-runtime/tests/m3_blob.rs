//! M3 acceptance: media objects over the real transport (§9.3, frames 32–34).
//!
//! A blob travels as a sequence of §2.4 chunks at contiguous offsets, because
//! one frame is capped at 8 MiB while an object may be 64 MiB. These tests prove
//! the sequence over QUIC on `ao/blob/0`: 20 MiB round-trips byte-identically,
//! the exact chunk boundary and one byte either side all round-trip, an
//! interrupted upload is never readable, and holes/reorderings are refused with
//! `0x1b` instead of silently producing a broken object.
//!
//! The object is opaque to the access point: the address is over the plaintext
//! while the stored bytes are the client's ciphertext.

use ao_core::blob::{BLOB_CHUNK_BYTES, BLOB_CHUNK_OVERHEAD};
use ao_core::identity::DeviceCert;
use ao_core::wire::{BlobGet, BlobPut};
use ao_runtime::{IrohAp, IrohWire, Wire};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_000_000;

fn ap(seed: u8) -> IrohAp {
    IrohAp::start(
        SigningKey::from_bytes(&[seed; 32]),
        Some("127.0.0.1:0".parse().unwrap()),
        &[],
        &[],
        None,
        Some(NOW),
    )
    .expect("bind quic loopback")
}

/// A device certificate binding this client to the endpoint identity it dials
/// with (§3.2: the QUIC endpoint id is the device key).
fn cert(identity_seed: u8, device_seed: u8) -> DeviceCert {
    let identity = SigningKey::from_bytes(&[identity_seed; 32]);
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let mut cert = DeviceCert {
        identity_pub: identity.verifying_key().to_bytes(),
        device_pub: device.verifying_key().to_bytes(),
        scope: 0,
        not_before: NOW - 300,
        not_after: NOW + 86_400,
        sig: [0; 64],
    };
    cert.sign(&identity).expect("sign cert");
    cert
}

/// Deterministic payload of any length; a literal this size would bloat the
/// test binary.
fn payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = 0x2545_f491_4f6c_dd1du64;
    while out.len() < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Upload one object the way the client does: chunk by chunk, in order.
fn put_all<W: Wire>(wire: &W, endpoint: &[u8], cert: &DeviceCert, body: &[u8]) {
    let object_hash = ao_core::object_hash(body);
    for chunk in BlobPut::chunks(&object_hash, body) {
        wire.blob_put(endpoint, cert, &chunk)
            .unwrap_or_else(|e| panic!("chunk at {} failed: {e}", chunk.offset));
    }
}

/// Fetch one object the way the client does: offsets from 0 until `last`.
fn get_all<W: Wire>(
    wire: &W,
    endpoint: &[u8],
    cert: &DeviceCert,
    object_hash: &[u8; 32],
) -> Vec<u8> {
    let mut offset = 0u64;
    let mut out = Vec::new();
    loop {
        let reply = wire
            .blob_get(
                endpoint,
                cert,
                &BlobGet {
                    object_hash: *object_hash,
                    offset,
                },
            )
            .expect("chunk fetch");
        assert_eq!(
            reply.offset, offset,
            "the access point answers the asked offset"
        );
        out.extend_from_slice(&reply.body);
        if reply.last {
            assert_eq!(out.len() as u64, reply.total);
            return out;
        }
        assert!(
            !reply.body.is_empty(),
            "a chunk that is not last must carry bytes"
        );
        offset += reply.body.len() as u64;
    }
}

#[test]
fn the_frame_cap_and_the_transport_agree() {
    // One source of truth for §2.4: the protocol constant and the transport's
    // copy must stay equal, and the chunk must leave exactly the envelope.
    assert_eq!(ao_transport::MAX_FRAME, ao_core::wire::MAX_FRAME_BYTES);
    assert_eq!(
        ao_core::wire::MAX_FRAME_BYTES,
        BLOB_CHUNK_BYTES + BLOB_CHUNK_OVERHEAD
    );
}

#[test]
fn blob_chunks_roundtrip_twenty_mib_and_unknown_is_0x14() {
    let ap = ap(1);
    let device = SigningKey::from_bytes(&[0x22; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x11, 0x22);
    let endpoint = ap.endpoint_bytes();

    // 20 MiB: three chunks, well above the 8 MiB frame cap that used to make
    // this impossible.
    let body = payload(20 * 1024 * 1024);
    let object_hash = ao_core::object_hash(&body);
    assert_eq!(
        BlobPut::chunks(&object_hash, &body).count(),
        3,
        "20 MiB must need three chunks"
    );

    put_all(&wire, &endpoint, &cert, &body);
    let stored = get_all(&wire, &endpoint, &cert, &object_hash);
    assert_eq!(sha(&stored), sha(&body), "SHA256 must match byte for byte");
    assert_eq!(stored.len(), 20 * 1024 * 1024);

    // An address the access point never stored answers 0x14.
    let err = wire
        .blob_get(
            &endpoint,
            &cert,
            &BlobGet {
                object_hash: [0xee; 32],
                offset: 0,
            },
        )
        .expect_err("unknown object must fail");
    assert!(
        err.to_string().contains("0x14"),
        "expected 0x14 BLOB_HASH_MISMATCH, got: {err}"
    );
}

#[test]
fn exact_chunk_boundary_and_one_byte_either_side_roundtrip() {
    let ap = ap(2);
    let device = SigningKey::from_bytes(&[0x23; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x12, 0x23);
    let endpoint = ap.endpoint_bytes();

    for (size, chunks) in [
        (BLOB_CHUNK_BYTES - 1, 1),
        (BLOB_CHUNK_BYTES, 1),
        (BLOB_CHUNK_BYTES + 1, 2),
        (BLOB_CHUNK_BYTES * 2, 2),
        (BLOB_CHUNK_BYTES * 2 + 1, 3),
    ] {
        let body = payload(size);
        let object_hash = ao_core::object_hash(&body);
        assert_eq!(BlobPut::chunks(&object_hash, &body).count(), chunks);
        put_all(&wire, &endpoint, &cert, &body);
        let stored = get_all(&wire, &endpoint, &cert, &object_hash);
        assert_eq!(sha(&stored), sha(&body), "size {size} must survive intact");
    }
}

#[test]
fn an_interrupted_upload_is_never_readable_and_a_restart_completes_it() {
    let ap = ap(3);
    let device = SigningKey::from_bytes(&[0x24; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x13, 0x24);
    let endpoint = ap.endpoint_bytes();

    let body = payload(BLOB_CHUNK_BYTES + 4000);
    let object_hash = ao_core::object_hash(&body);
    let chunks: Vec<BlobPut> = BlobPut::chunks(&object_hash, &body).collect();
    assert_eq!(chunks.len(), 2);

    // The connection drops after the first chunk: the object must not exist.
    wire.blob_put(&endpoint, &cert, &chunks[0])
        .expect("first chunk");
    let err = wire
        .blob_get(
            &endpoint,
            &cert,
            &BlobGet {
                object_hash,
                offset: 0,
            },
        )
        .expect_err("a half upload must not be readable");
    assert!(
        err.to_string().contains("0x14"),
        "half an object is not an object: {err}"
    );

    // The retry restarts at offset 0 — the behaviour the client relies on — and
    // a repeated first chunk is harmless on the way.
    wire.blob_put(&endpoint, &cert, &chunks[0])
        .expect("restart");
    wire.blob_put(&endpoint, &cert, &chunks[0])
        .expect("duplicate chunk");
    wire.blob_put(&endpoint, &cert, &chunks[1])
        .expect("last chunk");
    assert_eq!(get_all(&wire, &endpoint, &cert, &object_hash), body);
}

#[test]
fn a_hole_is_refused_and_leaves_no_object_behind() {
    let ap = ap(4);
    let device = SigningKey::from_bytes(&[0x25; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x14, 0x25);
    let endpoint = ap.endpoint_bytes();

    let body = payload(BLOB_CHUNK_BYTES * 2 + 100);
    let object_hash = ao_core::object_hash(&body);
    let chunks: Vec<BlobPut> = BlobPut::chunks(&object_hash, &body).collect();
    assert_eq!(chunks.len(), 3);

    wire.blob_put(&endpoint, &cert, &chunks[0])
        .expect("first chunk");
    // Skip the middle chunk: the access point must refuse, not append.
    let err = wire
        .blob_put(&endpoint, &cert, &chunks[2])
        .expect_err("a hole must be refused");
    assert!(
        err.to_string().contains("0x1b"),
        "expected 0x1b BLOB_CHUNK_GAP, got: {err}"
    );

    // The refused transfer left nothing fetchable.
    let err = wire
        .blob_get(
            &endpoint,
            &cert,
            &BlobGet {
                object_hash,
                offset: 0,
            },
        )
        .expect_err("no object after a hole");
    assert!(err.to_string().contains("0x14"), "got: {err}");
}

#[test]
fn a_reordered_first_chunk_is_refused_and_a_wrong_total_is_refused() {
    let ap = ap(5);
    let device = SigningKey::from_bytes(&[0x26; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x15, 0x26);
    let endpoint = ap.endpoint_bytes();

    let body = payload(BLOB_CHUNK_BYTES + 100);
    let object_hash = ao_core::object_hash(&body);

    // Nothing received yet, and the first chunk starts at an offset > 0.
    let reordered = BlobPut {
        object_hash,
        body: body[BLOB_CHUNK_BYTES..].to_vec(),
        offset: BLOB_CHUNK_BYTES as u64,
        total: body.len() as u64,
        last: true,
    };
    let err = wire
        .blob_put(&endpoint, &cert, &reordered)
        .expect_err("a reordered chunk must be refused");
    assert!(err.to_string().contains("0x1b"), "got: {err}");

    // A total that contradicts what is already assembled: the head chunk lands,
    // then the next chunk claims a different total.
    let chunks: Vec<BlobPut> = BlobPut::chunks(&object_hash, &body).collect();
    wire.blob_put(&endpoint, &cert, &chunks[0])
        .expect("honest first chunk");
    let mut lying = chunks[1].clone();
    lying.total += 10;
    lying.last = false;
    let err = wire
        .blob_put(&endpoint, &cert, &lying)
        .expect_err("an unstable total must be refused");
    assert!(err.to_string().contains("0x1b"), "got: {err}");
    let err = wire
        .blob_get(
            &endpoint,
            &cert,
            &BlobGet {
                object_hash,
                offset: 0,
            },
        )
        .expect_err("nothing stored");
    assert!(err.to_string().contains("0x14"), "got: {err}");

    // The honest sequence still lands.
    put_all(&wire, &endpoint, &cert, &body);
    assert_eq!(get_all(&wire, &endpoint, &cert, &object_hash), body);
}

#[test]
fn re_uploading_an_address_never_replaces_stored_bytes() {
    let ap = ap(6);
    let device = SigningKey::from_bytes(&[0x27; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x16, 0x27);
    let endpoint = ap.endpoint_bytes();

    let body = payload(BLOB_CHUNK_BYTES + 500);
    let object_hash = ao_core::object_hash(&body);
    put_all(&wire, &endpoint, &cert, &body);

    // A second upload of the same address with different bytes: the first writer
    // wins (§9.3), the acknowledgement still comes back.
    let other = payload(BLOB_CHUNK_BYTES + 700);
    for chunk in BlobPut::chunks(&object_hash, &other) {
        wire.blob_put(&endpoint, &cert, &chunk)
            .expect("re-upload acknowledged");
    }
    assert_eq!(get_all(&wire, &endpoint, &cert, &object_hash), body);
}

#[test]
fn blob_chunks_round_trip_over_the_http_entry() {
    // The HTTP entry (§2.2) is the public carrier when QUIC cannot be dialled.
    // A chunked object must cross it too, since the desktop falls back to it.
    use ao_runtime::{spawn_http, HttpWire};
    use std::sync::Arc;

    let ap = Arc::new(ap(7));
    let addr = spawn_http("127.0.0.1:0".parse().unwrap(), ap).expect("spawn http entry");
    let url = format!("http://{addr}/ao").into_bytes();
    let device = SigningKey::from_bytes(&[0x2a; 32]);
    let wire = HttpWire::new(&device).expect("client endpoint");
    let cert = cert(0x1a, 0x2a);

    let body = payload(BLOB_CHUNK_BYTES + 5000);
    let object_hash = ao_core::object_hash(&body);
    assert_eq!(BlobPut::chunks(&object_hash, &body).count(), 2);

    put_all(&wire, &url, &cert, &body);
    let stored = get_all(&wire, &url, &cert, &object_hash);
    assert_eq!(sha(&stored), sha(&body), "HTTP chunks must reassemble");

    // A hole over HTTP is refused with the same code as over QUIC.
    let other = payload(BLOB_CHUNK_BYTES * 2 + 10);
    let other_hash = ao_core::object_hash(&other);
    let chunks: Vec<BlobPut> = BlobPut::chunks(&other_hash, &other).collect();
    wire.blob_put(&url, &cert, &chunks[0]).expect("first chunk");
    let err = wire
        .blob_put(&url, &cert, &chunks[2])
        .expect_err("a hole must be refused");
    assert!(err.to_string().contains("0x1b"), "got: {err}");
}
