//! M3 acceptance: media objects over the real transport (§9.3, frames 32–34).
//!
//! A 2 MiB object is uploaded to an access point over QUIC on `ao/blob/0` and
//! fetched back byte-identical. An unknown address answers `0x14`. The object
//! is opaque to the access point: the address is over the plaintext while the
//! stored bytes are the client's ciphertext.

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

/// Deterministic 2 MiB payload; a literal this size would bloat the test.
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

#[test]
fn blob_put_get_roundtrips_two_mib_and_unknown_is_0x14() {
    let ap = ap(1);
    let device = SigningKey::from_bytes(&[0x22; 32]);
    let wire = IrohWire::new(&device).expect("client endpoint");
    let cert = cert(0x11, 0x22);
    let endpoint = ap.endpoint_bytes();

    let plaintext = payload(2 * 1024 * 1024);
    // The access point stores ciphertext; this test only proves the bytes
    // survive the round trip, so any opaque body works.
    let body = plaintext.clone();
    let object_hash = ao_core::object_hash(&plaintext);

    wire.blob_put(
        &endpoint,
        &cert,
        &BlobPut {
            object_hash,
            body: body.clone(),
        },
    )
    .expect("blob put over QUIC");

    let stored = wire
        .blob_get(&endpoint, &cert, &BlobGet { object_hash })
        .expect("blob get over QUIC");
    assert_eq!(sha(&stored), sha(&body), "SHA256 must match byte for byte");
    assert_eq!(stored.len(), 2 * 1024 * 1024);

    // An address the access point never stored answers 0x14.
    let err = wire
        .blob_get(
            &endpoint,
            &cert,
            &BlobGet {
                object_hash: [0xee; 32],
            },
        )
        .expect_err("unknown object must fail");
    assert!(
        err.to_string().contains("0x14"),
        "expected 0x14 BLOB_HASH_MISMATCH, got: {err}"
    );

    // Re-uploading the same address must not replace the stored bytes.
    wire.blob_put(
        &endpoint,
        &cert,
        &BlobPut {
            object_hash,
            body: b"different".to_vec(),
        },
    )
    .expect("re-upload acknowledged");
    let stored = wire
        .blob_get(&endpoint, &cert, &BlobGet { object_hash })
        .unwrap();
    assert_eq!(stored, body, "first write wins");
}
