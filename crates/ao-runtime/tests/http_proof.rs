//! HTTP entry possession proof (§2.2.1): challenge, proof, replay and tamper.

use ao_core::identity::DeviceCert;
use ao_runtime::wire::{Challenge, Frame, Hello, Proof, CHALLENGE};
use ao_runtime::IrohAp;
use ao_transport::{decode_frames, encode_frames, MAX_FRAME};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn ap() -> IrohAp {
    IrohAp::start(
        SigningKey::from_bytes(&[1u8; 32]),
        Some("127.0.0.1:0".parse().unwrap()),
        &[],
        &[],
        None,
        Some(NOW),
    )
    .expect("bind quic loopback")
}

fn device(identity_seed: u8, device_seed: u8) -> (DeviceCert, SigningKey) {
    let identity = SigningKey::from_bytes(&[identity_seed; 32]);
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let mut cert = DeviceCert {
        identity_pub: identity.verifying_key().to_bytes(),
        device_pub: device.verifying_key().to_bytes(),
        scope: 0,
        not_before: NOW - 300,
        not_after: NOW + 3_600,
        sig: [0; 64],
    };
    cert.sign(&identity).unwrap();
    (cert, device)
}

fn hello(cert: &DeviceCert) -> Vec<u8> {
    Hello {
        device_cert: cert.to_bytes().unwrap(),
    }
    .to_frame()
    .unwrap()
    .encode()
    .unwrap()
}

fn proof_frame(
    device: &SigningKey,
    ref_kind: u64,
    reference: Vec<u8>,
    body_hash: [u8; 32],
) -> Vec<u8> {
    let mut proof = Proof {
        ref_kind,
        reference,
        timestamp: NOW,
        body_hash,
        sig: [0; 64],
    };
    proof.sign(device).unwrap();
    proof.to_frame().unwrap().encode().unwrap()
}

fn unknown_frame() -> Vec<u8> {
    // Any business frame will do: the proof is checked first.
    Frame {
        kind: 99,
        body: vec![],
    }
    .encode()
    .unwrap()
}

fn first_frame(reply: &[u8]) -> Frame {
    let frames = decode_frames(reply, MAX_FRAME).unwrap();
    Frame::decode(&frames[0]).unwrap()
}

fn error_code(reply: &[u8]) -> u64 {
    let frame = first_frame(reply);
    assert_eq!(
        frame.kind,
        ao_runtime::wire::ERROR,
        "expected an error frame"
    );
    ao_runtime::wire::ErrorReply::from_frame(&frame)
        .unwrap()
        .code
}

#[test]
fn hello_without_proof_only_gets_a_challenge() {
    let ap = ap();
    let (cert, _) = device(2, 3);
    let reply = ap.handle_frames(&encode_frames(&[hello(&cert)]));
    let frame = first_frame(&reply);
    assert_eq!(frame.kind, CHALLENGE);
    let challenge = Challenge::from_frame(&frame).unwrap();
    assert_eq!(challenge.ap_id, ap.ap_id);
    assert_eq!(challenge.ap_time, NOW);
}

#[test]
fn challenge_is_signed_by_the_access_point_identity() {
    let ap = ap();
    let (cert, _) = device(2, 3);
    let frame = first_frame(&ap.handle_frames(&encode_frames(&[hello(&cert)])));
    let challenge = Challenge::from_frame(&frame).unwrap();

    assert_eq!(challenge.ap_id, ap.ap_id);
    assert_ne!(
        challenge.sig, [0u8; 64],
        "the HTTP server identity must be verifiable, not TOFU (§16 G12)"
    );
    assert!(
        challenge.verify(&ap.ap_id),
        "sig verifies under the ap_id the access point advertises"
    );
    // A different key cannot stand in for the access point.
    let impostor = SigningKey::from_bytes(&[4u8; 32])
        .verifying_key()
        .to_bytes();
    assert!(!challenge.verify(&impostor));
    // Tampering with a signed field breaks the signature.
    let mut moved = challenge.clone();
    moved.ap_time += 1;
    assert!(!moved.verify(&ap.ap_id));
}

#[test]
fn proof_signed_by_another_key_is_rejected() {
    let ap = ap();
    let (cert, _) = device(2, 3);
    let challenge = Challenge::from_frame(&first_frame(
        &ap.handle_frames(&encode_frames(&[hello(&cert)])),
    ))
    .unwrap();

    let business = unknown_frame();
    let body_hash: [u8; 32] = sha256(&encode_frames(std::slice::from_ref(&business)));
    let wrong = SigningKey::from_bytes(&[9u8; 32]);
    let proof = proof_frame(&wrong, 0, challenge.nonce.to_vec(), body_hash);

    let reply = ap.handle_frames(&encode_frames(&[hello(&cert), proof, business]));
    assert_eq!(error_code(&reply), 0x19);
}

#[test]
fn tampered_body_is_rejected() {
    let ap = ap();
    let (cert, device) = device(2, 3);
    let challenge = Challenge::from_frame(&first_frame(
        &ap.handle_frames(&encode_frames(&[hello(&cert)])),
    ))
    .unwrap();

    let signed = unknown_frame();
    let sent = {
        let mut f = Frame::decode(&signed).unwrap();
        f.kind = 98;
        f.encode().unwrap()
    };
    let body_hash: [u8; 32] = sha256(&encode_frames(std::slice::from_ref(&signed)));
    let proof = proof_frame(&device, 0, challenge.nonce.to_vec(), body_hash);

    let reply = ap.handle_frames(&encode_frames(&[hello(&cert), proof, sent]));
    assert_eq!(error_code(&reply), 0x19);
}

#[test]
fn a_nonce_cannot_be_reused() {
    let ap = ap();
    let (cert, device) = device(2, 3);
    let challenge = Challenge::from_frame(&first_frame(
        &ap.handle_frames(&encode_frames(&[hello(&cert)])),
    ))
    .unwrap();

    let business = unknown_frame();
    let body_hash: [u8; 32] = sha256(&encode_frames(std::slice::from_ref(&business)));
    let proof = proof_frame(&device, 0, challenge.nonce.to_vec(), body_hash);
    let body = encode_frames(&[hello(&cert), proof.clone(), business.clone()]);

    // First use consumes the nonce and yields a ticket; the business frame is
    // unknown, but that is after the proof check.
    let reply = ap.handle_frames(&body);
    let frames = decode_frames(&reply, MAX_FRAME).unwrap();
    assert_eq!(
        Frame::decode(&frames[0]).unwrap().kind,
        ao_runtime::wire::TICKET
    );

    // Second use of the same nonce is a bad proof.
    let reply = ap.handle_frames(&body);
    assert_eq!(error_code(&reply), 0x19);
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}
