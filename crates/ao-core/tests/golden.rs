//! Golden vectors: the byte strings in `docs/vectors-00.txt`.
//!
//! These pin the wire format. A change here is a wire-format change and must
//! come with a spec revision, not just a code edit.

use ao_core::cbor::Value;
use ao_core::{event, merkle};
use ed25519_dalek::SigningKey;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fingerprint(b: &[u8; 32]) -> String {
    hex_of(b)
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const UNSIGNED: &str = "a90001015820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c02070381a20058200909090909090909090909090909090909090909090909090909090909090909010304000541a0061a6955b9000858200303030303030303030303030303030303030303030303030303030303030303095898a6005820fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618015820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c02000300041bffffffffffffffff055840a4953f67bae5ca5d110789e3a0b740bdab10142a32cf233710e94658d70d02e0ce8009ad8e380914df85884cc4f154895ce87b5b6d5170229336bd9adba76a00";
const EVENT_ID: &str = "5336b88a42be813874e0f4c15696b82941f451b1712a36dce161dc2e1ccffaf6";
const SIG: &str = "704a596c88ced884046410c94ba9aef772ecd7f90eef9a7190fcc15fb4094c84e674c35e28ce7501a62f8eab3b23c2b7ca590b36bc90080ee9162d81f7fa8a09";
const MERKLE_ROOT: &str = "ca6b7b3e674ac86c1027b59c87c064fc3bc27b313294c75f83bd05fdd13f0dcf";
const INCLUSION_3: &str = "fca89f57c9f8c8eb4047a7ff9d333acf9e0f3384b20b255bceab0f216dcca267,60a53eed0de87a90c8e59427c59c46253c33a76a09502a51801300927b7e6bdc,f58aaab46122102d66b00c5eb50b13dd763b5f800139b424fda8b1cacae1408a";
const CONSISTENCY_5_8: &str = "ea9fc1a1b6e191b460d0d6306e3e870c173f39330f13cda1b70cfc72bdc398ba,8f1593cb92f429d9340b9bbc1f0bb122adf8026c42a4a42142e2168931727236,398ebdeb46e179eeffacef4635fd30410954e169b88e22741fa96cffb1022a85,bdd1c5ff55b19cb6b0e7c761bf9a6ccaa27fbbfc07b74f1fabb6e911a0bd2ab3";

fn tree() -> merkle::Tree {
    merkle::Tree::from_data(
        &(0..8)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn event_bytes_match_published_vector() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let mut cert = ao_core::identity::DeviceCert {
        identity_pub: [0; 32],
        device_pub: sk.verifying_key().to_bytes(),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(&SigningKey::from_bytes(&[9u8; 32])).unwrap();
    let mut ev = event::Event {
        version: 1,
        writer: [0; 32],
        seq: 7,
        parents: vec![event::EventRef {
            writer: [9; 32],
            seq: 3,
        }],
        kind: 0,
        payload: vec![0xa0],
        client_time: 1_767_225_600,
        scope: [3; 32],
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    ev.sign(&sk).unwrap();
    assert_eq!(ev.unsigned_bytes().unwrap(), hex(UNSIGNED));
    assert_eq!(fingerprint(&ev.id().unwrap()), EVENT_ID);
    assert_eq!(hex_of(&ev.sig), SIG);

    let decoded = event::decode_and_verify(&ev.to_bytes().unwrap()).unwrap();
    assert_eq!(fingerprint(&decoded.id), EVENT_ID);
}

#[test]
fn merkle_root_matches_published_vector() {
    let t = tree();
    assert_eq!(fingerprint(&t.root()), MERKLE_ROOT);
    let proof = t.inclusion_proof(3).unwrap();
    let joined: Vec<String> = proof.iter().map(fingerprint).collect();
    assert_eq!(joined.join(","), INCLUSION_3);
    assert!(merkle::verify_inclusion(
        &t.leaf(3).unwrap(),
        3,
        8,
        &proof,
        &t.root()
    ));
}

#[test]
fn consistency_proof_matches_published_vector() {
    let t = tree();
    let proof = t.consistency_proof(5).unwrap();
    let joined: Vec<String> = proof.iter().map(fingerprint).collect();
    assert_eq!(joined.join(","), CONSISTENCY_5_8);
    let first_root = merkle::mth(&(0..5).map(|i| t.leaf(i).unwrap()).collect::<Vec<_>>());
    assert!(merkle::verify_consistency(
        5,
        8,
        &proof,
        &first_root,
        &t.root()
    ));
}

#[test]
fn published_encoding_sample_decodes() {
    let v = ao_core::cbor::decode(&hex("a300010182181841aa0203")).unwrap();
    assert_eq!(v.get(1).and_then(Value::as_array).unwrap().len(), 2);
}
