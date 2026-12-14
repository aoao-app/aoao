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
const CONTACT_CARD: &str = "a6005820db995fe25169d141cab9bbba92baa01f9f2e1ece7df4cb2ac05190f37fcc1f9d01835820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a15820a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a25820a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a30301041a6955b900055840c95f6078351bf370cdaad419e0383fb20d388e487520f5cb01718d7f71579055d02c7cf5fadbeffac125fbb57c988ed809eaaa593a32666acaefdda271d1db020958b3a70001015820db995fe25169d141cab9bbba92baa01f9f2e1ece7df4cb2ac05190f37fcc1f9d026ce5908de78987e794a8e688b703a300582077777777777777777777777777777777777777777777777777777777777777770169696d6167652f706e67021910000480051a6955b9000658401657ee3e0d84e46aa3e5b7f74f37e17d25f60fe422d6a32b903ea9b882387f2decbad0d9e8f336b16a2f70806930de26ef46428321a75b5bf7a3e8957d275201";
/// §6.1 misc key 2: the room's shared name rides inside the owner-signed treaty.
const NAMED_TREATY: &str = "aa0001015820d489e70ccd31c79c7c8cd99140bfd1f5fbd3a1288e429f542be525ddf7808568025820af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d03000481a4005820af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d0100021a6955b900035820af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d0581a2005820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1015820b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b106a600000180021a00015180031864041a00093a800500078008a3001a040000000180026ce591a8e69cabe5be92e6ada50958406f02a18869eccf926fe1b38ea3f69e375d050bbb6104edf6e900e1ffcf6cba34384f073f7cf8e2f6ba171419839511dd49c043ebbe42a99780848f59819f330c";
/// The same room before it was named. misc has no key 2, so a treaty written
/// before the field existed still verifies and re-encodes byte for byte.
const UNNAMED_TREATY: &str = "aa0000015820d489e70ccd31c79c7c8cd99140bfd1f5fbd3a1288e429f542be525ddf7808568025820af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d03000481a4005820af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d0100021a6955b900035820af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d0581a2005820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1015820b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b106a600000180021a00015180031864041a00093a800500078008a2001a040000000180095840f084b0a66153de556043b8baa3f771032e7fba4ef0f0d18c83e50d0e4bac10f3ca073f915f50ee7b0bf62029c0d5484a33beda2352759d654a8df42d3c07e40a";
const MERKLE_ROOT: &str = "ca6b7b3e674ac86c1027b59c87c064fc3bc27b313294c75f83bd05fdd13f0dcf";
const INCLUSION_3: &str = "fca89f57c9f8c8eb4047a7ff9d333acf9e0f3384b20b255bceab0f216dcca267,60a53eed0de87a90c8e59427c59c46253c33a76a09502a51801300927b7e6bdc,f58aaab46122102d66b00c5eb50b13dd763b5f800139b424fda8b1cacae1408a";
/// §5.2 key 4: a reply quoting (writer 0x52…, seq 9). Pinned because a quote
/// changes what a message encodes; dropping or renumbering the key is a
/// wire-format change and must come with a spec revision.
const CONTENT_REPLY: &str = "a20066e5a5bde79a8404a200582052525252525252525252525252525252525252525252525252525252525252520109";
/// §5.2 key 3: a forward of 「原文」 attributed to 「张三」.
const CONTENT_FORWARD: &str = "a20066e58e9fe696870366e5bca0e4b889";
const CONSISTENCY_5_8: &str = "ea9fc1a1b6e191b460d0d6306e3e870c173f39330f13cda1b70cfc72bdc398ba,8f1593cb92f429d9340b9bbc1f0bb122adf8026c42a4a42142e2168931727236,398ebdeb46e179eeffacef4635fd30410954e169b88e22741fa96cffb1022a85,bdd1c5ff55b19cb6b0e7c761bf9a6ccaa27fbbfc07b74f1fabb6e911a0bd2ab3";

fn tree() -> merkle::Tree {
    merkle::Tree::from_data(
        &(0..8)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn contact_card_bytes_match_published_vector() {
    // Field 9 carries a self-signed profile, so this pins both the card format
    // and the fact that a profile is inside the card's signed domain.
    let raw = hex(CONTACT_CARD);
    let card = ao_core::session::ContactCard::from_bytes(&raw).expect("card parses");
    assert_eq!(
        card.to_bytes().unwrap(),
        raw,
        "re-encoding is byte-identical"
    );
    assert!(card.verify().is_ok(), "published card verifies");
    assert_eq!(card.home_ap_endpoints.len(), 3);
    let profile = card.profile().expect("field 9 carries a valid profile");
    assert_eq!(profile.member, card.member);
    assert_eq!(profile.display_name, "名片用户");
    assert!(profile.verify().is_ok());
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

/// §5.2 keys 3/4: the bytes the vector generator published for a quoted reply
/// and a forward. Same inputs as `ao-vectors`' `media_vectors`.
#[test]
fn content_payload_quote_and_forward_match_published_vectors() {
    use ao_core::event::EventRef;
    use ao_core::media::ContentPayload;

    let quote = EventRef {
        writer: [0x52; 32],
        seq: 9,
    };
    let reply = ContentPayload::text("好的")
        .with_quote(quote)
        .to_bytes()
        .unwrap();
    assert_eq!(reply, hex(CONTENT_REPLY));

    let forward = ContentPayload::text("原文")
        .with_forward_from("张三")
        .to_bytes()
        .unwrap();
    assert_eq!(forward, hex(CONTENT_FORWARD));

    // Both decode back to what was written, and neither leaks into the other.
    let back = ContentPayload::from_bytes(&reply);
    assert_eq!(
        back.quote,
        Some(EventRef {
            writer: [0x52; 32],
            seq: 9
        })
    );
    assert!(back.forward_from.is_none());
    let back = ContentPayload::from_bytes(&forward);
    assert_eq!(back.forward_from.as_deref(), Some("张三"));
    assert!(back.quote.is_none());
}

#[test]
fn treaty_room_name_is_inside_the_signed_bytes() {
    let raw = hex(NAMED_TREATY);
    let named = ao_core::treaty::Treaty::from_bytes(&raw).expect("named treaty parses");
    assert_eq!(named.room_name(), "周末徒步");
    assert!(named.verify().is_ok(), "published named treaty verifies");
    assert_eq!(
        named.to_bytes().unwrap(),
        raw,
        "re-encoding is byte-identical"
    );

    let raw = hex(UNNAMED_TREATY);
    let unnamed = ao_core::treaty::Treaty::from_bytes(&raw).expect("unnamed treaty parses");
    assert_eq!(unnamed.room_name(), "");
    assert!(unnamed.verify_genesis().is_ok());
    assert_eq!(
        unnamed.to_bytes().unwrap(),
        raw,
        "an unnamed treaty keeps its pre-name bytes"
    );
}
