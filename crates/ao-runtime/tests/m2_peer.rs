//! Peering (§10.5) and reflexive address observation (§2.1) on real QUIC.

use std::time::Duration;

use ao_core::identity::DeviceCert;
use ao_core::peer::ApInvite;
use ao_runtime::{IrohAp, IrohWire};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn ap(seed: u8, http: &[String]) -> IrohAp {
    IrohAp::start(
        SigningKey::from_bytes(&[seed; 32]),
        Some("127.0.0.1:0".parse().unwrap()),
        &[],
        http,
        None,
        Some(NOW),
    )
    .expect("bind quic loopback")
}

fn device_cert(identity_seed: u8, device_seed: u8) -> DeviceCert {
    let identity = SigningKey::from_bytes(&[identity_seed; 32]);
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let mut cert = DeviceCert {
        identity_pub: identity.verifying_key().to_bytes(),
        device_pub: device.verifying_key().to_bytes(),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(&identity).expect("sign certificate");
    cert
}

/// Two access points pair by presenting an `ap_invite`; both sides end up with
/// the other's endpoint hint, and `ap_unpeer` removes both.
#[test]
fn ap_peer_join_and_unpeer() {
    let a_key = SigningKey::from_bytes(&[77u8; 32]);
    let b_key = SigningKey::from_bytes(&[78u8; 32]);
    let a = ap(77, &["https://a.example".to_string()]);
    let b = ap(78, &["https://b.example".to_string()]);
    assert_eq!(a.ap_id, a_key.verifying_key().to_bytes());
    assert_eq!(b.ap_id, b_key.verifying_key().to_bytes());

    let invite = ApInvite::new(&a_key, b.ap_id, NOW + 600, 1, [9u8; 32]);
    let link = invite.to_link().unwrap();
    let paired = b.join_peer(&link, &a.endpoint_bytes()).expect("join");
    assert_eq!(paired, a.ap_id, "join returns the inviter's ap_id");

    let ha = b.peer_hint(&a.ap_id).expect("b holds a's hint");
    assert_eq!(ha.http, ["https://a.example"]);
    assert!(ha.verify(NOW + 1).is_ok());
    let hb = a.peer_hint(&b.ap_id).expect("a holds b's hint");
    assert_eq!(hb.http, ["https://b.example"]);

    b.unpeer(&a.endpoint_bytes()).expect("unpeer");
    assert!(a.peer_hint(&b.ap_id).is_none(), "a forgot b");
    assert!(b.peer_hint(&a.ap_id).is_none(), "b forgot a");
}

/// The invite is only usable once when `max_uses` is 1.
#[test]
fn open_invite_is_use_counted() {
    let a_key = SigningKey::from_bytes(&[66u8; 32]);
    let a = ap(66, &[]);
    let b = ap(67, &[]);
    let c = ap(68, &[]);

    let invite = ApInvite::new(&a_key, [0u8; 32], NOW + 600, 1, [3u8; 32]);
    let link = invite.to_link().unwrap();
    b.join_peer(&link, &a.endpoint_bytes()).expect("first use");
    assert!(c.join_peer(&link, &a.endpoint_bytes()).is_err(), "quota");
}

/// `observe` answers with the address the access point sees for this client.
#[test]
fn observe_reports_the_client_udp_address() {
    let access = ap(1, &[]);
    let wire = IrohWire::new(&SigningKey::from_bytes(&[22u8; 32])).expect("client endpoint");
    let cert = device_cert(2, 22);

    let observed = wire
        .observe(&access.endpoint_bytes(), &cert)
        .expect("observe");
    let local = wire.local_addrs();
    assert!(
        local.iter().any(|a| a.port() == observed.port()),
        "observed {observed:?} must be one of the client sockets {local:?}"
    );
}

/// A punch is an ordinary connect aimed at a peer address; on loopback it must
/// succeed and leave no connection behind.
#[test]
fn punch_reaches_a_direct_address() {
    let access = ap(1, &[]);
    let wire = IrohWire::new(&SigningKey::from_bytes(&[11u8; 32])).expect("client endpoint");
    wire.punch(&access.endpoint_bytes(), Duration::from_secs(2))
        .expect("punch");
}
