//! M1 acceptance on the real transport: iroh/QUIC, three ALPNs available,
//! TLS raw-public-key identity, three access points, one down, reconnection,
//! and home AP migration.
//!
//! Same four criteria as `tests/m1.rs`, but every hop is QUIC. The transport
//! is `presets::Minimal` with direct loopback addresses, which is also what
//! the cluster pods use.

use std::sync::Arc;

use ao_core::credentials::Redirect;
use ao_runtime::{Client, IrohAp, IrohWire};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const T0: u64 = 900_000;
const T1: u64 = 2_000_000;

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

fn client(identity_seed: u8, device_seed: u8) -> Client {
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let wire = Arc::new(IrohWire::new(&device).expect("client endpoint"));
    Client::with_wire(identity_seed, device_seed, NOW, wire)
}

fn msg(n: u8) -> Vec<u8> {
    vec![n, 0xaa]
}

#[test]
fn iroh_m1_single_chat_three_aps_survives_one_down_and_migration() {
    let ap1 = ap(1);
    let ap2 = ap(2);
    let mut ap3 = ap(3);
    let mut b = client(2, 22);
    for h in [&ap1, &ap2, &ap3] {
        let att = b.attachment(h.ap_id, T0, T1).unwrap();
        h.attach(&att).expect("attachment accepted");
    }
    let endpoints = vec![
        ap1.endpoint_bytes(),
        ap2.endpoint_bytes(),
        ap3.endpoint_bytes(),
    ];

    let mut a = client(1, 11);
    let card = b.contact_card(endpoints.clone(), NOW).unwrap();
    let to = card.member;

    // 1. All three APs accept over QUIC; B pulls once.
    for n in 0..3u8 {
        let r = a
            .send(&card.home_ap_endpoints, to, 0, msg(n), NOW, NOW)
            .unwrap();
        assert!(
            r.delivered,
            "message {n} not delivered: {:?}",
            r.per_endpoint
        );
        assert_eq!(r.accepted, 3);
    }
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 3);
    assert_eq!(b.store.len(), 3);

    // 2. One AP down: 2-of-3 still delivers and pulls.
    ap3.stop();
    let r = a.send(&endpoints, to, 0, msg(3), NOW, NOW).unwrap();
    assert!(r.delivered, "2-of-3 must still deliver");
    assert_eq!(r.accepted, 2);
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 1);
    assert_eq!(b.store.len(), 4);

    // 3. Offline window: exactly the missing messages, no duplicates.
    for n in 4..6u8 {
        assert!(
            a.send(&endpoints, to, 0, msg(n), NOW, NOW)
                .unwrap()
                .delivered
        );
    }
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 2);
    assert_eq!(b.store.len(), 6);
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 0, "re-pull must not duplicate");
    assert_eq!(b.store.len(), 6);

    // 4. Home AP migration: B moves to a fourth AP, ap2 leaves a redirect.
    let ap4 = ap(4);
    ap4.attach(&b.attachment(ap4.ap_id, T0, T1).unwrap())
        .unwrap();
    ap1.drop_attachment(&to);
    ap2.drop_attachment(&to);

    let addr4 = ap4.endpoint_bytes();
    let mut red = Redirect {
        version: 0,
        member: to,
        new_ap_endpoint: vec![addr4.clone()],
        issued_at: NOW,
        expires_at: NOW + 30 * 86_400,
        sig: [0; 64],
    };
    red.sign(&SigningKey::from_bytes(&[2u8; 32])).unwrap();
    ap2.leave_redirect(&red).unwrap();

    let stale = vec![ap1.endpoint_bytes(), ap2.endpoint_bytes()];
    let r = a.send(&stale, to, 0, msg(6), NOW, NOW).unwrap();
    assert!(r.delivered, "redirect must rescue stale card delivery");
    assert!(!r.redirects.is_empty());

    let r = b.pull(std::slice::from_ref(&addr4), to, NOW).unwrap();
    assert_eq!(r.applied, 1);
    assert_eq!(b.store.len(), 7);
    let r = b.pull(&[addr4], to, NOW).unwrap();
    assert_eq!(r.applied, 0);

    let writer = b.store.writers().copied().collect::<Vec<_>>();
    assert_eq!(writer.len(), 1);
    assert_eq!(b.store.head(&writer[0]), 7);
}

#[test]
fn iroh_m1_each_single_ap_may_be_down() {
    for down in 0..3usize {
        let mut aps: Vec<IrohAp> = (1..=3u8).map(ap).collect();
        let addrs: Vec<Vec<u8>> = aps.iter().map(|h| h.endpoint_bytes()).collect();
        let mut b = client(2, 22);
        for h in &aps {
            h.attach(&b.attachment(h.ap_id, T0, T1).unwrap()).unwrap();
        }

        let mut victim = aps.remove(down);
        victim.stop();
        assert_eq!(aps.len(), 2);

        let mut a = client(1, 11);
        let to = b.member;
        let r = a.send(&addrs, to, 0, msg(down as u8), NOW, NOW).unwrap();
        assert!(
            r.delivered,
            "down={down}: 2-of-3 must deliver, endpoints={:?}",
            r.per_endpoint
        );
        assert_eq!(r.accepted, 2, "down={down}: exactly two APs accept");

        let r = b.pull(&addrs, to, NOW).unwrap();
        assert_eq!(r.applied, 1, "down={down}: message must be pulled");
    }
}

#[test]
fn iroh_m1_second_device_same_identity() {
    let ap1 = ap(1);
    let mut b1 = client(2, 22);
    let mut b2 = client(2, 23);
    let mut a = client(1, 11);
    for c in [&b1, &b2, &a] {
        ap1.attach(&c.attachment(ap1.ap_id, T0, T1).unwrap())
            .unwrap();
    }
    let eps = vec![ap1.endpoint_bytes()];

    let card = b1.contact_card(eps.clone(), NOW).unwrap();
    let to = card.member;
    assert!(a.send(&eps, to, 0, msg(0), NOW, NOW).unwrap().delivered);

    assert_eq!(b2.pull(&eps, to, NOW).unwrap().applied, 1);
    assert_eq!(b1.pull(&eps, to, NOW).unwrap().applied, 1);

    let a_to = a.member;
    let sent = b2.send(&eps, a_to, 0, msg(9), NOW, NOW).unwrap();
    assert!(sent.delivered);
    assert_eq!(a.pull(&eps, a_to, NOW).unwrap().applied, 1);
    assert_eq!(a.store.len(), 2);
}

#[test]
fn iroh_m1_sender_outage_then_reconnect_no_loss_no_dup() {
    let ap1 = ap(1);
    let mut b = client(2, 22);
    ap1.attach(&b.attachment(ap1.ap_id, T0, T1).unwrap())
        .unwrap();
    let eps = vec![ap1.endpoint_bytes()];
    let mut a = client(1, 11);
    let to = b.member;

    // A dead endpoint id that nobody runs: the push cannot connect.
    let dead_id = {
        let dead = IrohWire::new(&SigningKey::from_bytes(&[99u8; 32])).unwrap();
        dead.endpoint_id().to_vec()
    };

    let r = a.send(&[dead_id], to, 0, msg(1), NOW, NOW).unwrap();
    assert!(!r.delivered);
    assert_eq!(a.store.len(), 1, "sender keeps its own copy");
    let raw = r.raw.clone();

    let r = a.retry(&eps, to, &raw, NOW).unwrap();
    assert!(r.delivered, "retry after outage must deliver");
    let r = a.retry(&eps, to, &raw, NOW).unwrap();
    assert!(r.delivered, "duplicate retry is an idempotent success");

    assert_eq!(b.pull(&eps, to, NOW).unwrap().applied, 1);
    assert_eq!(b.store.len(), 1, "no duplicate on the receiver");
    assert_eq!(a.store.len(), 1, "retry does not append locally");
}

/// Credentials must carry the published (external) UDP address, and must not
/// carry any relay URL — reachability is direct.
#[test]
fn advertised_address_is_built_from_external() {
    let external: Vec<std::net::SocketAddr> = vec!["203.0.113.7:7000".parse().unwrap()];
    let ap = IrohAp::start(
        SigningKey::from_bytes(&[77u8; 32]),
        Some("127.0.0.1:0".parse().unwrap()),
        &external,
        &[],
        None,
        Some(NOW),
    )
    .expect("bind quic loopback");

    let addr = ao_transport::decode_addr(&ap.endpoint_bytes()).expect("decode advertised");
    assert_eq!(addr.relay_urls().count(), 0, "no relay URL in credentials");
    assert!(
        addr.ip_addrs().any(|a| a == &external[0]),
        "external address must be advertised: {:?}",
        ap.endpoint_bytes()
    );
}

/// The HTTP entry (§2.2) must accept exactly the same frames as QUIC.
#[test]
fn http_entry_matches_the_quic_path() {
    use ao_runtime::{spawn_http, HttpWire};

    let ap1 = ap(1);
    let mut b = Client::with_wire(
        2,
        22,
        NOW,
        Arc::new(IrohWire::new(&SigningKey::from_bytes(&[22u8; 32])).unwrap()),
    );
    ap1.attach(&b.attachment(ap1.ap_id, T0, T1).unwrap())
        .unwrap();
    let eps = vec![ap1.endpoint_bytes()];
    let to = b.member;

    let ap1 = Arc::new(ap1);
    let addr = spawn_http("127.0.0.1:0".parse().unwrap(), ap1.clone()).unwrap();
    let url = format!("http://{addr}/ao").into_bytes();

    let mut a = Client::with_wire(
        1,
        11,
        NOW,
        Arc::new(HttpWire::new(&SigningKey::from_bytes(&[11u8; 32])).unwrap()),
    );
    let r1 = a
        .send(std::slice::from_ref(&url), to, 0, msg(1), NOW, NOW)
        .unwrap();
    assert_eq!(r1.accepted, 1, "{:?}", r1.errors);
    let r2 = a.send(&[url], to, 1, msg(2), NOW, NOW).unwrap();
    assert_eq!(r2.accepted, 1, "{:?}", r2.errors);

    // The access point still answers on QUIC; both paths hit the same core.
    assert_eq!(b.pull(&eps, to, NOW).unwrap().applied, 2);
}
#[test]
fn routing_wire_sends_urls_over_http_and_ids_over_quic() {
    use ao_runtime::{spawn_http, RoutingWire};

    let ap1 = ap(1);
    let mut b = client(2, 22);
    ap1.attach(&b.attachment(ap1.ap_id, T0, T1).unwrap())
        .unwrap();
    let eps = vec![ap1.endpoint_bytes()];
    let to = b.member;

    let ap1 = Arc::new(ap1);
    let addr = spawn_http("127.0.0.1:0".parse().unwrap(), ap1.clone()).unwrap();
    let url = format!("http://{addr}/ao").into_bytes();

    let mut a = Client::with_wire(
        1,
        11,
        NOW,
        Arc::new(RoutingWire::new(&SigningKey::from_bytes(&[11u8; 32])).unwrap()),
    );
    a.send(&eps, to, 0, msg(1), NOW, NOW).unwrap(); // QUIC entry
    a.send(&[url], to, 1, msg(2), NOW, NOW).unwrap(); // HTTP entry
    assert_eq!(b.pull(&eps, to, NOW).unwrap().applied, 2);
}

#[test]
fn repeated_pushes_reuse_one_connection() {
    let ap1 = ap(1);
    let b_wire = Arc::new(IrohWire::new(&SigningKey::from_bytes(&[22u8; 32])).unwrap());
    let mut b = Client::with_wire(2, 22, NOW, b_wire);
    ap1.attach(&b.attachment(ap1.ap_id, T0, T1).unwrap())
        .unwrap();
    let eps = vec![ap1.endpoint_bytes()];
    let to = b.member;

    let a_wire = Arc::new(IrohWire::new(&SigningKey::from_bytes(&[11u8; 32])).unwrap());
    let mut a = Client::with_wire(1, 11, NOW, a_wire.clone());
    a.send(&eps, to, 0, msg(1), NOW, NOW).unwrap();
    a.send(&eps, to, 1, msg(2), NOW, NOW).unwrap();

    assert_eq!(
        a_wire.connect_count(),
        1,
        "second push must reuse the connection"
    );
    assert_eq!(b.pull(&eps, to, NOW).unwrap().applied, 2);
}
