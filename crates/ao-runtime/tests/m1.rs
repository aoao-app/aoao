//! M1 acceptance: two-party session, three access points, one unavailable,
//! reconnection without loss or duplication, and home AP migration.

use std::net::SocketAddr;

use ao_core::credentials::Redirect;
use ao_runtime::client::endpoint_bytes;
use ao_runtime::{start_ap, ApHandle, Client};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const T0: u64 = 900_000;
const T1: u64 = 2_000_000;

fn ap(seed: u8) -> ApHandle {
    start_ap(SigningKey::from_bytes(&[seed; 32]), NOW).expect("bind loopback")
}

fn ep(addr: SocketAddr) -> Vec<u8> {
    endpoint_bytes(addr)
}

fn msg(n: u8) -> Vec<u8> {
    vec![n, 0xaa]
}

#[test]
fn m1_single_chat_three_aps_survives_one_down_and_migration() {
    // Three access points; the recipient attaches to all of them.
    let ap1 = ap(1);
    let ap2 = ap(2);
    let ap3 = ap(3);
    let b = Client::new(2, 22, NOW);
    for h in [&ap1, &ap2, &ap3] {
        let att = b.attachment(h.ap_id, T0, T1).unwrap();
        h.attach(&att).expect("attachment accepted");
    }
    let endpoints = vec![ep(ap1.addr), ep(ap2.addr), ep(ap3.addr)];

    // Sender A knows B's card (three entry access points).
    let mut a = Client::new(1, 11, NOW);
    let card = b.contact_card(endpoints.clone(), NOW).unwrap();
    let to = card.member;

    // 1. First messages: all three APs accept, B pulls them once.
    for n in 0..3u8 {
        let r = a
            .send(&card.home_ap_endpoints, to, 0, msg(n), NOW, NOW)
            .unwrap();
        assert!(r.delivered, "message {n} not delivered");
        assert_eq!(r.accepted, 3);
    }
    let mut b = b;
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 3);
    assert_eq!(b.store.len(), 3);

    // 2. One AP becomes unreachable: 2-of-3 still delivers, pull still works.
    ap3.stop();
    let r = a.send(&endpoints, to, 0, msg(3), NOW, NOW).unwrap();
    assert!(r.delivered, "2-of-3 must still deliver");
    assert_eq!(r.accepted, 2);
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 1);
    assert_eq!(b.store.len(), 4);

    // 3. Offline window (time simulated): the receiver does not pull while
    //    more messages arrive; on reconnect it gets exactly the missing ones
    //    and a second pull changes nothing.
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

    // 4. Home AP migration: B moves to a fourth AP, leaves a redirect at ap2,
    //    and drops the old attachments. A's card is stale, so only the
    //    redirect makes delivery possible.
    let ap4 = ap(4);
    ap4.attach(&b.attachment(ap4.ap_id, T0, T1).unwrap())
        .unwrap();
    ap1.drop_attachment(&to);
    ap2.drop_attachment(&to);

    let addr4 = ep(ap4.addr);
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

    let stale = vec![ep(ap1.addr), ep(ap2.addr)];
    let r = a.send(&stale, to, 0, msg(6), NOW, NOW).unwrap();
    assert!(r.delivered, "redirect must rescue stale card delivery");
    assert!(!r.redirects.is_empty());

    let r = b.pull(std::slice::from_ref(&addr4), to, NOW).unwrap();
    assert_eq!(r.applied, 1);
    assert_eq!(b.store.len(), 7);
    let r = b.pull(&[addr4], to, NOW).unwrap();
    assert_eq!(r.applied, 0);

    // Every event is present exactly once, and seq is contiguous per writer.
    let writer = b.store.writers().copied().collect::<Vec<_>>();
    assert_eq!(writer.len(), 1);
    assert_eq!(b.store.head(&writer[0]), 7);
}

#[test]
fn m1_each_single_ap_may_be_down() {
    for down in 0..3usize {
        let mut aps: Vec<ApHandle> = (1..=3u8).map(ap).collect();
        let addrs: Vec<Vec<u8>> = aps.iter().map(|h| ep(h.addr)).collect();
        let b = Client::new(2, 22, NOW);
        for h in &aps {
            h.attach(&b.attachment(h.ap_id, T0, T1).unwrap()).unwrap();
        }

        // Take down one access point, whatever its position.
        let victim = aps.remove(down);
        victim.stop();
        assert_eq!(aps.len(), 2);

        let mut a = Client::new(1, 11, NOW);
        let mut b = b;
        let to = b.member;
        let r = a.send(&addrs, to, 0, msg(down as u8), NOW, NOW).unwrap();
        assert!(
            r.delivered,
            "down={down}: 2-of-3 must deliver, endpoints={:?}",
            r.per_endpoint
        );
        assert_eq!(
            r.accepted, 2,
            "down={down}: exactly two APs accept, endpoints={:?}",
            r.per_endpoint
        );

        let r = b.pull(&addrs, to, NOW).unwrap();
        assert_eq!(r.applied, 1, "down={down}: message must be pulled");
    }
}

#[test]
fn m1_second_device_same_identity() {
    let ap1 = ap(1);
    // Two devices of the same identity (seed 2), plus the peer (seed 1).
    let mut b1 = Client::new(2, 22, NOW);
    let mut b2 = Client::new(2, 23, NOW);
    let mut a = Client::new(1, 11, NOW);
    for c in [&b1, &b2, &a] {
        ap1.attach(&c.attachment(ap1.ap_id, T0, T1).unwrap())
            .unwrap();
    }
    let eps = vec![ep(ap1.addr)];

    // A -> identity B: both devices are the same recipient.
    let card = b1.contact_card(eps.clone(), NOW).unwrap();
    let to = card.member;
    assert!(a.send(&eps, to, 0, msg(0), NOW, NOW).unwrap().delivered);

    // The second device pulls the same delivery independently.
    assert_eq!(b2.pull(&eps, to, NOW).unwrap().applied, 1);
    assert_eq!(b1.pull(&eps, to, NOW).unwrap().applied, 1);

    // B's second device sends back; A (attached at the same AP) receives it.
    let a_to = a.member;
    let sent = b2.send(&eps, a_to, 0, msg(9), NOW, NOW).unwrap();
    assert!(sent.delivered);
    assert_eq!(a.pull(&eps, a_to, NOW).unwrap().applied, 1);
    assert_eq!(a.store.len(), 2); // own send + B2's message
}

#[test]
fn m1_sender_outage_then_reconnect_no_loss_no_dup() {
    use std::net::TcpListener;

    let ap1 = ap(1);
    let b = Client::new(2, 22, NOW);
    ap1.attach(&b.attachment(ap1.ap_id, T0, T1).unwrap())
        .unwrap();
    let eps = vec![ep(ap1.addr)];
    let mut a = Client::new(1, 11, NOW);
    let to = b.member;

    // A dead address: bind and drop, so nothing listens there.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    // Sender is offline: the event is made and kept locally, delivery fails.
    let r = a.send(&[ep(dead)], to, 0, msg(1), NOW, NOW).unwrap();
    assert!(!r.delivered);
    assert_eq!(a.store.len(), 1, "sender keeps its own copy");
    let raw = r.raw.clone();

    // Reconnect and retry the same bytes: accepted once, then idempotent.
    let r = a.retry(&eps, to, &raw, NOW).unwrap();
    assert!(r.delivered, "retry after outage must deliver");
    let r = a.retry(&eps, to, &raw, NOW).unwrap();
    assert!(r.delivered, "duplicate retry is an idempotent success");

    let mut b = b;
    assert_eq!(b.pull(&eps, to, NOW).unwrap().applied, 1);
    assert_eq!(b.store.len(), 1, "no duplicate on the receiver");
    assert_eq!(a.store.len(), 1, "retry does not append locally");
}
