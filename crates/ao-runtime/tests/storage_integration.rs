//! Persistence and PULL_ACK behaviour that the storage layer is responsible
//! for: peering state, own hint, invite quota across restarts, and confirmed
//! deliveries over a real socket.

use std::path::PathBuf;

use ao_core::hint::EndpointHint;
use ao_core::peer::ApInvite;
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::client::endpoint_bytes;
use ao_runtime::{start_ap_with, ApCore, Client};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const T0: u64 = 900_000;
const T1: u64 = 2_000_000;

fn dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("aoao-storage-{tag}-{}", std::process::id()))
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hint(ap_id: [u8; 32], signer: &SigningKey) -> EndpointHint {
    let mut h = EndpointHint {
        version: 0,
        id: ap_id,
        addrs: vec!["203.0.113.9:7000".into()],
        http: vec!["https://ap.example.com".into()],
        issued_at: NOW,
        expires_at: NOW + 30 * 86_400,
        retention: None,
        sig: [0; 64],
    };
    h.sign(signer).unwrap();
    h
}

#[test]
fn peering_own_hint_and_invite_quota_survive_restart() {
    let d = dir("restart");
    let _ = std::fs::remove_dir_all(&d);

    let ap_key = key(1);
    let ap_id = ap_key.verifying_key().to_bytes();
    let peer = key(2);
    let peer_id = peer.verifying_key().to_bytes();
    let auth = HelloAuth {
        writer: peer.verifying_key().to_bytes(),
        identity: peer_id,
    };
    let invite = ApInvite::new(&ap_key, [0; 32], NOW + 3_600, 1, [7; 32]);
    let invite_bytes = invite.to_bytes().unwrap();

    {
        let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
        core.set_identity(ap_key.clone()).unwrap();
        core.set_own_hint(hint(ap_id, &ap_key)).unwrap();
        core.peer_join(&auth, &invite_bytes).unwrap();
        assert!(core.is_peer(&peer_id));
    }

    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(key(1)).unwrap();
    assert!(core.is_peer(&peer_id), "peer relationship replayed");
    assert_eq!(core.own_hint().unwrap().id, ap_id, "own hint replayed");
    let again = core.peer_join(&auth, &invite_bytes);
    assert_eq!(
        again,
        Err(ao_core::ErrorCode::QuotaExceeded.as_u8()),
        "invite use count must survive a restart"
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn pull_ack_confirms_deliveries_over_tcp() {
    let d = dir("ack");
    let _ = std::fs::remove_dir_all(&d);

    let ap = start_ap_with(key(1), None, Some(d.clone()), Some(NOW)).unwrap();
    let b = Client::new(2, 22, NOW);
    ap.attach(&b.attachment(ap.ap_id, T0, T1).unwrap()).unwrap();
    let endpoints = vec![endpoint_bytes(ap.addr)];

    let mut a = Client::new(1, 11, NOW);
    let card = b.contact_card(endpoints.clone(), NOW).unwrap();
    let to = card.member;
    for n in 0..2u8 {
        assert!(
            a.send(&endpoints, to, 0, vec![n, 0xaa], NOW, NOW)
                .unwrap()
                .delivered
        );
    }

    let mut b = b;
    assert_eq!(b.pull(&endpoints, to, NOW).unwrap().applied, 2);
    assert_eq!(b.pull_ack(&endpoints, to, NOW).unwrap(), 2);
    assert_eq!(
        b.pull_ack(&endpoints, to, NOW).unwrap(),
        0,
        "an ack is idempotent"
    );
    // The messages stay until retention; a second pull still sees them.
    assert_eq!(b.pull(&endpoints, to, NOW).unwrap().applied, 0);
    assert_eq!(ap.inbox_len(&to), 2);

    ap.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn inbox_is_read_from_storage_after_restart() {
    let d = dir("inbox");
    let _ = std::fs::remove_dir_all(&d);

    let ap = start_ap_with(key(3), None, Some(d.clone()), Some(NOW)).unwrap();
    let b = Client::new(4, 44, NOW);
    let attachment = b.attachment(ap.ap_id, T0, T1).unwrap();
    let to = attachment.member;
    ap.attach(&attachment).unwrap();

    let endpoints = vec![endpoint_bytes(ap.addr)];
    let mut a = Client::new(5, 55, NOW);
    let card = b.contact_card(endpoints, NOW).unwrap();
    assert!(
        a.send(&card.home_ap_endpoints, to, 0, vec![9], NOW, NOW)
            .unwrap()
            .delivered
    );
    ap.stop();

    // A fresh process on the same data dir: the attachment and the inbox are
    // both read from storage, and pull returns the stored event.
    let ap = start_ap_with(key(3), None, Some(d.clone()), Some(NOW)).unwrap();
    let mut b = Client::new(4, 44, NOW);
    let endpoints = vec![endpoint_bytes(ap.addr)];
    let r = b.pull(&endpoints, to, NOW).unwrap();
    assert_eq!(r.applied, 1, "inbox lives in storage, not memory");
    assert_eq!(b.pull_ack(&endpoints, to, NOW).unwrap(), 1);

    ap.stop();
    let _ = std::fs::remove_dir_all(&d);
}
