//! Journal replay: an access point restarted with the same data dir must
//! answer attachments, redirects and pulls exactly as before.

use ao_core::credentials::Redirect;
use ao_runtime::ap::start_ap_with;
use ao_runtime::client::endpoint_bytes;
use ao_runtime::Client;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ao-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn restart_keeps_events_attachments_and_redirects() {
    let dir = tempdir("journal");

    // First life.
    let ap = start_ap_with(key(1), None, Some(dir.clone()), Some(NOW)).unwrap();
    let ap_id = ap.ap_id;
    let mut b = Client::new(2, 22, NOW);
    ap.attach(&b.attachment(ap_id, 900_000, 2_000_000).unwrap())
        .unwrap();
    let ep = endpoint_bytes(ap.addr);
    let mut a = Client::new(1, 11, NOW);
    let to = b.member;
    assert!(
        a.send(std::slice::from_ref(&ep), to, 0, vec![1, 2], NOW, NOW)
            .unwrap()
            .delivered
    );

    // A redirect for a member who never attached here.
    let c = Client::new(3, 33, NOW);
    let mut redirect = Redirect {
        version: 0,
        member: c.member,
        new_ap_endpoint: vec![endpoint_bytes("127.0.0.1:1".parse().unwrap())],
        issued_at: NOW,
        expires_at: NOW + 86_400,
        sig: [0; 64],
    };
    redirect.sign(&key(3)).unwrap();
    ap.leave_redirect(&redirect).unwrap();
    ap.stop();

    // Second life: same key, same directory, new port.
    let ap2 = start_ap_with(key(1), None, Some(dir.clone()), Some(NOW)).unwrap();
    assert_eq!(ap2.ap_id, ap_id);
    let ep2 = endpoint_bytes(ap2.addr);

    // The attachment survived, so a new event is accepted.
    assert!(
        a.send(std::slice::from_ref(&ep2), to, 0, vec![3, 4], NOW, NOW)
            .unwrap()
            .delivered
    );

    // Replayed inbox: the receiver gets both events, no duplicates.
    let r = b.pull(std::slice::from_ref(&ep2), to, NOW).unwrap();
    assert_eq!(r.applied, 2);
    let r = b.pull(std::slice::from_ref(&ep2), to, NOW).unwrap();
    assert_eq!(r.applied, 0);

    // The redirect survived: pushing to C here yields NotAttached plus the
    // migration pointer instead of a silent drop.
    let r = a.send(&[ep2], c.member, 0, vec![9], NOW, NOW).unwrap();
    assert!(!r.delivered);
    assert_eq!(r.redirects.len(), 1);
}
