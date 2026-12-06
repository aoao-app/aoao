//! Credentials over the wire (§10.6): an attachment makes a member reachable
//! on an access point, a migration pointer is handed back to senders that still
//! dial the old address, and a credential may only be submitted by the identity
//! it names.

use std::sync::Arc;

use ao_core::credentials::Redirect;
use ao_core::wire::Credential;
use ao_runtime::{Client, IrohAp, IrohWire};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const TTL: u64 = 30 * 86_400;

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

#[test]
fn attachment_makes_a_member_reachable_and_a_pointer_covers_a_move() {
    let ap1 = ap(1);
    let ap2 = ap(2);
    let old_eps = vec![ap1.endpoint_bytes()];
    let new_eps = vec![ap2.endpoint_bytes()];
    let mut sender = client(21, 121);
    let mut bob = client(22, 122);

    // Unknown to the access point: a push addressed to bob is refused.
    let refused = sender
        .send(&old_eps, bob.member, 0, b"hi".to_vec(), NOW, NOW)
        .unwrap();
    assert!(!refused.delivered, "unknown member must not be reachable");

    // The attachment names this AP and is signed by bob; the connection
    // identity is bob, so it is accepted and the member becomes reachable.
    let att = bob.attachment(ap1.ap_id, NOW, NOW + TTL).unwrap();
    let report = bob
        .credential(
            &old_eps,
            &Credential {
                kind: 0,
                body: att.to_bytes().unwrap(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(report.accepted, 1, "errors: {:?}", report.errors);
    assert_eq!(report.expires_at, Some(NOW + TTL));
    assert_eq!(ap1.attachment_expires(&bob.member), Some(NOW + TTL));

    let ok = sender
        .send(&old_eps, bob.member, 0, b"hi".to_vec(), NOW, NOW)
        .unwrap();
    assert!(ok.delivered);

    // A credential naming someone else is refused: only the connected identity
    // may attach itself.
    let mallory = client(23, 123);
    let forged = mallory.attachment(ap1.ap_id, NOW, NOW + TTL).unwrap();
    let forged_report = bob
        .credential(
            &old_eps,
            &Credential {
                kind: 0,
                body: forged.to_bytes().unwrap(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(forged_report.accepted, 0);
    assert_eq!(ap1.attachment_expires(&mallory.member), None);

    // Bob moves: leave the pointer on the old AP, then drop the attachment
    // there (what expiry or a move would do).
    let pointer = bob.redirect(new_eps.clone(), NOW, NOW + TTL).unwrap();
    let report = bob
        .credential(
            &old_eps,
            &Credential {
                kind: 1,
                body: pointer.to_bytes().unwrap(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(report.accepted, 1, "errors: {:?}", report.errors);
    ap1.drop_attachment(&bob.member);

    // The old address now answers with the pointer instead of silence.
    let moved = sender
        .send(
            &old_eps,
            bob.member,
            0,
            b"where?".to_vec(),
            NOW + 2,
            NOW + 2,
        )
        .unwrap();
    assert!(!moved.delivered);
    assert_eq!(moved.redirects.len(), 1, "report: {moved:?}");
    let followed = Redirect::from_bytes(&moved.redirects[0]).unwrap();
    assert_eq!(followed.new_ap_endpoint, new_eps);
}
