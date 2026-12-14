//! B1 over the real transport: a room with MLS ciphertext on three iroh access
//! points, quorum by collecting finalize stamps, and the membership gate.

use std::sync::Arc;

use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_mls::{key_package, Group as MlsGroup, Identity as MlsIdentity, Provider};
use ao_runtime::{Client, IrohAp, IrohWire};
use ed25519_dalek::SigningKey;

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

fn client(identity_seed: u8, device_seed: u8) -> Client {
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let wire = Arc::new(IrohWire::new(&device).expect("client endpoint"));
    Client::with_wire(identity_seed, device_seed, NOW, wire)
}

fn genesis(
    owner: &MlsIdentity,
    owner_key: &SigningKey,
    members: &[&MlsIdentity],
    aps: &[[u8; 32]],
) -> Treaty {
    let mut treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner: owner.member,
        epoch: 0,
        members: members
            .iter()
            .map(|m| Member {
                identity: m.member,
                role: if m.member == owner.member { 0 } else { 2 },
                joined_at: NOW,
                invited_by: owner.member,
            })
            .collect(),
        access_points: aps
            .iter()
            .map(|id| ApDecl {
                ap_id: *id,
                announcement_id: [0; 32],
            })
            .collect(),
        join_policy: JoinPolicy {
            mode: 2,
            approvers: Vec::new(),
            link_ttl: 86_400,
            max_pending: 8,
            apply_ttl: 86_400,
            on_close: 0,
        },
        orgs: Vec::new(),
        misc: Misc {
            media_threshold_bytes: 64 * 1024 * 1024,
            report_recipients: Vec::new(),
            name: String::new(),
        },
        sig: [0; 64],
    };
    treaty.seal_genesis().unwrap();
    treaty.sign(owner_key).unwrap();
    treaty
}

#[test]
fn room_over_iroh_reaches_quorum_and_stays_encrypted() {
    let ap1 = ap(1);
    let ap2 = ap(2);
    let mut ap3 = ap(3);
    let ids = [ap1.ap_id, ap2.ap_id, ap3.ap_id];
    // ap_set requires pairwise peers (§6.1).
    for (i, h) in [&ap1, &ap2, &ap3].into_iter().enumerate() {
        for (j, id) in ids.iter().enumerate() {
            if i != j {
                h.add_peer(*id);
            }
        }
    }
    let endpoints = vec![
        ap1.endpoint_bytes(),
        ap2.endpoint_bytes(),
        ap3.endpoint_bytes(),
    ];

    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let bob_key = SigningKey::from_bytes(&[8; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed(bob_key.verifying_key().to_bytes(), [80; 32]).unwrap();

    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &ids);
    let room_id = treaty.room_id;
    let treaty_bytes = treaty.to_bytes().unwrap();

    let owner_provider = Provider::new();
    let bob_provider = Provider::new();
    let bob_kp = key_package(&bob_provider, &bob).unwrap();
    let mut group = MlsGroup::create(&owner_provider, &owner, &room_id).unwrap();
    let commit = group.add(&owner_provider, &owner, &bob_kp).unwrap();
    let mut bob_group = MlsGroup::join(&bob_provider, &bob, &commit.welcome).unwrap();

    let mut owner_client = client(9, 90);
    let created = owner_client
        .create_room(&endpoints, room_id, &treaty_bytes, NOW)
        .unwrap();
    assert!(
        created.delivered,
        "room registered: {:?}",
        created.per_endpoint
    );
    assert_eq!(created.accepted, 3);

    // The owner also checks the ap_set is pairwise before trusting it (§10.7).
    assert!(owner_client.is_peer(&endpoints[0], ids[1], NOW).unwrap());
    assert!(owner_client.is_peer(&endpoints[0], ids[2], NOW).unwrap());

    let plaintext = b"hello encrypted room";
    let ciphertext = group.encrypt(&owner_provider, &owner, plaintext).unwrap();
    let sent = owner_client
        .room_send(&endpoints, room_id, 0, ciphertext.clone(), NOW, NOW)
        .unwrap();
    assert!(sent.delivered, "room send: {:?}", sent.per_endpoint);
    assert_eq!(sent.accepted, 3);

    let event_id = owner_client
        .store
        .id_at(&owner_client.writer(), 0)
        .expect("local copy");

    // Bob pulls from the room: ciphertext, finalize stamps, quorum.
    let mut bob_client = client(8, 80);
    let pulled = bob_client.room_pull(&endpoints, room_id, NOW).unwrap();
    assert!(pulled.sources >= 2, "at least 2-of-3 sources");
    assert!(pulled.applied >= 1);
    let stamps = pulled
        .finalized
        .iter()
        .find(|(id, _)| *id == event_id)
        .map(|(_, v)| v.len())
        .unwrap_or(0);
    assert_eq!(stamps, 3, "one finalize per access point");

    let event = bob_client
        .store
        .get(&owner_client.writer(), 0)
        .expect("bob stored the event");
    assert!(
        !event
            .payload
            .windows(plaintext.len())
            .any(|w| w == plaintext),
        "access points stored ciphertext only"
    );
    let (decrypted, sender) = bob_group.decrypt(&bob_provider, &event.payload).unwrap();
    assert_eq!(decrypted, plaintext);
    assert_eq!(sender, owner.member);

    // An access point that is down still leaves 2-of-3 delivery.
    ap3.stop();
    let sent = owner_client
        .room_send(&endpoints, room_id, 0, ciphertext, NOW, NOW)
        .unwrap();
    assert!(sent.delivered);
    assert_eq!(sent.accepted, 2, "2-of-3 after one access point is gone");
}
