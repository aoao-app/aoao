//! §6.1 misc key 2: the room's shared name is a treaty field, so renaming is a
//! treaty revision — an owner-signed kind=3 policy event (§6.3 fast policy:
//! version + 1, epoch untouched). A member's attempt cannot carry a valid owner
//! signature, so every access point refuses it (§6.2), and the fork rule of §6.4
//! still separates "the same revision twice" from "two different revisions at
//! the same version".

use std::sync::Arc;

use ao_core::policy::PolicyPayload;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::{Client, IrohAp, IrohWire};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const OWNER_SEED: u8 = 9;
const GUEST_SEED: u8 = 8;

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

fn genesis(owner: [u8; 32], guest: [u8; 32], aps: &[[u8; 32]]) -> Treaty {
    let mut treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner,
        epoch: 0,
        members: vec![
            Member {
                identity: owner,
                role: 0,
                joined_at: NOW,
                invited_by: owner,
            },
            Member {
                identity: guest,
                role: 2,
                joined_at: NOW,
                invited_by: owner,
            },
        ],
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
    treaty
        .sign(&SigningKey::from_bytes(&[OWNER_SEED; 32]))
        .unwrap();
    treaty
}

#[test]
fn only_the_owner_can_rename_the_room() {
    let ap1 = ap(1);
    let ap2 = ap(2);
    let ap3 = ap(3);
    let ids = [ap1.ap_id, ap2.ap_id, ap3.ap_id];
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

    let owner_key = SigningKey::from_bytes(&[OWNER_SEED; 32]);
    let owner = owner_key.verifying_key().to_bytes();
    let guest = SigningKey::from_bytes(&[GUEST_SEED; 32])
        .verifying_key()
        .to_bytes();
    let treaty = genesis(owner, guest, &ids);
    let room_id = treaty.room_id;

    let mut owner_client = client(OWNER_SEED, 90);
    let mut guest_client = client(GUEST_SEED, 80);
    let created = owner_client
        .create_room(&endpoints, room_id, &treaty.to_bytes().unwrap(), NOW)
        .unwrap();
    assert!(created.delivered, "genesis: {:?}", created.per_endpoint);

    // A member tries to rename: the revision keeps the owner field but its bytes
    // no longer match the owner's signature, so the treaty itself fails §6.1's
    // verify and every access point refuses the payload (0x01 — a policy event
    // whose treaty does not verify can only be a bad encoding).
    let mut forged = treaty.clone();
    forged.set_room_name("别人的名字").unwrap();
    forged.version = 1;
    let forged_policy = PolicyPayload {
        treaty: forged.to_bytes().unwrap(),
        epoch: 0,
    };
    let refused = guest_client
        .room_send(
            &endpoints,
            room_id,
            3,
            forged_policy.to_bytes().unwrap(),
            NOW,
            NOW,
        )
        .unwrap();
    assert!(!refused.delivered, "a member's rename must be refused");
    assert_eq!(refused.accepted, 0);
    assert!(
        !refused.rejected.is_empty()
            && refused
                .rejected
                .iter()
                .all(|c| *c == u64::from(ao_core::ErrorCode::BadEncoding.as_u8())),
        "expected BAD_ENCODING (unverifiable treaty) everywhere, got {:?}",
        refused.rejected
    );

    // The owner's rename: version + 1, epoch unchanged, accepted everywhere.
    let mut revised = treaty.clone();
    revised.set_room_name("周末徒步").unwrap();
    revised.version = 1;
    revised.sig = [0; 64];
    revised.sign(&owner_key).unwrap();
    let policy = PolicyPayload {
        treaty: revised.to_bytes().unwrap(),
        epoch: 0,
    };
    let published = owner_client
        .room_send(&endpoints, room_id, 3, policy.to_bytes().unwrap(), NOW, NOW)
        .unwrap();
    assert!(published.delivered, "rename: {:?}", published.per_endpoint);
    assert!(published.rejected.is_empty());

    // §6.2/§6.4: the owner-signed revision relayed by a member is refused too.
    // The bytes verify, so this is the writer check: a policy event's writer MUST
    // be the revised treaty's owner.
    let relayed = guest_client
        .room_send(&endpoints, room_id, 3, policy.to_bytes().unwrap(), NOW, NOW)
        .unwrap();
    assert!(
        !relayed.delivered,
        "a member cannot relay a revision as its own"
    );
    assert!(
        relayed
            .rejected
            .iter()
            .all(|c| *c == u64::from(ao_core::ErrorCode::OwnerRequired.as_u8())),
        "expected OWNER_REQUIRED, got {:?}",
        relayed.rejected
    );

    // Re-sending the same revision is idempotent (§6.4)...
    let again = owner_client
        .room_send(&endpoints, room_id, 3, policy.to_bytes().unwrap(), NOW, NOW)
        .unwrap();
    assert!(
        again.delivered,
        "idempotent replay: {:?}",
        again.per_endpoint
    );

    // ...while a different name at the same version is a fork, not an update.
    let mut fork = treaty.clone();
    fork.set_room_name("另一个名字").unwrap();
    fork.version = 1;
    fork.sign(&owner_key).unwrap();
    let fork_policy = PolicyPayload {
        treaty: fork.to_bytes().unwrap(),
        epoch: 0,
    };
    let forked = owner_client
        .room_send(
            &endpoints,
            room_id,
            3,
            fork_policy.to_bytes().unwrap(),
            NOW,
            NOW,
        )
        .unwrap();
    assert!(!forked.delivered, "same version, different bytes is a fork");
    assert!(
        forked
            .rejected
            .iter()
            .all(|c| *c == u64::from(ao_core::ErrorCode::EpochMismatch.as_u8())),
        "expected EPOCH_MISMATCH, got {:?}",
        forked.rejected
    );

    // The rename locks nobody out: a member still pulls the room.
    let pulled = guest_client.room_pull(&endpoints, room_id, NOW).unwrap();
    assert!(pulled.sources >= 1, "a member still reaches the room");
    assert!(pulled.applied >= 1, "the adopted policy event comes back");
}
