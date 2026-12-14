//! B1 membership removal: a policy event revises the treaty, the MLS commit
//! binds to it (§6.4), and the access points stop serving the removed member.

use std::sync::Arc;

use ao_core::policy::{CommitPayload, PolicyPayload};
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
fn removal_revises_the_treaty_and_cuts_off_the_member() {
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

    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let bob_key = SigningKey::from_bytes(&[8; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed(bob_key.verifying_key().to_bytes(), [80; 32]).unwrap();

    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &ids);
    let room_id = treaty.room_id;

    let owner_provider = Provider::new();
    let bob_provider = Provider::new();
    let bob_kp = key_package(&bob_provider, &bob).unwrap();
    let mut group = MlsGroup::create(&owner_provider, &owner, &room_id).unwrap();
    let commit = group.add(&owner_provider, &owner, &bob_kp).unwrap();
    let mut bob_group = MlsGroup::join(&bob_provider, &bob, &commit.welcome).unwrap();

    let mut owner_client = client(9, 90);
    let mut bob_client = client(8, 80);
    owner_client
        .create_room(&endpoints, room_id, &treaty.to_bytes().unwrap(), NOW)
        .unwrap();
    let first = group
        .encrypt(&owner_provider, &owner, b"before removal")
        .unwrap();
    owner_client
        .room_send(&endpoints, room_id, 0, first, NOW, NOW)
        .unwrap();

    // 1. Revised treaty: owner only, version/epoch advanced, owner-signed.
    let mut revised = treaty.clone();
    revised.version = 1;
    revised.epoch = 1;
    revised.members.retain(|m| m.identity == owner.member);
    revised.sig = [0; 64];
    revised.sign(&owner_key).unwrap();
    let policy = PolicyPayload {
        treaty: revised.to_bytes().unwrap(),
        epoch: 1,
    };
    let published = owner_client
        .room_send(&endpoints, room_id, 3, policy.to_bytes().unwrap(), NOW, NOW)
        .unwrap();
    assert!(published.delivered, "policy: {:?}", published.per_endpoint);
    assert_eq!(published.accepted, 3);
    let policy_id = published.id.expect("policy event id");

    // 2. MLS remove commit, bound to the policy event id (§6.4).
    let remove = group.remove(&owner_provider, &owner, &bob.member).unwrap();
    let commit_payload = CommitPayload {
        mls_commit: remove.commit,
        treaty_ref: policy_id,
        removed_devices: vec![bob.device],
        added_devices: Vec::new(),
        reason: Some("removed".to_string()),
    };
    let bound = owner_client
        .room_send(
            &endpoints,
            room_id,
            2,
            commit_payload.to_bytes().unwrap(),
            NOW,
            NOW,
        )
        .unwrap();
    assert!(bound.delivered, "commit: {:?}", bound.per_endpoint);
    assert_eq!(bound.accepted, 3);

    // 3. Every access point adopted the revised treaty.
    for h in [&ap1, &ap2, &ap3] {
        assert_eq!(h.room_members(&room_id).unwrap(), vec![owner.member]);
        assert_eq!(h.room_epoch(&room_id), Some(1));
    }

    // 4. Bob is no longer a member: every access point refuses his pull.
    let pulled = bob_client.room_pull(&endpoints, room_id, NOW).unwrap();
    assert_eq!(pulled.sources, 0, "removed member must not pull");

    // 4b. Nor does he get a checkpoint to rank sources by (§11.3).
    let heads = bob_client.room_heads(&endpoints, room_id, NOW).unwrap();
    assert!(
        heads.iter().all(|(_, h)| h.is_none()),
        "removed member must not read room checkpoints"
    );
    // The owner sees a consistent checkpoint on every access point.
    let heads = owner_client.room_heads(&endpoints, room_id, NOW).unwrap();
    assert_eq!(heads.len(), 3);
    for (_, head) in &heads {
        let head = head.as_ref().expect("owner checkpoint");
        assert!(head.tree_size > 0);
        assert_eq!(head.epoch, 1);
    }

    // 5. Bob cannot decrypt what the owner sends after the removal.
    let after = group
        .encrypt(&owner_provider, &owner, b"after removal")
        .unwrap();
    assert!(
        bob_group.decrypt(&bob_provider, &after).is_err(),
        "removed device must not decrypt post-removal traffic"
    );
}

/// A revision travels to the access points twice: as the room push's `treaty`
/// field (locks the removed member out at once) and as the logged policy event
/// (lets remaining members adopt it). The second copy must be accepted, not
/// rejected as EpochMismatch, or the commit that follows it hits a seq gap.
#[test]
fn a_revision_reaching_the_ap_twice_is_idempotent() {
    let ap1 = ap(11);
    let ap2 = ap(12);
    let ap3 = ap(13);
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

    let owner_key = SigningKey::from_bytes(&[19; 32]);
    let bob_key = SigningKey::from_bytes(&[18; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [190; 32]).unwrap();
    let bob = MlsIdentity::from_seed(bob_key.verifying_key().to_bytes(), [180; 32]).unwrap();
    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &ids);
    let room_id = treaty.room_id;

    let mut owner_client = client(19, 190);
    owner_client
        .create_room(&endpoints, room_id, &treaty.to_bytes().unwrap(), NOW)
        .unwrap();

    let mut revised = treaty.clone();
    revised.version = 1;
    revised.epoch = 1;
    revised.members.retain(|m| m.identity == owner.member);
    revised.sig = [0; 64];
    revised.sign(&owner_key).unwrap();
    let revised_raw = revised.to_bytes().unwrap();

    // First copy: the room push's treaty field.
    let report = owner_client
        .create_room(&endpoints, room_id, &revised_raw, NOW)
        .unwrap();
    assert!(report.delivered, "treaty push: {:?}", report.per_endpoint);
    assert_eq!(report.accepted, 3);

    // Second copy: the same bytes as a logged policy event.
    let policy = PolicyPayload {
        treaty: revised_raw,
        epoch: 1,
    };
    let published = owner_client
        .room_send(&endpoints, room_id, 3, policy.to_bytes().unwrap(), NOW, NOW)
        .unwrap();
    assert!(published.delivered, "policy: {:?}", published.per_endpoint);
    assert_eq!(published.accepted, 3);
    assert!(
        published.rejected.is_empty(),
        "the second copy must be idempotent, got {:?}",
        published.rejected
    );
    for h in [&ap1, &ap2, &ap3] {
        assert_eq!(h.room_members(&room_id).unwrap(), vec![owner.member]);
        assert_eq!(h.room_epoch(&room_id), Some(1));
    }
}
