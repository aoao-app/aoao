//! kind=12 checkpoints: publishing (§7.3) and the monitor that judges peers'
//! claims per `(writer, scope)`.

use std::path::PathBuf;

use ao_core::checkpoint::Checkpoint;
use ao_core::event::{Event, EVENT_VERSION};
use ao_core::identity::DeviceCert;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::{self, RoomPush};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("aoao-checkpoint-{tag}-{}", std::process::id()))
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn cert_for(identity: &SigningKey, device: &SigningKey) -> DeviceCert {
    let mut cert = DeviceCert {
        identity_pub: id(identity),
        device_pub: id(device),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(identity).unwrap();
    cert
}

fn genesis(owner: &SigningKey, aps: &[[u8; 32]]) -> Treaty {
    let owner_id = id(owner);
    let mut treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner: owner_id,
        epoch: 0,
        members: vec![Member {
            identity: owner_id,
            role: 0,
            joined_at: NOW,
            invited_by: owner_id,
        }],
        access_points: aps
            .iter()
            .map(|ap| ApDecl {
                ap_id: *ap,
                announcement_id: [0; 32],
            })
            .collect(),
        join_policy: JoinPolicy {
            mode: 1,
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
    treaty.sign(owner).unwrap();
    treaty
}

/// One member event, so the room log is not empty. kind 4 is a receipt whose
/// payload the access point does not interpret.
fn member_event(
    owner: &SigningKey,
    owner_device: &SigningKey,
    room_id: [u8; 32],
    seq: u64,
) -> Vec<u8> {
    let mut event = Event {
        version: EVENT_VERSION,
        writer: id(owner_device),
        seq,
        parents: Vec::new(),
        kind: 4,
        payload: vec![0xa0],
        client_time: NOW,
        scope: room_id,
        device_cert: cert_for(owner, owner_device).to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(owner_device).unwrap();
    event.to_bytes().unwrap()
}

fn open_room(
    core: &mut ApCore,
    owner: &SigningKey,
    owner_device: &SigningKey,
    aps: &[[u8; 32]],
) -> [u8; 32] {
    let treaty = genesis(owner, aps);
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(owner_device),
        identity: id(owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: vec![member_event(owner, owner_device, room_id, 0)],
        },
    )
    .expect("owner seeds the room");
    room_id
}

/// One kind=12 event authored by `identity` through `device`.
fn checkpoint_event(
    identity: &SigningKey,
    device: &SigningKey,
    room_id: [u8; 32],
    seq: u64,
    checkpoint: &Checkpoint,
) -> Vec<u8> {
    let mut event = Event {
        version: EVENT_VERSION,
        writer: id(device),
        seq,
        parents: Vec::new(),
        kind: 12,
        payload: checkpoint.to_bytes().unwrap(),
        client_time: NOW,
        scope: room_id,
        device_cert: cert_for(identity, device).to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device).unwrap();
    event.to_bytes().unwrap()
}

/// Every kind=12 payload in one room log, read the way a member does it.
fn checkpoints_in_log(core: &mut ApCore, room_id: [u8; 32], owner: &SigningKey) -> Vec<Checkpoint> {
    let auth = HelloAuth {
        writer: [0; 32],
        identity: id(owner),
    };
    let bytes = core
        .room_pull(
            &auth,
            &wire::RoomPull {
                room_id,
                cursors: Vec::new(),
            },
        )
        .expect("the owner may read the log");
    let reply = wire::PullReply::from_frame(&wire::Frame::decode(&bytes).unwrap()).unwrap();
    reply
        .events
        .iter()
        .filter_map(|raw| {
            let d = ao_core::event::decode_and_verify(raw).ok()?;
            (d.event.kind == 12)
                .then(|| Checkpoint::from_bytes(&d.event.payload).ok())
                .flatten()
        })
        .collect()
}

#[test]
fn access_point_publishes_a_scoped_checkpoint_for_its_room() {
    let d = dir("publish");
    let _ = std::fs::remove_dir_all(&d);
    let ap_key = key(1);
    let ap_id = id(&ap_key);
    let owner = key(9);
    let owner_device = key(90);

    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap_key.clone()).unwrap();
    let room_id = open_room(&mut core, &owner, &owner_device, &[ap_id]);

    assert_eq!(
        core.publish_checkpoints(true),
        1,
        "one live room, one claim"
    );
    // Nothing new arrived and no time passed: a second pass publishes nothing.
    assert_eq!(core.publish_checkpoints(false), 0);

    let claims = checkpoints_in_log(&mut core, room_id, &owner);
    assert_eq!(claims.len(), 1, "the checkpoint is in the room log");
    let claim = &claims[0];
    assert_eq!(claim.scope, room_id, "scope is the room id (§7.3)");
    assert_eq!(claim.epoch, 0);
    // The claim covers the log before the checkpoint event itself: one member
    // event plus the batch stamp it earned.
    assert_eq!(claim.tree_size, 2);
    assert_ne!(claim.root, [0; 32]);

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_monitor_alerts_on_rollback_and_split_view_but_not_on_agreement() {
    let d = dir("monitor");
    let _ = std::fs::remove_dir_all(&d);
    let ap1_key = key(1);
    let ap1_id = id(&ap1_key);
    let ap2_key = key(2);
    let ap2_id = id(&ap2_key);
    let ap2_device = key(20);
    let owner = key(9);
    let owner_device = key(90);

    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap1_key).unwrap();
    let room_id = open_room(&mut core, &owner, &owner_device, &[ap1_id, ap2_id]);
    let local = {
        let room = core.rooms().get(&room_id).unwrap();
        (room.tree_size() as u64, room.seen_root())
    };
    assert!(local.0 >= 2, "member event plus its stamp");

    let push_from_ap2 = |core: &mut ApCore, seq: u64, checkpoint: Checkpoint| {
        let auth = HelloAuth {
            writer: id(&ap2_device),
            identity: ap2_id,
        };
        core.room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: None,
                events: vec![checkpoint_event(
                    &ap2_key,
                    &ap2_device,
                    room_id,
                    seq,
                    &checkpoint,
                )],
            },
        )
        .expect("a delegated access point may publish checkpoints")
    };

    // Agreement: same size, same root as our own copy. No alert.
    push_from_ap2(&mut core, 0, Checkpoint::new(local.0, local.1, 0, room_id));
    assert!(
        core.checkpoint_alerts().is_empty(),
        "agreement must not alert: {:?}",
        core.checkpoint_alerts()
    );

    // Split view: same size, another root.
    push_from_ap2(
        &mut core,
        1,
        Checkpoint::new(local.0, [0xab; 32], 0, room_id),
    );
    assert!(
        core.checkpoint_alerts()
            .iter()
            .any(|a| a.contains("split view")),
        "same size with another root is a split view: {:?}",
        core.checkpoint_alerts()
    );

    // Rollback: a smaller size than the recorded maximum.
    push_from_ap2(
        &mut core,
        2,
        Checkpoint::new(local.0 - 1, [0xcd; 32], 0, room_id),
    );
    assert!(
        core.checkpoint_alerts()
            .iter()
            .any(|a| a.contains("rollback")),
        "a shrinking tree is a rollback: {:?}",
        core.checkpoint_alerts()
    );

    // The scope rule holds even for the monitor: the event is stored (its own
    // scope is this room), but a claim naming another scope is surfaced and
    // never compared against this log.
    let foreign_scope = checkpoint_event(
        &ap2_key,
        &ap2_device,
        room_id,
        3,
        &Checkpoint::new(1, [0x11; 32], 0, [0x77; 32]),
    );
    let auth = HelloAuth {
        writer: id(&ap2_device),
        identity: ap2_id,
    };
    let bytes = core
        .room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: None,
                events: vec![foreign_scope],
            },
        )
        .expect("the event belongs to this room; only the claim is foreign");
    let ack = wire::PushAck::from_frame(&wire::Frame::decode(&bytes).unwrap()).unwrap();
    assert_eq!(ack.rejected.len(), 0, "the event itself is well formed");
    assert!(
        core.checkpoint_alerts()
            .iter()
            .any(|a| a.contains("scope mismatch")),
        "a claim naming another scope is surfaced: {:?}",
        core.checkpoint_alerts()
    );
    assert_eq!(
        core.checkpoint_alerts().len(),
        3,
        "the foreign-scope claim was not compared against this log"
    );

    let _ = std::fs::remove_dir_all(&d);
}
