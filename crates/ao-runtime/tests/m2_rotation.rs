//! Log-driven access point rotation (§6.7, §16 G7, decision 74).
//!
//! The round is rebuilt from kind=17 events: a proposal starts it, readiness
//! and acks move it to joint, a treaty commit at a new epoch switches it, and an
//! abort for the same proposal rolls it back. A local timeout only raises an
//! alert; it must never decide the phase.

use ao_core::event::{Event, EVENT_VERSION};
use ao_core::identity::DeviceCert;
use ao_core::rotation::{
    Phase, ReadyInfo, RotationAbort, RotationEvent, RotationProposal, JOINT_TIMEOUT_SECS,
};
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::RoomPush;
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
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
    treaty.sign(owner).unwrap();
    treaty
}

fn rotation_event(
    author: &SigningKey,
    device: &SigningKey,
    room_id: [u8; 32],
    seq: u64,
    body: RotationEvent,
) -> Vec<u8> {
    let mut cert = DeviceCert {
        identity_pub: id(author),
        device_pub: id(device),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(author).unwrap();
    let mut event = Event {
        version: EVENT_VERSION,
        writer: id(device),
        seq,
        parents: Vec::new(),
        kind: 17,
        payload: body.to_bytes().unwrap(),
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device).unwrap();
    event.to_bytes().unwrap()
}

fn push(core: &mut ApCore, auth: &HelloAuth, room_id: [u8; 32], events: Vec<Vec<u8>>) {
    core.room_push(
        auth,
        &RoomPush {
            room_id,
            treaty: None,
            events,
        },
    )
    .expect("rotation event accepted");
}

/// A room with a proposed single AP swap, readied and acked into joint.
struct Fixture {
    core: ApCore,
    room_id: [u8; 32],
    owner: SigningKey,
    owner_device: SigningKey,
    proposal: RotationProposal,
}

fn proposal(room_id: [u8; 32], old: &[[u8; 32]], new: &[[u8; 32]]) -> RotationProposal {
    RotationProposal {
        version: 0,
        room_id,
        old_set: old.to_vec(),
        new_set: new.to_vec(),
        reason: "term expired".into(),
        deadline: NOW + 10_000,
    }
}

fn fixture() -> Fixture {
    let owner = key(9);
    let owner_device = key(90);
    let aps = [id(&key(1)), id(&key(2)), id(&key(3))];
    let newcomer = id(&key(4));
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(key(1)).unwrap();

    let treaty = genesis(&owner, &aps);
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .unwrap();

    let proposal = proposal(room_id, &aps, &[aps[0], aps[1], newcomer]);
    push(
        &mut core,
        &auth,
        room_id,
        vec![rotation_event(
            &owner,
            &owner_device,
            room_id,
            0,
            RotationEvent::Proposal(proposal.clone()),
        )],
    );

    // The joining AP reports it caught up, naming this round.
    let proposal_id = ao_core::rotation::Rotation::new(proposal.clone(), aps.len(), 0, NOW)
        .unwrap()
        .proposal_id();
    let ready_device = key(0x41);
    push(
        &mut core,
        &HelloAuth {
            writer: id(&ready_device),
            identity: newcomer,
        },
        room_id,
        vec![rotation_event(
            &key(4),
            &ready_device,
            room_id,
            0,
            RotationEvent::Ready {
                proposal_id,
                ap_id: newcomer,
                info: ReadyInfo {
                    epoch: 0,
                    tree_size: 1,
                    root: [7; 32],
                },
            },
        )],
    );

    // A current AP acknowledges that report; the log now says both sets stamp.
    let ack_device = key(0x42);
    push(
        &mut core,
        &HelloAuth {
            writer: id(&ack_device),
            identity: aps[0],
        },
        room_id,
        vec![rotation_event(
            &key(1),
            &ack_device,
            room_id,
            0,
            RotationEvent::Ack {
                proposal_id,
                by: aps[0],
                ready_ap: newcomer,
                root: [7; 32],
            },
        )],
    );

    Fixture {
        core,
        room_id,
        owner,
        owner_device,
        proposal,
    }
}

fn phase(fix: &Fixture) -> Phase {
    fix.core
        .rooms()
        .get(&fix.room_id)
        .unwrap()
        .rotation_phase()
        .cloned()
        .expect("a rotation round was observed")
}

#[test]
fn commit_advances_the_effective_point() {
    let mut fix = fixture();
    assert_eq!(phase(&fix), Phase::Joint { since: NOW });

    // The treaty commit at epoch 1 arrives in a room push. The phase moves on
    // the log, not on the tick.
    let mut revised = fix.core.rooms().get(&fix.room_id).unwrap().treaty().clone();
    revised.version = 1;
    revised.epoch = 1;
    revised.access_points = vec![
        ApDecl {
            ap_id: id(&key(1)),
            announcement_id: [0; 32],
        },
        ApDecl {
            ap_id: id(&key(2)),
            announcement_id: [0; 32],
        },
        ApDecl {
            ap_id: id(&key(4)),
            announcement_id: [0; 32],
        },
    ];
    revised.sign(&fix.owner).unwrap();
    let auth = HelloAuth {
        writer: id(&fix.owner_device),
        identity: id(&fix.owner),
    };
    fix.core
        .room_push(
            &auth,
            &RoomPush {
                room_id: fix.room_id,
                treaty: Some(revised.to_bytes().unwrap()),
                events: Vec::new(),
            },
        )
        .unwrap();

    assert_eq!(phase(&fix), Phase::Switched { epoch: 1 });
    assert!(!fix
        .core
        .rooms()
        .get(&fix.room_id)
        .unwrap()
        .rotation_expired_alert());
}

#[test]
fn abort_for_this_proposal_rolls_back_and_foreign_aborts_are_ignored() {
    let mut fix = fixture();
    assert_eq!(phase(&fix), Phase::Joint { since: NOW });
    let proposal_id = fix
        .core
        .rooms()
        .get(&fix.room_id)
        .unwrap()
        .rotation_proposal_id()
        .unwrap();
    let auth = HelloAuth {
        writer: id(&fix.owner_device),
        identity: id(&fix.owner),
    };

    // An abort naming another proposal is not ours.
    let foreign = RotationAbort {
        proposal_id: [0xee; 32],
        epoch: 1,
        reason: "stale".into(),
    };
    push(
        &mut fix.core,
        &auth,
        fix.room_id,
        vec![rotation_event(
            &fix.owner,
            &fix.owner_device,
            fix.room_id,
            1,
            RotationEvent::Abort(foreign),
        )],
    );
    assert_eq!(phase(&fix), Phase::Joint { since: NOW });

    // The same proposal is cancelled: the old set is authoritative again.
    let abort = RotationAbort {
        proposal_id,
        epoch: 1,
        reason: "term revoked".into(),
    };
    push(
        &mut fix.core,
        &auth,
        fix.room_id,
        vec![rotation_event(
            &fix.owner,
            &fix.owner_device,
            fix.room_id,
            2,
            RotationEvent::Abort(abort),
        )],
    );
    assert_eq!(phase(&fix), Phase::RolledBack);
}

#[test]
fn joint_expiry_only_alerts_never_rolls_back() {
    let mut fix = fixture();
    fix.core.tick(NOW + JOINT_TIMEOUT_SECS - 1);
    {
        let room = fix.core.rooms().get(&fix.room_id).unwrap();
        assert!(
            !room.rotation_expired_alert(),
            "alert starts at the threshold"
        );
        assert_eq!(room.rotation_phase(), Some(&Phase::Joint { since: NOW }));
    }

    fix.core.tick(NOW + JOINT_TIMEOUT_SECS);
    let room = fix.core.rooms().get(&fix.room_id).unwrap();
    assert!(room.rotation_expired_alert());
    assert_eq!(
        room.rotation_phase(),
        Some(&Phase::Joint { since: NOW }),
        "a local timeout cannot decide the effective point"
    );

    // The log settles it: a commit switches and clears the warning.
    let mut revised = fix.core.rooms().get(&fix.room_id).unwrap().treaty().clone();
    revised.version = 1;
    revised.epoch = 1;
    revised.access_points = vec![
        ApDecl {
            ap_id: id(&key(1)),
            announcement_id: [0; 32],
        },
        ApDecl {
            ap_id: id(&key(2)),
            announcement_id: [0; 32],
        },
        ApDecl {
            ap_id: id(&key(4)),
            announcement_id: [0; 32],
        },
    ];
    revised.sign(&fix.owner).unwrap();
    let auth = HelloAuth {
        writer: id(&fix.owner_device),
        identity: id(&fix.owner),
    };
    fix.core
        .room_push(
            &auth,
            &RoomPush {
                room_id: fix.room_id,
                treaty: Some(revised.to_bytes().unwrap()),
                events: Vec::new(),
            },
        )
        .unwrap();
    let room = fix.core.rooms().get(&fix.room_id).unwrap();
    assert_eq!(room.rotation_phase(), Some(&Phase::Switched { epoch: 1 }));
    assert!(!room.rotation_expired_alert());
}

#[test]
fn round_is_rebuilt_from_the_room_log() {
    // A fresh access point replays the same events from storage.
    let f = fixture();
    let room = f.core.rooms().get(&f.room_id).unwrap();
    let events = room.sync_since(&[]);
    let treaty = room.treaty().to_bytes().unwrap();

    let mut replay = ApCore::open(Some(NOW), None).unwrap();
    replay.set_identity(key(1)).unwrap();
    let treaty = Treaty::from_bytes(&treaty).unwrap();
    let mut room = ao_runtime::RoomStore::new(treaty);
    for raw in &events {
        room.replay_event(raw);
    }
    room.rebuild_tree();
    assert_eq!(room.rotation_phase(), Some(&Phase::Joint { since: NOW }));
    assert_eq!(
        room.rotation_proposal_id(),
        Some(f.proposal.id().unwrap()),
        "the same round id survives replay"
    );
}

#[test]
fn rotation_events_from_non_members_are_ignored() {
    let owner = key(9);
    let aps = [id(&key(1)), id(&key(2)), id(&key(3))];
    let treaty = genesis(&owner, &aps);
    let room_id = treaty.room_id;
    let mut room = ao_runtime::RoomStore::new(treaty);

    // The payload is signed only by the enclosing event, so the author's
    // membership is what decides whether a proposal or abort counts.
    let outsider = key(7);
    let outsider_device = key(70);
    room.replay_event(&rotation_event(
        &outsider,
        &outsider_device,
        room_id,
        0,
        RotationEvent::Proposal(proposal(room_id, &aps, &[aps[0], aps[1], id(&key(4))])),
    ));
    assert_eq!(room.rotation_phase(), None);

    room.replay_event(&rotation_event(
        &outsider,
        &outsider_device,
        room_id,
        1,
        RotationEvent::Abort(RotationAbort {
            proposal_id: [0xee; 32],
            epoch: 1,
            reason: "stale".into(),
        }),
    ));
    assert_eq!(room.rotation_phase(), None);
}
