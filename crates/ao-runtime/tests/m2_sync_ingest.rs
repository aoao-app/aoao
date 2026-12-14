//! ROOM_SYNC_REPLY ingestion (§16 G8, decision 73).
//!
//! A delegated access point asks a sibling for everything past its cursors and
//! merges the reply into its own room log. The sync is a delegation check, not
//! a peering right: an access point outside `ap_decl` is refused before any
//! round trip happens, so a learner cannot use the path to bypass the treaty.

use ao_core::event::{Event, EVENT_VERSION};
use ao_core::identity::DeviceCert;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::{RoomPush, RoomSyncReply};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;
use std::cell::Cell;

const NOW: u64 = 1_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn ap(seed: u8) -> ApCore {
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(key(seed)).unwrap();
    core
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

fn message(identity: &SigningKey, device: &SigningKey, room_id: [u8; 32], seq: u64) -> Vec<u8> {
    let mut cert = DeviceCert {
        identity_pub: id(identity),
        device_pub: id(device),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(identity).unwrap();
    let mut event = Event {
        version: EVENT_VERSION,
        writer: id(device),
        seq,
        parents: Vec::new(),
        kind: 0,
        payload: vec![seq as u8; 4],
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device).unwrap();
    event.to_bytes().unwrap()
}

fn room_has_event(core: &ApCore, room_id: [u8; 32], event_id: [u8; 32]) -> bool {
    core.rooms()
        .get(&room_id)
        .unwrap()
        .sync_since(&[])
        .iter()
        .any(|raw| ao_core::event::decode_and_verify(raw).unwrap().id == event_id)
}

#[test]
fn delegated_peer_sync_fills_in_missing_events() {
    let owner = key(9);
    let owner_device = key(90);
    let ap_a = id(&key(1));
    let ap_b = id(&key(2));
    let mut a = ap(1);
    let mut b = ap(2);

    let treaty = genesis(&owner, &[ap_a, ap_b]);
    let room_id = treaty.room_id;
    let treaty_bytes = treaty.to_bytes().unwrap();
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };

    // A holds a page plus its own stamps; B knows the room but has no log.
    let events: Vec<Vec<u8>> = (0..3)
        .map(|seq| message(&owner, &owner_device, room_id, seq))
        .collect();
    let event_ids: Vec<[u8; 32]> = events
        .iter()
        .map(|raw| ao_core::event::decode_and_verify(raw).unwrap().id)
        .collect();
    a.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty_bytes.clone()),
            events,
        },
    )
    .unwrap();
    b.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty_bytes),
            events: Vec::new(),
        },
    )
    .unwrap();
    assert!(!room_has_event(&b, room_id, event_ids[0]));

    // B asks A for everything past its (empty) cursors, through the same
    // ROOM_SYNC reply a network transport would hand back.
    let stats = b
        .sync_from_peer(&ap_a, room_id, |request| {
            let room = a.rooms().get(&room_id).expect("A's room");
            Ok(RoomSyncReply {
                room_id,
                events: room.sync_since(&request.cursors),
            })
        })
        .expect("delegated AP may sync");
    assert_eq!(stats.stored, 4, "three events plus A's stamp");
    assert_eq!(stats.rejected, 0);

    for id in &event_ids {
        assert!(
            room_has_event(&b, room_id, *id),
            "the event B was missing is now local"
        );
        assert_eq!(
            b.rooms().get(&room_id).unwrap().finalize_count(id),
            1,
            "the peer's finalize stamp was ingested too"
        );
    }

    // A second sync is a no-op: cursors are at the head and duplicates are
    // retransmissions, not new rows.
    let again = b
        .sync_from_peer(&ap_a, room_id, |request| {
            assert!(request
                .cursors
                .iter()
                .any(|(w, n)| *w == id(&owner_device) && *n == 3));
            let room = a.rooms().get(&room_id).expect("A's room");
            Ok(RoomSyncReply {
                room_id,
                events: room.sync_since(&request.cursors),
            })
        })
        .expect("second sync");
    assert_eq!(again.stored, 0);
}

#[test]
fn non_delegated_access_point_is_refused_before_the_round_trip() {
    let owner = key(9);
    let ap_a = id(&key(1));
    let mut a = ap(1);
    let treaty = genesis(&owner, &[ap_a]);
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&key(90)),
        identity: id(&owner),
    };
    a.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .unwrap();

    let stranger = id(&key(7));
    let called = Cell::new(false);
    let result = a.sync_from_peer(&stranger, room_id, |_| {
        called.set(true);
        Ok(RoomSyncReply {
            room_id,
            events: Vec::new(),
        })
    });
    assert_eq!(result.unwrap_err(), ao_core::ErrorCode::NoPeer.as_u8());
    assert!(!called.get(), "refused before asking the peer for anything");

    // A member asking through the AP-to-AP path is 0x07: they have ROOM_PULL.
    let member = id(&owner);
    assert_eq!(
        a.sync_from_peer(&member, room_id, |_| Ok(RoomSyncReply {
            room_id,
            events: Vec::new()
        }))
        .unwrap_err(),
        ao_core::ErrorCode::NotMember.as_u8()
    );

    // Unknown room is 0x17, not an empty merge.
    assert_eq!(
        a.sync_from_peer(&ap_a, [0x77; 32], |_| Ok(RoomSyncReply {
            room_id: [0x77; 32],
            events: Vec::new()
        }))
        .unwrap_err(),
        ao_core::ErrorCode::NotAttached.as_u8()
    );
}

#[test]
fn a_reply_for_another_room_is_not_merged() {
    let owner = key(9);
    let ap_a = id(&key(1));
    let ap_b = id(&key(2));
    let mut b = ap(2);
    let treaty = genesis(&owner, &[ap_a, ap_b]);
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&key(90)),
        identity: id(&owner),
    };
    b.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .unwrap();

    let result = b.sync_from_peer(&ap_a, room_id, |_| {
        Ok(RoomSyncReply {
            room_id: [0x99; 32],
            events: Vec::new(),
        })
    });
    assert_eq!(result.unwrap_err(), ao_core::ErrorCode::BadEncoding.as_u8());
}
