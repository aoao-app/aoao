//! Batch finalize stamps (§7.1–§7.2, §16 G13).
//!
//! A page of events is confirmed with one kind=11 stamp that names the primary
//! event in field 0 and the rest in field 4. Quorum counting must expand the
//! batch, so every covered event still earns each access point's vote while the
//! log grows by one stamp per AP instead of one per event.

use ao_core::event::{Event, EVENT_VERSION};
use ao_core::finalize::FinalizePayload;
use ao_core::identity::DeviceCert;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::{RoomPush, RoomSyncReply};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const EVENTS: u64 = 6;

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

/// Pull the peer's room log through the same ROOM_SYNC reply a network client
/// would hand back, and ingest it.
fn sync_from(core: &mut ApCore, peer: &[u8; 32], source: &ApCore, room_id: [u8; 32]) {
    let stats = core
        .sync_from_peer(peer, room_id, |request| {
            let room = source.rooms().get(&room_id).expect("peer room");
            Ok(RoomSyncReply {
                room_id,
                events: room.sync_since(&request.cursors),
            })
        })
        .expect("delegated peer sync");
    assert!(stats.stored >= 1, "peer had a stamp we were missing");
}

#[test]
fn one_batch_stamp_per_ap_solidifies_a_whole_page() {
    let owner = key(9);
    let owner_device = key(90);
    let ids = [id(&key(1)), id(&key(2)), id(&key(3))];
    let mut a = ap(1);
    let mut b = ap(2);
    let mut c = ap(3);

    let treaty = genesis(&owner, &ids);
    let room_id = treaty.room_id;
    let treaty_bytes = treaty.to_bytes().unwrap();
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };

    let events: Vec<Vec<u8>> = (0..EVENTS)
        .map(|seq| message(&owner, &owner_device, room_id, seq))
        .collect();
    let event_ids: Vec<[u8; 32]> = events
        .iter()
        .map(|raw| ao_core::event::decode_and_verify(raw).unwrap().id)
        .collect();

    for core in [&mut a, &mut b, &mut c] {
        core.room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: Some(treaty_bytes.clone()),
                events: events.clone(),
            },
        )
        .expect("page accepted");
    }

    // Every AP emitted exactly one stamp covering all six events.
    for core in [&a, &b, &c] {
        let room = core.rooms().get(&room_id).unwrap();
        let stamps: Vec<Vec<u8>> = room
            .sync_since(&[])
            .into_iter()
            .filter(|raw| ao_core::event::decode_and_verify(raw).unwrap().event.kind == 11)
            .collect();
        assert_eq!(stamps.len(), 1, "one batch stamp per push");
        let payload = FinalizePayload::from_bytes(
            &ao_core::event::decode_and_verify(&stamps[0])
                .unwrap()
                .event
                .payload,
        )
        .unwrap();
        assert_eq!(
            payload.batch.len() as u64,
            EVENTS - 1,
            "field 4 holds the rest"
        );
        assert!(payload.stamped_events().len() as u64 == EVENTS);
    }

    // A collects the other two APs' batch stamps through ROOM_SYNC ingestion.
    sync_from(&mut a, &ids[1], &b, room_id);
    sync_from(&mut a, &ids[2], &c, room_id);

    let room = a.rooms().get(&room_id).unwrap();
    for event_id in &event_ids {
        assert_eq!(
            room.finalize_count(event_id),
            3,
            "every event earned all three votes from three batch stamps"
        );
    }
    assert!(
        event_ids.iter().all(|id| room.finalize_count(id) >= 2),
        "quorum(3) = 2"
    );

    // Three stamps, not eighteen: the log stayed small.
    let all = room.sync_since(&[]);
    let stamps = all
        .iter()
        .filter(|raw| ao_core::event::decode_and_verify(raw).unwrap().event.kind == 11)
        .count();
    assert_eq!(stamps, 3, "one batch finalize per access point");
    assert_eq!(
        all.len() as u64,
        EVENTS + 3,
        "six events plus three stamps, not six per AP"
    );
}
