//! Access-point room catch-up (§16 G8, decision 73).
//!
//! ROOM_SYNC is a delegation, not a peering right: only the access points the
//! treaty lists may read the room log, the reply carries nothing else, and the
//! cursors are the same `(writer, next_seq)` pairs a member pull uses.

use ao_core::event::{Event, EVENT_VERSION};
use ao_core::identity::DeviceCert;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::{HelloAuth, RequestReply};
use ao_runtime::wire::{self, Frame, RoomPush, RoomSync, RoomSyncReply};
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
        payload: vec![0xa0], // opaque to the access point
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device).unwrap();
    event.to_bytes().unwrap()
}

/// One ROOM_SYNC on `core` from the access point whose identity is `peer`.
fn sync(
    core: &mut ApCore,
    peer: [u8; 32],
    room_id: [u8; 32],
    cursors: Vec<([u8; 32], u64)>,
) -> Result<RoomSyncReply, u8> {
    let auth = HelloAuth {
        writer: key(0x44).verifying_key().to_bytes(),
        identity: peer,
    };
    let frame = RoomSync { room_id, cursors }
        .to_frame()
        .unwrap()
        .encode()
        .unwrap();
    match core.handle_request(&auth, &frame) {
        RequestReply::Frame(bytes) => {
            Ok(RoomSyncReply::from_frame(&Frame::decode(&bytes).unwrap()).unwrap())
        }
        RequestReply::Error(code) => Err(code),
    }
}

#[test]
fn delegated_access_points_sync_the_room_log_by_cursor() {
    let owner = key(9);
    let owner_device = key(90);
    let ap_a = id(&key(1));
    let ap_b = id(&key(2));
    let stranger = id(&key(3));

    // This access point is A; B is its sibling for the room.
    let mut a = ApCore::open(Some(NOW), None).unwrap();
    a.set_identity(key(1)).unwrap();
    let treaty = genesis(&owner, &[ap_a, ap_b]);
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    let writer = id(&owner_device);
    a.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: vec![message(&owner, &owner_device, room_id, 0)],
        },
    )
    .expect("owner may push the room");

    // The sibling pulls everything it is missing: the message and this access
    // point's own finalize stamp, nothing from another room.
    let reply = sync(&mut a, ap_b, room_id, Vec::new()).expect("delegated ap may sync");
    assert_eq!(reply.room_id, room_id);
    assert_eq!(reply.events.len(), 2, "only this room's log");
    let mut kinds = Vec::new();
    for raw in &reply.events {
        let decoded = ao_core::event::decode_and_verify(raw).unwrap();
        assert_eq!(decoded.event.scope, room_id);
        kinds.push(decoded.event.kind);
    }
    kinds.sort();
    assert_eq!(kinds, vec![0, 11], "message plus one stamp");

    // The cursor is (writer, next_seq); past the end nothing comes back.
    let tail = sync(&mut a, ap_b, room_id, vec![(writer, 1)]).expect("cursor at the head");
    assert_eq!(tail.events.len(), 1, "cursors are honoured");
    let decoded = ao_core::event::decode_and_verify(&tail.events[0]).unwrap();
    assert_eq!(decoded.event.kind, 11, "only the stamp is past the cursor");

    let stamp_writer = decoded.event.writer;
    let empty = sync(&mut a, ap_b, room_id, vec![(writer, 1), (stamp_writer, 1)])
        .expect("both writers at their heads");
    assert!(empty.events.is_empty(), "nothing beyond the head");

    // A member has ROOM_PULL, not the access-point sync path.
    assert_eq!(
        sync(&mut a, id(&owner), room_id, Vec::new()),
        Err(ao_core::ErrorCode::NotMember.as_u8())
    );
    // Peering alone grants nothing: an access point outside the treaty is 0x16.
    assert_eq!(
        sync(&mut a, stranger, room_id, Vec::new()),
        Err(ao_core::ErrorCode::NoPeer.as_u8())
    );
    // Unknown room is 0x17, not an empty reply.
    assert_eq!(
        sync(&mut a, ap_b, [0x77; 32], Vec::new()),
        Err(ao_core::ErrorCode::NotAttached.as_u8())
    );
}

#[test]
fn sync_reply_is_a_room_sync_reply_frame() {
    // The wire kind is what a peer dispatches on; guard it here so a rename in
    // ao-core cannot silently turn the reply into a different frame.
    let owner = key(9);
    let owner_device = key(90);
    let ap_a = id(&key(1));
    let mut a = ApCore::open(Some(NOW), None).unwrap();
    a.set_identity(key(1)).unwrap();
    let treaty = genesis(&owner, &[ap_a]);
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    a.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: vec![message(&owner, &owner_device, room_id, 0)],
        },
    )
    .unwrap();

    let auth = HelloAuth {
        writer: id(&key(0x44)),
        identity: ap_a,
    };
    let frame = RoomSync {
        room_id,
        cursors: Vec::new(),
    }
    .to_frame()
    .unwrap()
    .encode()
    .unwrap();
    match a.handle_request(&auth, &frame) {
        RequestReply::Frame(bytes) => {
            let reply = Frame::decode(&bytes).unwrap();
            assert_eq!(reply.kind, wire::ROOM_SYNC_REPLY);
            assert_eq!(RoomSyncReply::from_frame(&reply).unwrap().events.len(), 2);
        }
        RequestReply::Error(code) => panic!("delegated ap refused with {code:#04x}"),
    }
}
