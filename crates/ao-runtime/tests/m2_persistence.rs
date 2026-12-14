//! Room state survives a restart: treaty, events and stamps are replayed from
//! the access point database.

use std::fs;
use std::path::PathBuf;

use ao_core::event::Event;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::{Frame, PullReply, RoomPull, RoomPush};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn dir() -> PathBuf {
    std::env::temp_dir().join(format!("aoao-m2-persist-{}", std::process::id()))
}

fn identity(seed: u8) -> (SigningKey, [u8; 32]) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let pubkey = key.verifying_key().to_bytes();
    (key, pubkey)
}

#[test]
fn room_storage_replays_treaty_and_events() {
    let d = dir();
    let _ = fs::remove_dir_all(&d);

    let (ap_key, ap_id) = identity(1);
    let (owner_key, owner_member) = identity(9);
    let owner_device = SigningKey::from_bytes(&[90; 32]);

    let mut treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner: owner_member,
        epoch: 0,
        members: vec![Member {
            identity: owner_member,
            role: 0,
            joined_at: NOW,
            invited_by: owner_member,
        }],
        access_points: vec![ApDecl {
            ap_id,
            announcement_id: [0; 32],
        }],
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
    treaty.sign(&owner_key).unwrap();
    let room_id = treaty.room_id;

    let mut cert = ao_core::identity::DeviceCert {
        identity_pub: [0; 32],
        device_pub: owner_device.verifying_key().to_bytes(),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(&owner_key).unwrap();
    let mut event = Event {
        version: ao_core::event::EVENT_VERSION,
        writer: owner_device.verifying_key().to_bytes(),
        seq: 0,
        parents: Vec::new(),
        kind: 0,
        payload: b"ciphertext placeholder".to_vec(),
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(&owner_device).unwrap();

    let auth = HelloAuth {
        writer: owner_device.verifying_key().to_bytes(),
        identity: owner_member,
    };

    {
        let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
        core.set_identity(ap_key).unwrap();
        let reply = core
            .room_push(
                &auth,
                &RoomPush {
                    room_id,
                    treaty: Some(treaty.to_bytes().unwrap()),
                    events: vec![event.to_bytes().unwrap()],
                },
            )
            .unwrap();
        assert!(!reply.is_empty());
    }

    {
        let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
        assert!(core.rooms().contains_key(&room_id), "treaty replayed");
        let reply = core
            .room_pull(
                &auth,
                &RoomPull {
                    room_id,
                    cursors: Vec::new(),
                },
            )
            .unwrap();
        let events = PullReply::from_frame(&Frame::decode(&reply).unwrap())
            .unwrap()
            .events;
        assert_eq!(events.len(), 2, "one message plus one finalize stamp");
        let room = core.rooms().get(&room_id).unwrap();
        assert_eq!(
            room.finalize_count(
                &ao_core::event::decode_and_verify(&event.to_bytes().unwrap())
                    .unwrap()
                    .id
            ),
            1
        );
    }

    let _ = fs::remove_dir_all(&d);
}
