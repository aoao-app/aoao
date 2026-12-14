//! B1: a room on three access points, MLS ciphertext, finalize stamps and
//! quorum, membership gate, and the peer query.

use ao_core::event::Event;
use ao_core::finalize::FinalizePayload;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_mls::{key_package, Group as MlsGroup, Identity as MlsIdentity, Provider};
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::{Frame, PeerQuery, PeerReply, PullReply, RoomPull, RoomPush};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const QUORUM: usize = 2; // quorum(3) = floor(3/2)+1

fn ap(seed: u8) -> ApCore {
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(SigningKey::from_bytes(&[seed; 32]))
        .unwrap();
    core
}

fn auth(identity: &MlsIdentity) -> HelloAuth {
    HelloAuth {
        writer: identity.device,
        identity: identity.member,
    }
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

fn encrypted_event(
    owner: &MlsIdentity,
    device_key: &SigningKey,
    group: &mut MlsGroup,
    provider: &Provider,
    room_id: [u8; 32],
    seq: u64,
    text: &[u8],
) -> (Vec<u8>, [u8; 32]) {
    let payload = group.encrypt(provider, owner, text).unwrap();
    assert!(
        !payload.windows(text.len()).any(|w| w == text),
        "room payload must be ciphertext"
    );
    let mut cert = ao_core::identity::DeviceCert {
        identity_pub: [0; 32],
        device_pub: device_key.verifying_key().to_bytes(),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(&SigningKey::from_bytes(&[200u8; 32])).unwrap();
    let mut event = Event {
        version: ao_core::event::EVENT_VERSION,
        writer: device_key.verifying_key().to_bytes(),
        seq,
        parents: Vec::new(),
        kind: 0,
        payload,
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device_key).unwrap();
    let raw = event.to_bytes().unwrap();
    let id = ao_core::event::decode_and_verify(&raw).unwrap().id;
    (raw, id)
}

#[test]
fn room_on_three_access_points_reaches_quorum() {
    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let bob_key = SigningKey::from_bytes(&[8; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed(bob_key.verifying_key().to_bytes(), [80; 32]).unwrap();

    let mut a = ap(1);
    let mut b = ap(2);
    let mut c = ap(3);
    let ids = [a.ap_id().unwrap(), b.ap_id().unwrap(), c.ap_id().unwrap()];
    // Rooms require the k access points to be pairwise peers (§6.1).
    for (i, from) in [&mut a, &mut b, &mut c].into_iter().enumerate() {
        for (j, id) in ids.iter().enumerate() {
            if i != j {
                from.add_peer(*id);
            }
        }
    }

    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &ids);
    let room_id = treaty.room_id;
    let treaty_bytes = treaty.to_bytes().unwrap();

    // MLS: owner creates the group, adds bob, bob joins from the welcome.
    let owner_provider = Provider::new();
    let bob_provider = Provider::new();
    let bob_kp = key_package(&bob_provider, &bob).unwrap();
    let mut group = MlsGroup::create(&owner_provider, &owner, &room_id).unwrap();
    let commit = group.add(&owner_provider, &owner, &bob_kp).unwrap();
    let mut bob_group = MlsGroup::join(&bob_provider, &bob, &commit.welcome).unwrap();

    let (ciphertext, event_id) = encrypted_event(
        &owner,
        &SigningKey::from_bytes(&[90; 32]),
        &mut group,
        &owner_provider,
        room_id,
        0,
        b"hello room",
    );

    for core in [&mut a, &mut b, &mut c] {
        let reply = core
            .room_push(
                &auth(&owner),
                &RoomPush {
                    room_id,
                    treaty: Some(treaty_bytes.clone()),
                    events: vec![ciphertext.clone()],
                },
            )
            .expect("room push accepted");
        assert!(!reply.is_empty());
    }

    // Every access point stored the ciphertext and stamped it once.
    for core in [&a, &b, &c] {
        let room = core.rooms().get(&room_id).expect("room exists");
        assert_eq!(room.finalize_count(&event_id), 1);
    }

    // A member pulls from all three and collects the stamps: quorum is met
    // without any access point seeing plaintext.
    let mut stamps = Vec::new();
    let mut ciphertexts = Vec::new();
    for core in [&mut a, &mut b, &mut c] {
        let reply = core
            .room_pull(
                &auth(&owner),
                &RoomPull {
                    room_id,
                    cursors: vec![],
                },
            )
            .expect("member may pull");
        let events = PullReply::from_frame(&Frame::decode(&reply).unwrap())
            .unwrap()
            .events;
        for raw in events {
            let decoded = ao_core::event::decode_and_verify(&raw).unwrap();
            match decoded.event.kind {
                0 => ciphertexts.push(decoded.event.payload.clone()),
                11 => {
                    let payload = FinalizePayload::from_bytes(&decoded.event.payload).unwrap();
                    assert_eq!(payload.event_id, event_id);
                    stamps.push(payload.ap_id);
                }
                _ => {}
            }
        }
    }
    assert_eq!(ciphertexts.len(), 3, "one copy per access point");
    stamps.sort();
    stamps.dedup();
    let mut want = ids.to_vec();
    want.sort();
    assert_eq!(stamps, want, "each access point stamped once");
    assert!(stamps.len() >= QUORUM, "quorum reached");

    // Bob decrypts the message from the room payload.
    let (plain, sender) = bob_group.decrypt(&bob_provider, &ciphertexts[0]).unwrap();
    assert_eq!(plain, b"hello room");
    assert_eq!(sender, owner.member);

    // A non-member is refused by the access point.
    let stranger = MlsIdentity::from_seed([7; 32], [70; 32]).unwrap();
    let err = a
        .room_push(
            &auth(&stranger),
            &RoomPush {
                room_id,
                treaty: None,
                events: vec![ciphertext],
            },
        )
        .unwrap_err();
    assert_eq!(err, ao_core::ErrorCode::NotMember.as_u8());

    // Peer query: any authenticated device may ask, only a bool comes back.
    let q = PeerQuery { ap_id: ids[2] };
    let peer_auth = HelloAuth {
        writer: [42; 32],
        identity: ids[1],
    };
    let reply = a.peer_query(&peer_auth, &q).unwrap();
    let frame = Frame::decode(&reply).unwrap();
    assert!(PeerReply::from_frame(&frame).unwrap().peer);
    let unknown = PeerQuery { ap_id: [5; 32] };
    let reply = a.peer_query(&peer_auth, &unknown).unwrap();
    let frame = Frame::decode(&reply).unwrap();
    assert!(!PeerReply::from_frame(&frame).unwrap().peer);
}
