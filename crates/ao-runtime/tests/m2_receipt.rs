//! §5.6 receipts: a kind=4 event is an ordinary member event, so the access
//! point stores it through the existing push paths and a peer reads it back with
//! the existing pull paths. No new frame is involved; this test pins that down
//! on both channels (direct inbox and room log).

use std::net::SocketAddr;

use ao_core::event::{Event, EventRef};
use ao_core::identity::DeviceCert;
use ao_core::receipt::{Receipt, RECEIPT_READ};
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_mls::Identity as MlsIdentity;
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::client::endpoint_bytes;
use ao_runtime::wire::{Frame, PullReply, RoomPull, RoomPush};
use ao_runtime::{start_ap, ApCore, Client};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const T0: u64 = 900_000;
const T1: u64 = 2_000_000;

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

/// A receipt event: signed by the reading device, scoped to the conversation.
fn receipt_event(
    reader: &SigningKey,
    reader_identity: &SigningKey,
    scope: [u8; 32],
    targets: Vec<EventRef>,
    seq: u64,
) -> Vec<u8> {
    let mut receipt = Receipt {
        kind: RECEIPT_READ,
        targets,
        at: NOW,
        device: Some(reader.verifying_key().to_bytes()),
        sig: [0; 64],
    };
    receipt.sign(reader).unwrap();

    let mut cert = DeviceCert {
        identity_pub: [0; 32],
        device_pub: reader.verifying_key().to_bytes(),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(reader_identity).unwrap();
    let mut event = Event {
        version: ao_core::event::EVENT_VERSION,
        writer: reader.verifying_key().to_bytes(),
        seq,
        parents: Vec::new(),
        kind: 4,
        payload: receipt.to_bytes().unwrap(),
        client_time: NOW,
        scope,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(reader).unwrap();
    event.to_bytes().unwrap()
}

#[test]
fn a_room_receipt_is_stored_by_the_core_and_pulled_by_a_member() {
    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let bob_key = SigningKey::from_bytes(&[8; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed(bob_key.verifying_key().to_bytes(), [80; 32]).unwrap();

    let mut core = ap(1);
    let ap_id = core.ap_id().expect("identity set");
    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &[ap_id]);
    let room_id = treaty.room_id;

    // Register the room (the first push carries the treaty).
    core.room_push(
        &auth(&owner),
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .expect("room registered");

    // The owner's device read one of Bob's events; a receipt is written by the
    // device that actually read it, so it signs as that device (§5.6 field 3).
    let raw = receipt_event(
        &SigningKey::from_bytes(&[90; 32]),
        &owner_key,
        room_id,
        vec![EventRef {
            writer: bob.device,
            seq: 0,
        }],
        0,
    );
    let decoded = ao_core::event::decode_and_verify(&raw).unwrap();
    assert_eq!(decoded.event.kind, 4);

    let reply = core
        .room_push(
            &auth(&owner),
            &RoomPush {
                room_id,
                treaty: None,
                events: vec![raw.clone()],
            },
        )
        .expect("the core accepts a receipt");
    let ack = ao_runtime::wire::PushAck::from_frame(&Frame::decode(&reply).unwrap()).unwrap();
    assert!(
        ack.rejected.is_empty(),
        "no rejection code: {:?}",
        ack.rejected
    );
    assert_eq!(ack.accepted.len(), 1, "stored once");

    // Another member pulls it back: the receipt is ordinary room content.
    let pulled = core
        .room_pull(
            &auth(&bob),
            &RoomPull {
                room_id,
                cursors: Vec::new(),
            },
        )
        .expect("member may pull");
    let events = PullReply::from_frame(&Frame::decode(&pulled).unwrap())
        .unwrap()
        .events;
    let receipt_raw = events
        .into_iter()
        .find(|raw| ao_core::event::decode_and_verify(raw).is_ok_and(|d| d.event.kind == 4))
        .expect("the receipt came back in the room log");
    let decoded = ao_core::event::decode_and_verify(&receipt_raw).unwrap();
    let receipt = Receipt::from_bytes(&decoded.event.payload).unwrap();
    assert_eq!(receipt.kind, RECEIPT_READ);
    receipt
        .verify(&decoded.event.writer)
        .expect("signature matches the writing device");
    assert_eq!(
        receipt.targets,
        vec![EventRef {
            writer: bob.device,
            seq: 0
        }]
    );
}

#[test]
fn a_direct_receipt_reaches_the_peers_inbox_and_their_pull() {
    let ap1 = start_ap(SigningKey::from_bytes(&[5u8; 32]), NOW).expect("bind loopback");
    let endpoints = vec![endpoint_bytes(ap1.addr as SocketAddr)];

    // Bob attaches; Alice knows her card.
    let b = Client::new(2, 22, NOW);
    ap1.attach(&b.attachment(ap1.ap_id, T0, T1).unwrap())
        .expect("attachment accepted");
    let card = b.contact_card(endpoints.clone(), NOW).unwrap();
    let bob_member = card.member;
    let bob_device = b.writer();
    let mut a = Client::new(1, 11, NOW);
    let alice_device = a.writer();

    // A message from Alice, so the receipt acknowledges something real.
    let message = a
        .send(
            &card.home_ap_endpoints,
            bob_member,
            0,
            b"hi".to_vec(),
            NOW,
            NOW,
        )
        .unwrap();
    assert!(message.delivered);

    // Alice read one of Bob's events (seq 0 of his device).
    let raw = receipt_event(
        a.device_key(),
        &SigningKey::from_bytes(&[1u8; 32]),
        ao_core::session::session_id(&a.member, &bob_member),
        vec![EventRef {
            writer: bob_device,
            seq: 0,
        }],
        1,
    );
    let report = a
        .retry(&card.home_ap_endpoints, bob_member, &raw, NOW + 1)
        .unwrap();
    assert!(report.delivered, "the inbox takes a kind=4 event");
    assert_eq!(report.accepted, 1);

    // Bob pulls both and reads the receipt out of his log.
    let mut b = b;
    let pulled = b.pull(&endpoints, bob_member, NOW + 2).unwrap();
    assert_eq!(pulled.applied, 2, "message plus receipt");
    let stored = b
        .store
        .get(&alice_device, 1)
        .expect("the receipt is in Bob's log");
    assert_eq!(stored.kind, 4);
    let receipt = Receipt::from_bytes(&stored.payload).unwrap();
    assert!(receipt.verify(&alice_device).is_ok());
    assert_eq!(
        receipt.targets,
        vec![EventRef {
            writer: bob_device,
            seq: 0
        }]
    );
}
