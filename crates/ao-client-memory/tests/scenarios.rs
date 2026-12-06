//! Scenario acceptance for ao-client-core: the same script the CLI and the
//! desktop app will run, but against in-memory hosts.

use std::sync::Arc;

use ao_client_core::host::{Clock, Storage};
use ao_client_core::{Client, CoreEvent, Deps, SendState};
use ao_client_memory::{CounterRandom, FixedClock, MemKeystore, MemStorage, MemTransport};
use ao_core::treaty::{
    ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
};

const NOW: u64 = 1_700_000_000;
const AP1: &[u8] = b"ap1";
const AP2: &[u8] = b"ap2";

struct Rig {
    transport: Arc<MemTransport>,
    clock: Arc<FixedClock>,
}

impl Rig {
    fn new() -> Self {
        Self {
            transport: Arc::new(MemTransport::new()),
            clock: Arc::new(FixedClock::new(NOW)),
        }
    }
}

fn new_client(rig: &Rig, tag: u8) -> (Client, Arc<MemStorage>) {
    let storage = Arc::new(MemStorage::new());
    let ks = MemKeystore::new();
    ks.preload("identity", &[tag; 32]);
    ks.preload("device", &[tag.wrapping_add(0x80); 32]);
    let client = Client::open(Deps {
        storage: storage.clone(),
        keystore: Arc::new(ks),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
    })
    .unwrap();
    (client, storage)
}

/// Introduce two clients: exchange contact cards so each knows the other's
/// home access points.
fn introduce(a: &mut Client, b: &mut Client, now: u64) {
    let card_a = a.my_contact_card(now).unwrap();
    let card_b = b.my_contact_card(now).unwrap();
    a.add_contact(&card_b, now).unwrap();
    b.add_contact(&card_a, now).unwrap();
}

fn treaty_for(owner: [u8; 32], member: [u8; 32], ap_id: [u8; 32]) -> Treaty {
    Treaty {
        version: 0,
        room_id: [0; 32],
        owner,
        epoch: 0,
        members: vec![
            Member {
                identity: owner,
                role: ROLE_OWNER,
                joined_at: NOW,
                invited_by: owner,
            },
            Member {
                identity: member,
                role: ROLE_MEMBER,
                joined_at: NOW,
                invited_by: owner,
            },
        ],
        access_points: vec![ApDecl {
            ap_id,
            announcement_id: [0; 32],
        }],
        join_policy: JoinPolicy {
            mode: JOIN_OPEN,
            approvers: vec![],
            link_ttl: 86_400,
            max_pending: 100,
            apply_ttl: 7 * 86_400,
            on_close: 0,
        },
        orgs: vec![],
        misc: Misc {
            media_threshold_bytes: 65_536,
            report_recipients: vec![],
        },
        sig: [0; 64],
    }
}

#[test]
fn direct_message_delivers_once_and_pull_is_idempotent() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 1);
    let (mut b, _) = new_client(&rig, 2);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let sent = a.send_text(b.member(), "hello", NOW).unwrap();
    assert_eq!(sent.state, SendState::Delivered);
    assert_eq!(sent.accepted, 1);
    assert_eq!(sent.attempted, 1);
    assert!(sent.local_id.is_none());

    let pulled = b.pull(a.member(), NOW).unwrap();
    assert_eq!(pulled.applied, 1);
    assert_eq!(pulled.sources, 1);

    // Same pull again: the cursor moved, nothing is applied.
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 0);
}

#[test]
fn outage_queues_then_tick_retries_until_delivered() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 3);
    let (mut b, _) = new_client(&rig, 4);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    rig.transport.down(AP1);
    let sent = a.send_text(b.member(), "while offline", NOW).unwrap();
    assert_eq!(sent.state, SendState::Queued);
    assert!(sent.local_id.is_some());
    assert_eq!(a.outbox_len().unwrap(), 1);

    rig.clock.advance(1);
    let now = rig.clock.now();
    let events = a.tick(now).unwrap();
    assert!(matches!(
        events[0],
        CoreEvent::OutboxRetry { attempts: 1, .. }
    ));

    // Backoff is 2 s after the first failure: not due yet.
    assert!(a.tick(now).unwrap().is_empty());

    rig.transport.up(AP1);
    rig.clock.advance(3);
    let events = a.tick(rig.clock.now()).unwrap();
    assert!(matches!(events[0], CoreEvent::Delivered { .. }));
    assert_eq!(a.outbox_len().unwrap(), 0);

    assert_eq!(b.pull(a.member(), rig.clock.now()).unwrap().applied, 1);
}

#[test]
fn peer_switches_access_point_and_new_card_routes_fresh_mail() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 5);
    let (mut b, _) = new_client(&rig, 6);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    assert_eq!(
        a.send_text(b.member(), "old ap", NOW).unwrap().state,
        SendState::Delivered
    );

    // b drains AP1 before moving so its log has no gap.
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // b moves to AP2; a learns the new card.
    rig.transport.down(AP1);
    b.set_home_aps(&[AP2.to_vec()]).unwrap();
    let card = b.my_contact_card(NOW + 1).unwrap();
    a.add_contact(&card, NOW + 1).unwrap();

    let sent = a.send_text(b.member(), "new ap", NOW + 2).unwrap();
    assert_eq!(sent.state, SendState::Delivered);
    assert_eq!(sent.accepted, 1);

    // b pulls from its own new home AP and gets only the fresh message.
    let pulled = b.pull(a.member(), NOW + 2).unwrap();
    assert_eq!(pulled.applied, 1);
}

#[test]
fn room_create_send_and_pull() {
    let rig = Rig::new();
    let (mut a, _astore) = new_client(&rig, 7);
    let (mut b, _) = new_client(&rig, 8);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa1; 32]);
    let created = a
        .create_room(treaty, &[AP1.to_vec(), AP2.to_vec()], NOW)
        .unwrap();
    assert!(created.delivered);
    assert_eq!(created.accepted, 2);
    let room_id = created.room_id;

    // b learns the room from the welcome the owner sends over the direct
    // channel: no separate bootstrap, and the MLS group comes with it.
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    let sent = a
        .room_send(
            room_id,
            ao_client_core::client::KIND_MESSAGE,
            b"hi room".to_vec(),
            NOW + 1,
        )
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);
    assert_eq!(sent.accepted, 2);

    let pulled = b.room_pull(room_id, NOW + 2).unwrap();
    assert_eq!(pulled.applied, 1);
    assert_eq!(pulled.sources, 2);
    // Stored as ciphertext, opened for display.
    assert_eq!(pulled.decrypted, 1);
    assert_eq!(b.room_events(room_id, 100).unwrap().len(), 1);
    let msgs = b.room_messages(room_id, 10).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].body, b"hi room");

    // Room events share the per-writer seq with direct messages.
    assert_eq!(sent.event_id, first_room_event_id(&b, room_id));
}

#[test]
fn mls_group_survives_reopen() {
    let rig = Rig::new();
    let (mut a, astore_a) = new_client(&rig, 11);
    let (mut b, bstore) = new_client(&rig, 12);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa3; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert_eq!(
        a.room_send(room_id, 0, b"before restart".to_vec(), NOW + 1)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(b.room_pull(room_id, NOW + 2).unwrap().decrypted, 1);

    // Rebuild b from the same storage: provider snapshot + group reload.
    let ks = MemKeystore::new();
    ks.preload("identity", &[12u8; 32]);
    ks.preload("device", &[12u8.wrapping_add(0x80); 32]);
    let mut b2 = Client::open(Deps {
        storage: bstore.clone(),
        keystore: Arc::new(ks),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
    })
    .unwrap();
    assert!(b2.has_group(&room_id));
    assert_eq!(
        a.room_send(room_id, 0, b"after restart".to_vec(), NOW + 3)
            .unwrap()
            .state,
        SendState::Delivered
    );
    let pulled = b2.room_pull(room_id, NOW + 4).unwrap();
    assert_eq!(pulled.decrypted, 1);
    let msgs = b2.room_messages(room_id, 10).unwrap();
    let last = msgs.last().unwrap();
    assert_eq!(last.body, b"after restart");
    let _ = astore_a;
}

#[test]
fn add_member_after_creation() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 13);
    let (mut b, _) = new_client(&rig, 14);
    let (mut c, _) = new_client(&rig, 15);
    for client in [&mut a, &mut b, &mut c] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);
    introduce(&mut a, &mut c, NOW);

    // Room starts with b only; c is added later via `add_member`.
    let treaty = treaty_for(a.member(), b.member(), [0xa4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    // Adding c needs only its contact card: the KeyPackage travels in it.
    let added = a.add_member(room_id, c.member(), NOW + 1).unwrap();
    assert_eq!(added.state, SendState::Delivered);
    assert_eq!(c.pull(a.member(), NOW + 1).unwrap().applied, 1);
    assert!(c.has_group(&room_id));

    // Everyone can read a message after the add.
    assert_eq!(
        a.room_send(room_id, 0, b"three of us".to_vec(), NOW + 2)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(b.room_pull(room_id, NOW + 3).unwrap().decrypted, 1);
    assert_eq!(c.room_pull(room_id, NOW + 3).unwrap().decrypted, 1);

    // The treaty revision made c a member, so it can send as well.
    assert_eq!(
        c.room_send(room_id, 0, b"c here".to_vec(), NOW + 4)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(a.room_pull(room_id, NOW + 5).unwrap().decrypted, 1);
    assert_eq!(b.room_pull(room_id, NOW + 5).unwrap().decrypted, 1);
}

fn first_room_event_id(b: &Client, room_id: [u8; 32]) -> [u8; 32] {
    b.room_events(room_id, 100).unwrap()[0].id
}

#[test]
fn removed_member_cannot_send() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 9);
    let (mut b, _) = new_client(&rig, 10);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa2; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    let raw = astore.room(&room_id).unwrap().unwrap().treaty_raw;
    let mut revision = Treaty::from_bytes(&raw).unwrap();
    b.register_room(&revision, &[AP1.to_vec()]).unwrap();

    revision.members.retain(|m| m.identity != b.member());
    revision.version = 1;
    revision.epoch = 1;
    a.publish_treaty(revision, &[AP1.to_vec()], NOW + 1)
        .unwrap();

    // b reads the signed revision back and applies it locally.
    let signed = astore.room(&room_id).unwrap().unwrap().treaty_raw;
    let signed = Treaty::from_bytes(&signed).unwrap();
    b.register_room(&signed, &[AP1.to_vec()]).unwrap();

    match b.room_send(
        room_id,
        ao_client_core::client::KIND_MESSAGE,
        b"still here?".to_vec(),
        NOW + 2,
    ) {
        Err(ao_client_core::ClientError::NotMember) => {}
        other => panic!("expected NotMember, got {other:?}"),
    }
}

#[test]
fn identity_and_device_are_stable_across_reopen() {
    let rig = Rig::new();
    let storage = Arc::new(MemStorage::new());
    let ks = Arc::new(MemKeystore::new());
    let deps = || Deps {
        storage: storage.clone(),
        keystore: ks.clone(),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
    };
    let first = Client::open(deps()).unwrap();
    let member = first.member();
    let device = first.device_id();
    drop(first);
    let second = Client::open(deps()).unwrap();
    assert_eq!(second.member(), member);
    assert_eq!(second.device_id(), device);
    assert!(second.address().starts_with("ao1"));
}
