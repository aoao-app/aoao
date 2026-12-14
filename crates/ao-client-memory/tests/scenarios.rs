//! Scenario acceptance for ao-client-core: the same script the CLI and the
//! desktop app will run, but against in-memory hosts.

use std::sync::Arc;

use ao_client_core::client::{Compose, KIND_DEVICE_ADD, KIND_ROOM_WELCOME};
use ao_client_core::host::{Clock, Endpoint, Storage, Transport};
use ao_client_core::{
    Client, ClientError, Conversation, CoreEvent, Deps, JoinState, Keystore, SendState,
    SessionState,
};
use ao_client_memory::{
    set_peer, CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
use ao_core::event::{Event, EVENT_VERSION};
use ao_core::hint::EndpointHint;
use ao_core::identity::DeviceCert;
use ao_core::profile::Profile;
use ao_core::room::{DeviceAdd, RoomWelcome};
use ao_core::treaty::{
    ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
};
use ao_core::wire::{JoinReply, PendingJoinRow, Push, RoomPush, JOIN_APPROVED, JOIN_PENDING};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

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
        objects: Arc::new(MemObjects::new()),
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
            name: String::new(),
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
fn a_reply_carries_the_quoted_row_and_a_missing_quote_still_sends() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 0x31);
    let (mut b, _) = new_client(&rig, 0x41);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    a.send_text(b.member(), "第一条", NOW).unwrap();
    // The log key a reply quotes is the device key plus the writer's own seq.
    let quote = ao_core::event::EventRef {
        writer: a.device_id(),
        seq: 0,
    };

    // The quoting side resolves the row locally, exactly as the desktop does.
    let row = a
        .event_at(None, &quote)
        .unwrap()
        .expect("own message is in the local log");
    assert_eq!(row.seq, 0);
    assert!(row.room.is_none());

    let sent = a
        .send_compose(b.member(), &Compose::reply("同意", quote.clone()), NOW + 1)
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);

    b.pull(a.member(), NOW + 2).unwrap();
    let rows = b.recent(10).unwrap();
    let reply = rows
        .iter()
        .find(|r| r.writer == a.device_id() && r.seq == 1)
        .expect("reply row reached the peer");
    let decoded = ao_core::event::decode(&reply.raw).unwrap();
    let body = ao_core::media::ContentPayload::from_bytes(&decoded.event.payload);
    assert_eq!(body.text, "同意");
    assert_eq!(body.quote, Some(quote.clone()));
    assert!(body.forward_from.is_none());

    // A quote nobody can resolve is not an error: the body still goes out with
    // it, and the rendering lookup reports absence instead of failing.
    let ghost = ao_core::event::EventRef {
        writer: [0x77; 32],
        seq: 9,
    };
    assert!(a.event_at(None, &ghost).unwrap().is_none());
    let sent = a
        .send_compose(
            b.member(),
            &Compose::reply("回一句不存在的", ghost.clone()),
            NOW + 3,
        )
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);
    // A quote never crosses channels (§5.2): the same log key seen as a room
    // reference is simply not this row.
    assert!(a.event_at(Some(&[0x33; 32]), &quote).unwrap().is_none());
}

#[test]
fn a_forward_is_a_new_event_attributed_by_name() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 0x51);
    let (mut b, _) = new_client(&rig, 0x61);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let sent = a
        .send_compose(b.member(), &Compose::forward("原文", "张三"), NOW)
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);

    b.pull(a.member(), NOW + 1).unwrap();
    let rows = b.recent(10).unwrap();
    let forwarded = rows
        .iter()
        .find(|r| r.writer == a.device_id() && r.seq == 0)
        .expect("forward reached the peer");
    let decoded = ao_core::event::decode(&forwarded.raw).unwrap();
    let body = ao_core::media::ContentPayload::from_bytes(&decoded.event.payload);
    assert_eq!(body.text, "原文");
    assert_eq!(body.forward_from.as_deref(), Some("张三"));
    // §5.2: a forward points at nothing. It is this device's own event, signed
    // by this device, and it carries no reference to the original row.
    assert!(body.quote.is_none());
    assert!(body.manifest.is_none());
    assert_eq!(decoded.event.writer, a.device_id());
    assert_eq!(decoded.event.seq, 0);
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
fn unreachable_messages_are_never_dropped_after_the_fast_phase() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 43);
    let (mut b, _) = new_client(&rig, 44);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    rig.transport.down(AP1);
    let sent = a.send_text(b.member(), "never lost", NOW).unwrap();
    assert_eq!(sent.state, SendState::Queued);
    let local_id = sent.local_id.expect("queued row");

    // Twelve fast attempts: the last one moves the row to the slow phase. The
    // row must stay: an unreachable peer is not permission to delete input.
    let mut failed = false;
    for _ in 0..12 {
        rig.clock.advance(400);
        for event in a.tick(rig.clock.now()).unwrap() {
            if let CoreEvent::OutboxFailed {
                local_id: id,
                attempts,
            } = event
            {
                assert_eq!(id, local_id);
                assert_eq!(attempts, 12);
                failed = true;
            }
        }
    }
    assert!(failed, "the slow-phase transition is reported to the host");
    assert_eq!(a.outbox_len().unwrap(), 1, "the message is still queued");

    // Slow phase is hourly: a minute later there is nothing to do.
    rig.clock.advance(60);
    assert!(a.tick(rig.clock.now()).unwrap().is_empty());

    // When the access point returns, the queued message still goes out.
    rig.transport.up(AP1);
    rig.clock.advance(3_600);
    let events = a.tick(rig.clock.now()).unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CoreEvent::Delivered { .. })),
        "the hourly retry delivers"
    );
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
    // The transcript orders by the sender's clock, so the room path must carry
    // `client_time` (= when `a` wrote it) separately from the local arrival.
    assert_eq!(msgs[0].client_time, (NOW + 1) as i64);
    assert_eq!(msgs[0].received_at, NOW + 2);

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
        objects: Arc::new(MemObjects::new()),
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

/// §6.1 misc key 2 / §6.3 fast policy: the room's name is a treaty field, so one
/// rename reaches every member and they all show the same name. Only the owner
/// may write it, and the revision keeps the policy semantics: version + 1 with
/// no epoch bump (nothing about MLS changes).
#[test]
fn owner_renames_the_room_for_every_member() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 31);
    let (mut b, _) = new_client(&rig, 32);
    let (mut c, _) = new_client(&rig, 33);
    for client in [&mut a, &mut b, &mut c] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);
    introduce(&mut a, &mut c, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa7; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(room_treaty(&a, room_id).room_name(), "", "created unnamed");
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    // Everyone is up to date before the rename, so the pull counts below are
    // about the rename alone.
    a.add_member(room_id, c.member(), NOW + 1).unwrap();
    b.room_pull(room_id, NOW + 1).unwrap();
    assert_eq!(c.pull(a.member(), NOW + 1).unwrap().applied, 1);

    // A member's attempt is refused before anything is written: the name lives
    // inside the owner's signature.
    let err = b
        .rename_room(room_id, "b的名字", NOW + 2)
        .expect_err("only the owner may rename");
    assert!(
        format!("{err}").contains("owner"),
        "unexpected error: {err}"
    );
    assert_eq!(room_treaty(&a, room_id).room_name(), "");
    assert_eq!(room_treaty(&b, room_id).room_name(), "");

    // The owner's rename: trimmed, version + 1, epoch untouched.
    let before = room_treaty(&a, room_id);
    let out = a.rename_room(room_id, " 周末徒步 ", NOW + 3).unwrap();
    assert_eq!(out.state, SendState::Delivered);
    let after = room_treaty(&a, room_id);
    assert_eq!(after.room_name(), "周末徒步");
    assert_eq!(after.version, before.version + 1);
    assert_eq!(after.epoch, before.epoch, "a rename does not touch MLS");

    // Both other members adopt it on their next pull and see the same name.
    assert_eq!(b.room_pull(room_id, NOW + 4).unwrap().treaty_updates, 1);
    assert_eq!(room_treaty(&b, room_id).room_name(), "周末徒步");
    assert_eq!(c.room_pull(room_id, NOW + 4).unwrap().treaty_updates, 1);
    assert_eq!(room_treaty(&c, room_id).room_name(), "周末徒步");

    // Clearing the name is the same path; an unnamed room is a legal state.
    a.rename_room(room_id, "", NOW + 5).unwrap();
    assert_eq!(room_treaty(&a, room_id).room_name(), "");
    assert_eq!(b.room_pull(room_id, NOW + 6).unwrap().treaty_updates, 1);
    assert_eq!(room_treaty(&b, room_id).room_name(), "");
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

fn room_treaty(client: &Client, room_id: [u8; 32]) -> Treaty {
    let row = client
        .rooms()
        .unwrap()
        .into_iter()
        .find(|r| r.room_id == room_id)
        .expect("room stored");
    Treaty::from_bytes(&row.treaty_raw).unwrap()
}

#[test]
fn remove_member_cuts_mls_and_treaty_together() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 20);
    let (mut b, _) = new_client(&rig, 21);
    let (mut c, _) = new_client(&rig, 22);
    for client in [&mut a, &mut b, &mut c] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);
    introduce(&mut a, &mut c, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa6; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert_eq!(
        a.add_member(room_id, c.member(), NOW + 1).unwrap().state,
        SendState::Delivered
    );
    assert_eq!(c.pull(a.member(), NOW + 1).unwrap().applied, 1);
    assert!(c.has_group(&room_id));

    // b learns about c from the policy event in the room log: the welcome only
    // goes to c.
    assert_eq!(b.room_pull(room_id, NOW + 2).unwrap().treaty_updates, 1);
    assert!(room_treaty(&b, room_id).is_member(&c.member()));

    let removed = a.remove_member(room_id, c.member(), NOW + 3).unwrap();
    assert_eq!(removed.state, SendState::Delivered);
    assert_eq!(removed.accepted, 1);
    assert!(!room_treaty(&a, room_id).is_member(&c.member()));

    // b adopts the revision and stays in step with the new epoch.
    let pulled = b.room_pull(room_id, NOW + 4).unwrap();
    assert_eq!(pulled.treaty_updates, 1);
    assert!(!room_treaty(&b, room_id).is_member(&c.member()));
    assert!(room_treaty(&b, room_id).is_member(&b.member()));

    // Remaining members keep talking in both directions.
    assert_eq!(
        a.room_send(room_id, 0, b"after removal".to_vec(), NOW + 5)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(b.room_pull(room_id, NOW + 6).unwrap().decrypted, 1);
    assert_eq!(
        b.room_send(room_id, 0, b"b is still here".to_vec(), NOW + 7)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(a.room_pull(room_id, NOW + 8).unwrap().decrypted, 1);

    // c sees itself out of the room and refuses to send locally.
    assert_eq!(c.room_pull(room_id, NOW + 9).unwrap().treaty_updates, 1);
    match c.room_send(room_id, 0, b"hello?".to_vec(), NOW + 10) {
        Err(ao_client_core::ClientError::NotMember) => {}
        other => panic!("expected NotMember, got {other:?}"),
    }

    // Only the owner may remove: b has no such right.
    match b.remove_member(room_id, a.member(), NOW + 11) {
        Err(ao_client_core::ClientError::Protocol(_)) => {}
        other => panic!("expected a protocol refusal, got {other:?}"),
    }
}

#[test]
fn room_pull_drains_the_richest_source_first() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 30);
    let (mut b, _) = new_client(&rig, 31);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa7; 32]);
    let aps = [AP1.to_vec(), AP2.to_vec()];
    let room_id = a.create_room(treaty, &aps, NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // AP2 is down when a sends, so its copy falls behind.
    rig.transport.down(AP2);
    assert_eq!(
        a.room_send(room_id, 0, b"only ap1".to_vec(), NOW + 1)
            .unwrap()
            .accepted,
        1
    );
    rig.transport.up(AP2);

    let pulled = b.room_pull(room_id, NOW + 2).unwrap();
    assert_eq!(pulled.primary.as_deref(), Some(AP1));
    assert_eq!(pulled.decrypted, 1);

    // Now the other way round: AP1 misses two events, so AP2 becomes the
    // primary source and the pull still converges.
    rig.transport.down(AP1);
    for (i, text) in [b"only ap2 a".to_vec(), b"only ap2 b".to_vec()]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            a.room_send(room_id, 0, text, NOW + 3 + i as u64)
                .unwrap()
                .accepted,
            1
        );
    }
    rig.transport.up(AP1);

    let pulled = b.room_pull(room_id, NOW + 6).unwrap();
    assert_eq!(pulled.primary.as_deref(), Some(AP2));
    assert_eq!(pulled.decrypted, 2);
}

fn ap_id_of(hint: &[u8]) -> [u8; 32] {
    EndpointHint::from_bytes(hint).unwrap().id
}

/// A signed, parseable endpoint hint: the rotation and negotiation paths read
/// the AP id out of the hint, so bare byte tags are not enough there.
fn hint_for(seed: u8) -> Vec<u8> {
    hint_for_at(seed, NOW)
}

/// Same access point, different signing time: what a per-request discovery
/// response looks like, same `ap_id`, different hint bytes.
fn hint_for_at(seed: u8, issued_at: u64) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let mut h = EndpointHint {
        version: 0,
        id: key.verifying_key().to_bytes(),
        addrs: Vec::new(),
        http: Vec::new(),
        issued_at,
        expires_at: issued_at + 365 * 86_400,
        retention: None,
        sig: [0; 64],
    };
    h.sign(&key).unwrap();
    h.to_bytes().unwrap()
}

#[test]
fn rebinding_the_same_access_point_refreshes_one_row() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 46);
    let first = hint_for_at(7, NOW);
    let second = hint_for_at(7, NOW + 600);
    assert_eq!(ap_id_of(&first), ap_id_of(&second), "same access point");
    assert_ne!(first, second, "a fresh signature is a different hint");

    a.attach_home_ap(&first, NOW).unwrap();
    assert_eq!(a.home_aps().unwrap(), vec![first.clone()]);

    // Re-binding the same AP keeps one row and stores the newer hint, so the
    // stored address does not age out while a duplicate row points at it.
    a.attach_home_ap(&second, NOW + 601).unwrap();
    assert_eq!(a.home_aps().unwrap(), vec![second.clone()]);

    // A different access point is still appended.
    let other = hint_for_at(8, NOW);
    a.attach_home_ap(&other, NOW + 602).unwrap();
    assert_eq!(a.home_aps().unwrap(), vec![second, other]);
}

#[test]
fn finish_rotation_matches_the_access_point_by_id() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 47);
    let stale = hint_for_at(7, NOW);
    let refreshed = hint_for_at(7, NOW + 600);
    let other = hint_for_at(8, NOW);
    assert_eq!(ap_id_of(&stale), ap_id_of(&refreshed), "same access point");
    assert_ne!(stale, refreshed, "a fresh signature is a different hint");

    // Bind the same AP twice: the second attach refreshes the stored bytes.
    a.attach_home_ap(&stale, NOW).unwrap();
    a.attach_home_ap(&refreshed, NOW + 601).unwrap();
    a.attach_home_ap(&other, NOW + 602).unwrap();
    assert_eq!(
        a.home_aps().unwrap(),
        vec![refreshed.clone(), other.clone()]
    );

    // The caller still holds the bytes it used the first time. Rotation must
    // end the stored row for that access point even though its bytes changed,
    // and leave the other AP alone.
    let done = a.finish_rotation(&stale, NOW + 603).unwrap();
    assert_eq!(done.home_aps, vec![other.clone()]);
    assert_eq!(a.home_aps().unwrap(), vec![other]);
}

#[test]
fn attach_rotate_and_finish_home_rotation() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 40);
    let (mut b, _) = new_client(&rig, 41);
    let h1 = hint_for(1);
    let h2 = hint_for(2);
    a.set_home_aps(std::slice::from_ref(&h1)).unwrap();
    b.set_home_aps(std::slice::from_ref(&h1)).unwrap();
    introduce(&mut a, &mut b, NOW);

    // The attachment reaches the new AP, and only then becomes a home AP.
    let id2 = ap_id_of(&h2);
    let id1 = ap_id_of(&h1);
    let expires = a.attach_home_ap(&h2, NOW + 1).unwrap();
    assert_eq!(
        rig.transport.attachment_expires(&id2, &a.member()),
        Some(expires)
    );
    assert_eq!(a.home_aps().unwrap().len(), 2);

    // Step 1: announce the new address while the old AP still serves.
    let up = a.rotate_home_ap(&h2, NOW + 2).unwrap();
    assert_eq!(up.announced, 1);
    assert_eq!(b.pull(a.member(), NOW + 2).unwrap().applied, 1);
    let card = b.contact(&a.member()).unwrap().unwrap().card;
    assert!(card.home_ap_endpoints.contains(&h2));

    // Step 2: leave a migration pointer on the old AP, then drop it locally.
    let down = a.finish_rotation(&h1, NOW + 3).unwrap();
    assert!(down.redirect_sent);
    let (new_eps, _) = rig.transport.redirect_of(&id1, &a.member()).unwrap();
    assert_eq!(new_eps, vec![h2.clone()]);
    assert_eq!(a.home_aps().unwrap(), vec![h2.clone()]);

    // The final card carries only the new address.
    assert_eq!(b.pull(a.member(), NOW + 3).unwrap().applied, 1);
    let card = b.contact(&a.member()).unwrap().unwrap().card;
    assert_eq!(card.home_ap_endpoints, vec![h2.clone()]);

    // Mail to b keeps working through b's home AP.
    assert_eq!(
        a.send_text(b.member(), "after the move", NOW + 4)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(b.pull(a.member(), NOW + 4).unwrap().applied, 1);

    // The last home AP cannot be removed: that would make us unreachable.
    assert!(a.finish_rotation(&h2, NOW + 5).is_err());
}

#[test]
fn detach_home_ap_allows_going_offline() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 44);
    let (mut b, _) = new_client(&rig, 45);
    let h1 = hint_for(4);
    let h2 = hint_for(5);
    a.set_home_aps(&[h1.clone(), h2.clone()]).unwrap();
    b.set_home_aps(std::slice::from_ref(&h2)).unwrap();
    introduce(&mut a, &mut b, NOW);

    // Dropping one of two leaves a redirect and tells contacts the new set.
    let remaining = a.detach_home_ap(&h1, NOW + 1).unwrap();
    assert_eq!(remaining, vec![h2.clone()]);
    let (new_eps, _) = rig
        .transport
        .redirect_of(&ap_id_of(&h1), &a.member())
        .unwrap();
    assert_eq!(new_eps, vec![h2.clone()]);
    assert_eq!(b.pull(a.member(), NOW + 1).unwrap().applied, 1);
    let card = b.contact(&a.member()).unwrap().unwrap().card;
    assert_eq!(card.home_ap_endpoints, vec![h2.clone()]);

    // Removing the last home AP is an explicit offline choice, not an error:
    // history stays local and only sending stops until a new node is bound.
    let remaining = a.detach_home_ap(&h2, NOW + 2).unwrap();
    assert!(remaining.is_empty());
    assert!(a.home_aps().unwrap().is_empty());

    // An access point that is not attached is still rejected.
    assert!(a.detach_home_ap(&h1, NOW + 3).is_err());
}

#[test]
fn accept_invite_cards_the_known_inviter() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 42);
    let (mut b, _) = new_client(&rig, 43);
    let h1 = hint_for(3);
    a.set_home_aps(std::slice::from_ref(&h1)).unwrap();
    b.set_home_aps(std::slice::from_ref(&h1)).unwrap();
    introduce(&mut a, &mut b, NOW);

    let link = a
        .invite_link(3, None, std::slice::from_ref(&h1), 86_400, NOW)
        .unwrap();
    let accepted = b.accept_invite(&link, NOW + 1).unwrap();
    assert_eq!(accepted.inviter, Some(a.member()));
    assert!(accepted.card_sent);
    let entry_id = ao_core::hint::EndpointHint::from_bytes(&h1)
        .unwrap()
        .id
        .to_vec();
    assert_eq!(
        accepted.entry_aps,
        vec![entry_id],
        "the link carries entry ids, not full hints (§10.1)"
    );

    // a pulls the card with a fresh KeyPackage, ready for add_member.
    assert_eq!(a.pull(b.member(), NOW + 1).unwrap().applied, 1);
    assert!(a
        .contact(&b.member())
        .unwrap()
        .unwrap()
        .card
        .key_package
        .is_some());

    // An expired link is refused, not silently accepted.
    assert!(b.accept_invite(&link, NOW + 86_401).is_err());
}

#[test]
fn session_offer_answer_agrees_on_three_access_points() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 44);
    let (mut b, _) = new_client(&rig, 45);
    let h1 = hint_for(4);
    let h2 = hint_for(5);
    let h3 = hint_for(6);
    a.set_home_aps(std::slice::from_ref(&h1)).unwrap();
    b.set_home_aps(std::slice::from_ref(&h2)).unwrap();
    introduce(&mut a, &mut b, NOW);

    // Both anchors peer with each other, which is the minimum reachable pair;
    // the neutral third AP only has to be in the set.
    set_peer(&rig.transport, &ap_id_of(&h1), ap_id_of(&h2));
    set_peer(&rig.transport, &ap_id_of(&h2), ap_id_of(&h1));

    let proposed = a.propose_session(b.member(), Some(&h3), NOW + 1).unwrap();
    assert_eq!(proposed.state, SessionState::Proposed);
    assert_eq!(proposed.ap_set, vec![h1.clone(), h2.clone(), h3.clone()]);

    // b pulls the offer, checks every pair, stores the set and answers.
    assert_eq!(b.pull(a.member(), NOW + 2).unwrap().applied, 1);
    assert_eq!(
        b.session_ap_set(a.member()).unwrap(),
        Some(vec![h1.clone(), h2.clone(), h3.clone()])
    );

    // a applies the answer against its stored nonce: both sides agree.
    assert_eq!(a.pull(b.member(), NOW + 3).unwrap().applied, 1);
    assert_eq!(
        a.session_ap_set(b.member()).unwrap(),
        Some(vec![h1, h2, h3])
    );
}

#[test]
fn session_proposal_needs_a_reachable_pair() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 46);
    let (mut b, _) = new_client(&rig, 47);
    let h1 = hint_for(7);
    let h2 = hint_for(8);
    let h3 = hint_for(9);
    a.set_home_aps(std::slice::from_ref(&h1)).unwrap();
    b.set_home_aps(std::slice::from_ref(&h2)).unwrap();
    introduce(&mut a, &mut b, NOW);

    // No AP peers with any other: at least two of the three must be mutually
    // reachable, so the proposal is refused before it is sent.
    match a.propose_session(b.member(), Some(&h3), NOW + 1) {
        Err(ao_client_core::ClientError::Protocol(_)) => {}
        other => panic!("expected a protocol refusal, got {other:?}"),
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
        objects: Arc::new(MemObjects::new()),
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

// ---- §16 G4: welcome join cursors are the first pull's floor -----------

#[test]
fn welcome_join_cursors_stop_the_first_room_pull_at_the_join_point() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 50);
    let (mut b, _) = new_client(&rig, 51);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    // Owner-only room: the newcomer is not in the treaty yet, which is the
    // "added later" shape this test needs.
    let mut treaty = treaty_for(a.member(), a.member(), [0xb1; 32]);
    treaty.members.retain(|m| m.identity == a.member());
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;

    // Five room events exist before the join, seq 0..4 of the owner device.
    for i in 0..5u64 {
        assert_eq!(
            a.room_send(
                room_id,
                0,
                format!("pre-join {i}").into_bytes(),
                NOW + 1 + i
            )
            .unwrap()
            .state,
            SendState::Delivered
        );
    }
    assert_eq!(rig.transport.room_len(AP1, &room_id), 5);

    // The welcome a newcomer receives carries the join cursors: every writer's
    // next seq at the commit that added it.
    let treaty_raw = astore.room(&room_id).unwrap().unwrap().treaty_raw;
    let welcome = RoomWelcome {
        room_id,
        treaty: treaty_raw,
        aps: vec![AP1.to_vec()],
        welcome: Vec::new(),
        join_cursors: vec![(a.device_id(), 5)],
    };
    a.send(
        b.member(),
        KIND_ROOM_WELCOME,
        welcome.to_bytes().unwrap(),
        NOW + 10,
    )
    .unwrap();
    assert_eq!(b.pull(a.member(), NOW + 10).unwrap().applied, 1);
    assert_eq!(
        b.room_join_cursors(room_id).unwrap(),
        vec![(a.device_id(), 5)]
    );

    // The first pull asks from 5, not from 0: the access point returns nothing
    // and no pre-join event reaches the newcomer's log.
    let pulled = b.room_pull(room_id, NOW + 11).unwrap();
    assert_eq!(pulled.applied, 0);
    assert!(b.room_events(room_id, 100).unwrap().is_empty());
    let request = rig
        .transport
        .last_room_pull(AP1)
        .expect("the client actually sent ROOM_PULL");
    assert_eq!(request.room_id, room_id);
    assert_eq!(request.cursors, vec![(a.device_id(), 5)]);
}

// ---- §16 G10: deterministic display order ------------------------------

/// Device public key each test tag produces (`new_client` uses tag + 0x80 as
/// the device seed), without opening a client.
fn device_of(tag: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[tag.wrapping_add(0x80); 32])
        .verifying_key()
        .to_bytes()
}

/// Two tags whose device keys sort in the given order. The tests need the
/// "child sorts before its parent under (writer, seq)" case; with random key
/// ordering they must search rather than assume.
fn tags_in_device_order(base: u8) -> (u8, u8) {
    let low = (base..base + 40)
        .find(|tag| (base + 41..base + 90).any(|other| device_of(*tag) < device_of(other)))
        .expect("a lower device key exists");
    let high = (base + 41..base + 90)
        .find(|other| device_of(low) < device_of(*other))
        .expect("a higher device key exists");
    (low, high)
}

#[test]
fn room_timeline_follows_the_causal_chain_not_writer_order() {
    let rig = Rig::new();
    let (low, high) = tags_in_device_order(60);
    let (mut a, _) = new_client(&rig, low);
    let (mut b, _) = new_client(&rig, high);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb2; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // b asks at seq 0 of a writer that sorts higher; a's reply is seq 0 of the
    // lower writer and names b's event as its parent. Dictionary order puts
    // the reply first; causal order must not.
    let question = b
        .room_send(room_id, 0, b"question".to_vec(), NOW + 1)
        .unwrap();
    assert_eq!(a.room_pull(room_id, NOW + 2).unwrap().decrypted, 1);
    let answer = a
        .room_send(room_id, 0, b"answer".to_vec(), NOW + 3)
        .unwrap();
    assert!(a.device_id() < b.device_id(), "tags chosen for this order");

    let seen_by_a: Vec<[u8; 32]> = a
        .room_messages(room_id, 100)
        .unwrap()
        .into_iter()
        .map(|m| m.event_id)
        .collect();
    assert_eq!(
        seen_by_a,
        vec![question.event_id, answer.event_id],
        "the reply follows the message it answers"
    );

    // The other side computes the same order from the same events.
    assert_eq!(b.room_pull(room_id, NOW + 4).unwrap().decrypted, 1);
    let seen_by_b: Vec<[u8; 32]> = b
        .room_messages(room_id, 100)
        .unwrap()
        .into_iter()
        .map(|m| m.event_id)
        .collect();
    assert_eq!(seen_by_a, seen_by_b);
}

#[test]
fn concurrent_room_events_tie_break_by_writer_then_seq() {
    let rig = Rig::new();
    let (low, high) = tags_in_device_order(100);
    let (mut a, _) = new_client(&rig, low);
    let (mut b, _) = new_client(&rig, high);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb3; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // Neither side has seen the other's events: these are concurrent and have
    // no causal relation, so the tie-break key decides.
    let b1 = b
        .room_send(room_id, 0, b"b first".to_vec(), NOW + 1)
        .unwrap();
    let b2 = b
        .room_send(room_id, 0, b"b second".to_vec(), NOW + 2)
        .unwrap();
    let a1 = a
        .room_send(room_id, 0, b"a only".to_vec(), NOW + 3)
        .unwrap();

    assert_eq!(a.room_pull(room_id, NOW + 4).unwrap().applied, 2);
    assert_eq!(b.room_pull(room_id, NOW + 4).unwrap().applied, 1);

    let order_a: Vec<[u8; 32]> = a
        .room_messages(room_id, 100)
        .unwrap()
        .into_iter()
        .map(|m| m.event_id)
        .collect();
    let order_b: Vec<[u8; 32]> = b
        .room_messages(room_id, 100)
        .unwrap()
        .into_iter()
        .map(|m| m.event_id)
        .collect();
    assert_eq!(order_a, order_b, "every node computes the same order");
    assert!(a.device_id() < b.device_id(), "tags chosen for this order");
    assert_eq!(
        order_a,
        vec![a1.event_id, b1.event_id, b2.event_id],
        "concurrent events are keyed by (writer, seq)"
    );
}

// ---- §16 G3: multi-device table and full-leaf removal -------------------

fn new_client_with_device(
    rig: &Rig,
    identity_tag: u8,
    device_tag: u8,
) -> (Client, Arc<MemStorage>) {
    let storage = Arc::new(MemStorage::new());
    let ks = MemKeystore::new();
    ks.preload("identity", &[identity_tag; 32]);
    ks.preload("device", &[device_tag; 32]);
    let client = Client::open(Deps {
        storage: storage.clone(),
        keystore: Arc::new(ks),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .unwrap();
    (client, storage)
}

#[test]
fn remove_covers_every_leaf_of_a_two_device_identity() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 70);
    let (mut b, _) = new_client(&rig, 71);
    let (mut b2, _) = new_client_with_device(&rig, 71, 0x55);
    assert_eq!(b.member(), b2.member(), "same identity, second device");
    assert_ne!(b.device_id(), b2.device_id());
    for client in [&mut a, &mut b, &mut b2] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    // The second device learns the room out of band (no welcome yet) and then
    // both devices declare themselves with kind 24 device_add.
    let treaty_raw = astore.room(&room_id).unwrap().unwrap().treaty_raw;
    let signed = Treaty::from_bytes(&treaty_raw).unwrap();
    b2.register_room(&signed, &[AP1.to_vec()]).unwrap();
    b.announce_device(room_id, NOW + 1).unwrap();
    b2.announce_device(room_id, NOW + 2).unwrap();

    assert_eq!(a.room_pull(room_id, NOW + 3).unwrap().applied, 2);

    // The announcement carries the local device certificate; the payload is a
    // DeviceAdd that binds this device to the member identity.
    let rows = a.room_events(room_id, 100).unwrap();
    let b2_row = rows
        .iter()
        .find(|row| row.writer == b2.device_id())
        .expect("b2 announced itself");
    assert_eq!(b2_row.kind, KIND_DEVICE_ADD);
    let decoded = ao_core::event::decode_and_verify(&b2_row.raw).unwrap();
    let add = DeviceAdd::from_bytes(&decoded.event.payload).unwrap();
    assert_eq!(add.device_pub, b2.device_id());
    let cert = DeviceCert::from_bytes(&add.device_cert).unwrap();
    assert_eq!(cert.identity_pub, b2.member());
    assert_eq!(cert.device_pub, b2.device_id());
    assert!(cert.verify_signature().is_ok());

    // member→devices is rebuilt from the room log, with both devices listed.
    let devices: Vec<[u8; 32]> = a
        .room_devices(room_id)
        .unwrap()
        .into_iter()
        .filter(|d| d.member == b.member())
        .map(|d| d.device)
        .collect();
    let mut expected = vec![b.device_id(), b2.device_id()];
    expected.sort();
    assert_eq!(devices, expected);

    // The owner adds the second announced device to the MLS group; it joins
    // through the welcome, so the identity now holds two leaves.
    assert_eq!(
        a.add_device(room_id, b2.device_id(), NOW + 4)
            .unwrap()
            .state,
        SendState::Delivered
    );
    // b2 shares the identity inbox, so it sees both welcomes (b1's and its
    // own); only the one addressed to its KeyPackage joins.
    assert!(b2.pull(a.member(), NOW + 4).unwrap().applied >= 1);
    assert!(b2.has_group(&room_id));

    // The existing device also receives b2's welcome. It must keep its own
    // cursors: the newcomer floor is not for an identity that already has the
    // group, or it would skip history it is entitled to.
    assert!(b.pull(a.member(), NOW + 4).unwrap().applied >= 1);
    assert!(b.room_join_cursors(room_id).unwrap().is_empty());

    // Removal enumerates both devices and covers both leaves in one commit.
    let removed = a.remove_identity(room_id, b.member(), NOW + 5).unwrap();
    assert_eq!(removed.outcome.state, SendState::Delivered);
    assert_eq!(removed.devices, expected);
    assert_eq!(removed.leaves, 2);

    // Neither device can read the room or send in it any more.
    assert_eq!(
        a.room_send(room_id, 0, b"after removal".to_vec(), NOW + 6)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(b.room_pull(room_id, NOW + 7).unwrap().decrypted, 0);
    assert_eq!(b2.room_pull(room_id, NOW + 7).unwrap().decrypted, 0);
    for client in [&mut b, &mut b2] {
        match client.room_send(room_id, 0, b"still here?".to_vec(), NOW + 8) {
            Err(ClientError::NotMember) => {}
            other => panic!("expected NotMember, got {other:?}"),
        }
    }
}

// ---- §5.1: events are checked against their signed scope ---------------

/// One valid v1 event signed by a chosen identity/device pair, for replay
/// tests that must forge a scope the client would never write.
fn signed_event(
    identity_tag: u8,
    device_seed: u8,
    scope: [u8; 32],
    kind: u64,
    payload: Vec<u8>,
    seq: u64,
    now: u64,
) -> Vec<u8> {
    let identity = SigningKey::from_bytes(&[identity_tag; 32]);
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let device_pub = device.verifying_key().to_bytes();
    let mut cert = DeviceCert {
        identity_pub: [0; 32],
        device_pub,
        scope: 0,
        not_before: now.saturating_sub(300),
        not_after: now + 365 * 86_400,
        sig: [0; 64],
    };
    cert.sign(&identity).unwrap();
    let mut event = Event {
        version: EVENT_VERSION,
        writer: device_pub,
        seq,
        parents: Vec::new(),
        kind,
        payload,
        client_time: now,
        scope,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(&device).unwrap();
    event.to_bytes().unwrap()
}

#[test]
fn room_pull_drops_an_event_scoped_to_another_room() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 80);
    let (mut b, _) = new_client(&rig, 81);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb5; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // A member-signed event whose signed scope names a different room.
    let forged = signed_event(
        81,
        81u8.wrapping_add(0x80),
        [0xee; 32],
        0,
        b"elsewhere".to_vec(),
        0,
        NOW + 1,
    );
    let cert = a.device_cert(NOW + 1).unwrap();
    rig.transport
        .room_push(
            &Endpoint::from_hint(AP1),
            &cert,
            &RoomPush {
                room_id,
                treaty: None,
                events: vec![forged],
            },
        )
        .unwrap();

    let pulled = a.room_pull(room_id, NOW + 2).unwrap();
    assert_eq!(pulled.applied, 0, "the misplaced event is not applied");
    assert!(a.room_events(room_id, 100).unwrap().is_empty());
}

#[test]
fn pull_drops_a_direct_event_scoped_to_another_session() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 82);
    let (mut b, _) = new_client(&rig, 83);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    // A signed direct event whose scope is not this pair's session id.
    let forged = signed_event(
        84,
        84u8.wrapping_add(0x80),
        [0xdd; 32],
        0,
        b"wrong session".to_vec(),
        0,
        NOW + 1,
    );
    let cert = a.device_cert(NOW + 1).unwrap();
    rig.transport
        .push(
            &Endpoint::from_hint(AP1),
            &cert,
            &Push {
                recipient: b.member(),
                events: vec![forged],
            },
        )
        .unwrap();

    assert_eq!(b.pull(a.member(), NOW + 2).unwrap().applied, 0);
    assert!(b.recent(10).unwrap().is_empty());
}

/// A direct event names no recipient: its scope is the session id (§11.1), and
/// the transcript must file it under the *other* member. Both directions have
/// to invert — including the row this device wrote, whose writer is us and
/// which a writer-keyed view therefore loses on reload.
#[test]
fn recent_rows_name_the_conversation_peer_from_the_event_scope() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 91);
    let (mut b, _) = new_client(&rig, 92);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    a.send_text(b.member(), "from a", NOW).unwrap();
    b.send_text(a.member(), "from b", NOW).unwrap();
    assert_eq!(a.pull(b.member(), NOW).unwrap().applied, 1);

    let rows = a.recent(50).unwrap();
    assert_eq!(rows.len(), 2);
    let (mut wrote, mut received) = (0, 0);
    for row in &rows {
        let decoded = ao_core::event::decode(&row.raw).unwrap();
        assert_eq!(
            decoded.event.scope,
            ao_core::session::session_id(&a.member(), &b.member())
        );
        assert_eq!(
            a.session_peer(decoded.event.scope).unwrap(),
            Some(b.member()),
            "the signed scope must invert to the peer of the conversation"
        );
        // `writer` is the signing device key; the conversation is keyed on the
        // author identity the embedded certificate binds it to (§5.1 v1).
        let author = decoded.event.author_identity().unwrap();
        assert_ne!(author, row.writer, "device key is not the identity key");
        if author == a.member() {
            wrote += 1;
        } else {
            assert_eq!(author, b.member());
            received += 1;
        }
    }
    assert_eq!((wrote, received), (1, 1));

    // A scope with no session behind it answers None, never an error, so the
    // view can fall back to the writer instead of failing the whole query.
    let stranger = ao_core::session::session_id(&a.member(), &[0x5a; 32]);
    assert_eq!(a.session_peer(stranger).unwrap(), None);
    assert_eq!(a.session_peer([0; 32]).unwrap(), None);
}

// ------------------------------------------------------------ pending joins

fn pending_row(request: u8, requester: &SigningKey, created_at: u64, state: u64) -> PendingJoinRow {
    use ao_core::profile::Profile;
    let member = requester.verifying_key().to_bytes();
    let mut profile = Profile {
        version: 1,
        member,
        display_name: format!("申请人{request}"),
        avatar: None,
        orgs: Vec::new(),
        updated_at: NOW,
        sig: [0; 64],
    };
    profile.sign(requester).unwrap();
    PendingJoinRow {
        request_id: [request; 32],
        requester: member,
        token_hash: [0x77; 32],
        profile: profile.to_bytes().unwrap(),
        created_at,
        state,
    }
}

#[test]
fn pending_joins_merge_sources_and_survive_one_outage() {
    use ao_core::profile::Profile;
    use ao_core::wire::{JOIN_APPROVED, JOIN_PENDING};

    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 40);
    let (mut b, _) = new_client(&rig, 41);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa8; 32]);
    let room_id = a
        .create_room(treaty, &[AP1.to_vec(), AP2.to_vec()], NOW)
        .unwrap()
        .room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    let bob = SigningKey::from_bytes(&[0x51; 32]);
    let carol = SigningKey::from_bytes(&[0x52; 32]);
    let dave = SigningKey::from_bytes(&[0x53; 32]);

    // AP1 knows bob (pending) and carol; AP2 knows bob (already settled to
    // approved by an earlier approval) and dave. One request id, two views.
    rig.transport.set_pending(
        AP1,
        room_id,
        vec![
            pending_row(1, &bob, NOW, JOIN_PENDING),
            pending_row(2, &carol, NOW + 1, JOIN_PENDING),
        ],
    );
    rig.transport.set_pending(
        AP2,
        room_id,
        vec![
            pending_row(1, &bob, NOW, JOIN_APPROVED),
            pending_row(3, &dave, NOW + 2, JOIN_PENDING),
        ],
    );

    // Both sources answer: the union is three rows, bob once, and the decided
    // state wins over the stale pending one.
    let rows = a.pending_joins(room_id, NOW + 10).unwrap();
    assert_eq!(rows.len(), 3, "merged by request_id");
    let bob_row = rows.iter().find(|r| r.request_id == [1; 32]).unwrap();
    assert_eq!(bob_row.state, JOIN_APPROVED);
    assert_eq!(bob_row.display_name, "申请人1");
    assert_eq!(bob_row.room_id, room_id);
    assert_eq!(bob_row.requester, bob.verifying_key().to_bytes());
    assert!(bob_row.profile.as_ref().unwrap().verify().is_ok());
    assert!(bob_row.inviter.is_none(), "bob is not in the treaty yet");
    let carol_row = rows.iter().find(|r| r.request_id == [2; 32]).unwrap();
    assert_eq!(carol_row.display_name, "申请人2");
    assert_eq!(carol_row.state, JOIN_PENDING);

    // One source down: the other's rows still come back, no error surfaces.
    rig.transport.down(AP2);
    let only_ap1 = a.pending_joins(room_id, NOW + 11).unwrap();
    assert_eq!(only_ap1.len(), 2);
    assert_eq!(
        only_ap1
            .iter()
            .find(|r| r.request_id == [1; 32])
            .unwrap()
            .state,
        JOIN_PENDING,
        "AP1 never saw the approval"
    );

    // The other way round: AP2 alone still proves dave's application exists.
    rig.transport.up(AP2);
    rig.transport.down(AP1);
    let only_ap2 = a.pending_joins(room_id, NOW + 12).unwrap();
    assert_eq!(only_ap2.len(), 2);
    assert!(only_ap2.iter().any(|r| r.request_id == [3; 32]));
    assert_eq!(
        only_ap2
            .iter()
            .find(|r| r.request_id == [1; 32])
            .unwrap()
            .state,
        JOIN_APPROVED
    );

    // Both unreachable: an empty answer, not an error — the panel keeps what
    // it had instead of blanking.
    rig.transport.down(AP1);
    rig.transport.down(AP2);
    assert!(a.pending_joins(room_id, NOW + 13).unwrap().is_empty());
    rig.transport.up(AP1);
    rig.transport.up(AP2);

    // A profile whose signature does not match the requester is not trusted
    // for display data; the row still appears (approval must not depend on it).
    let mut forged = pending_row(4, &bob, NOW + 3, JOIN_PENDING);
    let mut other = Profile::from_bytes(&forged.profile).unwrap();
    other.display_name = "冒充者".into();
    other.member = dave.verifying_key().to_bytes();
    other.sign(&dave).unwrap();
    forged.profile = other.to_bytes().unwrap();
    rig.transport.set_pending(AP1, room_id, vec![forged]);
    let rows = a.pending_joins(room_id, NOW + 14).unwrap();
    let forged_row = rows.iter().find(|r| r.request_id == [4; 32]).unwrap();
    assert!(forged_row.profile.is_none());
    assert_eq!(forged_row.display_name, "");
    assert!(forged_row.avatar.is_none());

    // Unknown room is a local error, not a silent empty list.
    assert!(matches!(
        a.pending_joins([0xee; 32], NOW + 15),
        Err(ClientError::NoRoom(_))
    ));

    // Every room at once: the desktop's optional roomId path.
    let all = a.pending_joins_all(NOW + 16).unwrap();
    assert!(all.iter().any(|r| r.request_id == [4; 32]));
}

#[test]
fn owner_approves_and_rejects_through_the_room_log() {
    use ao_core::join::{JoinApprove, KIND_JOIN_APPROVE, KIND_JOIN_REJECT};
    use ao_core::wire::JOIN_APPROVED;

    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 42);
    let (mut b, _) = new_client(&rig, 43);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa9; 32]);
    let room_id = a
        .create_room(treaty, &[AP1.to_vec(), AP2.to_vec()], NOW)
        .unwrap()
        .room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    let bob = SigningKey::from_bytes(&[0x61; 32]);
    rig.transport.set_pending(
        AP1,
        room_id,
        vec![pending_row(7, &bob, NOW, ao_core::wire::JOIN_PENDING)],
    );

    let decision = a.approve_join(room_id, [7; 32], NOW + 1).unwrap();
    assert_eq!(decision.state, JOIN_APPROVED);
    assert_eq!(decision.attempted, 2);
    assert!(decision.accepted >= 1);
    assert!(decision.rejected.is_empty());

    // The decision is a room event of kind 8 whose payload is the request id,
    // unsealed so an access point can act on it without MLS keys.
    let log = a.room_events(room_id, 100).unwrap();
    let approve = log
        .iter()
        .find(|e| e.kind == KIND_JOIN_APPROVE)
        .expect("join_approve is in the log");
    let payload =
        JoinApprove::from_bytes(&ao_core::event::decode(&approve.raw).unwrap().event.payload)
            .unwrap();
    assert_eq!(payload.request_id, [7; 32]);

    let rejected = a.reject_join(room_id, [8; 32], NOW + 2).unwrap();
    assert_eq!(rejected.state, ao_core::wire::JOIN_REJECTED);
    assert!(a
        .room_events(room_id, 100)
        .unwrap()
        .iter()
        .any(|e| e.kind == KIND_JOIN_REJECT));

    // A plain member cannot decide: the refusal happens before any push.
    match b.approve_join(room_id, [7; 32], NOW + 3) {
        Err(ClientError::OwnerRequired) => {}
        other => panic!("expected OwnerRequired, got {other:?}"),
    }
}

// ---- §16 G9: JOIN_REPLY policy chain gates the welcome treaty -----------

#[test]
fn policy_chain_from_join_reply_is_verified_and_binds_the_welcome() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 70);
    let (mut b, bstore) = new_client(&rig, 71);
    let (mut c, cstore) = new_client(&rig, 72);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    c.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);
    introduce(&mut a, &mut c, NOW);

    // Owner-only room, then one owner-signed revision adding b. The access
    // point hands both treaties to a newcomer as JOIN_REPLY field 2.
    let mut genesis = treaty_for(a.member(), a.member(), [0xb4; 32]);
    genesis.members.retain(|m| m.identity == a.member());
    let room_id = a
        .create_room(genesis, &[AP1.to_vec()], NOW)
        .unwrap()
        .room_id;
    let genesis_raw = astore.room(&room_id).unwrap().unwrap().treaty_raw;
    let mut revised = Treaty::from_bytes(&genesis_raw).unwrap();
    revised.version = 1;
    revised.epoch = 1;
    revised.members.push(Member {
        identity: b.member(),
        role: ROLE_MEMBER,
        joined_at: NOW,
        invited_by: a.member(),
    });
    revised
        .sign(&SigningKey::from_bytes(&[70; 32]))
        .expect("a is the owner");
    let revised_raw = revised.to_bytes().unwrap();
    let chain = vec![genesis_raw.clone(), revised_raw.clone()];

    // b verifies the chain, keeps it, and then receives the matching welcome.
    b.accept_policy_chain(room_id, &chain).unwrap();
    assert_eq!(b.room_policy_chain(room_id).unwrap(), chain);
    let welcome = RoomWelcome {
        room_id,
        treaty: revised_raw.clone(),
        aps: vec![AP1.to_vec()],
        welcome: Vec::new(),
        join_cursors: Vec::new(),
    };
    a.send(
        b.member(),
        KIND_ROOM_WELCOME,
        welcome.to_bytes().unwrap(),
        NOW + 10,
    )
    .unwrap();
    assert_eq!(b.pull(a.member(), NOW + 10).unwrap().applied, 1);
    assert_eq!(
        bstore.room(&room_id).unwrap().unwrap().treaty_raw,
        revised_raw,
        "the welcome treaty was registered"
    );

    // c is handed the same welcome but a chain ending at a different treaty:
    // the room must not be registered at all.
    c.accept_policy_chain(room_id, &chain).unwrap();
    let stale = RoomWelcome {
        room_id,
        treaty: genesis_raw,
        aps: vec![AP1.to_vec()],
        welcome: Vec::new(),
        join_cursors: Vec::new(),
    };
    a.send(
        c.member(),
        KIND_ROOM_WELCOME,
        stale.to_bytes().unwrap(),
        NOW + 11,
    )
    .unwrap();
    assert_eq!(c.pull(a.member(), NOW + 11).unwrap().applied, 1);
    assert!(
        cstore.room(&room_id).unwrap().is_none(),
        "a welcome that contradicts the chain is refused"
    );

    // An empty chain is the pre-G9 access point: the join stays compatible and
    // the room simply has no verified history.
    let (mut d, dstore) = new_client(&rig, 73);
    d.set_home_aps(&[AP1.to_vec()]).unwrap();
    d.accept_policy_chain(room_id, &[]).unwrap();
    assert!(d.room_policy_chain(room_id).unwrap().is_empty());
    assert!(dstore.room(&room_id).unwrap().is_none());

    // A chain for another room is refused before it is kept anywhere.
    assert!(d.accept_policy_chain([0x77; 32], &chain).is_err());
    assert!(d.room_policy_chain([0x77; 32]).unwrap().is_empty());
}

#[test]
fn join_presentation_reaches_the_entry_ap_and_persists_the_state() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 80);
    let (mut b, _) = new_client(&rig, 81);
    a.set_profile("owner", None).unwrap();
    b.set_profile("bob", None).unwrap();

    let ap_key = SigningKey::from_bytes(&[0x31; 32]);
    let ap_id = ap_key.verifying_key().to_bytes();
    let mut hint = EndpointHint {
        version: 0,
        id: ap_id,
        addrs: Vec::new(),
        http: vec!["mem://entry".into()],
        issued_at: NOW,
        expires_at: NOW + 365 * 86_400,
        retention: None,
        sig: [0; 64],
    };
    hint.sign(&ap_key).unwrap();
    let hint_bytes = hint.to_bytes().unwrap();

    // Owner-only room on that entry AP, so the genesis chain verifies later.
    let mut genesis = treaty_for(a.member(), a.member(), ap_id);
    genesis.members.retain(|m| m.identity == a.member());
    let room_id = a
        .create_room(genesis, std::slice::from_ref(&hint_bytes), NOW)
        .unwrap()
        .room_id;
    let genesis_raw = astore.room(&room_id).unwrap().unwrap().treaty_raw;

    // A room link carries the entry id plus http_hint (§10.1).
    let link = a
        .invite_link(
            2,
            Some(room_id),
            std::slice::from_ref(&hint_bytes),
            3_600,
            NOW,
        )
        .unwrap();
    let inv = ao_core::invite::Invite::from_link(&link).unwrap();
    assert_eq!(
        inv.ap_endpoints,
        vec![ap_id.to_vec()],
        "link keeps ids only"
    );
    assert_eq!(inv.http_hint.as_deref(), Some("mem://entry"));
    let token_hash: [u8; 32] = Sha256::digest(&inv.token).into();
    let request_id = ao_core::wire::join_request_id(&room_id, &b.member(), &token_hash);
    rig.transport.set_join_reply(
        &ap_id,
        token_hash,
        JoinReply {
            state: JOIN_PENDING,
            request_id,
            policy_chain: Vec::new(),
        },
    );

    let out = b.request_join(&link, &[], NOW + 1).unwrap();
    assert_eq!(out.state, JoinState::Pending);
    assert_eq!(out.request_id, request_id);
    assert_eq!(out.attempts.len(), 1);
    assert!(out.attempts[0].error.is_none());
    assert!(!out.chain_verified, "a pending answer carries no chain");

    // The presentation is remembered between runs; approval still comes from
    // the room log, so this is only local state.
    let record = b.join_request(room_id).unwrap().unwrap();
    assert_eq!(record.state, JoinState::Pending);
    assert_eq!(record.request_id, request_id);
    assert_eq!(record.token_hash, token_hash);

    // What the access point actually received: identity, token hash, and a
    // self-signed profile that belongs to the requester.
    let presented = rig.transport.last_join(&ap_id).unwrap();
    assert_eq!(presented.room_id, room_id);
    assert_eq!(presented.requester, b.member());
    assert_eq!(presented.token_hash, token_hash);
    let profile = Profile::from_bytes(&presented.profile).unwrap();
    assert_eq!(profile.member, b.member());
    assert!(profile.verify().is_ok());

    // An approved answer hands over the chain; it is verified and kept, so the
    // welcome that follows is bound to the same treaty (§8.3, §16 G9).
    rig.transport.set_join_reply(
        &ap_id,
        token_hash,
        JoinReply {
            state: JOIN_APPROVED,
            request_id,
            policy_chain: vec![genesis_raw.clone()],
        },
    );
    let approved = b.request_join(&link, &[], NOW + 2).unwrap();
    assert_eq!(approved.state, JoinState::Approved);
    assert!(approved.chain_verified);
    assert_eq!(b.room_policy_chain(room_id).unwrap(), vec![genesis_raw]);

    // A link that carries only ids names no address: report it, never try it.
    let bare = a
        .invite_link(
            2,
            Some(room_id),
            std::slice::from_ref(&ap_id.to_vec()),
            3_600,
            NOW + 3,
        )
        .unwrap();
    match b.request_join(&bare, &[], NOW + 4) {
        Err(e) => assert!(e.to_string().contains("entry address"), "{e}"),
        Ok(_) => panic!("a link with ids only must be refused"),
    }

    // Without a profile the AP would refuse the presentation (§10.4), so the
    // core refuses before opening a connection.
    let (mut c, _) = new_client(&rig, 82);
    assert!(c.request_join(&link, &[], NOW + 5).is_err());

    // A token no access point granted is refused by every entry.
    let ungranted = a
        .invite_link(
            2,
            Some(room_id),
            std::slice::from_ref(&hint_bytes),
            3_600,
            NOW + 6,
        )
        .unwrap();
    assert!(b.request_join(&ungranted, &[], NOW + 7).is_err());
}

// ---- §16 G3: the device table is storage, not a log replay --------------

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn client_with_storage(
    rig: &Rig,
    identity_tag: u8,
    device_tag: u8,
    storage: Arc<MemStorage>,
) -> Client {
    let ks = MemKeystore::new();
    ks.preload("identity", &[identity_tag; 32]);
    ks.preload("device", &[device_tag; 32]);
    Client::open(Deps {
        storage,
        keystore: Arc::new(ks),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .unwrap()
}

/// A store written before the device table existed: the room row and its log
/// are there, no device rows and no backfill marker.
fn legacy_store(from: &MemStorage, room_id: &[u8; 32]) -> Arc<MemStorage> {
    let legacy = Arc::new(MemStorage::new());
    legacy
        .put_room(&from.room(room_id).unwrap().unwrap())
        .unwrap();
    for row in from.room_log(room_id).unwrap() {
        legacy.put_event(&row).unwrap();
    }
    legacy
}

#[test]
fn room_devices_backfills_once_then_reads_the_table() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 74);
    let (mut b, _) = new_client(&rig, 75);
    let (mut b2, _) = new_client_with_device(&rig, 75, 0x5a);
    for client in [&mut a, &mut b, &mut b2] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xc4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // b2 joins out of band (no group yet) and announces itself in plaintext;
    // b announces from the group, so its body is sealed.
    let signed = Treaty::from_bytes(&astore.room(&room_id).unwrap().unwrap().treaty_raw).unwrap();
    b2.register_room(&signed, &[AP1.to_vec()]).unwrap();
    b2.announce_device(room_id, NOW + 1).unwrap();
    b.announce_device(room_id, NOW + 2).unwrap();
    assert_eq!(a.room_pull(room_id, NOW + 3).unwrap().applied, 2);

    // Reading a legacy store replays the log once: the plaintext announcement
    // lands in the table, the sealed one needs the group and is skipped here.
    let legacy = legacy_store(&astore, &room_id);
    assert!(legacy.room_device_rows(&room_id).unwrap().is_empty());
    let marker = format!("devices.backfill.{}", hex(&room_id));
    assert!(legacy.meta(&marker).unwrap().is_none());
    let mut observer = client_with_storage(&rig, 74, 0xca, legacy.clone());
    let first: Vec<[u8; 32]> = observer
        .room_devices(room_id)
        .unwrap()
        .into_iter()
        .map(|d| d.device)
        .collect();
    assert_eq!(
        first,
        vec![b2.device_id()],
        "the replayed log fills the table"
    );
    // b's announcement is sealed and this observer holds no group for the room,
    // so the replay is incomplete and the room stays unmarked; the marker only
    // lands once the body can be opened (see sealed_backfill_is_retried...).
    assert!(legacy.meta(&marker).unwrap().is_none());
    assert_eq!(legacy.room_device_rows(&room_id).unwrap().len(), 1);
    // Model that finished state to keep exercising the table-scan path below.
    legacy.set_meta(&marker, &[1]).unwrap();

    // A read is a table scan: a row written straight into storage shows up even
    // though the log holds nothing else, and the marker keeps the log untouched.
    legacy
        .put_room_device(&ao_client_core::host::RoomDeviceRow {
            room: room_id,
            member: b2.member(),
            device: b2.device_id(),
            hint: Some(b"ap9".to_vec()),
            key_package: Some(b"kp9".to_vec()),
            seq: 99,
        })
        .unwrap();
    let again = observer.room_devices(room_id).unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].hint.as_deref(), Some(&b"ap9"[..]));
    assert_eq!(again[0].key_package.as_deref(), Some(&b"kp9"[..]));

    // Reopening a store that already has the marker and the rows — and no log
    // at all — returns the same table: the read path no longer needs the log.
    let reopened = Arc::new(MemStorage::new());
    reopened
        .put_room(&legacy.room(&room_id).unwrap().unwrap())
        .unwrap();
    for row in legacy.room_device_rows(&room_id).unwrap() {
        reopened.put_room_device(&row).unwrap();
    }
    reopened.set_meta(&marker, &[1]).unwrap();
    assert!(reopened.room_log(&room_id).unwrap().is_empty());
    let mut after_reopen = client_with_storage(&rig, 74, 0xca, reopened.clone());
    let reopened_rows = after_reopen.room_devices(room_id).unwrap();
    assert_eq!(reopened_rows, again, "same rows without replaying anything");
    assert_eq!(reopened.room_device_rows(&room_id).unwrap().len(), 1);
}

/// The backfill trigger is the missing marker, not an empty table: an upgraded
/// store that took a fresh announcement first (its table is non-empty) must
/// still recover the rows written before the table existed.
#[test]
fn backfill_runs_on_a_non_empty_table_when_the_marker_is_missing() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 86);
    let (mut b, _) = new_client(&rig, 87);
    for client in [&mut a, &mut b] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xd4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    let signed = Treaty::from_bytes(&astore.room(&room_id).unwrap().unwrap().treaty_raw).unwrap();

    // A second device of b learns the room out of band and announces itself in
    // plaintext: this is the pre-upgrade row the table has to recover.
    let (mut old_device, _) = new_client_with_device(&rig, 87, 0x5a);
    old_device.set_home_aps(&[AP1.to_vec()]).unwrap();
    old_device.register_room(&signed, &[AP1.to_vec()]).unwrap();
    old_device.announce_device(room_id, NOW + 1).unwrap();
    assert_eq!(a.room_pull(room_id, NOW + 2).unwrap().applied, 1);

    // What a build without the table would have left behind: room row and log,
    // no device rows, no marker. The access-point list comes along, so the copy
    // can pull — that is how the pre-upgrade store takes a fresh announcement.
    let old = legacy_store(&astore, &room_id);
    let aps_key = format!("room.aps.{}", hex(&room_id));
    old.set_meta(&aps_key, &astore.meta(&aps_key).unwrap().unwrap())
        .unwrap();
    let marker = format!("devices.backfill.{}", hex(&room_id));
    assert!(old.room_device_rows(&room_id).unwrap().is_empty());
    assert!(old.meta(&marker).unwrap().is_none());

    // A fresh announcement (the owner's second device) reaches the store before
    // anything reads the table, so absorbing it fills the table while the
    // pre-upgrade row is still missing.
    let (mut new_device, _) = new_client_with_device(&rig, 86, 0x66);
    new_device.set_home_aps(&[AP1.to_vec()]).unwrap();
    new_device.register_room(&signed, &[AP1.to_vec()]).unwrap();
    new_device.announce_device(room_id, NOW + 3).unwrap();
    let mut upgraded = client_with_storage(&rig, 86, 0xca, old.clone());
    assert_eq!(upgraded.room_pull(room_id, NOW + 4).unwrap().applied, 1);
    assert_eq!(
        old.room_device_rows(&room_id).unwrap().len(),
        1,
        "the new announcement is the only row the table holds"
    );
    assert!(old.meta(&marker).unwrap().is_none());

    // The missing marker still triggers the replay, and `put_room_device`'s seq
    // guard keeps the row that was already there: old and new devices both show.
    let mut devices: Vec<[u8; 32]> = upgraded
        .room_devices(room_id)
        .unwrap()
        .into_iter()
        .map(|d| d.device)
        .collect();
    devices.sort();
    let mut expected = vec![new_device.device_id(), old_device.device_id()];
    expected.sort();
    assert_eq!(devices, expected, "pre-upgrade and new rows together");
    assert_eq!(old.meta(&marker).unwrap().unwrap(), vec![1]);
    assert_eq!(old.room_device_rows(&room_id).unwrap().len(), 2);

    // Reading again is a table scan: the marker keeps the log out of the path.
    assert_eq!(upgraded.room_devices(room_id).unwrap().len(), 2);
}

/// A sealed announcement that cannot be opened yet leaves the replay partial:
/// no marker, so the next read retries and completes once the group is there.
#[test]
fn sealed_backfill_is_retried_until_the_body_opens() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 88);
    let (mut b, _) = new_client(&rig, 89);
    let (mut b2, _) = new_client_with_device(&rig, 89, 0x5a);
    for client in [&mut a, &mut b, &mut b2] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xe4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    let signed = Treaty::from_bytes(&astore.room(&room_id).unwrap().unwrap().treaty_raw).unwrap();

    // b2 announces in plaintext (no group yet), b announces from the group, so
    // its body is sealed. Keep a's MLS state from before it opens anything: a
    // body decrypts once, so a post-decrypt snapshot could not open it again.
    let snapshot_before = astore.meta("mls.snapshot").unwrap().unwrap();
    b2.register_room(&signed, &[AP1.to_vec()]).unwrap();
    b2.announce_device(room_id, NOW + 1).unwrap();
    b.announce_device(room_id, NOW + 2).unwrap();
    assert_eq!(a.room_pull(room_id, NOW + 3).unwrap().applied, 2);

    let legacy = legacy_store(&astore, &room_id);
    let marker = format!("devices.backfill.{}", hex(&room_id));
    assert!(legacy.meta(&marker).unwrap().is_none());

    // An observer of the same identity without the room's MLS state cannot open
    // the sealed announcement: the plaintext row lands, the marker does not.
    let mut without_group = client_with_storage(&rig, 88, 0xca, legacy.clone());
    assert!(!without_group.has_group(&room_id));
    let partial: Vec<[u8; 32]> = without_group
        .room_devices(room_id)
        .unwrap()
        .into_iter()
        .map(|d| d.device)
        .collect();
    assert_eq!(partial, vec![b2.device_id()]);
    assert!(
        legacy.meta(&marker).unwrap().is_none(),
        "an unopenable sealed row keeps the room unmarked"
    );
    assert_eq!(legacy.room_device_rows(&room_id).unwrap().len(), 1);

    // The group arrives (the MLS snapshot of the device that owns the room): the
    // next read retries, opens the sealed announcement and completes the replay.
    legacy.set_meta("mls.snapshot", &snapshot_before).unwrap();
    let mut with_group = client_with_storage(&rig, 88, 0xd8, legacy.clone());
    assert!(with_group.has_group(&room_id));
    let mut complete: Vec<[u8; 32]> = with_group
        .room_devices(room_id)
        .unwrap()
        .into_iter()
        .map(|d| d.device)
        .collect();
    complete.sort();
    let mut expected = vec![b2.device_id(), b.device_id()];
    expected.sort();
    assert_eq!(complete, expected, "the retry fills both rows");
    assert_eq!(legacy.meta(&marker).unwrap().unwrap(), vec![1]);
    assert_eq!(legacy.room_device_rows(&room_id).unwrap().len(), 2);
}

#[test]
fn non_owner_adds_own_device_and_is_refused_for_someone_elses() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 70);
    let (mut b, _) = new_client(&rig, 71);
    let (mut b2, _) = new_client_with_device(&rig, 71, 0x55);
    let (mut a2, _) = new_client_with_device(&rig, 70, 0xaa);
    for client in [&mut a, &mut b, &mut b2, &mut a2] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    // Both second devices learn the room out of band and declare themselves.
    let signed = Treaty::from_bytes(&astore.room(&room_id).unwrap().unwrap().treaty_raw).unwrap();
    for second in [&mut b2, &mut a2] {
        second.register_room(&signed, &[AP1.to_vec()]).unwrap();
    }
    b2.announce_device(room_id, NOW + 1).unwrap();
    a2.announce_device(room_id, NOW + 2).unwrap();
    assert_eq!(a.room_pull(room_id, NOW + 3).unwrap().applied, 2);
    assert_eq!(b.room_pull(room_id, NOW + 3).unwrap().applied, 2);

    // b is a plain member: adding its own second device needs no owner.
    let added = b.add_device(room_id, b2.device_id(), NOW + 4).unwrap();
    assert_eq!(added.state, SendState::Delivered);
    assert!(b2.pull(b.member(), NOW + 4).unwrap().applied >= 1);
    assert!(b2.has_group(&room_id));

    // Someone else's device stays owner-only.
    match b.add_device(room_id, a2.device_id(), NOW + 5) {
        Err(ClientError::Protocol(what)) => assert_eq!(what, "只有群主可以添加他人设备"),
        other => panic!("expected owner-only refusal, got {other:?}"),
    }

    // The owner may still add any announced device.
    let owner_added = a.add_device(room_id, a2.device_id(), NOW + 6).unwrap();
    assert_eq!(owner_added.state, SendState::Delivered);
    assert!(a2.pull(a.member(), NOW + 6).unwrap().applied >= 1);
    assert!(a2.has_group(&room_id));
}

// ---- recovery-code import: a second device joins the same identity ------

fn client_with_keystore(
    rig: &Rig,
    identity_tag: u8,
    device_tag: u8,
) -> (Client, Arc<MemStorage>, Arc<MemKeystore>) {
    let storage = Arc::new(MemStorage::new());
    let ks = Arc::new(MemKeystore::new());
    ks.preload("identity", &[identity_tag; 32]);
    ks.preload("device", &[device_tag; 32]);
    let client = Client::open(Deps {
        storage: storage.clone(),
        keystore: ks.clone(),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .unwrap();
    (client, storage, ks)
}

#[test]
fn recovery_code_imports_identity_and_announces_in_existing_rooms() {
    let rig = Rig::new();
    let (mut a, astore) = new_client(&rig, 80);
    let (mut b, _) = new_client(&rig, 81);
    // The second device starts with an identity of its own and no data at all.
    let (mut b2, _, ks2) = client_with_keystore(&rig, 82, 0xd2);
    assert_ne!(b2.member(), b.member());
    for client in [&mut a, &mut b, &mut b2] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xd4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    // The recovery code is the identity seed; the device seed this machine
    // generated must survive the import, or both devices would be one device.
    let own_device = b2.device_id();
    assert!(b2.announce_all_rooms(NOW).unwrap().is_empty());
    b2.import_identity_seed([81; 32]).unwrap();
    assert_eq!(b2.member(), b.member(), "same identity as the first device");
    assert_eq!(
        b2.device_id(),
        own_device,
        "device seed stays this machine's"
    );
    assert_eq!(b2.address(), b.address());
    assert_eq!(ks2.load("identity").unwrap().unwrap(), vec![81; 32]);
    assert_eq!(ks2.load("device").unwrap().unwrap(), vec![0xd2; 32]);
    assert!(!b2.has_group(&room_id), "an empty store cannot hold groups");

    // The room is learned out of band (the welcome only arrives after the
    // existing device adds this one), then this device declares itself in it.
    let signed = Treaty::from_bytes(&astore.room(&room_id).unwrap().unwrap().treaty_raw).unwrap();
    b2.register_room(&signed, &[AP1.to_vec()]).unwrap();
    let announced = b2.announce_all_rooms(NOW + 1).unwrap();
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].0, room_id);
    assert_eq!(announced[0].1.state, SendState::Delivered);
    assert_eq!(a.room_pull(room_id, NOW + 2).unwrap().applied, 1);

    // The announcement reached the room's device table, so the owner can add
    // this device through the KeyPackage it carried; the welcome lands in the
    // identity's inbox and this device joins with it.
    let rows: Vec<[u8; 32]> = a
        .room_devices(room_id)
        .unwrap()
        .into_iter()
        .filter(|d| d.device == own_device)
        .map(|d| d.device)
        .collect();
    assert_eq!(rows, vec![own_device]);
    assert_eq!(
        a.add_device(room_id, own_device, NOW + 3).unwrap().state,
        SendState::Delivered
    );
    assert!(b2.pull(a.member(), NOW + 3).unwrap().applied >= 1);
    assert!(b2.has_group(&room_id), "joined through the welcome");

    // And it reads the room: a message sealed in the new epoch decrypts here.
    assert_eq!(
        a.room_send(room_id, 0, b"second device sees this".to_vec(), NOW + 4)
            .unwrap()
            .state,
        SendState::Delivered
    );
    assert_eq!(b2.room_pull(room_id, NOW + 5).unwrap().decrypted, 1);
    let msgs = b2.room_messages(room_id, 10).unwrap();
    assert_eq!(msgs.last().unwrap().body, b"second device sees this");
}

#[test]
fn recovery_import_refuses_a_device_that_already_has_identity_data() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 83);
    let (mut b, _) = new_client(&rig, 84);
    for client in [&mut a, &mut b] {
        client.set_home_aps(&[AP1.to_vec()]).unwrap();
    }
    introduce(&mut a, &mut b, NOW);
    let treaty = treaty_for(a.member(), b.member(), [0xe4; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    let before = (b.member(), b.device_id());
    match b.import_identity_seed([83; 32]) {
        Err(ClientError::Protocol(what)) => {
            assert_eq!(what, "这台设备已有身份数据，不能导入恢复码")
        }
        other => panic!("expected the empty-store refusal, got {other:?}"),
    }
    // The refusal must not have touched the identity in use.
    assert_eq!((b.member(), b.device_id()), before);
    assert_eq!(b.room_pull(room_id, NOW + 1).unwrap().applied, 0);
}

// ---- media (§9) -----------------------------------------------------------

#[test]
fn media_direct_roundtrip_uses_the_local_cache_on_the_second_fetch() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 21);
    let (mut b, _) = new_client(&rig, 22);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let bytes: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let hash = ao_core::object_hash(&bytes);
    let sent = a
        .send_media(
            ao_client_core::MediaTarget::Peer(b.member()),
            &bytes,
            "image/png",
            NOW,
        )
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);

    // B only learns the manifest from the message; before that there is
    // nothing to fetch from.
    assert!(b.fetch_media(&hash).is_err());
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    let fetched = b.fetch_media(&hash).unwrap();
    assert_eq!(fetched, bytes);
    let gets = rig.transport.blob_gets();
    assert!(gets > 0, "the first fetch must ask an access point");

    assert_eq!(b.fetch_media(&hash).unwrap(), bytes);
    assert_eq!(
        rig.transport.blob_gets(),
        gets,
        "the second fetch must hit the local cache, not the network"
    );

    // The sender keeps its own plaintext and needs no fetch either.
    assert_eq!(a.fetch_media(&hash).unwrap(), bytes);
    assert_eq!(rig.transport.blob_gets(), gets);
}

#[test]
fn media_in_a_room_roundtrips_and_the_message_carries_a_manifest() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 23);
    let (mut b, _) = new_client(&rig, 24);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa5; 32]);
    let room_id = a
        .create_room(treaty, &[AP1.to_vec(), AP2.to_vec()], NOW)
        .unwrap()
        .room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    let bytes = b"room media bytes".repeat(1_000);
    let hash = ao_core::object_hash(&bytes);
    let sent = a
        .send_media(
            ao_client_core::MediaTarget::Room(room_id),
            &bytes,
            "text/plain",
            NOW + 1,
        )
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);

    let pulled = b.room_pull(room_id, NOW + 2).unwrap();
    assert_eq!(pulled.applied, 1);
    assert_eq!(pulled.decrypted, 1);
    assert_eq!(b.fetch_media(&hash).unwrap(), bytes);

    // The sealed message carries the manifest, not the object bytes.
    let msgs = b.room_messages(room_id, 10).unwrap();
    let last = msgs.last().unwrap();
    assert_eq!(last.kind, ao_client_core::client::KIND_MESSAGE);
    let content = ao_core::media::ContentPayload::from_bytes(&last.body);
    let manifest = content.manifest.as_ref().expect("manifest in the message");
    assert_eq!(manifest.object_hash, hash);
    assert_eq!(manifest.size, bytes.len() as u64);
    assert!(manifest
        .sources
        .iter()
        .all(|s| s.kind == ao_core::media::SOURCE_DELEGATE));
    assert!(last.body.len() < bytes.len());
}

// ---- §5.6 receipts -----------------------------------------------------

/// The newest receipt this client wrote, decoded from its own log.
fn last_receipt(c: &Client) -> Option<ao_core::receipt::Receipt> {
    for row in c.recent(50).unwrap() {
        if row.kind == ao_client_core::client::KIND_RECEIPT {
            let decoded = ao_core::event::decode(&row.raw).ok()?;
            return ao_core::receipt::Receipt::from_bytes(&decoded.event.payload).ok();
        }
    }
    None
}

#[test]
fn three_inbound_messages_become_one_batched_delivered_receipt() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 61);
    let (mut b, _) = new_client(&rig, 62);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    for n in 0..3u8 {
        let sent = a
            .send_text(b.member(), &format!("m{n}"), NOW + u64::from(n))
            .unwrap();
        assert_eq!(sent.state, SendState::Delivered);
    }
    let now = NOW + 10;
    rig.clock.set(now);
    assert_eq!(b.pull(a.member(), now).unwrap().applied, 3);

    // Three inbound messages, one acknowledgement (§5.6 batching).
    assert_eq!(b.send_delivered_receipts(now).unwrap(), 1);
    let receipt = last_receipt(&b).expect("b wrote a receipt");
    assert_eq!(receipt.kind, ao_core::receipt::RECEIPT_DELIVERED);
    assert_eq!(receipt.targets.len(), 3, "one receipt covers all three");
    assert_eq!(receipt.device, Some(b.device_id()));
    // Signed by the writing device, and every ref is a locally stored event of
    // the sender's device (§5.6 "MUST 只引用该 writer 已存在于本地的引用").
    assert!(receipt.verify(&b.device_id()).is_ok());
    let stored: Vec<([u8; 32], u64)> = b
        .recent(50)
        .unwrap()
        .iter()
        .map(|row| (row.writer, row.seq))
        .collect();
    for target in &receipt.targets {
        assert_eq!(target.writer, device_of(61), "only the peer's events");
        assert!(
            stored.contains(&(target.writer, target.seq)),
            "reference {:?} must exist locally",
            (target.seq)
        );
    }

    // Nothing new to acknowledge: a second flush writes nothing.
    assert_eq!(b.send_delivered_receipts(now).unwrap(), 0);

    // Throttle: a fresh event inside the two-second window waits for it.
    a.send_text(b.member(), "m3", now).unwrap();
    assert_eq!(b.pull(a.member(), now + 1).unwrap().applied, 1);
    assert_eq!(
        b.send_delivered_receipts(now + 1).unwrap(),
        0,
        "the burst throttle holds the receipt back"
    );
    assert_eq!(
        b.send_delivered_receipts(now + 2).unwrap(),
        1,
        "after the window the acknowledgement goes out"
    );
    let receipt = last_receipt(&b).expect("second receipt");
    assert_eq!(receipt.targets.len(), 1);
}

#[test]
fn opening_a_direct_conversation_writes_one_read_receipt_the_peer_sees() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 63);
    let (mut b, _) = new_client(&rig, 64);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);
    let a_device = a.device_id();
    let b_member = b.member();

    a.send_text(b_member, "read me", NOW).unwrap();
    assert_eq!(b.pull(a.member(), NOW + 1).unwrap().applied, 1);

    let sent = b
        .mark_read(Conversation::Direct(a.member()), NOW + 2)
        .unwrap()
        .expect("a read receipt goes out");
    assert_eq!(sent.conv, Conversation::Direct(a.member()));
    assert_eq!(sent.targets, 1);
    assert_eq!(sent.outcome.state, SendState::Delivered);

    // Reopening the same conversation acknowledges nothing new.
    assert!(b
        .mark_read(Conversation::Direct(a.member()), NOW + 3)
        .unwrap()
        .is_none());

    // The author pulls the receipt and sees the peer's watermark.
    assert_eq!(a.pull(b_member, NOW + 4).unwrap().applied, 1);
    let reads = a.read_covers(Conversation::Direct(b_member)).unwrap();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].reader, b_member);
    assert_eq!(
        reads[0].watermark(&a_device),
        Some(0),
        "the peer read the first event of this device"
    );
    assert_eq!(
        reads[0].watermark(&[0x5a; 32]),
        None,
        "a writer this cover never mentions is not the same as seq 0"
    );
    assert!(a
        .delivered_covers(Conversation::Direct(b_member))
        .unwrap()
        .is_empty());
}

#[test]
fn room_read_receipt_reaches_the_author_as_a_read_count() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 65);
    let (mut b, _) = new_client(&rig, 66);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);
    let a_device = a.device_id();
    let b_member = b.member();

    let treaty = treaty_for(a.member(), b.member(), [0xb6; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    a.room_send(room_id, 0, b"hi room".to_vec(), NOW + 1)
        .unwrap();
    assert_eq!(b.room_pull(room_id, NOW + 2).unwrap().decrypted, 1);
    let message_seq = b
        .room_messages(room_id, 10)
        .unwrap()
        .last()
        .expect("the message is in the room log")
        .seq;

    // Opening the room acknowledges what the transcript shows.
    let sent = b
        .mark_read(Conversation::Room(room_id), NOW + 3)
        .unwrap()
        .expect("a room read receipt goes out");
    assert_eq!(sent.outcome.state, SendState::Delivered);

    // The author pulls the sealed receipt; the inner kind is what carries it.
    assert!(a.room_pull(room_id, NOW + 4).unwrap().applied >= 1);
    let reads = a.read_covers(Conversation::Room(room_id)).unwrap();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].reader, b_member);
    // `seq` is device-wide (§5.3), so the watermark is the message's own seq,
    // not an offset within this room.
    assert_eq!(reads[0].watermark(&a_device), Some(message_seq));

    // A room receipt is not transcript content: the surface filters it out.
    let kinds: Vec<u64> = a
        .room_messages(room_id, 50)
        .unwrap()
        .iter()
        .map(|m| m.kind)
        .collect();
    assert!(kinds.contains(&ao_client_core::client::KIND_RECEIPT));
}

#[test]
fn room_receipts_never_acknowledge_each_other() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 69);
    let (mut b, _) = new_client(&rig, 70);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb9; 32]);
    let room_id = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    assert!(b.has_group(&room_id));

    // b owes acknowledgements for the welcome (direct) and the message (room);
    // flushing drains both, leaving nothing queued before the receipts of
    // interest are written.
    a.room_send(room_id, 0, b"hi room".to_vec(), NOW + 1)
        .unwrap();
    assert_eq!(b.room_pull(room_id, NOW + 2).unwrap().decrypted, 1);
    assert!(b.send_delivered_receipts(NOW + 3).unwrap() >= 1);
    assert_eq!(
        b.send_delivered_receipts(NOW + 3).unwrap(),
        0,
        "the delivered queue is drained"
    );
    assert!(a.room_pull(room_id, NOW + 4).unwrap().applied >= 1);
    assert_eq!(
        a.delivered_covers(Conversation::Room(room_id))
            .unwrap()
            .len(),
        1
    );

    // Opening the room writes a read receipt, which `a` pulls and records.
    assert!(b
        .mark_read(Conversation::Room(room_id), NOW + 5)
        .unwrap()
        .is_some());
    assert!(a.room_pull(room_id, NOW + 6).unwrap().applied >= 1);
    assert_eq!(a.read_covers(Conversation::Room(room_id)).unwrap().len(), 1);

    // Neither side may acknowledge the other's receipt. A room receipt is
    // sealed like content, so acknowledging the envelope instead of its inner
    // kind would make two members confirm each other's confirmations forever.
    let before = a.room_messages(room_id, 500).unwrap().len();
    for round in 0..4 {
        let now = NOW + 10 + round * 6;
        assert_eq!(
            a.send_delivered_receipts(now).unwrap(),
            0,
            "round {round}: a owes no acknowledgement"
        );
        assert_eq!(
            b.send_delivered_receipts(now + 2).unwrap(),
            0,
            "round {round}: b owes no acknowledgement"
        );
        a.room_pull(room_id, now + 1).unwrap();
        b.room_pull(room_id, now + 3).unwrap();
        assert_eq!(
            a.room_messages(room_id, 500).unwrap().len(),
            before,
            "round {round}: the room log stops growing"
        );
    }
    assert_eq!(a.outbox_len().unwrap(), 0);
    assert_eq!(b.outbox_len().unwrap(), 0);
}

#[test]
fn receipts_queued_while_offline_are_flushed_after_reconnect() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 67);
    let (mut b, _) = new_client(&rig, 68);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);
    let a_device = a.device_id();
    let b_member = b.member();

    a.send_text(b_member, "while you were away", NOW).unwrap();
    assert_eq!(b.pull(a.member(), NOW + 1).unwrap().applied, 1);

    // The access point disappears between the pull and the acknowledgement.
    rig.transport.down(AP1);
    assert_eq!(b.send_delivered_receipts(NOW + 2).unwrap(), 1);
    assert_eq!(
        b.outbox_len().unwrap(),
        1,
        "the receipt is queued, not lost"
    );
    let queued = b
        .outbox()
        .unwrap()
        .into_iter()
        .map(|row| row.event_raw)
        .collect::<Vec<_>>();
    let decoded = ao_core::event::decode(&queued[0]).unwrap();
    assert_eq!(decoded.event.kind, ao_client_core::client::KIND_RECEIPT);

    // Reconnect: the ordinary tick retries the queued event.
    rig.transport.up(AP1);
    rig.clock.advance(3);
    let events = b.tick(rig.clock.now()).unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, CoreEvent::Delivered { .. })),
        "the retried receipt is reported as delivered"
    );
    assert_eq!(b.outbox_len().unwrap(), 0);

    assert_eq!(a.pull(b_member, rig.clock.now()).unwrap().applied, 1);
    let delivered = a.delivered_covers(Conversation::Direct(b_member)).unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].reader, b_member);
    assert_eq!(delivered[0].watermark(&a_device), Some(0));
}

// ---- media chunking (§2.4 BLOB_PUT/GET, §9.3) ------------------------------

/// Deterministic payload of any size; a literal this big would bloat the test.
fn media_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    while out.len() < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn a_twenty_mib_object_travels_chunk_by_chunk_and_arrives_intact() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 71);
    let (mut b, _) = new_client(&rig, 72);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    // 20 MiB is far above the 8 MiB frame cap: before chunked transfer this
    // failed on the wire with "frame too large".
    let bytes = media_bytes(20 * 1024 * 1024);
    let hash = ao_core::object_hash(&bytes);
    let sent = a
        .send_media(
            ao_client_core::MediaTarget::Peer(b.member()),
            &bytes,
            "application/octet-stream",
            NOW,
        )
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);

    assert_eq!(b.pull(a.member(), NOW + 1).unwrap().applied, 1);
    let fetched = b.fetch_media(&hash).unwrap();
    assert_eq!(fetched.len(), 20 * 1024 * 1024);
    assert_eq!(
        Sha256::digest(&fetched),
        Sha256::digest(&bytes),
        "the fetched object must be the sent one, byte for byte"
    );
    assert_eq!(ao_core::object_hash(&fetched), hash);
    assert_eq!(
        rig.transport.stored_blobs(AP1),
        1,
        "one object, assembled from several chunks"
    );
}

#[test]
fn media_sizes_around_the_chunk_boundary_roundtrip_through_the_client() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 73);
    let (mut b, _) = new_client(&rig, 74);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    for (round, size) in [
        ao_core::blob::BLOB_CHUNK_BYTES - 1,
        ao_core::blob::BLOB_CHUNK_BYTES,
        ao_core::blob::BLOB_CHUNK_BYTES + 1,
    ]
    .into_iter()
    .enumerate()
    {
        let now = NOW + round as u64 * 10;
        let bytes = media_bytes(size);
        let hash = ao_core::object_hash(&bytes);
        a.send_media(
            ao_client_core::MediaTarget::Peer(b.member()),
            &bytes,
            "application/octet-stream",
            now,
        )
        .unwrap();
        assert_eq!(b.pull(a.member(), now + 1).unwrap().applied, 1);
        assert_eq!(
            b.fetch_media(&hash).unwrap(),
            bytes,
            "size {size} must survive the chunk boundary"
        );
    }
}

#[test]
fn an_interrupted_upload_stores_nothing_and_the_retry_restarts_from_the_head() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 75);
    let (mut b, _) = new_client(&rig, 76);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let bytes = media_bytes(ao_core::blob::BLOB_CHUNK_BYTES + 4000);
    let hash = ao_core::object_hash(&bytes);
    let chunks = bytes.len().div_ceil(ao_core::blob::BLOB_CHUNK_BYTES);
    assert_eq!(chunks, 2);

    // The connection drops after the first chunk of two.
    rig.transport.fail_blob_put_after(Some(1));
    let failed = a.send_media(
        ao_client_core::MediaTarget::Peer(b.member()),
        &bytes,
        "application/octet-stream",
        NOW,
    );
    assert!(failed.is_err(), "a half upload cannot be reported as sent");
    assert_eq!(
        rig.transport.stored_blobs(AP1),
        0,
        "an interrupted upload leaves no readable object behind"
    );
    assert_eq!(
        rig.transport.blob_puts(),
        2,
        "the sender stopped at the drop"
    );

    // The retry re-sends from offset 0, so both chunks go out again.
    rig.transport.fail_blob_put_after(None);
    let sent = a
        .send_media(
            ao_client_core::MediaTarget::Peer(b.member()),
            &bytes,
            "application/octet-stream",
            NOW + 1,
        )
        .unwrap();
    assert_eq!(sent.state, SendState::Delivered);
    assert_eq!(
        rig.transport.blob_puts(),
        4,
        "a retry retransmits the whole object, not the missing tail"
    );
    assert_eq!(rig.transport.stored_blobs(AP1), 1);

    assert_eq!(b.pull(a.member(), NOW + 2).unwrap().applied, 1);
    assert_eq!(b.fetch_media(&hash).unwrap(), bytes);
}
