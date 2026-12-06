//! Scenario acceptance for ao-client-core: the same script the CLI and the
//! desktop app will run, but against in-memory hosts.

use std::sync::Arc;

use ao_client_core::host::{Clock, Storage};
use ao_client_core::{Client, CoreEvent, Deps, SendState, SessionState};
use ao_client_memory::{
    set_peer, CounterRandom, FixedClock, MemKeystore, MemStorage, MemTransport,
};
use ao_core::hint::EndpointHint;
use ao_core::treaty::{
    ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
};
use ed25519_dalek::SigningKey;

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
    let key = SigningKey::from_bytes(&[seed; 32]);
    let mut h = EndpointHint {
        version: 0,
        id: key.verifying_key().to_bytes(),
        addrs: Vec::new(),
        http: Vec::new(),
        issued_at: NOW,
        expires_at: NOW + 365 * 86_400,
        retention: None,
        sig: [0; 64],
    };
    h.sign(&key).unwrap();
    h.to_bytes().unwrap()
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
    assert_eq!(accepted.entry_aps, vec![h1.clone()]);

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
