//! §5.6 typing in the client core: throttling, delivery through a pull, the
//! hold window, and the rule that a hint never becomes an event.
//!
//! The transport is the in-memory access point, whose `typing_frames()` counter
//! is what makes the throttle assertion honest: it counts frames that actually
//! left the client, not calls the client intended to make.

use std::sync::Arc;

use ao_client_core::{Client, Conversation, Deps};
use ao_client_memory::{
    CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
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
        objects: Arc::new(MemObjects::new()),
    })
    .unwrap();
    (client, storage)
}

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
    }
}

#[test]
fn five_keystrokes_inside_one_second_send_one_frame() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 1);
    let (mut b, _) = new_client(&rig, 2);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let conv = Conversation::Direct(b.member());
    // Five keystrokes in the same second: the UI calls this on every input
    // event, and the core is what turns them into one frame.
    assert_eq!(a.send_typing(conv, NOW), 1, "the first keystroke sends");
    for _ in 0..4 {
        assert_eq!(
            a.send_typing(conv, NOW),
            0,
            "the rest are throttled inside the window"
        );
    }
    assert_eq!(
        rig.transport.typing_frames(),
        1,
        "one frame for five keystrokes"
    );

    // After the throttle window the next keystroke sends again, so a long
    // message keeps the hint alive.
    assert_eq!(a.send_typing(conv, NOW + 3), 1);
    assert_eq!(rig.transport.typing_frames(), 2);
}

#[test]
fn a_direct_hint_is_pulled_by_the_peer_and_expires() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 1);
    let (mut b, _) = new_client(&rig, 2);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let events_before = b.recent(100).unwrap().len();
    let conv = Conversation::Direct(b.member());
    assert_eq!(a.send_typing(conv, NOW), 1);

    let pulled = b.pull(a.member(), NOW + 1).unwrap();
    assert_eq!(pulled.applied, 0, "a typing hint is not an event");
    assert_eq!(
        b.recent(100).unwrap().len(),
        events_before,
        "nothing entered the log"
    );
    assert_eq!(
        b.typing_in(Conversation::Direct(a.member()), NOW + 1),
        vec![a.member()],
        "the peer shows as typing"
    );

    // §5.6 hold window: 3.5 s is the UI's clear point, the core keeps four.
    assert!(
        b.typing_in(
            Conversation::Direct(a.member()),
            NOW + 1 + ao_client_core::client::TYPING_HOLD_SECS + 1,
        )
        .is_empty(),
        "expired, not repeated"
    );
}

#[test]
fn a_stop_signal_clears_the_hint_immediately() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 1);
    let (mut b, _) = new_client(&rig, 2);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let conv = Conversation::Direct(b.member());
    a.send_typing(conv, NOW);
    b.pull(a.member(), NOW + 1).unwrap();
    assert_eq!(
        b.typing_in(Conversation::Direct(a.member()), NOW + 1),
        vec![a.member()]
    );

    // Not throttled: the sender stopped, and the receiver should not wait for
    // its own timeout.
    assert_eq!(a.send_typing_stop(conv, NOW + 1), 1);
    b.pull(a.member(), NOW + 2).unwrap();
    assert!(
        b.typing_in(Conversation::Direct(a.member()), NOW + 2)
            .is_empty(),
        "stop clears it before the hold window runs out"
    );
}

#[test]
fn a_room_hint_reaches_the_other_member_without_touching_the_room_log() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 7);
    let (mut b, _) = new_client(&rig, 8);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xa1; 32]);
    let room_id = a
        .create_room(treaty, &[AP1.to_vec(), AP2.to_vec()], NOW)
        .unwrap()
        .room_id;
    // b joins through the welcome carried by the direct channel.
    b.pull(a.member(), NOW).unwrap();
    assert!(b.has_group(&room_id));

    let log_before = b.room_events(room_id, 100).unwrap().len();
    let conv = Conversation::Room(room_id);
    assert_eq!(a.send_typing(conv, NOW + 1), 2, "both room APs took it");

    let pulled = b.room_pull(room_id, NOW + 2).unwrap();
    assert_eq!(pulled.applied, 0, "a typing hint is not a room event");
    assert_eq!(
        b.room_events(room_id, 100).unwrap().len(),
        log_before,
        "the room log did not grow"
    );
    assert_eq!(
        b.typing_in(conv, NOW + 2),
        vec![a.member()],
        "the member shows as typing"
    );

    // And the sender never sees itself typing.
    assert!(
        a.typing_in(conv, NOW + 2).is_empty(),
        "own signal is not shown"
    );
}

#[test]
fn a_typing_failure_is_silent_and_never_queued() {
    let rig = Rig::new();
    let (mut a, _) = new_client(&rig, 1);
    let (mut b, _) = new_client(&rig, 2);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    // The peer's access point is down: the hint cannot land.
    rig.transport.down(AP1);
    let conv = Conversation::Direct(b.member());
    assert_eq!(a.send_typing(conv, NOW), 0, "nothing reached the AP");
    assert_eq!(
        a.outbox_len().unwrap(),
        0,
        "a typing hint is never queued for retry"
    );
}
