//! Display acceptance: a kind=0 body that is not text must not reach a message
//! bubble as mojibake.
//!
//! The desktop shell renders exactly `ContentPayload::from_bytes(body).text`
//! (`ao-client-desktop/src/main.rs` `message_content`), and the export
//! transcript renders the same field, so decoding the stored body here is the
//! last layer before the bubble: a binary body that decodes to a lossy string
//! arrives on screen as the U+FFFD the decode invented.

use std::sync::Arc;

use ao_client_core::client::KIND_MESSAGE;
use ao_client_core::{Client, Deps};
use ao_client_memory::{
    CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
use ao_core::media::ContentPayload;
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

fn new_client(rig: &Rig, tag: u8) -> Client {
    let ks = MemKeystore::new();
    ks.preload("identity", &[tag; 32]);
    ks.preload("device", &[tag.wrapping_add(0x80); 32]);
    Client::open(Deps {
        storage: Arc::new(MemStorage::new()),
        keystore: Arc::new(ks),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .unwrap()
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

/// What the message view shows for one kind=0 body: its text.
fn bubble_text(body: &[u8]) -> String {
    ContentPayload::from_bytes(body).text
}

/// One client writes a raw binary kind=0 body — the payload of something that
/// is not a message, or a writer whose format this build does not know.
#[test]
fn a_binary_room_body_shows_no_text_and_no_replacement_characters() {
    let rig = Rig::new();
    let (mut a, mut b) = (new_client(&rig, 61), new_client(&rig, 62));
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb1; 32]);
    let room = a
        .create_room(treaty, &[AP1.to_vec(), AP2.to_vec()], NOW)
        .unwrap()
        .room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    // Not valid UTF-8: this is what a lossy decode turned into U+FFFD per byte.
    let binary = vec![0xff, 0xfe, 0xfd, 0xa3, 0x00];
    assert!(std::str::from_utf8(&binary).is_err());
    a.room_send(room, KIND_MESSAGE, binary.clone(), NOW + 1)
        .unwrap();
    assert_eq!(b.room_pull(room, NOW + 2).unwrap().decrypted, 1);

    let rows = b.room_messages(room, 10).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert!(row.opened);
    assert_eq!(row.kind, KIND_MESSAGE);
    assert_eq!(row.body, binary, "the stored body is the writer's bytes");

    // What the bubble showed before the fix, and what it shows now.
    let lossy = String::from_utf8_lossy(&binary);
    assert!(
        lossy.contains(char::REPLACEMENT_CHARACTER),
        "the old bubble text was this lossy string: {lossy:?}"
    );
    let text = bubble_text(&row.body);
    assert!(text.is_empty(), "binary body rendered as text: {text:?}");
    assert!(!text.contains(char::REPLACEMENT_CHARACTER));
}

/// A real message line still reaches the bubble unchanged, newline included.
#[test]
fn a_text_room_body_still_shows_its_text() {
    let rig = Rig::new();
    let (mut a, mut b) = (new_client(&rig, 63), new_client(&rig, 64));
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let treaty = treaty_for(a.member(), b.member(), [0xb2; 32]);
    let room = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);

    let body = ContentPayload::text("第一行\n第二行").to_bytes().unwrap();
    a.room_send(room, KIND_MESSAGE, body, NOW + 1).unwrap();
    assert_eq!(b.room_pull(room, NOW + 2).unwrap().decrypted, 1);

    let rows = b.room_messages(room, 10).unwrap();
    assert_eq!(bubble_text(&rows[0].body), "第一行\n第二行");
}

/// A body written before media existed is its own bytes: text stays text, and
/// a legacy line keeps its newlines.
#[test]
fn a_legacy_text_body_decodes_unchanged() {
    assert_eq!(bubble_text("之前写的消息".as_bytes()), "之前写的消息");
    assert_eq!(
        bubble_text("第一行\n第二行\n".as_bytes()),
        "第一行\n第二行\n"
    );
}
