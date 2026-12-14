//! Human-readable room export: the rows a shell writes to a Markdown or txt
//! file, built from a real room log.
//!
//! The rendering rules are unit-tested in `ao_client_core::export`; what is
//! tested here is the part only a real client can answer — which entries a room
//! history has, what an author is called, and whether a sealed body this device
//! cannot open is kept (and counted) instead of disappearing from the document.

use std::sync::Arc;

use ao_client_core::client::Compose;
use ao_client_core::export::{
    ExportDoc, ExportFormat, EVENT_DEVICE_ADDED, EVENT_SETTINGS, UNREADABLE,
};
use ao_client_core::{Client, Deps, MediaTarget};
use ao_client_memory::{
    CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
use ao_core::event::EventRef;
use ao_core::treaty::{
    ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_796_968_800; // 2026-12-11 06:00:00Z
const AP1: &[u8] = b"ap1";
const DAY: &str = "2026-12-11";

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
    let storage = Arc::new(MemStorage::new());
    let ks = MemKeystore::new();
    ks.preload("identity", &[tag; 32]);
    ks.preload("device", &[tag.wrapping_add(0x80); 32]);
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

fn treaty_for(owner: [u8; 32], member: [u8; 32]) -> Treaty {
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
            ap_id: [0xa1; 32],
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

/// The peer a room is declared with. Only its identity matters here: one device
/// keeps the whole log, so the second member never has to act.
fn peer_identity(tag: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[tag; 32])
        .verifying_key()
        .to_bytes()
}

/// A block head ends with `YYYY-MM-DD HH:MM`.
fn head_time(line: &str) -> Option<&str> {
    const STAMP_LEN: usize = 16;
    let split = line.len().checked_sub(STAMP_LEN)?;
    if !line.is_char_boundary(split) {
        return None;
    }
    let (head, stamp) = line.split_at(split);
    let digits = |range: std::ops::Range<usize>| {
        stamp
            .get(range)
            .is_some_and(|part| part.chars().all(|c| c.is_ascii_digit()))
    };
    let shaped = stamp.get(4..5) == Some("-")
        && stamp.get(7..8) == Some("-")
        && stamp.get(10..11) == Some(" ")
        && stamp.get(13..14) == Some(":")
        && digits(0..4)
        && digits(5..7)
        && digits(8..10)
        && digits(11..13)
        && digits(14..16);
    let named = !head.trim().is_empty() && !head.starts_with("导出时间");
    (shaped && named).then_some(stamp)
}

fn printed_times(doc: &str) -> Vec<String> {
    doc.lines()
        .filter_map(head_time)
        .map(str::to_string)
        .collect()
}

fn has_hex_run(text: &str) -> bool {
    let mut run = 0usize;
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 16 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// A room with 50 transcript entries: 46 messages, one reply, one media
/// message, a rename (kind 3) and a device announcement (kind 24).
fn room_with_fifty_entries() -> (Rig, Client, [u8; 32]) {
    let rig = Rig::new();
    let mut a = new_client(&rig, 1);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    a.set_profile("张三", None).unwrap();

    let treaty = treaty_for(a.member(), peer_identity(2));
    let room = a.create_room(treaty, &[AP1.to_vec()], NOW).unwrap().room_id;

    // Two transcript-visible room-log events.
    a.rename_room(room, "项目讨论", NOW + 1).unwrap();
    a.announce_device(room, NOW + 2).unwrap();

    // 46 plain messages, then a reply that quotes the first one.
    for i in 0..46u64 {
        a.room_send_compose(room, &Compose::text(&format!("第 {i} 条消息")), NOW + 3 + i)
            .unwrap();
    }
    let quoted = a
        .room_messages(room, 100)
        .unwrap()
        .into_iter()
        .find(|m| m.kind == 0)
        .expect("the first message is in the log");
    let reply = EventRef {
        writer: quoted.writer,
        seq: quoted.seq,
    };
    a.room_send_compose(room, &Compose::reply("同意", reply), NOW + 60)
        .unwrap();

    // One media message: the export shows a placeholder, never a hash.
    a.send_media(
        MediaTarget::Room(room),
        b"room picture bytes",
        "image/png",
        NOW + 61,
    )
    .unwrap();

    (rig, a, room)
}

fn doc_for(client: &mut Client, room: [u8; 32]) -> ExportDoc {
    ExportDoc {
        room_name: "项目讨论".into(),
        exported_at: NOW + 3_600,
        tz_offset_minutes: 480,
        rows: client.room_export(room, 4096).unwrap(),
    }
}

#[test]
fn a_real_room_exports_every_transcript_entry_as_readable_markdown() {
    let (_rig, mut a, room) = room_with_fifty_entries();

    // The transcript and the document must agree on what the room contains:
    // 46 messages + reply + media + rename + device announcement.
    let visible = a.room_messages(room, 100).unwrap();
    assert_eq!(visible.len(), 50);

    let doc = doc_for(&mut a, room);
    assert_eq!(doc.rows.len(), 50);
    assert_eq!(doc.undecrypted(), 0);

    let md = doc.render(ExportFormat::Markdown);
    assert!(md.starts_with("# 项目讨论\n"), "{md}");
    assert!(md.contains("共 50 条消息"), "{md}");

    // One block per entry, in the author's own clock order.
    let times = printed_times(&md);
    assert_eq!(times.len(), 50, "{md}");
    let mut sorted = times.clone();
    sorted.sort();
    assert_eq!(times, sorted, "the document is not in sent_at order");

    // People are named. Nothing machine-only reaches the page: no address, no
    // device key, no object hash.
    assert!(md.contains("**张三** "), "{md}");
    assert!(!md.contains("ao1"), "{md}");
    assert!(!has_hex_run(&md), "{md}");

    // The three shapes the acceptance criteria call out.
    assert!(md.contains("> 张三：第 0 条消息"), "{md}");
    assert!(md.contains("[附件：image/png，18 B]"), "{md}");
    assert!(md.contains(EVENT_SETTINGS), "{md}");
    assert!(md.contains(EVENT_DEVICE_ADDED), "{md}");

    // The txt export is the same document without markup, in UTF-8 Chinese.
    let txt = doc.render(ExportFormat::Text);
    assert_eq!(printed_times(&txt).len(), 50);
    assert!(!txt.contains("**"));
    assert!(txt.contains("  回复 张三：第 0 条消息"), "{txt}");
    assert!(txt.contains("第 45 条消息"), "{txt}");
    assert!(txt.contains("[附件：image/png，18 B]"), "{txt}");

    // Both files are named after the room and the export day.
    assert_eq!(
        doc.file_name(ExportFormat::Markdown),
        format!("项目讨论-{DAY}.md")
    );
    assert_eq!(
        doc.file_name(ExportFormat::Text),
        format!("项目讨论-{DAY}.txt")
    );
}

#[test]
fn sealed_history_this_device_cannot_open_is_named_and_counted() {
    let (rig, a, room) = room_with_fifty_entries();

    // A device of the same identity that holds the room — so it can pull and
    // store the rows — but never received the MLS group: its epoch is unknown,
    // so every sealed entry arrives unreadable. Losing provider state is the
    // real-world way this happens.
    let mut viewer = new_client(&rig, 1);
    viewer.set_home_aps(&[AP1.to_vec()]).unwrap();
    let treaty = Treaty::from_bytes(&a.rooms().unwrap()[0].treaty_raw).unwrap();
    viewer
        .register_room(&treaty, &[AP1.to_vec()])
        .expect("a member can hold the room without the group");
    let pulled = viewer.room_pull(room, NOW + 120).unwrap();
    assert!(pulled.applied > 0, "the viewer pulled nothing");
    assert_eq!(pulled.decrypted, 0, "there is no group to decrypt with");

    let doc = doc_for(&mut viewer, room);
    assert_eq!(doc.rows.len(), 50, "no entry may silently disappear");
    // 49 sealed entries plus the one plaintext room-settings row.
    assert_eq!(doc.undecrypted(), 49);

    let md = doc.render(ExportFormat::Markdown);
    assert!(md.contains(UNREADABLE), "{md}");
    assert!(md.contains("共 50 条消息（其中 49 条无法解密）"), "{md}");
    // An un-openable entry cannot be attributed: the author certificate rides
    // inside the ciphertext, so the document says so instead of guessing.
    assert!(md.contains("**未知** "), "{md}");
}
