//! §5.6 typing: frames 35/36 carry an ephemeral signal that an access point
//! forwards to the recipients' next pull and stores nothing.
//!
//! The point of these tests is the *absence* of storage: a typing hint that
//! reached a log or an inbox row would replicate to every member and outlive
//! the conversation, which is exactly what the spec forbids.

use ao_core::receipt::Typing;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_core::ErrorCode;
use ao_mls::Identity as MlsIdentity;
use ao_runtime::ap_core::HelloAuth;
use ao_runtime::wire::{Frame, PullReply, RoomPush, TypingAck, TypingNotice};
use ao_runtime::wire::{PULL_REPLY, TYPING, TYPING_STOP};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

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

fn notice(kind: u64, scope: [u8; 32], from: &MlsIdentity, to: Vec<[u8; 32]>) -> TypingNotice {
    TypingNotice {
        kind,
        signal: Typing {
            room_id: scope,
            member: from.member,
            at: NOW,
        },
        to,
    }
}

fn pull_typing(core: &mut ApCore, who: &MlsIdentity) -> Vec<(u64, Vec<u8>)> {
    let reply = core
        .pull(
            &auth(who),
            &ao_runtime::wire::Pull {
                recipient: who.member,
                cursors: Vec::new(),
            },
        )
        .expect("pull served");
    let frame = Frame::decode(&reply).unwrap();
    assert_eq!(frame.kind, PULL_REPLY);
    PullReply::from_frame(&frame).unwrap().typing
}

#[test]
fn a_room_typing_signal_reaches_the_member_and_is_consumed_once() {
    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed([8u8; 32], [80; 32]).unwrap();

    let mut core = ap(1);
    let ap_id = core.ap_id().expect("identity set");
    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &[ap_id]);
    let room_id = treaty.room_id;
    core.room_push(
        &auth(&owner),
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .expect("room registered");

    // Nothing stored before the signal: the baseline the test pins.
    let inbox_before = core.inbox_len(&bob.member);
    let room_events_before = core
        .storage()
        .unwrap()
        .load_room_events(&room_id)
        .unwrap()
        .len();

    let reply = core
        .typing(
            &auth(&owner),
            &notice(TYPING, room_id, &owner, vec![bob.member]),
        )
        .expect("a member may signal typing");
    TypingAck::from_frame(&Frame::decode(&reply).unwrap()).expect("typing ack");

    // §5.6: an ephemeral signal must not become an event, an inbox row or a
    // room log entry. Only the in-memory queue knows about it.
    assert_eq!(core.inbox_len(&bob.member), inbox_before, "no inbox row");
    assert_eq!(
        core.storage()
            .unwrap()
            .load_room_events(&room_id)
            .unwrap()
            .len(),
        room_events_before,
        "no room log entry"
    );

    // Bob's pull brings the hint and no event at all.
    let typing = pull_typing(&mut core, &bob);
    assert_eq!(typing.len(), 1, "exactly the hint Bob was sent");
    let (kind, bytes) = &typing[0];
    assert_eq!(*kind, TYPING);
    let signal = Typing::from_bytes(bytes).unwrap();
    assert_eq!(signal.room_id, room_id);
    assert_eq!(signal.member, owner.member);

    // Pulling consumes it: a second pull is empty, so no replay.
    assert!(pull_typing(&mut core, &bob).is_empty(), "delivered once");

    // The sender never receives its own signal.
    assert!(pull_typing(&mut core, &owner).is_empty());
}

#[test]
fn a_stop_signal_keeps_the_same_shape_with_kind_36() {
    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed([8u8; 32], [80; 32]).unwrap();

    let mut core = ap(1);
    let ap_id = core.ap_id().unwrap();
    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &[ap_id]);
    let room_id = treaty.room_id;
    core.room_push(
        &auth(&owner),
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .unwrap();

    core.typing(
        &auth(&owner),
        &notice(TYPING, room_id, &owner, vec![bob.member]),
    )
    .unwrap();
    core.typing(
        &auth(&owner),
        &notice(TYPING_STOP, room_id, &owner, vec![bob.member]),
    )
    .unwrap();

    // One live entry per (scope, sender): the stop replaces the typing hint, so
    // the queue cannot grow by interleaving keystrokes and stops.
    let typing = pull_typing(&mut core, &bob);
    assert_eq!(typing.len(), 1);
    assert_eq!(typing[0].0, TYPING_STOP);
    let signal = Typing::from_bytes(&typing[0].1).unwrap();
    assert_eq!(signal.member, owner.member);
}

#[test]
fn a_room_typing_signal_from_a_stranger_is_refused() {
    let owner_key = SigningKey::from_bytes(&[9; 32]);
    let owner = MlsIdentity::from_seed(owner_key.verifying_key().to_bytes(), [90; 32]).unwrap();
    let bob = MlsIdentity::from_seed([8u8; 32], [80; 32]).unwrap();
    let stranger = MlsIdentity::from_seed([7u8; 32], [70; 32]).unwrap();

    let mut core = ap(1);
    let ap_id = core.ap_id().unwrap();
    let treaty = genesis(&owner, &owner_key, &[&owner, &bob], &[ap_id]);
    let room_id = treaty.room_id;
    core.room_push(
        &auth(&owner),
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: Vec::new(),
        },
    )
    .unwrap();

    let err = core
        .typing(
            &auth(&stranger),
            &notice(TYPING, room_id, &stranger, vec![bob.member]),
        )
        .expect_err("a non-member cannot type in a room");
    assert_eq!(err, ErrorCode::NotMember.as_u8());

    // Nor may a member aim a room hint at somebody outside it.
    let err = core
        .typing(
            &auth(&owner),
            &notice(TYPING, room_id, &owner, vec![stranger.member]),
        )
        .expect_err("the recipient must be a member too");
    assert_eq!(err, ErrorCode::NotMember.as_u8());

    assert!(pull_typing(&mut core, &bob).is_empty(), "nothing leaked");
}

#[test]
fn a_direct_typing_signal_goes_only_to_the_named_recipient() {
    let alice = MlsIdentity::from_seed([1u8; 32], [11; 32]).unwrap();
    let bob = MlsIdentity::from_seed([2u8; 32], [22; 32]).unwrap();
    let carol = MlsIdentity::from_seed([3u8; 32], [33; 32]).unwrap();

    let mut core = ap(1);
    // A direct scope is `session_id`, a one-way hash: the access point cannot
    // resolve its members, so the recipients list is what routes it.
    let scope = ao_core::session::session_id(&alice.member, &bob.member);
    core.typing(
        &auth(&alice),
        &notice(TYPING, scope, &alice, vec![bob.member]),
    )
    .expect("a direct hint is accepted");

    let typing = pull_typing(&mut core, &bob);
    assert_eq!(typing.len(), 1);
    assert_eq!(Typing::from_bytes(&typing[0].1).unwrap().room_id, scope);

    // Somebody else pulling the same access point sees nothing.
    assert!(pull_typing(&mut core, &carol).is_empty());
    assert!(pull_typing(&mut core, &alice).is_empty());
}

#[test]
fn a_signal_cannot_speak_for_another_identity() {
    let alice = MlsIdentity::from_seed([1u8; 32], [11; 32]).unwrap();
    let bob = MlsIdentity::from_seed([2u8; 32], [22; 32]).unwrap();

    let mut core = ap(1);
    let scope = ao_core::session::session_id(&alice.member, &bob.member);
    // Bob's connection claiming Alice is the sender: the AP binds a signal to
    // the authenticated identity, exactly like the writer of a push.
    let mut forged = notice(TYPING, scope, &alice, vec![bob.member]);
    forged.signal.member = alice.member;
    let err = core
        .typing(&auth(&bob), &forged)
        .expect_err("the sender must be the connection's identity");
    assert_eq!(err, ErrorCode::NotAttached.as_u8());
}

#[test]
fn a_typing_signal_leaves_no_file_and_no_inbox_row_behind() {
    let dir = std::env::temp_dir().join(format!("aoao-m2-typing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut core = ApCore::open(Some(NOW), Some(dir.clone())).unwrap();
    core.set_identity(SigningKey::from_bytes(&[3; 32])).unwrap();
    let alice = MlsIdentity::from_seed([1u8; 32], [11; 32]).unwrap();
    let bob = MlsIdentity::from_seed([2u8; 32], [22; 32]).unwrap();
    let scope = ao_core::session::session_id(&alice.member, &bob.member);

    core.typing(
        &auth(&alice),
        &notice(TYPING, scope, &alice, vec![bob.member]),
    )
    .expect("queued in memory");

    // §5.6: no event row, and no journal file — the old append-only journal is
    // gone from the storage layer, and typing must not be the thing that
    // resurrects it or lands in `events`.
    let store = core.storage().expect("persistent backend");
    assert!(
        store.pull_events(&bob.member, &[], 10).unwrap().is_empty(),
        "nothing entered the inbox"
    );
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    assert!(
        !names.iter().any(|n| n.contains("journal")),
        "no journal file was written: {names:?}"
    );

    // The hint is still deliverable from memory, which is the whole point.
    let typing = pull_typing(&mut core, &bob);
    assert_eq!(typing.len(), 1);
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}
