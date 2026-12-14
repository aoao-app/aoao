//! Invite presentation in approval mode (§10.2–§10.4, decision 72).
//!
//! A token is only real when an owner or admin logged an `invite_grant`; the
//! presentation is cached as pending, survives a restart, answers the same on
//! a repeat, and waits for the owner's `join_approve` in the room log. One
//! approval admits exactly one requester, so a leaked token cannot become a
//! second member.

use std::path::PathBuf;

use ao_core::event::{Event, EVENT_VERSION};
use ao_core::identity::DeviceCert;
use ao_core::profile::Profile;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::{HelloAuth, RequestReply};
use ao_runtime::join::{InviteGrant, JoinApprove};
use ao_runtime::wire::{
    self, Frame, Join, JoinReply, PendingJoins, PendingJoinsReply, RoomPush, JOIN_APPROVED,
    JOIN_PENDING,
};
use ao_runtime::ApCore;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;
const TOKEN_HASH: [u8; 32] = [0x11; 32];

fn dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("aoao-join-{tag}-{}", std::process::id()))
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn genesis(owner: &SigningKey, aps: &[[u8; 32]], approvers: Vec<[u8; 32]>) -> Treaty {
    let owner_id = id(owner);
    let mut treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner: owner_id,
        epoch: 0,
        members: vec![Member {
            identity: owner_id,
            role: 0,
            joined_at: NOW,
            invited_by: owner_id,
        }],
        access_points: aps
            .iter()
            .map(|ap| ApDecl {
                ap_id: *ap,
                announcement_id: [0; 32],
            })
            .collect(),
        join_policy: JoinPolicy {
            mode: 1, // approval
            approvers,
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
    treaty.sign(owner).unwrap();
    treaty
}

/// One control event (kind 6/8/9/10) signed by `identity` through `device`.
fn control_event(
    identity: &SigningKey,
    device: &SigningKey,
    room_id: [u8; 32],
    seq: u64,
    kind: u64,
    payload: Vec<u8>,
) -> Vec<u8> {
    let mut cert = DeviceCert {
        identity_pub: id(identity),
        device_pub: id(device),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(identity).unwrap();
    let mut event = Event {
        version: EVENT_VERSION,
        writer: id(device),
        seq,
        parents: Vec::new(),
        kind,
        payload,
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device).unwrap();
    event.to_bytes().unwrap()
}

fn grant_event(
    issuer: &SigningKey,
    device: &SigningKey,
    room_id: [u8; 32],
    seq: u64,
    expires_at: u64,
    max_uses: u64,
) -> Vec<u8> {
    let grant = InviteGrant {
        token_hash: TOKEN_HASH,
        kind: 2, // room link: reusable when max_uses is 0
        role_hint: 2,
        expires_at,
        max_uses,
        issuer: id(issuer),
    };
    control_event(issuer, device, room_id, seq, 6, grant.to_bytes().unwrap())
}

fn profile_bytes(member: &SigningKey) -> Vec<u8> {
    let mut profile = Profile {
        version: 1,
        member: id(member),
        display_name: "applicant".into(),
        avatar: None,
        orgs: Vec::new(),
        updated_at: NOW,
        sig: [0; 64],
    };
    profile.sign(member).unwrap();
    profile.to_bytes().unwrap()
}

/// Present a token the way a client does: one JOIN frame on an authenticated
/// connection whose identity is the applicant.
fn present(core: &mut ApCore, applicant: &SigningKey, room_id: [u8; 32]) -> Result<Vec<u8>, u8> {
    let auth = HelloAuth {
        writer: id(&key(0x55)), // the applicant's device; only the identity is checked
        identity: id(applicant),
    };
    let frame = Join {
        room_id,
        token_hash: TOKEN_HASH,
        requester: id(applicant),
        profile: profile_bytes(applicant),
    }
    .to_frame()
    .unwrap()
    .encode()
    .unwrap();
    match core.handle_request(&auth, &frame) {
        RequestReply::Frame(bytes) => Ok(bytes),
        RequestReply::Error(code) => Err(code),
    }
}

fn reply(bytes: &[u8]) -> JoinReply {
    JoinReply::from_frame(&Frame::decode(bytes).unwrap()).unwrap()
}

/// Push the treaty plus the owner's grant; returns the treaty room id.
fn open_room(
    core: &mut ApCore,
    owner: &SigningKey,
    owner_device: &SigningKey,
    ap: [u8; 32],
) -> [u8; 32] {
    let treaty = genesis(owner, &[ap], Vec::new());
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(owner_device),
        identity: id(owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: vec![grant_event(owner, owner_device, room_id, 0, NOW + 3_600, 1)],
        },
    )
    .expect("owner may push the grant");
    room_id
}

#[test]
fn presentation_is_pending_idempotent_and_survives_restart() {
    let d = dir("pending");
    let _ = std::fs::remove_dir_all(&d);
    let owner = key(9);
    let owner_device = key(90);
    let bob = key(8);
    let ap_key = key(1);

    let room_id = {
        let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
        core.set_identity(ap_key.clone()).unwrap();
        let room_id = open_room(&mut core, &owner, &owner_device, id(&ap_key));

        let first = reply(&present(&mut core, &bob, room_id).unwrap());
        assert_eq!(first.state, JOIN_PENDING);
        assert_eq!(
            first.request_id,
            wire::join_request_id(&room_id, &id(&bob), &TOKEN_HASH),
            "request id is derived, not assigned"
        );

        // The same frame again: same answer, still one cached row.
        let again = reply(&present(&mut core, &bob, room_id).unwrap());
        assert_eq!(again, first);
        let rows = core.storage().unwrap().load_join_pending().unwrap();
        assert_eq!(rows.len(), 1, "a repeat must not add a row");
        assert_eq!(rows[0].state, JOIN_PENDING);
        assert_eq!(rows[0].requester, id(&bob));
        room_id
    };

    // A fresh process on the same data dir still knows the presentation.
    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap_key).unwrap();
    let after = reply(&present(&mut core, &bob, room_id).unwrap());
    assert_eq!(after.state, JOIN_PENDING, "pending survived the restart");
    assert_eq!(
        core.storage().unwrap().load_join_pending().unwrap().len(),
        1
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn one_approval_admits_one_requester_and_rejects_the_others() {
    let d = dir("approve");
    let _ = std::fs::remove_dir_all(&d);
    let owner = key(9);
    let owner_device = key(90);
    let bob = key(8);
    let carol = key(7);
    let dave = key(6);
    let ap_key = key(1);

    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap_key.clone()).unwrap();
    let room_id = open_room(&mut core, &owner, &owner_device, id(&ap_key));

    let bob_request = reply(&present(&mut core, &bob, room_id).unwrap()).request_id;
    let carol_request = reply(&present(&mut core, &carol, room_id).unwrap()).request_id;
    assert_ne!(
        bob_request, carol_request,
        "different applicants, one token"
    );

    // The owner approves bob's request id; the log is what admits him.
    let approve = control_event(
        &owner,
        &owner_device,
        room_id,
        1,
        8,
        JoinApprove {
            request_id: bob_request,
        }
        .to_bytes()
        .unwrap(),
    );
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: None,
            events: vec![approve],
        },
    )
    .unwrap();

    assert_eq!(
        reply(&present(&mut core, &bob, room_id).unwrap()).state,
        JOIN_APPROVED,
        "the approved applicant sees the final state"
    );
    assert_eq!(
        present(&mut core, &carol, room_id),
        Err(ao_core::ErrorCode::TokenInvalid.as_u8()),
        "the same token cannot admit a second requester"
    );
    assert_eq!(
        present(&mut core, &dave, room_id),
        Err(ao_core::ErrorCode::TokenInvalid.as_u8()),
        "an approved token is spent for everybody else"
    );

    let rows = core.storage().unwrap().load_join_pending().unwrap();
    let state = |request: &[u8; 32]| {
        rows.iter()
            .find(|r| &r.request_id == request)
            .map(|r| r.state)
            .expect("row exists")
    };
    assert_eq!(state(&bob_request), JOIN_APPROVED);
    assert_eq!(
        state(&carol_request),
        2,
        "the other pending request is marked rejected"
    );

    drop(core);
    // The approval is in the log, so a restart still answers `approved`.
    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap_key).unwrap();
    assert_eq!(
        reply(&present(&mut core, &bob, room_id).unwrap()).state,
        JOIN_APPROVED,
        "approval replayed from the room log, not from memory"
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn reusable_room_link_keeps_each_requester_pending_for_their_own_approval() {
    // A room link has `max_uses = 0`: many people join through it, each one
    // approved on their own request id. The token is not spent by the first
    // approval, so the second request stays pending instead of being rejected.
    let owner = key(9);
    let owner_device = key(90);
    let ap_key = key(1);
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(ap_key.clone()).unwrap();
    let treaty = genesis(&owner, &[id(&ap_key)], Vec::new());
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: vec![grant_event(
                &owner,
                &owner_device,
                room_id,
                0,
                NOW + 3_600,
                0,
            )],
        },
    )
    .unwrap();

    let bob = key(8);
    let carol = key(7);
    let bob_request = reply(&present(&mut core, &bob, room_id).unwrap()).request_id;
    let carol_request = reply(&present(&mut core, &carol, room_id).unwrap()).request_id;
    let approve = |request: [u8; 32], seq: u64| {
        control_event(
            &owner,
            &owner_device,
            room_id,
            seq,
            8,
            JoinApprove {
                request_id: request,
            }
            .to_bytes()
            .unwrap(),
        )
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: None,
            events: vec![approve(bob_request, 1)],
        },
    )
    .unwrap();
    assert_eq!(
        reply(&present(&mut core, &bob, room_id).unwrap()).state,
        JOIN_APPROVED
    );
    assert_eq!(
        reply(&present(&mut core, &carol, room_id).unwrap()).state,
        JOIN_PENDING,
        "a reusable link leaves the other request waiting, not rejected"
    );

    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: None,
            events: vec![approve(carol_request, 2)],
        },
    )
    .unwrap();
    assert_eq!(
        reply(&present(&mut core, &carol, room_id).unwrap()).state,
        JOIN_APPROVED
    );
}

#[test]
fn pending_queue_is_bounded_by_the_join_policy() {
    // §6.1 max_pending is what keeps a leaked token from filling the cache.
    let owner = key(9);
    let owner_device = key(90);
    let ap_key = key(1);
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(ap_key.clone()).unwrap();

    let mut treaty = genesis(&owner, &[id(&ap_key)], Vec::new());
    treaty.join_policy.max_pending = 1;
    treaty.sign(&owner).unwrap();
    let room_id = treaty.room_id;
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(treaty.to_bytes().unwrap()),
            events: vec![grant_event(
                &owner,
                &owner_device,
                room_id,
                0,
                NOW + 3_600,
                1,
            )],
        },
    )
    .unwrap();

    assert_eq!(
        reply(&present(&mut core, &key(8), room_id).unwrap()).state,
        JOIN_PENDING
    );
    assert_eq!(
        present(&mut core, &key(7), room_id),
        Err(ao_core::ErrorCode::QuotaExceeded.as_u8()),
        "the pending queue is full"
    );
}

#[test]
fn grant_must_come_from_an_owner_or_admin_and_still_in_date() {
    // A plain member signing an invite_grant proves nothing.
    let owner = key(9);
    let owner_device = key(90);
    let ap_key = key(1);
    let applicant = key(8);

    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(ap_key.clone()).unwrap();
    let treaty = genesis(&owner, &[id(&ap_key)], Vec::new());
    let room_id = treaty.room_id;
    let member = key(5);
    let member_treaty = {
        let mut t = treaty.clone();
        t.members.push(Member {
            identity: id(&member),
            role: 2,
            joined_at: NOW,
            invited_by: id(&owner),
        });
        t.sign(&owner).unwrap();
        t
    };
    // The member writes the forged grant into a room they are part of.
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: Some(member_treaty.to_bytes().unwrap()),
            events: vec![control_event(
                &member,
                &key(50),
                room_id,
                0,
                6,
                InviteGrant {
                    token_hash: TOKEN_HASH,
                    kind: 1,
                    role_hint: 2,
                    expires_at: NOW + 3_600,
                    max_uses: 1,
                    issuer: id(&member),
                }
                .to_bytes()
                .unwrap(),
            )],
        },
    )
    .expect("member may push their own event");
    assert_eq!(
        present(&mut core, &applicant, room_id),
        Err(ao_core::ErrorCode::TokenInvalid.as_u8()),
        "a member cannot grant a token"
    );

    // Same room, an owner grant that already expired.
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(key(2)).unwrap();
    let room_id = {
        let treaty = genesis(&owner, &[id(&key(2))], Vec::new());
        let room_id = treaty.room_id;
        let auth = HelloAuth {
            writer: id(&owner_device),
            identity: id(&owner),
        };
        core.room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: Some(treaty.to_bytes().unwrap()),
                events: vec![grant_event(&owner, &owner_device, room_id, 0, NOW - 1, 1)],
            },
        )
        .unwrap();
        room_id
    };
    assert_eq!(
        present(&mut core, &applicant, room_id),
        Err(ao_core::ErrorCode::TokenInvalid.as_u8()),
        "an expired grant is not a token"
    );

    // A revoke withdraws the grant even though it was valid when issued.
    let mut core = ApCore::open(Some(NOW), None).unwrap();
    core.set_identity(key(3)).unwrap();
    let room_id = {
        let treaty = genesis(&owner, &[id(&key(3))], Vec::new());
        let room_id = treaty.room_id;
        let auth = HelloAuth {
            writer: id(&owner_device),
            identity: id(&owner),
        };
        let revoke = control_event(
            &owner,
            &owner_device,
            room_id,
            1,
            10,
            ao_core::cbor::to_bytes(&ao_core::cbor::Value::int_map(vec![(
                0,
                ao_core::cbor::Value::Bytes(TOKEN_HASH.to_vec()),
            )]))
            .unwrap(),
        );
        core.room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: Some(treaty.to_bytes().unwrap()),
                events: vec![
                    grant_event(&owner, &owner_device, room_id, 0, NOW + 3_600, 1),
                    revoke,
                ],
            },
        )
        .unwrap();
        room_id
    };
    assert_eq!(
        present(&mut core, &applicant, room_id),
        Err(ao_core::ErrorCode::TokenInvalid.as_u8()),
        "a revoked token is invalid"
    );
}

/// Query the pending queue the way an owner client does: one frame 30 on a
/// connection authenticated as `identity`.
fn query_pending(
    core: &mut ApCore,
    identity: &SigningKey,
    room_id: [u8; 32],
    limit: Option<u64>,
) -> Result<PendingJoinsReply, u8> {
    let auth = HelloAuth {
        writer: id(&key(0x56)),
        identity: id(identity),
    };
    let frame = PendingJoins { room_id, limit }
        .to_frame()
        .unwrap()
        .encode()
        .unwrap();
    match core.handle_request(&auth, &frame) {
        RequestReply::Frame(bytes) => {
            Ok(PendingJoinsReply::from_frame(&Frame::decode(&bytes).unwrap()).unwrap())
        }
        RequestReply::Error(code) => Err(code),
    }
}

#[test]
fn owner_reads_the_pending_queue_and_others_are_refused() {
    let d = dir("pending-query");
    let _ = std::fs::remove_dir_all(&d);
    let owner = key(9);
    let owner_device = key(90);
    let bob = key(8);
    let carol = key(7);
    let stranger = key(5);
    let ap_key = key(1);

    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap_key.clone()).unwrap();
    let room_id = open_room(&mut core, &owner, &owner_device, id(&ap_key));

    let bob_request = reply(&present(&mut core, &bob, room_id).unwrap()).request_id;
    let carol_request = reply(&present(&mut core, &carol, room_id).unwrap()).request_id;

    // The owner sees both presentations, with the profile each applicant sent.
    let seen = query_pending(&mut core, &owner, room_id, None).unwrap();
    assert_eq!(seen.room_id, room_id);
    assert_eq!(seen.rows.len(), 2);
    let by_id = |request: [u8; 32]| {
        seen.rows
            .iter()
            .find(|r| r.request_id == request)
            .cloned()
            .expect("row present")
    };
    let bob_row = by_id(bob_request);
    assert_eq!(bob_row.requester, id(&bob));
    assert_eq!(bob_row.token_hash, TOKEN_HASH);
    assert_eq!(bob_row.state, JOIN_PENDING);
    assert_eq!(bob_row.created_at, NOW);
    assert_eq!(bob_row.profile, profile_bytes(&bob), "profile verbatim");
    assert_eq!(by_id(carol_request).requester, id(&carol));

    // Read-only and idempotent: a second query returns the same rows and
    // leaves the cache untouched.
    let cached_before = core.storage().unwrap().join_pending_room(&room_id).unwrap();
    assert_eq!(
        query_pending(&mut core, &owner, room_id, None).unwrap(),
        seen
    );
    assert_eq!(
        core.storage().unwrap().join_pending_room(&room_id).unwrap(),
        cached_before,
        "a query never mutates the cache"
    );

    // `limit` caps the answer without changing anything.
    let capped = query_pending(&mut core, &owner, room_id, Some(1)).unwrap();
    assert_eq!(capped.rows.len(), 1);
    assert_eq!(capped.rows[0], seen.rows[0], "oldest first");

    // Nobody but the owner may read somebody else's application.
    assert_eq!(
        query_pending(&mut core, &bob, room_id, None),
        Err(ao_core::ErrorCode::OwnerRequired.as_u8()),
        "a member who is not the owner is refused"
    );
    assert_eq!(
        query_pending(&mut core, &carol, room_id, None),
        Err(ao_core::ErrorCode::OwnerRequired.as_u8())
    );
    assert_eq!(
        query_pending(&mut core, &stranger, room_id, None),
        Err(ao_core::ErrorCode::OwnerRequired.as_u8()),
        "an unrelated identity learns nothing, not even that the room exists"
    );

    // An approval in the log moves the cached row; the owner's next read shows
    // the decided state rather than the stale pending one.
    let approve = control_event(
        &owner,
        &owner_device,
        room_id,
        1,
        8,
        JoinApprove {
            request_id: bob_request,
        }
        .to_bytes()
        .unwrap(),
    );
    let auth = HelloAuth {
        writer: id(&owner_device),
        identity: id(&owner),
    };
    core.room_push(
        &auth,
        &RoomPush {
            room_id,
            treaty: None,
            events: vec![approve],
        },
    )
    .unwrap();
    let after = query_pending(&mut core, &owner, room_id, None).unwrap();
    let bob_after = after
        .rows
        .iter()
        .find(|r| r.request_id == bob_request)
        .expect("row still cached");
    assert_eq!(bob_after.state, JOIN_APPROVED);

    // Unknown room: the AP does not pretend it has a queue.
    assert_eq!(
        query_pending(&mut core, &owner, [0xee; 32], None),
        Err(ao_core::ErrorCode::NotAttached.as_u8())
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn approved_join_reply_carries_the_treaty_chain() {
    let d = dir("chain");
    let _ = std::fs::remove_dir_all(&d);
    let owner = key(9);
    let owner_device = key(90);
    let bob = key(8);
    let carol = key(7);
    let ap_key = key(1);

    let room_id = {
        let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
        core.set_identity(ap_key.clone()).unwrap();
        let room_id = open_room(&mut core, &owner, &owner_device, id(&ap_key));

        // One revision, pushed the way the owner's add_member does it: the new
        // treaty travels with the policy event that carries it (§6.3).
        let mut revised = genesis(&owner, &[id(&ap_key)], Vec::new());
        revised.version = 1;
        revised.epoch = 1;
        revised.members.push(Member {
            identity: id(&carol),
            role: 2,
            joined_at: NOW,
            invited_by: id(&owner),
        });
        revised.sign(&owner).unwrap();
        let revised_raw = revised.to_bytes().unwrap();
        let policy = ao_core::policy::PolicyPayload {
            treaty: revised_raw.clone(),
            epoch: 1,
        };
        let auth = HelloAuth {
            writer: id(&owner_device),
            identity: id(&owner),
        };
        core.room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: Some(revised_raw),
                events: vec![control_event(
                    &owner,
                    &owner_device,
                    room_id,
                    1,
                    3,
                    policy.to_bytes().unwrap(),
                )],
            },
        )
        .unwrap();

        // A pending answer proves nothing about history, so it carries none.
        let pending = reply(&present(&mut core, &bob, room_id).unwrap());
        assert_eq!(pending.state, JOIN_PENDING);
        assert!(pending.policy_chain.is_empty());

        let approve = control_event(
            &owner,
            &owner_device,
            room_id,
            2,
            8,
            JoinApprove {
                request_id: pending.request_id,
            }
            .to_bytes()
            .unwrap(),
        );
        core.room_push(
            &auth,
            &RoomPush {
                room_id,
                treaty: None,
                events: vec![approve],
            },
        )
        .unwrap();

        let answer = reply(&present(&mut core, &bob, room_id).unwrap());
        assert_eq!(answer.state, JOIN_APPROVED);
        assert_eq!(answer.policy_chain.len(), 2, "genesis plus the revision");
        let newest = ao_core::policy::verify_chain(&answer.policy_chain).unwrap();
        assert_eq!(newest.version, 1);
        assert_eq!(newest.room_id, room_id);
        assert!(newest.is_member(&id(&carol)), "the revision lists carol");
        room_id
    };

    // Genesis lives in meta, so the chain is still complete after a restart
    // even though storage kept only the newest revision.
    let mut core = ApCore::open(Some(NOW), Some(d.clone())).unwrap();
    core.set_identity(ap_key).unwrap();
    let answer = reply(&present(&mut core, &bob, room_id).unwrap());
    assert_eq!(answer.state, JOIN_APPROVED);
    assert_eq!(answer.policy_chain.len(), 2, "chain survived the restart");

    let _ = std::fs::remove_dir_all(&d);
}

/// A device certificate for `identity`'s `device` (§3.2).
fn identity_cert(identity: &SigningKey, device: &SigningKey) -> DeviceCert {
    let mut cert = DeviceCert {
        identity_pub: id(identity),
        device_pub: id(device),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(identity).unwrap();
    cert
}

/// The HTTP entry (§2.2) carries frame 26/27 like every other transport, so a
/// client that only knows a URL can still present its token.
#[test]
fn join_frame_round_trips_over_the_http_entry() {
    use ao_runtime::{spawn_http, HttpWire, IrohAp, Wire};
    use std::sync::Arc;

    let ap_key = key(1);
    let ap_id = id(&ap_key);
    let owner = key(9);
    let owner_device = key(90);
    let bob = key(8);
    let bob_device = key(80);

    let ap = IrohAp::start(
        ap_key,
        Some("127.0.0.1:0".parse().unwrap()),
        &[],
        &[],
        None,
        Some(NOW),
    )
    .expect("bind quic loopback");
    let room_id = {
        let core = ap.core();
        let mut c = core.lock().unwrap_or_else(|e| e.into_inner());
        open_room(&mut c, &owner, &owner_device, ap_id)
    };
    let ap = Arc::new(ap);
    let addr = spawn_http("127.0.0.1:0".parse().unwrap(), ap).expect("spawn http entry");
    let url = format!("http://{addr}/ao").into_bytes();

    let wire = HttpWire::new(&bob_device).expect("client endpoint");
    let cert = identity_cert(&bob, &bob_device);
    let join = Join {
        room_id,
        token_hash: TOKEN_HASH,
        requester: id(&bob),
        profile: profile_bytes(&bob),
    };
    let answer = wire.join(&url, &cert, &join).expect("join over http");

    assert_eq!(answer.state, JOIN_PENDING);
    assert_eq!(
        answer.request_id,
        wire::join_request_id(&room_id, &id(&bob), &TOKEN_HASH),
        "the reply names the derived request id"
    );
    assert!(answer.policy_chain.is_empty(), "pending carries no chain");
}
