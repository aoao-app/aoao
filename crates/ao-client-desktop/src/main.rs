//! Tauri v2 shell for the aoao Windows client.
//!
//! IPC surface is deliberately semantic: the WebView can ask to send a message,
//! pull, list rooms or pair a contact — never to sign, decrypt or export a key.
//! Keys, SQLite and QUIC live in this Rust process.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use ao_client_core::Client;
use serde::Serialize;
use tauri::{Manager, State};

struct AppState(Mutex<Client>);

fn lock<'a>(state: &'a State<'a, AppState>) -> Result<MutexGuard<'a, Client>, String> {
    state
        .0
        .lock()
        .map_err(|_| "client lock poisoned".to_string())
}

#[derive(Serialize)]
struct Identity {
    address: String,
    member: String,
    device: String,
    display_name: String,
}

#[derive(Serialize)]
struct ContactView {
    address: String,
    endpoints: usize,
}

#[derive(Serialize)]
struct MessageView {
    writer: String,
    seq: u64,
    kind: u64,
    text: String,
    room: Option<String>,
    received_at: u64,
    /// Event id, so the UI can match a queued outbox row to a message.
    event_id: String,
    /// Access points that stamped this event (§7.1), shown as "已确认 N 次".
    confirmed: usize,
}

#[derive(Serialize)]
struct RoomView {
    room_id: String,
    epoch: u64,
    archived: bool,
    owner: String,
    owner_is_me: bool,
    members: usize,
}

#[derive(Serialize)]
struct SendView {
    event: String,
    state: &'static str,
    accepted: usize,
    attempted: usize,
    rejected: Vec<u64>,
    errors: Vec<String>,
}

#[derive(Serialize)]
struct RotationView {
    expires_at: u64,
    home_aps: Vec<String>,
    announced: usize,
    redirect_sent: bool,
}

#[derive(Serialize)]
struct InviteView {
    room_id: String,
    entry_aps: Vec<String>,
    inviter: Option<String>,
    card_sent: bool,
    expires_at: u64,
}

#[derive(Serialize)]
struct SessionView {
    session_id: String,
    ap_set: Vec<String>,
    state: &'static str,
}

#[derive(Serialize)]
struct MemberView {
    address: String,
    role: &'static str,
    is_owner: bool,
    is_me: bool,
    joined_at: u64,
}

#[derive(Serialize)]
struct TreatyView {
    room_id: String,
    owner: String,
    owner_is_me: bool,
    version: u64,
    epoch: u64,
    archived: bool,
    join_mode: &'static str,
    approvers: usize,
    access_points: Vec<String>,
    members: Vec<MemberView>,
}

#[derive(Serialize)]
struct DeviceView {
    member: String,
    device: String,
    /// Endpoint hint the device announced, hex; `None` when it announced none.
    hint: Option<String>,
    /// The announcement carried a KeyPackage the owner can add to the group.
    has_key_package: bool,
    is_current: bool,
}

#[derive(Serialize)]
struct RemovalView {
    devices: Vec<String>,
    leaves: usize,
    outcome: SendView,
}

#[derive(Serialize)]
struct OutboxView {
    id: u64,
    event: String,
    room: Option<String>,
    attempts: u32,
    next_try_at: u64,
    targets: usize,
}

#[derive(Serialize)]
struct ApView {
    hint: String,
    ap_id: String,
}

#[derive(Serialize)]
struct ContactDetail {
    address: String,
    endpoints: Vec<String>,
    has_key_package: bool,
    updated_at: u64,
}

fn send_view(out: &ao_client_core::SendOutcome) -> SendView {
    SendView {
        event: hex(&out.event_id),
        state: match out.state {
            ao_client_core::SendState::Delivered => "delivered",
            ao_client_core::SendState::Queued => "queued",
        },
        accepted: out.accepted,
        attempted: out.attempted,
        rejected: out.rejected.clone(),
        errors: out.errors.clone(),
    }
}

fn rotation_view(r: &ao_client_core::Rotation) -> RotationView {
    RotationView {
        expires_at: r.expires_at,
        home_aps: r.home_aps.iter().map(|h| hex(h)).collect(),
        announced: r.announced,
        redirect_sent: r.redirect_sent,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("hex string has odd length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

fn key32(hex_str: &str) -> Result<[u8; 32], String> {
    unhex(hex_str)?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_string())
}

#[tauri::command]
fn identity_status(state: State<'_, AppState>) -> Result<Identity, String> {
    let c = lock(&state)?;
    Ok(Identity {
        address: c.address(),
        member: hex(&c.member()),
        device: hex(&c.device_id()),
        display_name: c.display_name().to_owned(),
    })
}

#[tauri::command]
fn set_display_name(state: State<'_, AppState>, name: String) -> Result<(), String> {
    lock(&state)?.set_display_name(&name).map_err(|e| e.to_string())
}

#[tauri::command]
fn my_card(state: State<'_, AppState>) -> Result<String, String> {
    let mut c = lock(&state)?;
    let now = c.now();
    let card = c.my_contact_card(now).map_err(|e| e.to_string())?;
    Ok(hex(&card.to_bytes().map_err(|e| e.to_string())?))
}

#[tauri::command]
fn add_contact(state: State<'_, AppState>, card_hex: String) -> Result<String, String> {
    let mut c = lock(&state)?;
    let raw = unhex(&card_hex)?;
    let card = ao_core::session::ContactCard::from_bytes(&raw).map_err(|e| e.to_string())?;
    let now = c.now();
    c.add_contact(&card, now).map_err(|e| e.to_string())?;
    Ok(ao_core::identity::address(&card.member))
}

#[tauri::command]
fn set_home_aps(state: State<'_, AppState>, hints: Vec<String>) -> Result<usize, String> {
    let mut c = lock(&state)?;
    let mut aps = Vec::new();
    for hint in hints {
        aps.push(unhex(&hint)?);
    }
    c.set_home_aps(&aps).map_err(|e| e.to_string())?;
    Ok(aps.len())
}

#[tauri::command]
fn list_contacts(state: State<'_, AppState>) -> Result<Vec<ContactView>, String> {
    let c = lock(&state)?;
    c.contacts()
        .map(|list| {
            list.into_iter()
                .map(|item| ContactView {
                    address: ao_core::identity::address(&item.member),
                    endpoints: item.card.home_ap_endpoints.len(),
                })
                .collect()
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn send_message(
    state: State<'_, AppState>,
    to: String,
    text: String,
) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let member = ao_core::identity::parse_address(&to).map_err(|e| e.to_string())?;
    let now = c.now();
    let out = c.send_text(member, &text, now).map_err(|e| e.to_string())?;
    Ok(send_view(&out))
}

#[tauri::command]
fn send_card(state: State<'_, AppState>, to: String) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let member = ao_core::identity::parse_address(&to).map_err(|e| e.to_string())?;
    let now = c.now();
    let out = c.send_contact_card(member, now).map_err(|e| e.to_string())?;
    Ok(send_view(&out))
}

#[tauri::command]
fn add_member(
    state: State<'_, AppState>,
    room_id: String,
    address: String,
) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    let now = c.now();
    let out = c.add_member(room, member, now).map_err(|e| e.to_string())?;
    Ok(send_view(&out))
}

#[tauri::command]
fn remove_member(
    state: State<'_, AppState>,
    room_id: String,
    address: String,
) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    let now = c.now();
    let out = c
        .remove_member(room, member, now)
        .map_err(|e| e.to_string())?;
    Ok(send_view(&out))
}

#[tauri::command]
fn accept_invite(state: State<'_, AppState>, link: String) -> Result<InviteView, String> {
    let mut c = lock(&state)?;
    let now = c.now();
    let out = c.accept_invite(&link, now).map_err(|e| e.to_string())?;
    Ok(InviteView {
        room_id: hex(&out.room_id),
        entry_aps: out.entry_aps.iter().map(|h| hex(h)).collect(),
        inviter: out.inviter.map(|m| ao_core::identity::address(&m)),
        card_sent: out.card_sent,
        expires_at: out.expires_at,
    })
}

#[tauri::command]
fn attach_home_ap(state: State<'_, AppState>, hint: String) -> Result<u64, String> {
    let mut c = lock(&state)?;
    let raw = unhex(&hint)?;
    let now = c.now();
    c.attach_home_ap(&raw, now).map_err(|e| e.to_string())
}

#[tauri::command]
fn rotate_home_ap(state: State<'_, AppState>, hint: String) -> Result<RotationView, String> {
    let mut c = lock(&state)?;
    let raw = unhex(&hint)?;
    let now = c.now();
    let out = c.rotate_home_ap(&raw, now).map_err(|e| e.to_string())?;
    Ok(rotation_view(&out))
}

#[tauri::command]
fn finish_rotation(state: State<'_, AppState>, hint: String) -> Result<RotationView, String> {
    let mut c = lock(&state)?;
    let raw = unhex(&hint)?;
    let now = c.now();
    let out = c.finish_rotation(&raw, now).map_err(|e| e.to_string())?;
    Ok(rotation_view(&out))
}

#[tauri::command]
fn propose_session(
    state: State<'_, AppState>,
    peer: String,
    neutral: Option<String>,
) -> Result<SessionView, String> {
    let mut c = lock(&state)?;
    let member = ao_core::identity::parse_address(&peer).map_err(|e| e.to_string())?;
    let neutral = match neutral {
        Some(h) => Some(unhex(&h)?),
        None => None,
    };
    let now = c.now();
    let out = c
        .propose_session(member, neutral.as_deref(), now)
        .map_err(|e| e.to_string())?;
    Ok(SessionView {
        session_id: hex(&out.session_id),
        ap_set: out.ap_set.iter().map(|h| hex(h)).collect(),
        state: match out.state {
            ao_client_core::SessionState::Proposed => "proposed",
            ao_client_core::SessionState::Agreed => "agreed",
            ao_client_core::SessionState::Rejected(_) => "rejected",
        },
    })
}

#[tauri::command]
fn session_state(
    state: State<'_, AppState>,
    peer: String,
) -> Result<Option<Vec<String>>, String> {
    let c = lock(&state)?;
    let member = ao_core::identity::parse_address(&peer).map_err(|e| e.to_string())?;
    c.session_ap_set(member)
        .map(|set| set.map(|aps| aps.iter().map(|h| hex(h)).collect()))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn pull_now(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut c = lock(&state)?;
    let member = c.member();
    let now = c.now();
    let out = c.pull(member, now).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "applied": out.applied,
        "sources": out.sources,
        "acked": out.acked,
    }))
}

#[tauri::command]
fn tick_now(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let mut c = lock(&state)?;
    let now = c.now();
    let events = c.tick(now).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "events": events.len(),
        "queued": c.outbox_len().map_err(|e| e.to_string())?,
    }))
}

#[tauri::command]
fn recent_messages(state: State<'_, AppState>, limit: usize) -> Result<Vec<MessageView>, String> {
    let c = lock(&state)?;
    let rows = c.recent(limit.min(200)).map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .filter(|row| row.kind == ao_client_core::client::KIND_MESSAGE)
        .filter_map(|row| {
            let decoded = ao_core::event::decode(&row.raw).ok()?;
            Some(MessageView {
                writer: ao_core::identity::address(&row.writer),
                seq: row.seq,
                kind: row.kind,
                text: String::from_utf8_lossy(&decoded.event.payload).into_owned(),
                room: row.room.map(|r| hex(&r)),
                received_at: row.received_at,
                event_id: hex(&decoded.id),
                confirmed: 0,
            })
        })
        .collect())
}

#[tauri::command]
fn list_rooms(state: State<'_, AppState>) -> Result<Vec<RoomView>, String> {
    let c = lock(&state)?;
    let me = c.member();
    c.rooms()
        .map(|rows| {
            rows.into_iter()
                .map(|r| {
                    let treaty = ao_core::treaty::Treaty::from_bytes(&r.treaty_raw).ok();
                    RoomView {
                        room_id: hex(&r.room_id),
                        epoch: r.epoch,
                        archived: r.archived.is_some(),
                        owner: treaty
                            .as_ref()
                            .map(|t| ao_core::identity::address(&t.owner))
                            .unwrap_or_default(),
                        owner_is_me: treaty.as_ref().is_some_and(|t| t.owner == me),
                        members: treaty.as_ref().map(|t| t.members.len()).unwrap_or(0),
                    }
                })
                .collect()
        })
        .map_err(|e| e.to_string())
}

fn ap_id_of(hint: &[u8]) -> [u8; 32] {
    ao_core::hint::EndpointHint::from_bytes(hint)
        .map(|h| h.id)
        .unwrap_or([0; 32])
}

/// Create a room owned by this device with `members` (addresses) as members.
/// The room's access points are the client's current home APs, which the user
/// sets once in the UI.
#[tauri::command]
fn create_room(
    state: State<'_, AppState>,
    name: String,
    members: Vec<String>,
) -> Result<RoomView, String> {
    use ao_core::treaty::{
        ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
    };

    let mut c = lock(&state)?;
    let now = c.now();
    let me = c.member();
    let mut list = vec![Member {
        identity: me,
        role: ROLE_OWNER,
        joined_at: now,
        invited_by: me,
    }];
    for addr in &members {
        let addr = addr.trim();
        if addr.is_empty() {
            continue;
        }
        list.push(Member {
            identity: ao_core::identity::parse_address(addr).map_err(|e| e.to_string())?,
            role: ROLE_MEMBER,
            joined_at: now,
            invited_by: me,
        });
    }
    let hints = c.home_aps().map_err(|e| e.to_string())?;
    if hints.is_empty() {
        return Err("先设置接入点".into());
    }
    let access_points = hints
        .iter()
        .map(|h| ApDecl {
            ap_id: ap_id_of(h),
            announcement_id: [0; 32],
        })
        .collect();
    let treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner: me,
        epoch: 0,
        members: list,
        access_points,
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
    };
    let created = c.create_room(treaty, &hints, now).map_err(|e| e.to_string())?;
    let _ = name;
    Ok(RoomView {
        room_id: hex(&created.room_id),
        epoch: 0,
        archived: false,
        owner: c.address(),
        owner_is_me: true,
        members: 1,
    })
}

#[tauri::command]
fn room_send(
    state: State<'_, AppState>,
    room_id: String,
    text: String,
) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let now = c.now();
    let out = c
        .room_send(room, ao_client_core::client::KIND_MESSAGE, text.into_bytes(), now)
        .map_err(|e| e.to_string())?;
    Ok(SendView {
        event: hex(&out.event_id),
        state: match out.state {
            ao_client_core::SendState::Delivered => "delivered",
            ao_client_core::SendState::Queued => "queued",
        },
        accepted: out.accepted,
        attempted: out.attempted,
        rejected: out.rejected,
        errors: out.errors,
    })
}

#[tauri::command]
fn room_pull(state: State<'_, AppState>, room_id: String) -> Result<serde_json::Value, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let now = c.now();
    let out = c.room_pull(room, now).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "applied": out.applied,
        "sources": out.sources,
    }))
}

#[tauri::command]
fn room_messages(
    state: State<'_, AppState>,
    room_id: String,
    limit: usize,
) -> Result<Vec<MessageView>, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    // Sealed room events are opened here: the UI shows plaintext bodies.
    let confirmed = confirmed_counts(&c, room);
    let rows = c
        .room_messages(room, limit.min(200))
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        // Only kinds the transcript can render: plain messages plus the three
        // system rows a room log carries (treaty update, join approval, device
        // declaration). Commits and finalize stamps stay out of the timeline.
        .filter(|m| matches!(m.kind, 0 | 3 | 8 | 24))
        .map(|m| MessageView {
            writer: ao_core::identity::address(&m.writer),
            seq: m.seq,
            kind: m.kind,
            text: String::from_utf8_lossy(&m.body).into_owned(),
            room: Some(hex(&room)),
            received_at: 0,
            event_id: hex(&m.event_id),
            confirmed: confirmed.get(&m.event_id).copied().unwrap_or(0),
        })
        .collect())
}

/// Distinct access points that stamped each event, from kind 11 finalize rows
/// in the room log (§7.1). Batch stamps count for every event they cover.
fn confirmed_counts(c: &Client, room: [u8; 32]) -> HashMap<[u8; 32], usize> {
    let mut stamps: HashMap<[u8; 32], HashSet<[u8; 32]>> = HashMap::new();
    let Ok(rows) = c.room_events(room, 4096) else {
        return HashMap::new();
    };
    for row in rows {
        if row.kind != ao_client_core::client::KIND_FINALIZE {
            continue;
        }
        let Ok(decoded) = ao_core::event::decode(&row.raw) else {
            continue;
        };
        let Ok(stamp) = ao_core::finalize::FinalizePayload::from_bytes(&decoded.event.payload)
        else {
            continue;
        };
        stamps.entry(stamp.event_id).or_default().insert(stamp.ap_id);
        for id in stamp.stamped_events() {
            stamps.entry(id).or_default().insert(stamp.ap_id);
        }
    }
    stamps
        .into_iter()
        .map(|(event, aps)| (event, aps.len()))
        .collect()
}

#[tauri::command]
fn room_treaty(state: State<'_, AppState>, room_id: String) -> Result<TreatyView, String> {
    let c = lock(&state)?;
    let room = key32(&room_id)?;
    let row = c
        .rooms()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|r| r.room_id == room)
        .ok_or_else(|| "no such room".to_string())?;
    let treaty = ao_core::treaty::Treaty::from_bytes(&row.treaty_raw).map_err(|e| e.to_string())?;
    let me = c.member();
    Ok(TreatyView {
        room_id: hex(&room),
        owner: ao_core::identity::address(&treaty.owner),
        owner_is_me: treaty.owner == me,
        version: treaty.version,
        epoch: row.epoch,
        archived: row.archived.is_some(),
        join_mode: if treaty.join_policy.mode == ao_core::treaty::JOIN_APPROVAL {
            "approval"
        } else {
            "open"
        },
        approvers: treaty.join_policy.approvers.len(),
        access_points: treaty
            .access_points
            .iter()
            .map(|ap| hex(&ap.ap_id))
            .collect(),
        members: treaty
            .members
            .iter()
            .map(|m| MemberView {
                address: ao_core::identity::address(&m.identity),
                role: match m.role {
                    ao_core::treaty::ROLE_OWNER => "owner",
                    ao_core::treaty::ROLE_ADMIN => "admin",
                    ao_core::treaty::ROLE_OBSERVER => "observer",
                    _ => "member",
                },
                is_owner: m.role == ao_core::treaty::ROLE_OWNER,
                is_me: m.identity == me,
                joined_at: m.joined_at,
            })
            .collect(),
    })
}

#[tauri::command]
fn room_devices(state: State<'_, AppState>, room_id: String) -> Result<Vec<DeviceView>, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let me = c.device_id();
    c.room_devices(room)
        .map(|rows| {
            rows.into_iter()
                .map(|d| DeviceView {
                    member: ao_core::identity::address(&d.member),
                    device: hex(&d.device),
                    hint: d.hint.as_ref().map(|h| hex(h)),
                    has_key_package: d.key_package.is_some(),
                    is_current: d.device == me,
                })
                .collect()
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn announce_device(state: State<'_, AppState>, room_id: String) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let now = c.now();
    let out = c.announce_device(room, now).map_err(|e| e.to_string())?;
    Ok(send_view(&out))
}

#[tauri::command]
fn add_device(
    state: State<'_, AppState>,
    room_id: String,
    device: String,
) -> Result<SendView, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let device = key32(&device)?;
    let now = c.now();
    let out = c
        .add_device(room, device, now)
        .map_err(|e| e.to_string())?;
    Ok(send_view(&out))
}

#[tauri::command]
fn remove_identity(
    state: State<'_, AppState>,
    room_id: String,
    address: String,
) -> Result<RemovalView, String> {
    let mut c = lock(&state)?;
    let room = key32(&room_id)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    let now = c.now();
    let out = c
        .remove_identity(room, member, now)
        .map_err(|e| e.to_string())?;
    Ok(RemovalView {
        devices: out.devices.iter().map(|d| hex(d)).collect(),
        leaves: out.leaves,
        outcome: send_view(&out.outcome),
    })
}

#[tauri::command]
fn invite_link(
    state: State<'_, AppState>,
    room_id: Option<String>,
    ttl: u64,
) -> Result<String, String> {
    let mut c = lock(&state)?;
    let hints = c.home_aps().map_err(|e| e.to_string())?;
    if hints.is_empty() {
        return Err("先设置接入点".into());
    }
    let room = match room_id {
        Some(id) => Some(key32(&id)?),
        None => None,
    };
    let kind = if room.is_some() { 2 } else { 1 };
    let now = c.now();
    let ttl = if ttl == 0 { 86_400 } else { ttl };
    c.invite_link(kind, room, &hints, ttl, now)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn outbox_items(state: State<'_, AppState>) -> Result<Vec<OutboxView>, String> {
    let c = lock(&state)?;
    Ok(c
        .outbox()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|row| OutboxView {
            id: row.id,
            event: ao_core::event::decode(&row.event_raw)
                .map(|d| hex(&d.id))
                .unwrap_or_default(),
            room: row.room.map(|r| hex(&r)),
            attempts: row.attempts,
            next_try_at: row.next_try_at,
            targets: row.targets.len(),
        })
        .collect())
}

#[tauri::command]
fn home_ap_view(state: State<'_, AppState>) -> Result<Vec<ApView>, String> {
    let c = lock(&state)?;
    Ok(c
        .home_aps()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|hint| ApView {
            ap_id: hex(&ap_id_of(&hint)),
            hint: hex(&hint),
        })
        .collect())
}

#[tauri::command]
fn contact_detail(
    state: State<'_, AppState>,
    address: String,
) -> Result<ContactDetail, String> {
    let c = lock(&state)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    let contact = c
        .contact(&member)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "未找到该联系人".to_string())?;
    Ok(ContactDetail {
        address,
        endpoints: contact
            .card
            .home_ap_endpoints
            .iter()
            .map(|h| hex(h))
            .collect(),
        has_key_package: contact.card.key_package.is_some(),
        updated_at: contact.updated_at,
    })
}

#[tauri::command]
fn app_data_dir(app: tauri::AppHandle) -> Result<String, String> {
    app.path()
        .app_data_dir()
        .map(|p| p.display().to_string())
        .map_err(|e| e.to_string())
}

/// Write the room's public, signed history to a JSON file under the app data
/// directory. No key material is included: treaty and event bytes only.
#[tauri::command]
fn export_room(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    room_id: String,
) -> Result<String, String> {
    let c = lock(&state)?;
    let room = key32(&room_id)?;
    let row = c
        .rooms()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|r| r.room_id == room)
        .ok_or_else(|| "no such room".to_string())?;
    let events = c.room_events(room, 4096).map_err(|e| e.to_string())?;
    let body = serde_json::json!({
        "exported_at": c.now(),
        "room_id": hex(&room),
        "treaty": hex(&row.treaty_raw),
        "events": events
            .iter()
            .map(|e| serde_json::json!({
                "writer": hex(&e.writer),
                "seq": e.seq,
                "kind": e.kind,
                "raw": hex(&e.raw),
            }))
            .collect::<Vec<_>>(),
    });
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("exports");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("{}-{}.json", hex(&room)[..16].to_string(), c.now()));
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[tauri::command]
fn outbox_len(state: State<'_, AppState>) -> Result<u64, String> {
    lock(&state)?.outbox_len().map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("app data dir: {e}"))?;
            std::fs::create_dir_all(&dir)?;
            let client = ao_client_native::open_native(&dir.join("client.db"), &dir.join("keys"))
                .map_err(|e| format!("open client: {e}"))?;
            app.manage(AppState(Mutex::new(client)));

            // Host-driven progress: the core owns no timers (§4). A 2-second
            // timer retries the outbox and pulls new events; the UI's manual
            // buttons stay for immediate action.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let Some(state) = handle.try_state::<AppState>() else {
                    break;
                };
                let Ok(mut c) = state.0.lock() else { continue };
                let now = c.now();
                let _ = c.tick(now);
                let member = c.member();
                let _ = c.pull(member, now);
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            identity_status,
            set_display_name,
            my_card,
            add_contact,
            set_home_aps,
            list_contacts,
            send_message,
            send_card,
            add_member,
            remove_member,
            accept_invite,
            attach_home_ap,
            rotate_home_ap,
            finish_rotation,
            propose_session,
            session_state,
            pull_now,
            tick_now,
            recent_messages,
            list_rooms,
            create_room,
            room_send,
            room_pull,
            room_messages,
            room_treaty,
            room_devices,
            announce_device,
            add_device,
            remove_identity,
            invite_link,
            outbox_items,
            home_ap_view,
            contact_detail,
            app_data_dir,
            export_room,
            outbox_len
        ])
        .run(tauri::generate_context!())
        .expect("tauri run");
}
