//! Tauri v2 shell for the aoao Windows client.
//!
//! IPC surface is deliberately semantic: the WebView can ask to send a message,
//! pull, list rooms or pair a contact — never to sign, decrypt or export a key.
//! Keys, SQLite and QUIC live in this Rust process.
//!
//! ## Execution model
//!
//! `Client` is synchronous and performs network I/O inside `pull`/`send`. The
//! shell therefore never calls it from a UI path:
//!
//! * **one worker thread owns the client** (`ao_client_native::Worker`); every
//!   command that mutates state or touches the network is a job on that
//!   thread's channel, and a Tauri command awaits it from the blocking pool;
//! * **reads are served from a published `RwLock<Snapshot>`** — identity,
//!   contacts, rooms, outbox length and home access points. A 5-second UI poll
//!   never waits for a pull, because it never touches the client;
//! * **one background maintenance loop** runs `tick` + `pull` with an
//!   in-flight guard and exponential backoff (2 s → 30 s, reset on success), so
//!   a black-holed connection slows retries instead of piling up.
//!
//! The IPC field names did not change: the window still sees
//! `identity_status`/`set_profile`/`list_contacts`/`pending_joins`/
//! `approve_join`/`reject_join` with the same shapes.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ao_client_core::client::Compose;
use ao_client_core::export::{ExportDoc, ExportFormat};
use ao_client_core::{Client, Conversation};
use ao_client_native::worker::{Backoff, Maintenance, Worker};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_updater::UpdaterExt as _;

// `ManagerExt` is the autostart plugin's accessor (`app.autolaunch()`); aliased
// so it cannot be confused with `tauri::Manager`.
use tauri_plugin_autostart::ManagerExt as AutostartExt;

/// Live connection state for the window.
///
/// Only the maintenance loop writes it, and it records what actually happened on
/// the wire: a pass counts as success only when at least one access point
/// answered (`PullOutcome::sources > 0`). Reading the local snapshot proves
/// nothing about reachability — it is served from memory.
#[derive(Clone, Debug, Default)]
struct RuntimeStatus {
    online: bool,
    /// Local Unix seconds of the last pass that reached an access point; 0 means
    /// "never since launch".
    last_ok_at: u64,
    last_error: Option<String>,
}

impl RuntimeStatus {
    fn record(&mut self, ok: bool, error: Option<String>) {
        self.online = ok;
        if ok {
            self.last_ok_at = unix_now();
            self.last_error = None;
        } else {
            self.last_error = error;
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What `runtime_status` returns. `last_ok_at` is the local clock, not the
/// protocol clock: the frontend compares it with `Date.now()`.
#[derive(Serialize)]
struct RuntimeStatusView {
    online: bool,
    last_ok_at: u64,
    last_error: Option<String>,
}

/// Why a pass counts as failed even though `Client::pull` returned `Ok`.
const NO_SOURCE_ERROR: &str = "没有服务节点应答";

struct AppState {
    worker: Arc<Worker>,
    runtime: Arc<Mutex<RuntimeStatus>>,
    /// Local notification preferences pushed from the window (`muted_rooms`).
    /// Kept in memory only: mute lives in the surface's preferences, this is the
    /// copy the maintenance thread reads when it decides on a toast.
    notify: Arc<Mutex<ao_client_core::notify::NotificationPrefs>>,
    /// Unread total last published by the window; the number on the taskbar
    /// badge and the window title.
    unread: Arc<AtomicU64>,
    /// Client data directory: `client.db`, `keys/` and the plaintext media
    /// cache (`media/`) live here. Only files under `media/` may be opened or
    /// saved by a command, so the window cannot ask the shell to launch an
    /// arbitrary path.
    data_dir: PathBuf,
}

/// One command on the owner thread. Callers are Tauri commands running on the
/// blocking pool, so waiting here never blocks the async runtime or the WebView.
async fn submit<T, F>(worker: Arc<Worker>, job: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&mut Client) -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || worker.submit(job))
        .await
        .map_err(|e| format!("worker join: {e}"))?
}

#[derive(Serialize)]
struct Identity {
    address: String,
    member: String,
    device: String,
    display_name: String,
    avatar: Option<AvatarView>,
}

#[derive(Serialize)]
struct ContactView {
    address: String,
    display_name: String,
    avatar: Option<AvatarView>,
    endpoints: usize,
}

#[derive(Serialize)]
struct MessageView {
    writer: String,
    seq: u64,
    kind: u64,
    text: String,
    /// Media carried by this message (§9). `None` for plain text and for the
    /// system rows a room log also renders.
    attachment: Option<AttachmentView>,
    room: Option<String>,
    /// Conversation partner of a direct event, `None` for room events and for
    /// scopes this device cannot resolve (see [`direct_peer`]). The transcript
    /// files a direct message under this field, not under its writer: messages
    /// we sent are written by us, so a writer-only view loses them (§11.1).
    peer: Option<String>,
    /// When this machine saw the event (seconds). The session list uses it for
    /// previews and "new since last read" — a local fact, not the sender's.
    received_at: u64,
    /// `Event.client_time` (seconds): when the author wrote the message. The
    /// transcript orders by this, then by event id: `seq` is per writer, so it
    /// cannot interleave two senders correctly.
    sent_at: u64,
    /// Event id, so the UI can match a queued outbox row to a message.
    event_id: String,
    /// Signing device of this event, hex: the `writer` half of its log key.
    /// The surface hands it back unchanged when replying (§5.2 key 4) and never
    /// renders it — `writer` is the person, this is the log row.
    event_writer: String,
    /// Access points that stamped this event (§7.1), shown as "已确认 N 次".
    confirmed: usize,
    /// How many other people's read receipts cover this event (§5.6): the
    /// second tick of a direct message, and 「N 人已读」 in a room.
    read_count: usize,
    /// Addresses of those readers, filled only when few enough to name them —
    /// the surface folds a crowd into the count from `read_count`.
    read_by: Vec<String>,
    /// The message this one answers (§5.2 key 4), resolved against this
    /// device's log. A quote whose row is absent keeps the bubble readable:
    /// the view then carries no ids and renders 「原消息不可用」.
    quote: Option<QuoteView>,
    /// Original author's name on a forwarded message (§5.2 key 3), shown as
    /// 「转发自 X」. A display hint the forwarder supplied, not a signature.
    forward_from: Option<String>,
}

/// One quoted message, as a bubble shows it (§5.2 key 4).
///
/// The reference is `(writer, seq)`; everything here is what this device could
/// resolve locally. `event_id: None` means 「the original is not on this
/// device」 — the bubble still renders, the quote block just says so.
#[derive(Serialize)]
struct QuoteView {
    /// Handle the surface scrolls to. Absent when the row is not local.
    event_id: Option<String>,
    /// Author identity address of the quoted message, for its display name.
    writer: Option<String>,
    /// One line of the quoted body; empty for a media-only message.
    text: String,
    /// The quoted body carries media, so an empty `text` is not an empty quote.
    has_media: bool,
}

/// One media object behind a message, as the transcript needs it: an opaque
/// handle to ask the shell for the plaintext, plus the two display facts
/// (type and size). The hash never reaches a label — it is only the argument
/// `media_local_path` takes.
#[derive(Serialize)]
struct AttachmentView {
    hash: String,
    mime: String,
    size: u64,
}

/// Largest page a transcript command will serve. A caller may ask for less
/// (the session list previews do), never for more: one page is one SQL read.
const PAGE_MAX: usize = 200;

/// One page of a transcript: the rows plus whether an older page exists.
#[derive(Serialize)]
struct MessagePage {
    rows: Vec<MessageView>,
    has_more: bool,
}

/// Cursor for the next older page of the direct log: the oldest message the
/// window holds. `received_at` and `id` are the storage tie-break pair, so two
/// events received in the same second still page deterministically.
#[derive(Deserialize)]
struct DirectCursor {
    received_at: u64,
    event_id: String,
}

/// Cursor for the next older page of a room transcript: the event id of the
/// oldest message already shown (display order is causal, not seq order).
#[derive(Deserialize)]
struct RoomCursor {
    event_id: String,
}

/// One local search result: the session to switch to, the event to reveal, and
/// a context line around the match.
#[derive(Serialize)]
struct SearchHitView {
    /// `"room"` or `"contact"`, the same discriminator the surface selects on.
    kind: String,
    /// Room id (hex) for a room, peer address for a direct conversation.
    session_id: String,
    event_id: String,
    snippet: String,
    sent_at: u64,
}

/// Largest page a search command serves; the overlay asks for less.
const SEARCH_HITS_UI_MAX: usize = 50;

/// Text, media and the two conversation actions of one kind=0 body (§9.1).
struct MessageContent {
    text: String,
    attachment: Option<AttachmentView>,
    /// Event this message answers, if any (§5.2 key 4).
    quote: Option<ao_core::event::EventRef>,
    /// Original author's name on a forwarded copy (§5.2 key 3).
    forward_from: Option<String>,
}

/// Text and optional media of one kind=0 body (§9.1 payload).
///
/// The body is a `ContentPayload` map; a message written before media existed
/// decodes as its own bytes, so both forms land here without a version check.
fn message_content(payload: &[u8]) -> MessageContent {
    let content = ao_core::media::ContentPayload::from_bytes(payload);
    let attachment = content.manifest.as_ref().map(|m| AttachmentView {
        hash: hex(&m.object_hash),
        mime: m.mime.clone(),
        size: m.size,
    });
    MessageContent {
        text: content.text,
        attachment,
        quote: content.quote,
        forward_from: content.forward_from,
    }
}

/// Resolve one quote against this device's log (§5.2 key 4).
///
/// A missing row, a row from another channel and an undecodable body all
/// collapse to the same degraded view: the reply keeps its own text, the quote
/// block says the original is unavailable, and nothing here can fail a pull.
fn quote_view(
    c: &Client,
    room: Option<[u8; 32]>,
    quote: &ao_core::event::EventRef,
) -> QuoteView {
    let missing = QuoteView {
        event_id: None,
        writer: None,
        text: String::new(),
        has_media: false,
    };
    let Ok(Some(row)) = c.event_at(room.as_ref(), quote) else {
        return missing;
    };
    let Ok(decoded) = ao_core::event::decode(&row.raw) else {
        return missing;
    };
    let body = ao_core::media::ContentPayload::from_bytes(&decoded.event.payload);
    let author = decoded
        .event
        .author_identity()
        .unwrap_or(decoded.event.writer);
    QuoteView {
        event_id: Some(hex(&decoded.id)),
        writer: Some(ao_core::identity::address(&author)),
        text: body.text,
        has_media: body.manifest.is_some(),
    }
}

#[derive(Serialize)]
struct RoomView {
    room_id: String,
    /// The room's shared name (§6.1 misc key 2), empty when unnamed.
    name: String,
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

/// A quoted message handed back by the surface on send (§5.2 key 4): the log key
/// of the event being answered. The event id is not needed — the shell resolves
/// the quote for display from the same key.
#[derive(Deserialize)]
struct ReplyRef {
    /// Signing device of the quoted event, as the transcript reports it.
    writer: String,
    seq: u64,
}

impl ReplyRef {
    fn to_event_ref(&self) -> Result<ao_core::event::EventRef, String> {
        Ok(ao_core::event::EventRef {
            writer: key32(&self.writer)?,
            seq: self.seq,
        })
    }
}

#[derive(Serialize)]
struct RotationView {
    expires_at: u64,
    home_aps: Vec<String>,
    announced: usize,
    redirect_sent: bool,
}

#[derive(Serialize)]
struct RemoveApView {
    /// Access points left after the drop; zero means the client is now local
    /// reading only and the surface must say so.
    remaining: usize,
}

#[derive(Serialize)]
struct InviteView {
    room_id: String,
    entry_aps: Vec<String>,
    inviter: Option<String>,
    card_sent: bool,
    expires_at: u64,
    /// Presentation state when the token could be presented; `None` when it
    /// could not, with `join_error` saying why (§10.4).
    join_state: Option<String>,
    join_error: Option<String>,
}

#[derive(Serialize)]
struct JoinEntryView {
    entry: String,
    state: String,
    chain_len: usize,
    error: Option<String>,
}

#[derive(Serialize)]
struct JoinView {
    room_id: String,
    request_id: String,
    state: String,
    chain_verified: bool,
    entries: Vec<JoinEntryView>,
}

#[derive(Serialize)]
struct GrantView {
    room_id: String,
    token: String,
    accepted: usize,
    attempted: usize,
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
    display_name: String,
    avatar: Option<AvatarView>,
    role: &'static str,
    is_owner: bool,
    is_me: bool,
    joined_at: u64,
}

#[derive(Serialize)]
struct TreatyView {
    room_id: String,
    /// The room's shared name (§6.1 misc key 2), empty when unnamed.
    name: String,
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
    display_name: String,
    avatar: Option<AvatarView>,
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
    /// Hex of the stored endpoint hint bytes; kept for diagnostics that
    /// predate domain binding, never rendered.
    hint: String,
    ap_id: String,
    /// `host[:port]` of the first HTTP entry this access point published.
    host: String,
    /// Every HTTP entry URL from the hint, in advertised order.
    urls: Vec<String>,
}

#[derive(Serialize)]
struct BindView {
    host: String,
    ap_id: String,
    expires_at: u64,
}

#[derive(Serialize)]
struct ContactDetail {
    address: String,
    endpoints: Vec<String>,
    has_key_package: bool,
    updated_at: u64,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
struct AvatarView {
    object_hash_hex: String,
    mime: String,
    size: u64,
}

/// The avatar a caller may set: the media object is uploaded elsewhere and the
/// profile only carries its reference (§3.5).
#[derive(Deserialize)]
struct AvatarInput {
    object_hash_hex: String,
    mime: String,
    size: u64,
}

#[derive(Serialize)]
struct PendingJoinView {
    request_id: String,
    room_id: String,
    requester: String,
    display_name: String,
    avatar: Option<AvatarView>,
    created_at: u64,
    inviter: Option<String>,
    /// `pending` | `approved` | `rejected` (string, like every other UI state).
    state: &'static str,
}

#[derive(Serialize)]
struct JoinDecisionView {
    accepted: usize,
    attempted: usize,
    rejected: Vec<u64>,
    /// `approved` for approve_join, `rejected` for reject_join.
    state: &'static str,
}

fn avatar_view(avatar: Option<&ao_core::profile::Avatar>) -> Option<AvatarView> {
    avatar.map(|a| AvatarView {
        object_hash_hex: hex(&a.object_hash),
        mime: a.mime.clone(),
        size: a.size,
    })
}

fn avatar_from(input: Option<AvatarInput>) -> Result<Option<ao_core::profile::Avatar>, String> {
    match input {
        None => Ok(None),
        Some(a) => Ok(Some(ao_core::profile::Avatar {
            object_hash: key32(&a.object_hash_hex)?,
            mime: a.mime,
            size: a.size,
        })),
    }
}

fn join_state_name(state: u64) -> &'static str {
    match state {
        ao_core::wire::JOIN_APPROVED => "approved",
        ao_core::wire::JOIN_REJECTED => "rejected",
        _ => "pending",
    }
}

fn send_view(out: &ao_client_core::SendOutcome) -> SendView {
    SendView {
        event: hex(&out.event_id),
        state: match out.state {
            ao_client_core::SendState::Delivered => "delivered",
            ao_client_core::SendState::Queued => "queued",
            ao_client_core::SendState::Failed => "failed",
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

const BIND_TIMEOUT: Duration = Duration::from_secs(5);

/// A recovery code carries the identity seed as hex. Copying produces spaces,
/// line wraps and capitals, and the UI writes an `aoao:` prefix, so normalise
/// all three before the strict length check.
const RECOVERY_INVALID: &str = "恢复码应为 64 位十六进制";

fn recovery_seed(code: &str) -> Result<[u8; 32], String> {
    let cleaned: String = code
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("")
        .to_ascii_lowercase();
    let body = cleaned.strip_prefix("aoao:").unwrap_or(cleaned.as_str());
    if body.len() != 64 {
        return Err(RECOVERY_INVALID.into());
    }
    let raw = unhex(body).map_err(|_| RECOVERY_INVALID.to_string())?;
    raw.try_into().map_err(|_| RECOVERY_INVALID.to_string())
}

/// Fetch the discovery document and turn it into a hint worth binding.
///
/// Every failure becomes a sentence the onboarding form can show: transport
/// bytes, status lines and CBOR errors never reach the WebView.
fn fetch_hint(target: &ao_runtime::http::DomainTarget) -> Result<Vec<u8>, String> {
    const UNREADABLE: &str = "返回的接入信息无法识别";
    let host = &target.host;
    let (status, body) = ao_runtime::http::http_get(&target.url, BIND_TIMEOUT).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            format!("连接 {host} 超时")
        } else {
            format!("无法连接 {host}，请检查域名或网络")
        }
    })?;
    match status {
        200 => {}
        404 | 405 => return Err(format!("{host} 未开启域名发现，请升级接入点")),
        _ => return Err(format!("{host} {UNREADABLE}")),
    }
    let doc: serde_json::Value = serde_json::from_slice(&body).map_err(|_| format!("{host} {UNREADABLE}"))?;
    let hint_hex = doc
        .get("hint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{host} {UNREADABLE}"))?;
    let ap_id = doc
        .get("ap_id")
        .and_then(|v| v.as_str())
        .map(|v| v.trim().to_ascii_lowercase())
        .ok_or_else(|| format!("{host} {UNREADABLE}"))?;
    let hint_bytes = unhex(hint_hex).map_err(|_| format!("{host} {UNREADABLE}"))?;
    let hint = ao_core::hint::EndpointHint::from_bytes(&hint_bytes)
        .map_err(|_| format!("{host} {UNREADABLE}"))?;

    // Verify under the hint's own issued_at: the AP clock may differ from the
    // local one, and a forged hint must not pass on a clock coincidence.
    hint.verify(hint.issued_at)
        .map_err(|_| format!("{host} {UNREADABLE}"))?;
    if hex(&hint.id) != ap_id {
        return Err(format!("{host} {UNREADABLE}"));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // One day of slack covers a skewed local clock without accepting a hint
    // that really has lapsed.
    if now > hint.expires_at.saturating_add(86_400) {
        return Err(format!("{host} 返回的接入信息已过期，请升级接入点"));
    }
    if !hint
        .http
        .iter()
        .any(|url| ao_runtime::http::url_matches_host(url, target))
    {
        return Err("这个域名不是该接入点的入口，请确认域名".into());
    }
    Ok(hint_bytes)
}

fn key32(hex_str: &str) -> Result<[u8; 32], String> {
    unhex(hex_str)?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_string())
}

fn ap_id_of(hint: &[u8]) -> [u8; 32] {
    ao_core::hint::EndpointHint::from_bytes(hint)
        .map(|h| h.id)
        .unwrap_or([0; 32])
}

// ---------------------------------------------------------------- commands

/// Whether the client is actually reaching an access point.
///
/// Read-only and served from the runtime cell, never from the worker queue: a
/// UI poll must not line up behind a network pass.
#[tauri::command]
async fn runtime_status(state: State<'_, AppState>) -> Result<RuntimeStatusView, String> {
    let status = state
        .runtime
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(RuntimeStatusView {
        online: status.online,
        last_ok_at: status.last_ok_at,
        last_error: status.last_error,
    })
}

#[tauri::command]
async fn identity_status(state: State<'_, AppState>) -> Result<Identity, String> {
    let snap = state.worker.snapshot();
    Ok(Identity {
        address: snap.identity.address,
        member: hex(&snap.identity.member),
        device: hex(&snap.identity.device),
        display_name: snap.identity.display_name,
        avatar: snap.identity.avatar.map(|a| AvatarView {
            object_hash_hex: hex(&a.object_hash),
            mime: a.mime,
            size: a.size,
        }),
    })
}

#[tauri::command]
async fn set_display_name(state: State<'_, AppState>, name: String) -> Result<(), String> {
    submit(state.worker.clone(), move |c| {
        c.set_display_name(&name).map_err(|e| e.to_string())
    })
    .await
}

/// Replace the profile (name + optional avatar reference) and re-send the card
/// to every contact, so peers see the change without asking (§3.5).
///
/// Wire name: `display_name` is `displayName` on the JS side. `#[tauri::command]`
/// keeps `argument_case: Camel` by default (tauri-macros `WrapperAttributes`),
/// so the generated wrapper looks each argument up as the lowerCamelCase of the
/// Rust identifier — `displayName` here, never `display_name`. Extra payload
/// keys are not an error: Tauri deserializes one argument at a time from
/// `payload.get(key)` (tauri `ipc/command.rs`, `deserialize_json`), so an
/// unknown key is simply never read. The frontend therefore sends exactly
/// `displayName`; a second snake_case key would be dead weight that hides
/// which key actually travels.
#[tauri::command]
async fn set_profile(
    state: State<'_, AppState>,
    display_name: String,
    avatar: Option<AvatarInput>,
) -> Result<(), String> {
    let avatar = avatar_from(avatar)?;
    submit(state.worker.clone(), move |c| {
        c.set_profile(&display_name, avatar)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn my_card(state: State<'_, AppState>) -> Result<String, String> {
    submit(state.worker.clone(), |c| {
        let now = c.now();
        let card = c.my_contact_card(now).map_err(|e| e.to_string())?;
        Ok(hex(&card.to_bytes().map_err(|e| e.to_string())?))
    })
    .await
}

#[tauri::command]
async fn add_contact(state: State<'_, AppState>, card_hex: String) -> Result<String, String> {
    // Pasted card text arrives with whatever copying produced: line wraps,
    // spaces, tabs. Hex is whitespace-insensitive, so strip it before decoding
    // instead of rejecting a card the user can plainly see.
    let cleaned: String = card_hex.split_whitespace().collect();
    let raw = unhex(&cleaned)?;
    submit(state.worker.clone(), move |c| {
        let card = ao_core::session::ContactCard::from_bytes(&raw).map_err(|e| e.to_string())?;
        let now = c.now();
        c.add_contact(&card, now).map_err(|e| e.to_string())?;
        Ok(ao_core::identity::address(&card.member))
    })
    .await
}

#[tauri::command]
async fn set_home_aps(state: State<'_, AppState>, hints: Vec<String>) -> Result<usize, String> {
    let mut aps = Vec::new();
    for hint in hints {
        aps.push(unhex(&hint)?);
    }
    let count = aps.len();
    submit(state.worker.clone(), move |c| {
        c.set_home_aps(&aps).map_err(|e| e.to_string())
    })
    .await?;
    Ok(count)
}

#[tauri::command]
async fn list_contacts(state: State<'_, AppState>) -> Result<Vec<ContactView>, String> {
    let snap = state.worker.snapshot();
    Ok(snap
        .contacts
        .into_iter()
        .map(|item| ContactView {
            address: ao_core::identity::address(&item.member),
            display_name: item.display_name,
            avatar: item.avatar.map(|a| AvatarView {
                object_hash_hex: hex(&a.object_hash),
                mime: a.mime,
                size: a.size,
            }),
            endpoints: item.endpoints,
        })
        .collect())
}

#[tauri::command]
async fn send_message(
    state: State<'_, AppState>,
    to: String,
    text: String,
    reply_to: Option<ReplyRef>,
) -> Result<SendView, String> {
    let member = ao_core::identity::parse_address(&to).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = match reply_to {
            Some(reply) => {
                let compose = Compose::reply(&text, reply.to_event_ref()?);
                c.send_compose(member, &compose, now)
            }
            None => c.send_text(member, &text, now),
        }
        .map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

/// Largest file the composer may hand to the shell.
///
/// A media object travels as §2.4 chunks, so the 8 MiB frame cap no longer
/// bounds it. What does bound it is the stored-object cap (`§9.3`, 64 MiB) and
/// the sealing overhead a plaintext picks up on the way (`nonce || ciphertext`,
/// so nonce + tag more bytes). Both numbers live in `ao-core` so the gate, the
/// manifest check and the access point cannot disagree:
/// `MAX_MEDIA_PLAINTEXT_BYTES = MAX_MEDIA_OBJECT_BYTES - SEALED_SIZE_OVERHEAD`.
const MAX_MEDIA_BYTES: u64 = ao_core::media::MAX_MEDIA_PLAINTEXT_BYTES;

#[derive(Serialize)]
struct PickedMedia {
    path: String,
    name: String,
    mime: String,
    /// Size in bytes, so the window can apply the same ceiling the shell does
    /// and show the limit instead of a generic failure.
    size: u64,
}

fn too_large(size: u64) -> String {
    // The limit in whole MB: 64 MiB minus the 28-byte sealing overhead reads as
    // "64 MB" and must keep reading that way if the constants move.
    format!(
        "文件 {:.1} MB，超过当前版本单文件上限 {:.0} MB",
        size as f64 / (1024.0 * 1024.0),
        MAX_MEDIA_BYTES as f64 / (1024.0 * 1024.0)
    )
}

/// Extension of the presentation copy.
///
/// The object store keeps content addresses as `.bin`; a file the OS is asked
/// to open needs the suffix its default application is registered under, and
/// an `<img>` sniffs better with one. Unknown types stay `.bin`.
fn media_extension(mime: &str) -> &'static str {
    match mime.split(';').next().unwrap_or("").trim() {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/bmp" => "bmp",
        "image/svg+xml" => "svg",
        "application/pdf" => "pdf",
        "text/plain" => "txt",
        "text/csv" => "csv",
        "application/json" => "json",
        "application/zip" => "zip",
        "video/mp4" => "mp4",
        "audio/mpeg" => "mp3",
        "audio/ogg" => "ogg",
        "application/msword" => "doc",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => "docx",
        "application/vnd.ms-excel" => "xls",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => "xlsx",
        "application/vnd.ms-powerpoint" => "ppt",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => "pptx",
        _ => "bin",
    }
}

/// Best-effort type of a picked file, from its extension. A wrong guess only
/// changes the presentation copy's suffix and the receiver's bubble; the bytes
/// and their hash are untouched.
fn mime_for_path(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "json" => "application/json",
        "zip" => "application/zip",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn file_label(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("文件")
        .to_string()
}

/// Write bytes beside the object store as a file the OS or the WebView can
/// open: `<media dir>/<stem>.<suffix>`.
///
/// The stem is the object hash for a message attachment or an avatar, and
/// `room-<id>` for a local room label — the caller decides, since not every
/// picture this shell shows is a content-addressed object.
/// Written to a temporary name and renamed, so a half-written file is never
/// handed to the opener.
fn write_presentation_file(
    dir: &Path,
    stem: &str,
    mime: &str,
    bytes: &[u8],
) -> Result<String, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("媒体目录不可用: {e}"))?;
    let path = dir.join(format!("{stem}.{}", media_extension(mime)));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("写入文件失败: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("写入文件失败: {e}"))?;
    Ok(path.to_string_lossy().into_owned())
}

/// Ask the OS for one file to send. The window receives the path and the
/// display facts only; reading happens in `send_media`.
#[tauri::command]
async fn pick_media(app: tauri::AppHandle) -> Result<Option<PickedMedia>, String> {
    let picked = app
        .dialog()
        .file()
        .add_filter("图片", &["png", "jpg", "jpeg", "gif", "webp", "bmp"])
        .add_filter("所有文件", &["*"])
        .blocking_pick_file();
    let Some(file) = picked else {
        return Ok(None);
    };
    let path = file.into_path().map_err(|e| e.to_string())?;
    let meta = std::fs::metadata(&path).map_err(|e| format!("无法读取所选文件: {e}"))?;
    if meta.len() > MAX_MEDIA_BYTES {
        return Err(too_large(meta.len()));
    }
    Ok(Some(PickedMedia {
        name: file_label(&path),
        mime: mime_for_path(&path),
        path: path.to_string_lossy().into_owned(),
        size: meta.len(),
    }))
}

/// Send one file or pasted image to the current conversation.
///
/// A picked or dropped file arrives by `path`; a pasted clipboard image has no
/// filesystem location, so it arrives as base64 `data` with its `mime`. Both
/// funnel into `Client::send_media` (§9), which encrypts the object, uploads it
/// to the conversation's access points and publishes the message carrying the
/// manifest.
#[tauri::command]
async fn send_media(
    state: State<'_, AppState>,
    kind: String,
    id: String,
    path: Option<String>,
    mime: Option<String>,
    data: Option<String>,
) -> Result<SendView, String> {
    let target = match kind.as_str() {
        "room" => ao_client_core::MediaTarget::Room(key32(&id)?),
        "contact" => ao_client_core::MediaTarget::Peer(
            ao_core::identity::parse_address(&id).map_err(|e| e.to_string())?,
        ),
        other => return Err(format!("无法把文件发送到 {other}")),
    };
    let (bytes, mime) = match (path.as_deref(), data.as_deref()) {
        (Some(path), _) if !path.is_empty() => {
            let path = Path::new(path);
            let meta = std::fs::metadata(path).map_err(|e| format!("无法读取所选文件: {e}"))?;
            if meta.len() > MAX_MEDIA_BYTES {
                return Err(too_large(meta.len()));
            }
            let bytes = std::fs::read(path).map_err(|e| format!("无法读取所选文件: {e}"))?;
            (bytes, mime.unwrap_or_else(|| mime_for_path(path)))
        }
        (_, Some(data)) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| format!("粘贴的图片无法读取: {e}"))?;
            if bytes.len() as u64 > MAX_MEDIA_BYTES {
                return Err(too_large(bytes.len() as u64));
            }
            let mime = mime.ok_or_else(|| "粘贴的内容没有类型".to_string())?;
            (bytes, mime)
        }
        _ => return Err("没有可发送的文件".into()),
    };
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c
            .send_media(target, &bytes, &mime, now)
            .map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

/// Materialise one object as a file the OS can open, and optionally copy it to
/// a location the user picks (the bubble's "download").
///
/// The plaintext comes from `Client::fetch_media` (§9.3): the sender's own copy
/// when there is one, otherwise the manifest's sources, decrypted and checked
/// against the object hash. `None` means the save dialog was cancelled.
#[tauri::command]
async fn media_local_path(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    hash: String,
    mime: String,
    name: Option<String>,
    save_as: Option<bool>,
) -> Result<Option<String>, String> {
    let object = key32(&hash)?;
    // The suffix is read before `mime` moves into the worker job.
    let suffix = media_extension(&mime);
    let dir = state.data_dir.join("media");
    let path = submit(state.worker.clone(), move |c| {
        let bytes = c.fetch_media(&object).map_err(|e| e.to_string())?;
        write_presentation_file(&dir, &hex(&object), &mime, &bytes)
    })
    .await?;

    if !save_as.unwrap_or(false) {
        return Ok(Some(path));
    }
    // "Save as": the suggestion is the caller's label with the suffix the type
    // implies, so the saved file keeps a name a person can read later.
    let suggestion = match name {
        Some(name) if !name.trim().is_empty() => {
            let stem = name.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(&name);
            format!("{stem}.{suffix}")
        }
        _ => format!("aoao.{suffix}"),
    };
    let picked = app
        .dialog()
        .file()
        .set_file_name(suggestion)
        .blocking_save_file();
    let Some(target) = picked else {
        return Ok(None);
    };
    let target = target.into_path().map_err(|e| e.to_string())?;
    std::fs::copy(&path, &target).map_err(|e| format!("保存失败: {e}"))?;
    Ok(Some(target.to_string_lossy().into_owned()))
}

/// Largest avatar the protocol allows (§3.5): the profile's `avatar.size` and
/// the object both cap at 256 KiB, so a bigger picture is refused here instead
/// of producing a profile every peer would reject.
const MAX_AVATAR_BYTES: u64 = ao_core::profile::MAX_AVATAR_BYTES;

/// Read one avatar picture from either a picked file or a clipboard/base64
/// payload, and refuse anything that is not a picture this build accepts.
fn read_avatar_bytes(
    path: Option<String>,
    mime: Option<String>,
    data: Option<String>,
) -> Result<(Vec<u8>, String), String> {
    let (bytes, mime) = match (path.as_deref(), data.as_deref()) {
        (Some(path), _) if !path.is_empty() => {
            let path = Path::new(path);
            let meta = std::fs::metadata(path).map_err(|e| format!("无法读取所选文件: {e}"))?;
            if meta.len() > MAX_AVATAR_BYTES {
                return Err(avatar_too_large(meta.len()));
            }
            let bytes = std::fs::read(path).map_err(|e| format!("无法读取所选文件: {e}"))?;
            let mime = mime.unwrap_or_else(|| mime_for_path(path));
            (bytes, mime)
        }
        (_, Some(data)) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| format!("头像数据无法读取: {e}"))?;
            if bytes.len() as u64 > MAX_AVATAR_BYTES {
                return Err(avatar_too_large(bytes.len() as u64));
            }
            let mime = mime.ok_or_else(|| "头像没有类型".to_string())?;
            (bytes, mime)
        }
        _ => return Err("没有选择头像图片".into()),
    };
    let mime: String = mime.split(';').next().unwrap_or("").trim().to_string();
    if mime != "image/png" && mime != "image/jpeg" {
        return Err("头像只支持 PNG 或 JPEG".into());
    }
    Ok((bytes, mime))
}

fn avatar_too_large(size: u64) -> String {
    format!(
        "头像 {:.0} KB，超过协议上限 {} KB",
        size as f64 / 1024.0,
        MAX_AVATAR_BYTES / 1024
    )
}

/// Store one avatar object on this client's home access points and hand back
/// the reference to write into the profile (§3.5).
///
/// The window asks for this before `set_profile`: the profile carries only the
/// reference, so an upload that reaches no access point must not be written
/// into it. No event is created — an avatar is display data, not a message.
#[tauri::command]
async fn upload_avatar(
    state: State<'_, AppState>,
    path: Option<String>,
    mime: Option<String>,
    data: Option<String>,
) -> Result<AvatarView, String> {
    let (bytes, mime) = read_avatar_bytes(path, mime, data)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let avatar = c
            .set_avatar(&bytes, &mime, now)
            .map_err(|e| e.to_string())?;
        Ok(AvatarView {
            object_hash_hex: hex(&avatar.object_hash),
            mime: avatar.mime,
            size: avatar.size,
        })
    })
    .await
}

/// Materialise one avatar as a picture the WebView can render.
///
/// `owner` is the identity whose profile carries the reference: this client for
/// its own avatar, the contact's address for somebody else's. The bytes come
/// from the local cache or from the owner's home access points, decrypted and
/// checked against the reference before anything is written.
#[tauri::command]
async fn avatar_local_path(
    state: State<'_, AppState>,
    owner: String,
    hash: String,
    mime: String,
    size: u64,
) -> Result<Option<String>, String> {
    let owner = ao_core::identity::parse_address(&owner).map_err(|e| e.to_string())?;
    let object = key32(&hash)?;
    let dir = state.data_dir.join("media");
    let path = submit(state.worker.clone(), move |c| {
        let avatar = ao_core::profile::Avatar {
            object_hash: object,
            mime: mime.clone(),
            size,
        };
        let bytes = c.avatar_bytes(&owner, &avatar).map_err(|e| e.to_string())?;
        write_presentation_file(&dir, &hex(&object), &mime, &bytes)
    })
    .await?;
    Ok(Some(path))
}

/// Keep one locally chosen room avatar (§6.1 has no room avatar field).
///
/// The picture is copied beside the media cache and its path is remembered by
/// the window's own preferences; it never reaches the treaty, an access point
/// or another member. A room avatar is therefore a local label, exactly like
/// this device's room note.
#[tauri::command]
async fn set_room_avatar(
    state: State<'_, AppState>,
    id: String,
    path: Option<String>,
    mime: Option<String>,
    data: Option<String>,
) -> Result<String, String> {
    let room = key32(&id)?;
    let (bytes, mime) = match (path.as_deref(), data.as_deref()) {
        (Some(path), _) if !path.is_empty() => {
            let path = Path::new(path);
            let meta = std::fs::metadata(path).map_err(|e| format!("无法读取所选文件: {e}"))?;
            if meta.len() > MAX_MEDIA_BYTES {
                return Err(too_large(meta.len()));
            }
            let bytes = std::fs::read(path).map_err(|e| format!("无法读取所选文件: {e}"))?;
            let mime = mime.unwrap_or_else(|| mime_for_path(path));
            (bytes, mime)
        }
        (_, Some(data)) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|e| format!("图片数据无法读取: {e}"))?;
            if bytes.len() as u64 > MAX_MEDIA_BYTES {
                return Err(too_large(bytes.len() as u64));
            }
            let mime = mime.ok_or_else(|| "图片没有类型".to_string())?;
            (bytes, mime)
        }
        _ => return Err("没有选择图片".into()),
    };
    let mime: String = mime.split(';').next().unwrap_or("").trim().to_string();
    if !mime.starts_with("image/") {
        return Err("房间头像只支持图片".into());
    }
    let dir = state.data_dir.join("media");
    // `room-` keeps a local label out of the content-addressed namespace: an
    // object hash and a room id are both 32 bytes and must never look alike.
    write_presentation_file(&dir, &format!("room-{}", hex(&room)), &mime, &bytes)
}

/// Open a file this shell materialised, with the OS default application.
///
/// Only paths under the client's media directory are accepted: the window may
/// ask to open what it was given, never an arbitrary path on the machine.
#[tauri::command]
async fn open_local(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let dir = state
        .data_dir
        .join("media")
        .canonicalize()
        .map_err(|e| format!("媒体目录不可用: {e}"))?;
    let target = Path::new(&path)
        .canonicalize()
        .map_err(|e| format!("文件不存在: {e}"))?;
    if !target.starts_with(&dir) {
        return Err("只能打开会话里的文件".into());
    }
    tauri_plugin_opener::open_path(&target, None::<&str>).map_err(|e| format!("无法打开文件: {e}"))
}

/// Open a web link from a message body in the system browser.
///
/// A body is remote input, so the scheme is decided here as well as in the
/// window: only `http`/`https` reach the OS handler. Anything else (`file:`,
/// `ms-settings:`, a custom protocol registered by some other program) is
/// refused rather than handed to the shell on a peer's behalf.
#[tauri::command]
async fn open_url(url: String) -> Result<(), String> {
    let target = url.trim();
    let lower = target.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err("只能打开网页链接".into());
    }
    tauri_plugin_opener::open_url(target, None::<&str>).map_err(|e| format!("无法打开链接: {e}"))
}

#[tauri::command]
async fn send_card(state: State<'_, AppState>, to: String) -> Result<SendView, String> {
    let member = ao_core::identity::parse_address(&to).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c
            .send_contact_card(member, now)
            .map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

#[tauri::command]
async fn add_member(
    state: State<'_, AppState>,
    room_id: String,
    address: String,
) -> Result<SendView, String> {
    let room = key32(&room_id)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.add_member(room, member, now).map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

#[tauri::command]
async fn remove_member(
    state: State<'_, AppState>,
    room_id: String,
    address: String,
) -> Result<SendView, String> {
    let room = key32(&room_id)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c
            .remove_member(room, member, now)
            .map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

/// Rename the room for every member (§6.1 misc key 2, §6.3 fast policy).
///
/// Only the owner may do this: the name lives inside the owner-signed treaty, so
/// a member's attempt is refused here and again by every access point (§6.2).
/// The revision reaches the access points through `publish_treaty` and the rest
/// of the members as a kind=3 policy event they adopt on their next pull.
#[tauri::command]
async fn rename_room(
    state: State<'_, AppState>,
    room_id: String,
    name: String,
) -> Result<SendView, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.rename_room(room, &name, now).map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

#[tauri::command]
async fn accept_invite(state: State<'_, AppState>, link: String) -> Result<InviteView, String> {
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.accept_invite(&link, now).map_err(|e| e.to_string())?;
        // Resolving a link only sends our card. Presenting the token is the
        // act that asks for admission (§10.4); a missing profile or entry
        // address is reported, not hidden, and the card still went out.
        let joined = c.request_join(&link, &[], now);
        Ok(InviteView {
            room_id: hex(&out.room_id),
            entry_aps: out.entry_aps.iter().map(|h| hex(h)).collect(),
            inviter: out.inviter.map(|m| ao_core::identity::address(&m)),
            card_sent: out.card_sent,
            expires_at: out.expires_at,
            join_state: joined.as_ref().ok().map(|j| format!("{:?}", j.state)),
            join_error: joined.err().map(|e| e.to_string()),
        })
    })
    .await
}

#[tauri::command]
async fn join_room(
    state: State<'_, AppState>,
    link: String,
    extra_entries: Vec<String>,
) -> Result<JoinView, String> {
    let mut extras = Vec::with_capacity(extra_entries.len());
    for entry in &extra_entries {
        extras.push(unhex(entry)?);
    }
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c
            .request_join(&link, &extras, now)
            .map_err(|e| e.to_string())?;
        Ok(JoinView {
            room_id: hex(&out.room_id),
            request_id: hex(&out.request_id),
            state: format!("{:?}", out.state),
            chain_verified: out.chain_verified,
            entries: out
                .attempts
                .into_iter()
                .map(|a| JoinEntryView {
                    entry: hex(&a.entry),
                    state: format!("{:?}", a.state),
                    chain_len: a.chain_len,
                    error: a.error,
                })
                .collect(),
        })
    })
    .await
}

#[tauri::command]
async fn grant_invite(
    state: State<'_, AppState>,
    link: String,
    max_uses: u64,
) -> Result<GrantView, String> {
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c
            .grant_invite_link(&link, 2, max_uses, now)
            .map_err(|e| e.to_string())?;
        Ok(GrantView {
            room_id: hex(&out.room_id),
            token: hex(&out.token_hash),
            accepted: out.accepted,
            attempted: out.attempted,
        })
    })
    .await
}

#[tauri::command]
async fn attach_home_ap(state: State<'_, AppState>, hint: String) -> Result<u64, String> {
    let raw = unhex(&hint)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        c.attach_home_ap(&raw, now).map_err(|e| e.to_string())
    })
    .await
}

/// First-run binding: the user types an access point's domain, the entry's
/// discovery document supplies the hint, and only a verified hint is stored.
#[tauri::command]
async fn bind_home_ap(state: State<'_, AppState>, domain: String) -> Result<BindView, String> {
    let target = ao_runtime::http::normalise_domain(&domain)?;
    let host = target.host.clone();
    let hint_bytes = tauri::async_runtime::spawn_blocking(move || fetch_hint(&target))
        .await
        .map_err(|e| format!("无法连接 {host}，请检查域名或网络: {e}"))??;
    let hint = ao_core::hint::EndpointHint::from_bytes(&hint_bytes)
        .map_err(|_| format!("无法连接 {host}，请检查域名或网络"))?;
    let ap_id = hex(&hint.id);
    let expires_at = hint.expires_at;
    // Persistence goes through the worker that owns the client; a failed
    // attach leaves no row behind.
    let attach_host = host.clone();
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        c.attach_home_ap(&hint_bytes, now)
            .map_err(|_| format!("无法连接 {attach_host}，请检查域名或网络"))
    })
    .await?;
    Ok(BindView {
        host,
        ap_id,
        expires_at,
    })
}

#[tauri::command]
async fn import_identity(state: State<'_, AppState>, recovery: String) -> Result<Identity, String> {
    let seed = recovery_seed(&recovery)?;
    submit(state.worker.clone(), move |c| {
        c.import_identity_seed(seed).map_err(|e| e.to_string())?;
        // Declare this device in whatever rooms this store already knows. Only
        // an empty store may import, so today this is a no-op; it is called
        // here so the "rooms first" case cannot forget it.
        let now = c.now();
        c.announce_all_rooms(now).map_err(|e| e.to_string())?;
        let profile = c.profile().map_err(|e| e.to_string())?;
        Ok(Identity {
            address: c.address(),
            member: hex(&c.member()),
            device: hex(&c.device_id()),
            display_name: profile
                .as_ref()
                .map(|p| p.display_name.clone())
                .unwrap_or_else(|| c.display_name().to_owned()),
            avatar: avatar_view(profile.as_ref().and_then(|p| p.avatar.as_ref())),
        })
    })
    .await
}

#[tauri::command]
async fn rotate_home_ap(state: State<'_, AppState>, hint: String) -> Result<RotationView, String> {
    let raw = unhex(&hint)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.rotate_home_ap(&raw, now).map_err(|e| e.to_string())?;
        Ok(rotation_view(&out))
    })
    .await
}

#[tauri::command]
async fn finish_rotation(state: State<'_, AppState>, hint: String) -> Result<RotationView, String> {
    let raw = unhex(&hint)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.finish_rotation(&raw, now).map_err(|e| e.to_string())?;
        Ok(rotation_view(&out))
    })
    .await
}

/// Remove one bound access point. Unlike `finish_rotation` this also allows
/// dropping the last one: the user is saying "stop sending through this node".
/// History stays local; the surface shows the offline notice.
#[tauri::command]
async fn remove_home_ap(state: State<'_, AppState>, hint: String) -> Result<RemoveApView, String> {
    let raw = unhex(&hint)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let aps = c.detach_home_ap(&raw, now).map_err(|e| e.to_string())?;
        Ok(RemoveApView {
            remaining: aps.len(),
        })
    })
    .await
}

#[tauri::command]
async fn propose_session(
    state: State<'_, AppState>,
    peer: String,
    neutral: Option<String>,
) -> Result<SessionView, String> {
    let member = ao_core::identity::parse_address(&peer).map_err(|e| e.to_string())?;
    let neutral = match neutral {
        Some(h) => Some(unhex(&h)?),
        None => None,
    };
    submit(state.worker.clone(), move |c| {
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
    })
    .await
}

#[tauri::command]
async fn session_state(
    state: State<'_, AppState>,
    peer: String,
) -> Result<Option<Vec<String>>, String> {
    let member = ao_core::identity::parse_address(&peer).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
        c.session_ap_set(member)
            .map(|set| set.map(|aps| aps.iter().map(|h| hex(h)).collect()))
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn pull_now(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    submit(state.worker.clone(), |c| {
        let member = c.member();
        let now = c.now();
        let out = c.pull(member, now).map_err(|e| e.to_string())?;
        // §5.6: acknowledging what just arrived is part of the pass, not a UI
        // action. A receipt that reaches no access point is queued in the
        // outbox, so it still lands after a reconnect.
        let receipts = c.send_delivered_receipts(now).unwrap_or(0);
        Ok(serde_json::json!({
            "applied": out.applied,
            "sources": out.sources,
            "acked": out.acked,
            "receipts": receipts,
        }))
    })
    .await
}

#[tauri::command]
async fn tick_now(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    submit(state.worker.clone(), |c| {
        let now = c.now();
        let events = c.tick(now).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "events": events.len(),
            "queued": c.outbox_len().map_err(|e| e.to_string())?,
        }))
    })
    .await
}

#[tauri::command]
async fn recent_messages(
    state: State<'_, AppState>,
    limit: usize,
    before: Option<DirectCursor>,
) -> Result<MessagePage, String> {
    submit(state.worker.clone(), move |c| {
        let me = c.member();
        let page = limit.min(PAGE_MAX).max(1);
        // One extra row tells the caller whether an older page exists without
        // running the same query twice.
        let window = page + 1;
        let rows = match before {
            Some(cursor) => {
                let anchor = key32(&cursor.event_id)?;
                c.recent_before(window, cursor.received_at, &anchor)
            }
            None => c.recent(window),
        }
        .map_err(|e| e.to_string())?;
        let has_more = rows.len() > page;
        // Read covers per peer, resolved once per conversation instead of once
        // per message (§5.6 watermarks).
        let mut covers: HashMap<[u8; 32], Vec<ao_client_core::ReceiptCover>> = HashMap::new();
        Ok(MessagePage {
            rows: rows
                .into_iter()
                .take(page)
                .filter(|row| row.kind == ao_client_core::client::KIND_MESSAGE)
                .filter_map(|row| {
                    let decoded = ao_core::event::decode(&row.raw).ok()?;
                    let peer = if row.room.is_some() {
                        None
                    } else {
                        direct_peer(c, &decoded.event, me)
                    };
                    let content = message_content(&decoded.event.payload);
                    // §5.2: a reply's quote is resolved here, against this device's
                    // own log; nothing about the message depends on the answer.
                    let quote = content.quote.as_ref().map(|q| quote_view(c, row.room, q));
                    let author = direct_author(&decoded.event);
                    let readers = match peer {
                        Some(peer) => {
                            let covers = covers.entry(peer).or_insert_with(|| {
                                c.read_covers(Conversation::Direct(peer))
                                    .unwrap_or_default()
                            });
                            readers_of(covers, &decoded.event.writer, decoded.event.seq, &author)
                        }
                        None => Vec::new(),
                    };
                    Some(MessageView {
                        // The author identity, not the signing device: a transcript
                        // names people, and `isMine`/avatar lookup key on the member
                        // address. Falls back to the writer when the embedded
                        // certificate cannot be read.
                        writer: ao_core::identity::address(&author),
                        seq: row.seq,
                        kind: row.kind,
                        text: content.text,
                        attachment: content.attachment,
                        quote,
                        forward_from: content.forward_from,
                        room: row.room.map(|r| hex(&r)),
                        peer: peer.map(|p| ao_core::identity::address(&p)),
                        received_at: row.received_at,
                        sent_at: row.client_time.max(0) as u64,
                        event_id: hex(&decoded.id),
                        event_writer: hex(&row.writer),
                        confirmed: 0,
                        read_count: readers.len(),
                        read_by: readers
                            .iter()
                            .take(2)
                            .map(ao_core::identity::address)
                            .collect(),
                    })
                })
                .collect(),
            has_more,
        })
    })
    .await
}

/// Search this device's opened message bodies: the text a transcript shows,
/// across rooms and direct conversations, newest first.
///
/// The shell owns the index (§6 local index): room bodies are stored sealed and
/// only a body this device decrypted is searchable. The first call after an
/// upgrade also builds the index, so it can take longer than a plain query.
#[tauri::command]
async fn search_messages(
    state: State<'_, AppState>,
    query: String,
    limit: usize,
) -> Result<Vec<SearchHitView>, String> {
    submit(state.worker.clone(), move |c| {
        let hits = c
            .search_messages(&query, limit.min(SEARCH_HITS_UI_MAX).max(1))
            .map_err(|e| e.to_string())?;
        Ok(hits
            .into_iter()
            .map(|hit| SearchHitView {
                kind: hit.kind.as_str().to_string(),
                // A room is addressed by its id, a person by their address: the
                // surface selects sessions with exactly these strings.
                session_id: match hit.kind {
                    ao_client_core::host::SessionKind::Room => hex(&hit.session_id),
                    ao_client_core::host::SessionKind::Contact => {
                        ao_core::identity::address(&hit.session_id)
                    }
                },
                event_id: hex(&hit.event_id),
                snippet: hit.snippet,
                sent_at: hit.sent_at,
            })
            .collect())
    })
    .await
}

/// Identities whose read receipt covers one event (§5.6).
///
/// A receipt is a watermark — 「已读到这里」 — so it covers every earlier event of
/// that writer; `seq` is device-wide (§5.3), so the comparison uses the event's
/// own seq. The author never counts as a reader of their own message, and the
/// reader is an identity, never the signing device.
fn readers_of(
    covers: &[ao_client_core::ReceiptCover],
    writer: &[u8; 32],
    seq: u64,
    author: &[u8; 32],
) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = covers
        .iter()
        .filter(|cover| {
            cover.reader != *author
                && cover
                    .watermark(writer)
                    .is_some_and(|top| top >= seq)
        })
        .map(|cover| cover.reader)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Conversation partner of one direct event.
///
/// A direct event names no recipient; its scope is the session id (§11.1) and
/// the session id is a pure function of the two members, so the scope can be
/// inverted ([`Client::session_peer`]). That inversion is the only way to file
/// an event *we* wrote: its author is us, which tells the transcript nothing.
///
/// Direction is decided on the author identity, not on `writer`: `writer` is
/// the device key that signed the event (§5.1 v1), and one identity has many.
/// An event authored by someone else needs no inversion — in a direct log the
/// author is the peer by construction, and ingest only accepted it after
/// checking its scope is the session between that author and us (§5.1). It
/// still answers for a peer whose contact card is gone, where the lookup has
/// nothing to match.
///
/// `None` when neither path resolves: the UI then falls back to a writer match
/// rather than losing the whole query.
fn direct_peer(c: &Client, event: &ao_core::event::Event, me: [u8; 32]) -> Option<[u8; 32]> {
    let author = direct_author(event);
    if author != me {
        return Some(author);
    }
    c.session_peer(event.scope).ok().flatten()
}

/// The identity that authored a direct event: the embedded certificate binds
/// the signing device key (`writer`) to it (§5.1 v1). Falls back to the writer
/// when the certificate cannot be read, so a row is still shown — just not
/// attributed to a person.
fn direct_author(event: &ao_core::event::Event) -> [u8; 32] {
    event.author_identity().unwrap_or(event.writer)
}

#[tauri::command]
async fn list_rooms(state: State<'_, AppState>) -> Result<Vec<RoomView>, String> {
    let snap = state.worker.snapshot();
    Ok(snap
        .rooms
        .into_iter()
        .map(|r| RoomView {
            room_id: hex(&r.room_id),
            name: r.name,
            epoch: r.epoch,
            archived: r.archived,
            owner: ao_core::identity::address(&r.owner),
            owner_is_me: r.owner_is_me,
            members: r.members,
        })
        .collect())
}

/// Create a room owned by this device with `members` (addresses) as members.
/// The room's access points are the client's current home APs, which the user
/// sets once in the UI.
#[tauri::command]
async fn create_room(
    state: State<'_, AppState>,
    name: String,
    members: Vec<String>,
) -> Result<RoomView, String> {
    use ao_core::treaty::{
        ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
    };

    let created_name = name.trim().to_string();
    submit(state.worker.clone(), move |c| {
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
        let mut treaty = Treaty {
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
                name: String::new(),
            },
            sig: [0; 64],
        };
        // §6.1 misc key 2: the name the creator typed is the room's shared name,
        // not a local label. The ceiling lives in the core.
        treaty
            .set_room_name(&created_name)
            .map_err(|e| e.to_string())?;
        let member_count = treaty.members.len();
        let created = c
            .create_room(treaty, &hints, now)
            .map_err(|e| e.to_string())?;
        Ok(RoomView {
            room_id: hex(&created.room_id),
            name: created_name,
            epoch: 0,
            archived: false,
            owner: c.address(),
            owner_is_me: true,
            members: member_count,
        })
    })
    .await
}

#[tauri::command]
async fn room_send(
    state: State<'_, AppState>,
    room_id: String,
    text: String,
    reply_to: Option<ReplyRef>,
) -> Result<SendView, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        // kind=0 bodies are a content map (§9.1) even for plain text: one shape
        // for the transcript to read, whether or not an attachment rides along.
        let out = match reply_to {
            Some(reply) => {
                let compose = Compose::reply(&text, reply.to_event_ref()?);
                c.room_send_compose(room, &compose, now)
            }
            None => c.room_send_compose(room, &Compose::text(&text), now),
        }
        .map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

/// Forward one message into another conversation (§5.2 key 3).
///
/// The forward is a brand-new event this device signs: it carries the original
/// author's name as a display hint, its own (writer, seq) and nothing else from
/// the original. A media-only message cannot be forwarded yet — the object key
/// would have to be re-wrapped — so the surface refuses it before calling here.
#[tauri::command]
async fn forward_message(
    state: State<'_, AppState>,
    kind: String,
    id: String,
    text: String,
    from: String,
) -> Result<SendView, String> {
    let conv = conversation_of(&kind, &id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let compose = Compose::forward(&text, &from);
        let out = match conv {
            Conversation::Room(room) => c.room_send_compose(room, &compose, now),
            Conversation::Direct(peer) => c.send_compose(peer, &compose, now),
        }
        .map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

#[tauri::command]
async fn room_pull(
    state: State<'_, AppState>,
    room_id: String,
) -> Result<serde_json::Value, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.room_pull(room, now).map_err(|e| e.to_string())?;
        // §5.6: the room's delivered receipts go out with the pull that brought
        // the events, exactly like the direct pass.
        let receipts = c.send_delivered_receipts(now).unwrap_or(0);
        Ok(serde_json::json!({
            "applied": out.applied,
            "sources": out.sources,
            "receipts": receipts,
        }))
    })
    .await
}

/// Mark one conversation read (§5.6). The surface calls this once the
/// transcript is on screen.
///
/// Returns whether a receipt went out: `false` is the normal answer when there
/// was nothing new — reopening a conversation does not write another event.
#[tauri::command]
async fn mark_read(state: State<'_, AppState>, kind: String, id: String) -> Result<bool, String> {
    let conv = conversation_of(&kind, &id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        Ok(c.mark_read(conv, now)
            .map_err(|e| e.to_string())?
            .is_some())
    })
    .await
}

/// Signal "typing" in one conversation (§5.6).
///
/// Failure is silent by contract: a typing hint that could not be delivered is
/// not an error the surface shows, and it is never queued for retry. The return
/// value is how many access points took it, for diagnostics only.
#[tauri::command]
async fn send_typing(
    state: State<'_, AppState>,
    kind: String,
    id: String,
) -> Result<usize, String> {
    let conv = conversation_of(&kind, &id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        Ok(c.send_typing(conv, now))
    })
    .await
}

/// Signal "stopped typing" (§5.6): sent when the user clears the box, sends the
/// message, switches conversation or the window loses focus.
#[tauri::command]
async fn typing_stop(
    state: State<'_, AppState>,
    kind: String,
    id: String,
) -> Result<usize, String> {
    let conv = conversation_of(&kind, &id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        Ok(c.send_typing_stop(conv, now))
    })
    .await
}

/// Every conversation with somebody typing right now, keyed by the IPC
/// conversation key (`room:<hex>` / `contact:<address>`).
#[tauri::command]
async fn typing_state(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    submit(state.worker.clone(), |c| Ok(typing_json(c))).await
}

/// Typing hints as `{ "<kind>:<id>": ["<address>", ...] }`, the shape the
/// surface keeps in `state.typing`.
fn typing_json(c: &Client) -> serde_json::Value {
    let now = c.now();
    let mut map = serde_json::Map::new();
    for (conv, members) in c.typing_conversations(now) {
        let key = match conv {
            Conversation::Room(id) => format!("room:{}", hex(&id)),
            Conversation::Direct(peer) => {
                format!("contact:{}", ao_core::identity::address(&peer))
            }
        };
        map.insert(
            key,
            serde_json::json!(members
                .iter()
                .map(|m| ao_core::identity::address(m))
                .collect::<Vec<_>>()),
        );
    }
    serde_json::Value::Object(map)
}

/// IPC conversation key → the core's [`Conversation`]: a room id or a contact
/// address, the same two shapes the transcript uses.
fn conversation_of(kind: &str, id: &str) -> Result<Conversation, String> {
    match kind {
        "room" => Ok(Conversation::Room(key32(id)?)),
        "contact" => Ok(Conversation::Direct(
            ao_core::identity::parse_address(id).map_err(|e| e.to_string())?,
        )),
        other => Err(format!("unknown conversation kind {other}")),
    }
}

#[tauri::command]
async fn room_messages(
    state: State<'_, AppState>,
    room_id: String,
    limit: usize,
    before: Option<RoomCursor>,
) -> Result<MessagePage, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        // Sealed room events are opened here: the UI shows plaintext bodies.
        let confirmed = confirmed_counts(c, room);
        let anchor = match before {
            Some(cursor) => Some(key32(&cursor.event_id)?),
            None => None,
        };
        let page = c
            .room_messages_before(room, limit.min(PAGE_MAX).max(1), anchor)
            .map_err(|e| e.to_string())?;
        let reads = c
            .read_covers(Conversation::Room(room))
            .unwrap_or_default();
        Ok(MessagePage {
            rows: page
                .messages
                .into_iter()
                // Only kinds the transcript can render: plain messages plus the
                // system rows a room log carries (treaty update, join approval,
                // rejection, device declaration). Receipts (§5.6) are status, not
                // content, so they never become a bubble.
                .filter(|m| matches!(m.kind, 0 | 3 | 8 | 9 | 24))
                .map(|m| {
                    let content = message_content(&m.body);
                    let quote = content.quote.as_ref().map(|q| quote_view(c, Some(room), q));
                    // Name the author identity, not the signing device: a room
                    // transcript must not show a per-device key as the sender, and
                    // "is this mine" is decided on the identity (§4.3).
                    let author = if m.author == [0u8; 32] {
                        m.writer
                    } else {
                        m.author
                    };
                    let readers = readers_of(&reads, &m.writer, m.seq, &author);
                    MessageView {
                        writer: ao_core::identity::address(&author),
                        seq: m.seq,
                        kind: m.kind,
                        text: content.text,
                        attachment: content.attachment,
                        quote,
                        forward_from: content.forward_from,
                        room: Some(hex(&room)),
                        peer: None,
                        // Two clocks, two jobs: `received_at` is when this device
                        // stored the row (session list previews, unread counts), and
                        // `sent_at` is when the author wrote it (transcript order).
                        received_at: m.received_at,
                        sent_at: m.client_time.max(0) as u64,
                        event_id: hex(&m.event_id),
                        event_writer: hex(&m.writer),
                        confirmed: confirmed.get(&m.event_id).copied().unwrap_or(0),
                        read_count: readers.len(),
                        read_by: readers
                            .iter()
                            .take(2)
                            .map(ao_core::identity::address)
                            .collect(),
                    }
                })
                .collect(),
            has_more: page.has_more,
        })
    })
    .await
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
        stamps
            .entry(stamp.event_id)
            .or_default()
            .insert(stamp.ap_id);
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
async fn room_treaty(state: State<'_, AppState>, room_id: String) -> Result<TreatyView, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        let row = c
            .rooms()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|r| r.room_id == room)
            .ok_or_else(|| "no such room".to_string())?;
        let treaty =
            ao_core::treaty::Treaty::from_bytes(&row.treaty_raw).map_err(|e| e.to_string())?;
        let me = c.member();
        let mut members = Vec::with_capacity(treaty.members.len());
        for m in &treaty.members {
            // Display data comes from this client's own profile or a stored
            // contact card; the treaty itself carries no profiles (§3.5).
            let profile = c.member_profile(m.identity).map_err(|e| e.to_string())?;
            members.push(MemberView {
                address: ao_core::identity::address(&m.identity),
                display_name: profile
                    .as_ref()
                    .map(|p| p.display_name.clone())
                    .unwrap_or_default(),
                avatar: avatar_view(profile.as_ref().and_then(|p| p.avatar.as_ref())),
                role: match m.role {
                    ao_core::treaty::ROLE_OWNER => "owner",
                    ao_core::treaty::ROLE_ADMIN => "admin",
                    ao_core::treaty::ROLE_OBSERVER => "observer",
                    _ => "member",
                },
                is_owner: m.role == ao_core::treaty::ROLE_OWNER,
                is_me: m.identity == me,
                joined_at: m.joined_at,
            });
        }
        Ok(TreatyView {
            room_id: hex(&room),
            name: treaty.room_name().to_owned(),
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
            members,
        })
    })
    .await
}

#[tauri::command]
async fn room_devices(
    state: State<'_, AppState>,
    room_id: String,
) -> Result<Vec<DeviceView>, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        let me = c.device_id();
        let rows = c.room_devices(room).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(rows.len());
        for d in rows {
            let profile = c.member_profile(d.member).map_err(|e| e.to_string())?;
            out.push(DeviceView {
                member: ao_core::identity::address(&d.member),
                display_name: profile
                    .as_ref()
                    .map(|p| p.display_name.clone())
                    .unwrap_or_default(),
                avatar: avatar_view(profile.as_ref().and_then(|p| p.avatar.as_ref())),
                device: hex(&d.device),
                hint: d.hint.as_ref().map(|h| hex(h)),
                has_key_package: d.key_package.is_some(),
                is_current: d.device == me,
            });
        }
        Ok(out)
    })
    .await
}

#[tauri::command]
async fn announce_device(state: State<'_, AppState>, room_id: String) -> Result<SendView, String> {
    let room = key32(&room_id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.announce_device(room, now).map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

#[tauri::command]
async fn add_device(
    state: State<'_, AppState>,
    room_id: String,
    device: String,
) -> Result<SendView, String> {
    let room = key32(&room_id)?;
    let device = key32(&device)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c.add_device(room, device, now).map_err(|e| e.to_string())?;
        Ok(send_view(&out))
    })
    .await
}

#[tauri::command]
async fn remove_identity(
    state: State<'_, AppState>,
    room_id: String,
    address: String,
) -> Result<RemovalView, String> {
    let room = key32(&room_id)?;
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = c
            .remove_identity(room, member, now)
            .map_err(|e| e.to_string())?;
        Ok(RemovalView {
            devices: out.devices.iter().map(|d| hex(d)).collect(),
            leaves: out.leaves,
            outcome: send_view(&out.outcome),
        })
    })
    .await
}

#[tauri::command]
async fn invite_link(
    state: State<'_, AppState>,
    room_id: Option<String>,
    ttl: u64,
) -> Result<String, String> {
    let room = match room_id {
        Some(id) => Some(key32(&id)?),
        None => None,
    };
    submit(state.worker.clone(), move |c| {
        let hints = c.home_aps().map_err(|e| e.to_string())?;
        if hints.is_empty() {
            return Err("先设置接入点".into());
        }
        let kind = if room.is_some() { 2 } else { 1 };
        let now = c.now();
        let ttl = if ttl == 0 { 86_400 } else { ttl };
        c.invite_link(kind, room, &hints, ttl, now)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
async fn outbox_items(state: State<'_, AppState>) -> Result<Vec<OutboxView>, String> {
    submit(state.worker.clone(), |c| {
        Ok(c.outbox()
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
    })
    .await
}

#[tauri::command]
async fn home_ap_view(state: State<'_, AppState>) -> Result<Vec<ApView>, String> {
    let snap = state.worker.snapshot();
    Ok(snap
        .home_aps
        .into_iter()
        .map(|row| {
            let hint = ao_core::hint::EndpointHint::from_bytes(&row.hint).ok();
            let urls: Vec<String> = hint
                .as_ref()
                .map(|hint| hint.http.clone())
                .unwrap_or_default();
            let host = urls
                .first()
                .and_then(|url| ao_runtime::http::url_host(url))
                .unwrap_or_default();
            ApView {
                ap_id: hex(&row.ap_id.unwrap_or([0; 32])),
                hint: hex(&row.hint),
                host,
                urls,
            }
        })
        .collect())
}

#[tauri::command]
async fn contact_detail(
    state: State<'_, AppState>,
    address: String,
) -> Result<ContactDetail, String> {
    let member = ao_core::identity::parse_address(&address).map_err(|e| e.to_string())?;
    submit(state.worker.clone(), move |c| {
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
    })
    .await
}

// ---------------------------------------------------------- join approvals

/// Pending join presentations. With `roomId` empty the shell asks every room
/// and merges; access points that cannot be reached contribute nothing, so an
/// offline room never becomes an error row in the panel.
#[tauri::command]
async fn pending_joins(
    state: State<'_, AppState>,
    room_id: Option<String>,
) -> Result<Vec<PendingJoinView>, String> {
    let room = match room_id {
        Some(id) if !id.trim().is_empty() => Some(key32(&id)?),
        _ => None,
    };
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let rows = match room {
            Some(room) => c.pending_joins(room, now).map_err(|e| e.to_string())?,
            None => c.pending_joins_all(now).map_err(|e| e.to_string())?,
        };
        Ok(rows
            .into_iter()
            .map(|r| PendingJoinView {
                request_id: hex(&r.request_id),
                room_id: hex(&r.room_id),
                requester: ao_core::identity::address(&r.requester),
                display_name: r.display_name,
                avatar: avatar_view(r.avatar.as_ref()),
                created_at: r.created_at,
                inviter: r.inviter.map(|m| ao_core::identity::address(&m)),
                state: join_state_name(r.state),
            })
            .collect())
    })
    .await
}

#[tauri::command]
async fn approve_join(
    state: State<'_, AppState>,
    room_id: String,
    request_id: String,
) -> Result<JoinDecisionView, String> {
    join_decision(state, room_id, request_id, true).await
}

#[tauri::command]
async fn reject_join(
    state: State<'_, AppState>,
    room_id: String,
    request_id: String,
) -> Result<JoinDecisionView, String> {
    join_decision(state, room_id, request_id, false).await
}

async fn join_decision(
    state: State<'_, AppState>,
    room_id: String,
    request_id: String,
    approve: bool,
) -> Result<JoinDecisionView, String> {
    let room = key32(&room_id)?;
    let request = key32(&request_id)?;
    submit(state.worker.clone(), move |c| {
        let now = c.now();
        let out = if approve {
            c.approve_join(room, request, now)
        } else {
            c.reject_join(room, request, now)
        }
        .map_err(|e| e.to_string())?;
        Ok(JoinDecisionView {
            accepted: out.accepted,
            attempted: out.attempted,
            rejected: out.rejected,
            state: join_state_name(out.state),
        })
    })
    .await
}

// ------------------------------------------------------------------- misc

/// One poll for a UI that wants everything at once: identity plus the lists the
/// periodic refresh reads, assembled from a single snapshot read.
#[tauri::command]
async fn snapshot(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let snap = state.worker.snapshot();
    let contacts: Vec<ContactView> = snap
        .contacts
        .into_iter()
        .map(|item| ContactView {
            address: ao_core::identity::address(&item.member),
            display_name: item.display_name,
            avatar: item.avatar.map(|a| AvatarView {
                object_hash_hex: hex(&a.object_hash),
                mime: a.mime,
                size: a.size,
            }),
            endpoints: item.endpoints,
        })
        .collect();
    let rooms: Vec<RoomView> = snap
        .rooms
        .into_iter()
        .map(|r| RoomView {
            room_id: hex(&r.room_id),
            name: r.name,
            epoch: r.epoch,
            archived: r.archived,
            owner: ao_core::identity::address(&r.owner),
            owner_is_me: r.owner_is_me,
            members: r.members,
        })
        .collect();
    Ok(serde_json::json!({
        "identity": {
            "address": snap.identity.address,
            "member": hex(&snap.identity.member),
            "device": hex(&snap.identity.device),
            "display_name": snap.identity.display_name,
            "avatar": snap.identity.avatar.map(|a| AvatarView {
                object_hash_hex: hex(&a.object_hash),
                mime: a.mime,
                size: a.size,
            }),
        },
        "contacts": contacts,
        "rooms": rooms,
        "outbox_len": snap.outbox_len,
    }))
}

#[tauri::command]
async fn outbox_len(state: State<'_, AppState>) -> Result<u64, String> {
    Ok(state.worker.snapshot().outbox_len)
}

#[tauri::command]
async fn app_data_dir(app: tauri::AppHandle) -> Result<String, String> {
    app.path()
        .app_data_dir()
        .map(|p| p.display().to_string())
        .map_err(|e| e.to_string())
}

/// Reveal the app data directory in the platform file manager. The backup page
/// already prints the path; this is the "take me there" action behind it.
#[tauri::command]
async fn open_data_dir(app: tauri::AppHandle) -> Result<String, String> {
    let path = app.path().app_data_dir().map_err(|e| e.to_string())?;
    // A first launch may ask before the client created its database.
    std::fs::create_dir_all(&path).map_err(|e| format!("无法创建应用数据目录：{e}"))?;
    open_in_file_manager(&path).map_err(|e| format!("无法打开文件管理器：{e}"))?;
    Ok(path.display().to_string())
}

fn open_in_file_manager(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    let program = "explorer.exe";
    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(all(unix, not(target_os = "macos")))]
    let program = "xdg-open";
    std::process::Command::new(program)
        .arg(path)
        .spawn()
        .map(|_| ())
}

/// What `export_room` wrote: the path the settings page prints, how many
/// entries the file holds, and how many of them could not be decrypted.
#[derive(Serialize)]
struct ExportView {
    path: String,
    entries: usize,
    /// Sealed history this device cannot open. Always 0 for the raw JSON dump,
    /// which writes ciphertext as hex rather than pretending to read it.
    undecrypted: usize,
}

/// Write a room's history under the app data directory, in the format the
/// window asked for.
///
/// `json` is the machine dump and is unchanged: `writer`/`seq`/`kind`/`raw`
/// hex, treaty bytes, no key material. `markdown` and `txt` are readable
/// documents — authors named, sealed bodies opened through the client's own
/// decrypt path, an un-openable entry kept as 「[无法解密的历史消息]」 — named
/// after the room and the export day.
#[tauri::command]
async fn export_room(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    room_id: String,
    format: Option<String>,
    tz_offset_minutes: Option<i32>,
) -> Result<ExportView, String> {
    let room = key32(&room_id)?;
    let requested = format.unwrap_or_default();
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("exports");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    if requested.trim().is_empty() || requested.trim().eq_ignore_ascii_case("json") {
        let (treaty_raw, events, now) = submit(state.worker.clone(), move |c| {
            let row = c
                .rooms()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|r| r.room_id == room)
                .ok_or_else(|| "no such room".to_string())?;
            let events = c.room_events(room, 4096).map_err(|e| e.to_string())?;
            Ok((row.treaty_raw, events, c.now()))
        })
        .await?;
        let body = serde_json::json!({
            "exported_at": now,
            "room_id": hex(&room),
            "treaty": hex(&treaty_raw),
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
        let path = dir.join(format!("{}-{}.json", hex(&room)[..16].to_string(), now));
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        return Ok(ExportView {
            path: path.display().to_string(),
            entries: events.len(),
            undecrypted: 0,
        });
    }

    let export =
        ExportFormat::parse(&requested).ok_or_else(|| format!("未知的导出格式：{requested}"))?;
    // The reader's own clock, not this process's idea of UTC: the window knows
    // the offset, the core has no timezone.
    let tz_offset_minutes = tz_offset_minutes.unwrap_or(0);
    let (room_name, rows, now) = submit(state.worker.clone(), move |c| {
        let row = c
            .rooms()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|r| r.room_id == room)
            .ok_or_else(|| "no such room".to_string())?;
        // §6.1 misc key 2: the room's shared name, empty when unnamed. The
        // document falls back to its own label for that case.
        let room_name = ao_core::treaty::Treaty::from_bytes(&row.treaty_raw)
            .map(|treaty| treaty.room_name().to_owned())
            .unwrap_or_default();
        let rows = c.room_export(room, 4096).map_err(|e| e.to_string())?;
        Ok((room_name, rows, c.now()))
    })
    .await?;
    let doc = ExportDoc {
        room_name,
        exported_at: now,
        tz_offset_minutes,
        rows,
    };
    let path = dir.join(doc.file_name(export));
    std::fs::write(&path, doc.render(export)).map_err(|e| e.to_string())?;
    Ok(ExportView {
        path: path.display().to_string(),
        entries: doc.rows.len(),
        undecrypted: doc.undecrypted(),
    })
}

/// Reveal the export directory. The settings page prints the path the export
/// returned; this is the 「打开目录」 action behind it.
#[tauri::command]
async fn open_exports_dir(app: tauri::AppHandle) -> Result<String, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("exports");
    std::fs::create_dir_all(&dir).map_err(|e| format!("无法创建导出目录：{e}"))?;
    open_in_file_manager(&dir).map_err(|e| format!("无法打开文件管理器：{e}"))?;
    Ok(dir.display().to_string())
}

/// One `CoreEvent` as the window sees it. The payload is deliberately plain
/// JSON: the UI only needs the kind, the queued row id and the event id, not
/// the protocol types.
fn core_event_json(event: &ao_client_core::CoreEvent) -> serde_json::Value {
    use ao_client_core::CoreEvent;
    match event {
        CoreEvent::Delivered { event_id, local_id } => serde_json::json!({
            "type": "delivered",
            "event_id": hex(event_id),
            "local_id": local_id,
        }),
        CoreEvent::OutboxRetry {
            local_id,
            attempts,
            next_try_at,
        } => serde_json::json!({
            "type": "outbox_retry",
            "local_id": local_id,
            "attempts": attempts,
            "next_try_at": next_try_at,
        }),
        CoreEvent::OutboxFailed { local_id, attempts } => serde_json::json!({
            "type": "outbox_failed",
            "local_id": local_id,
            "attempts": attempts,
        }),
        CoreEvent::Received {
            writer,
            seq,
            kind,
            room,
        } => serde_json::json!({
            "type": "received",
            "writer": hex(writer),
            "seq": seq,
            "kind": kind,
            "room": room.map(|r| hex(&r)),
        }),
        CoreEvent::RoomFinalized {
            room_id,
            event_id,
            aps,
        } => serde_json::json!({
            "type": "room_finalized",
            "room_id": hex(room_id),
            "event_id": hex(event_id),
            "aps": aps.iter().map(|a| hex(a)).collect::<Vec<_>>(),
        }),
    }
}

// ── shell integration ───────────────────────────────────────────────────────
//
// Everything below is the difference between "a web page in a frame" and "an
// app": the window is created hidden and only shown once the frontend has
// painted, WebView2's browser affordances are switched off at the host level,
// the process is single-instance, the window remembers its place, and the
// notification area carries an icon.

/// Label of the one window (`tauri.conf.json` → `app.windows[0].label`).
const MAIN_WINDOW: &str = "main";

/// Id of the notification-area icon (`TrayIconBuilder::with_id`).
const TRAY_ID: &str = "aoao-tray";

/// Extra key a toast carries so a click can name the conversation it came from.
/// The notification plugin hands the payload back on `tap`; without a key the
/// shell can only raise the window.
const NOTIFY_SESSION: &str = "aoao.session";

/// Set once the window has been shown by anyone — `ui_ready`, the fallback
/// timer, the tray, a second launch. The fallback reads it so a slow boot does
/// not get its window re-shown (and re-focused) under the user five seconds in.
static WINDOW_SHOWN: AtomicBool = AtomicBool::new(false);

/// «退出» was chosen in the notification area. The close hook hides the window
/// instead of exiting, so an explicit quit has to say so first.
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Settings → «关闭窗口时退出应用». Off by default: closing hides the window to
/// the notification area and the maintenance loop keeps running, which is what
/// turns the client into a resident notification centre.
static QUIT_ON_CLOSE: AtomicBool = AtomicBool::new(false);

/// Show and focus the main window. Safe from any thread: Tauri marshals window
/// calls onto the UI thread.
fn reveal_main(app: &tauri::AppHandle) {
    WINDOW_SHOWN.store(true, Ordering::SeqCst);
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        // A tray click on a minimised window must un-minimise; `show` alone
        // leaves it in the taskbar.
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// `ui_ready`: the frontend's first frame is on screen.
///
/// The window exists from launch but is hidden (`visible: false`), so WebView2's
/// white first paint never reaches the display — the user sees the dark window
/// background from `backgroundColor`, then the app. This is the only way the UI
/// asks to be shown; the 5 s fallback in `main` covers a frontend that never
/// gets this far.
#[tauri::command]
fn ui_ready(app: tauri::AppHandle) {
    reveal_main(&app);
}

/// Local notification preferences from the window: which rooms are muted.
///
/// Mute is a display preference owned by the surface (it is stored in the
/// window's preferences and needs no protocol write); the maintenance thread
/// cannot read `localStorage`, so the window pushes a copy here on start and
/// whenever a switch moves. In memory only — the surface is the store of record.
///
/// `quiet_hours` is accepted so the window can send its whole preference object
/// in one call. The shell does not apply a quiet window yet (the surface offers
/// none), so the value is ignored rather than half-honoured.
#[tauri::command]
async fn set_notification_prefs(
    state: State<'_, AppState>,
    muted_rooms: Vec<String>,
    quiet_hours: Option<serde_json::Value>,
) -> Result<(), String> {
    let mut muted = Vec::with_capacity(muted_rooms.len());
    for id in &muted_rooms {
        muted.push(key32(id)?);
    }
    let _ = quiet_hours;
    *state.notify.lock().unwrap_or_else(|e| e.into_inner()) =
        ao_client_core::notify::NotificationPrefs::new(muted);
    Ok(())
}

/// The window's unread total (unread messages on this device). The shell only
/// renders it: the badge, the title fallback and the notification-area tooltip.
#[tauri::command]
async fn set_unread_total(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    n: u64,
) -> Result<(), String> {
    // A refresh loop re-renders the same number every few seconds; repainting
    // the title and the badge for it is pure churn.
    if state.unread.swap(n, Ordering::SeqCst) != n {
        apply_unread(&app, n);
    }
    Ok(())
}
/// Settings → «关闭窗口时退出应用». Off by default: a close hides the window to
/// the notification area and the process keeps receiving.
#[tauri::command]
async fn set_quit_on_close(enabled: bool) {
    QUIT_ON_CLOSE.store(enabled, Ordering::SeqCst);
}

/// Publish the unread total everywhere the desktop can show it.
///
/// Windows gets a taskbar overlay badge on the window; when that is not
/// available (another platform, an old host) the count moves into the window
/// title instead, so the number is never invisible. Either way the
/// notification-area tooltip names it, which is the only cue while the window
/// is hidden.
fn apply_unread(app: &tauri::AppHandle, count: u64) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        // Windows carries the count on the taskbar badge; elsewhere, and when
        // the badge is refused, the title does.
        #[cfg(windows)]
        let badged = window
            .set_overlay_icon((count > 0).then(|| badge_icon(count)))
            .is_ok();
        #[cfg(not(windows))]
        let badged = false;
        let title = if badged {
            ao_client_core::notify::SURFACE_NAME.to_string()
        } else {
            ao_client_core::notify::unread_title(count)
        };
        if let Err(e) = window.set_title(&title) {
            eprintln!("title: {e}");
        }
    }
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(ao_client_core::notify::unread_tooltip(count)));
    }
}

/// Taskbar overlay badge for the unread count: a blue disc with the number in
/// white, «99+» beyond ninety-nine.
///
/// The digits are drawn rather than shipped as images because the label changes
/// with every message; a small 3×5 bitmap font is all a 32 px sticker needs.
#[cfg(windows)]
fn badge_icon(count: u64) -> tauri::image::Image<'static> {
    let label = if count > 99 {
        "99+".to_string()
    } else {
        count.to_string()
    };
    let (rgba, size) = badge_pixels(&label);
    tauri::image::Image::new_owned(rgba, size, size)
}

/// Pixels of [`badge_icon`]: a `SIZE`×`SIZE` RGBA disc with the label's glyphs
/// scaled to fit and centred. Corners stay transparent so the badge sits on the
/// taskbar like a sticker rather than a square tile.
#[cfg(windows)]
fn badge_pixels(label: &str) -> (Vec<u8>, u32) {
    const SIZE: u32 = 32;
    const BADGE: [u8; 4] = [0x2e, 0xa6, 0xff, 0xff];
    const INK: [u8; 4] = [0xff, 0xff, 0xff, 0xff];
    const GLYPH_W: u32 = 3;
    const GLYPH_H: u32 = 5;

    let mut px = vec![0u8; (SIZE * SIZE * 4) as usize];
    let centre = (SIZE as f32 - 1.0) / 2.0;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - centre;
            let dy = y as f32 - centre;
            // No anti-aliasing: at 16–32 px the badge is a sticker, not type.
            if dx * dx + dy * dy <= centre * centre {
                let i = ((y * SIZE + x) * 4) as usize;
                px[i..i + 4].copy_from_slice(&BADGE);
            }
        }
    }

    let glyphs: Vec<[u8; 5]> = label.chars().filter_map(glyph).collect();
    if glyphs.is_empty() {
        return (px, SIZE);
    }
    // Glyphs sit on a 4 px pitch (3 px ink, 1 px gap); scale up to the disc
    // leaving a 4 px margin on each side.
    let pitch = glyphs.len() as u32 * 4 - 1;
    let scale = ((SIZE - 8) / pitch).clamp(1, 6);
    let ox = (SIZE - pitch * scale) / 2;
    let oy = (SIZE - GLYPH_H * scale) / 2;
    for (n, rows) in glyphs.iter().enumerate() {
        for (row, bits) in rows.iter().enumerate() {
            for col in 0..GLYPH_W {
                if bits & (0b100 >> col) == 0 {
                    continue;
                }
                for sy in 0..scale {
                    for sx in 0..scale {
                        let x = ox + (n as u32 * 4 + col) * scale + sx;
                        let y = oy + row as u32 * scale + sy;
                        if x >= SIZE || y >= SIZE {
                            continue;
                        }
                        let i = ((y * SIZE + x) * 4) as usize;
                        px[i..i + 4].copy_from_slice(&INK);
                    }
                }
            }
        }
    }
    (px, SIZE)
}

/// 3×5 glyph rows, bit 2 = leftmost column. Only the characters a count uses.
#[cfg(windows)]
fn glyph(ch: char) -> Option<[u8; 5]> {
    let rows = match ch {
        '0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        '1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        '2' => [0b111, 0b001, 0b111, 0b100, 0b111],
        '3' => [0b111, 0b001, 0b111, 0b001, 0b111],
        '4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        '5' => [0b111, 0b100, 0b111, 0b001, 0b111],
        '6' => [0b111, 0b100, 0b111, 0b101, 0b111],
        '7' => [0b111, 0b001, 0b010, 0b010, 0b010],
        '8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        '9' => [0b111, 0b101, 0b111, 0b001, 0b111],
        '+' => [0b000, 0b010, 0b111, 0b010, 0b000],
        _ => return None,
    };
    Some(rows)
}

/// Switch off the browser tells at the WebView2 host level.
///
/// A JS `contextmenu` handler only hides the menu *after* the page has loaded
/// and leaves F5 / Ctrl+R / Ctrl+P / Ctrl+F / Ctrl+wheel zoom working; these are
/// `ICoreWebView2Settings` flags, so the WebView2 host itself stops handling
/// them and the page never sees the keystroke. The frontend implements whatever
/// shortcuts it wants.
#[cfg(windows)]
fn harden_webview(window: &tauri::WebviewWindow) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Settings3, ICoreWebView2Settings6,
    };
    use windows_core::Interface;

    let _ = window.with_webview(|webview| {
        // Called on the UI thread; WebView2 COM must be driven from there.
        let controller = webview.controller();
        unsafe {
            // `Settings` hangs off the webview, not the controller.
            let core = match controller.CoreWebView2() {
                Ok(core) => core,
                Err(e) => {
                    eprintln!("webview2: ICoreWebView2Controller::CoreWebView2 failed: {e}");
                    return;
                }
            };
            let settings = match core.Settings() {
                Ok(settings) => settings,
                Err(e) => {
                    eprintln!("webview2: ICoreWebView2::Settings failed: {e}");
                    return;
                }
            };
            let apply = |name: &str, result: windows_core::Result<()>| {
                if let Err(e) = result {
                    eprintln!("webview2: {name} failed: {e}");
                }
            };

            // Right click: no "back / reload / save image as / inspect" menu.
            apply(
                "AreDefaultContextMenusEnabled",
                settings.SetAreDefaultContextMenusEnabled(false),
            );
            // Ctrl+wheel / pinch zoom: this is a desktop layout, it must not
            // scale like a page.
            apply(
                "IsZoomControlEnabled",
                settings.SetIsZoomControlEnabled(false),
            );
            // No link target / loading URL in the bottom-left corner.
            apply("IsStatusBarEnabled", settings.SetIsStatusBarEnabled(false));
            // F5, Ctrl+R, Ctrl+P, Ctrl+F, Ctrl+Shift+I… are browser keys. This
            // lives on Settings3 (every runtime since WebView2 1.0.864); if a
            // machine has an older runtime the cast fails and only this switch
            // is skipped instead of the whole block.
            if let Ok(s3) = settings.cast::<ICoreWebView2Settings3>() {
                apply(
                    "AreBrowserAcceleratorKeysEnabled",
                    s3.SetAreBrowserAcceleratorKeysEnabled(false),
                );
            }
            // Touchpad two-finger "back" is the last browser gesture left
            // (Settings6; skipped on a runtime older than 1.0.1518).
            if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
                apply(
                    "IsSwipeNavigationEnabled",
                    s6.SetIsSwipeNavigationEnabled(false),
                );
            }
            // DevTools: off in release, on in debug — a dev build without an
            // inspector is worse than a browser.
            apply(
                "AreDevToolsEnabled",
                settings.SetAreDevToolsEnabled(cfg!(debug_assertions)),
            );
        }
    });
}

/// Non-Windows builds (the Linux `cargo check` type gate) have no WebView2; the
/// call site stays identical.
#[cfg(not(windows))]
fn harden_webview(_window: &tauri::WebviewWindow) {}

/// Notification-area icon: «打开 aoao» and «退出», nothing else.
///
/// Closing the window no longer exits the process: the client stays resident so
/// a message that arrives while the window is closed still toasts and still
/// moves the unread count, and this icon is the way back.
fn install_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "打开 aoao", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;

    // The ICO is embedded: the tray stays correct when the exe is copied out of
    // its bundle directory.
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/icon.ico"))?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip(ao_client_core::notify::SURFACE_NAME)
        .menu(&menu)
        // Windows would otherwise open the menu on a left click; here the left
        // click means "show me the app" and the right click opens the menu.
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => reveal_main(app),
            "quit" => {
                // The close hook would hide the window; an explicit quit must
                // reach the exit path, so say so before asking to exit.
                QUIT_REQUESTED.store(true, Ordering::SeqCst);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                reveal_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

/// The conversation a toast belongs to, named the way the window names sessions
/// (`room` by room id, `contact` by the peer's address). A click emits it as
/// `aoao://open-session`; without one the shell can only raise the window.
#[derive(Clone, Debug, Serialize)]
struct SessionTarget {
    kind: &'static str,
    id: String,
}

/// Which conversation each `Received` event belongs to, in the window's session
/// terms.
///
/// A room event names its room, which is exactly the window's session id. A
/// direct event carries only the signing device key, so the peer comes from the
/// event itself: the newest direct rows are decoded once per pass and matched by
/// `(writer, seq)`. A miss is allowed — the click then just reveals the window.
fn session_targets(
    c: &mut Client,
    events: &[ao_client_core::CoreEvent],
) -> Vec<Option<SessionTarget>> {
    use ao_client_core::CoreEvent;

    let mut direct: Option<HashMap<([u8; 32], u64), Option<SessionTarget>>> = None;
    let mut out = Vec::with_capacity(events.len());
    for event in events {
        let CoreEvent::Received {
            writer, seq, room, ..
        } = event
        else {
            out.push(None);
            continue;
        };
        if let Some(id) = room {
            out.push(Some(SessionTarget {
                kind: "room",
                id: hex(id),
            }));
            continue;
        }
        let map = direct.get_or_insert_with(|| {
            let me = c.member();
            let mut map = HashMap::new();
            for row in c.recent(64).unwrap_or_default() {
                if row.room.is_some() {
                    continue;
                }
                let peer = ao_core::event::decode(&row.raw)
                    .ok()
                    .and_then(|decoded| direct_peer(c, &decoded.event, me));
                map.insert(
                    (row.writer, row.seq),
                    peer.map(|p| SessionTarget {
                        kind: "contact",
                        id: ao_core::identity::address(&p),
                    }),
                );
            }
            map
        });
        out.push(map.get(&(*writer, *seq)).cloned().flatten());
    }
    out
}

/// One OS toast for an inbound message — only when the window is not already in
/// front of the user, the conversation is not muted and the pass is not the
/// launch catch-up (the rule itself lives in `ao_client_core::notify`).
///
/// Privacy default: the title is the sender's verified nickname («群聊消息» for
/// a room event, «新消息» for a sender that is not a known contact) and the body
/// is one fixed line. No message text and no sender address: a lock-screen peek
/// must not leak a conversation.
fn notify_inbound(
    app: &tauri::AppHandle,
    worker: &Worker,
    event: &ao_client_core::CoreEvent,
    target: Option<SessionTarget>,
    catch_up: bool,
) {
    use ao_client_core::CoreEvent;

    // `Received` is the only CoreEvent that means "a message arrived": `tick`
    // emits it per accepted inbound event. `Delivered`/`OutboxRetry`/
    // `OutboxFailed` are about mail we sent, `RoomFinalized` is a membership
    // change.
    let CoreEvent::Received { writer, room, .. } = event else {
        return;
    };

    // A focused window means the user is already looking at the conversation; a
    // muted conversation was switched off on this device; the first completed
    // pass after launch drains the backlog that arrived while the app was
    // closed and must not toast it.
    let focused = app
        .get_webview_window(MAIN_WINDOW)
        .and_then(|window| window.is_focused().ok())
        .unwrap_or(false);
    let muted = app
        .state::<AppState>()
        .notify
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_muted(room.as_ref());
    if !ao_client_core::notify::decide_notify(focused, muted, catch_up) {
        return;
    }

    // A room event is titled with the room's shared name (§6.1 misc key 2) and
    // falls back to the neutral line only while the room is unnamed. The name
    // comes from the published snapshot, which costs no worker round-trip — the
    // maintenance thread must never queue behind a network pull. A direct event
    // is named from the same snapshot.
    let title = if let Some(room_id) = room {
        let room_hex = hex(room_id);
        worker
            .snapshot()
            .rooms
            .iter()
            .find(|r| hex(&r.room_id) == room_hex)
            .map(|r| r.name.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "群聊消息".to_string())
    } else {
        let writer_hex = hex(writer);
        worker
            .snapshot()
            .contacts
            .iter()
            .find(|c| hex(&c.member) == writer_hex)
            .map(|c| c.display_name.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "新消息".to_string())
    };

    let mut builder = app
        .notification()
        .builder()
        .title(title)
        .body("收到一条新消息，打开 aoao 查看");
    // The plugin hands this payload back on a click; that is what lets the click
    // land in the conversation instead of just raising the window.
    if let Some(target) = &target {
        builder = builder.extra(NOTIFY_SESSION, target);
    }
    if let Err(e) = builder.show() {
        // A refused toast (do-not-disturb, an old Windows build) must not break
        // the maintenance loop.
        eprintln!("notification: {e}");
    }
}

/* ---- launch at login and in-app updates ------------------------------- */

/// Where a user whose build carries no signing key goes instead: the GitHub
/// Releases page that `tauri.conf.json` → `plugins.updater.endpoints` also reads.
/// One place, so the endpoint and the page cannot drift apart.
const UPDATE_RELEASE_PAGE: &str = "https://github.com/aoao-app/aoao/releases/latest";

/// Returned by `install_update` when this build carries no signing public key
/// (`plugins.updater.pubkey` empty). The surface matches on the code, not on
/// prose, so the message stays translatable.
const UPDATE_UNSIGNED: &str = "update:signature-not-configured";

/// File under the client data directory holding the local seconds of the last
/// successful daily check.
const UPDATE_CHECK_STAMP: &str = "update-check";

/// At most one automatic check per day.
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Launch-at-login state as the settings switch sees it.
#[derive(Serialize)]
struct AutostartView {
    /// What the OS reports after the call, not what was requested: a locked-down
    /// machine can refuse the registration, and the switch must show that.
    enabled: bool,
}

/// Read the launch-at-login switch.
///
/// The plugin owns the platform difference — a `Run` value under
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` on Windows, an XDG
/// autostart entry on Linux, a LaunchAgent plist on macOS — so this shell has no
/// `cfg` branch of its own to break on the other targets.
#[tauri::command]
async fn autostart_status(app: tauri::AppHandle) -> Result<AutostartView, String> {
    let enabled = app.autolaunch().is_enabled().map_err(|e| e.to_string())?;
    Ok(AutostartView { enabled })
}

/// Version this build runs. The update block shows it before the first check,
/// so it needs no network and cannot be a stale cached answer.
#[tauri::command]
async fn app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

/// Turn launch-at-login on or off. Disabling removes the registry value again,
/// which is why the switch is reversible rather than one-way.
#[tauri::command]
async fn set_autostart(app: tauri::AppHandle, enabled: bool) -> Result<AutostartView, String> {
    let manager = app.autolaunch();
    if enabled {
        manager.enable().map_err(|e| e.to_string())?;
    } else {
        manager.disable().map_err(|e| e.to_string())?;
    }
    let enabled = manager.is_enabled().map_err(|e| e.to_string())?;
    Ok(AutostartView { enabled })
}

/// What `check_update` answers.
#[derive(Serialize, Clone)]
struct UpdateView {
    /// Version this build runs, from the Tauri package info (a release build is
    /// compiled with the release tag's version).
    current: String,
    available: bool,
    version: Option<String>,
    notes: Option<String>,
    /// False when the build has no signing public key: the download could not
    /// be verified, so the surface offers the release page instead of install.
    can_install: bool,
    /// True on Windows, where installing hands the update to the NSIS/MSI
    /// installer and ends this process (`tauri-plugin-updater`'s
    /// `install_inner`); the installer then relaunches the app because
    /// `restart_after_install` defaults to true. The surface must say that
    /// instead of offering a 「重启」 step that never runs. On Linux and macOS
    /// the bundle is patched in place and the call returns, so the running
    /// build stays the old one until `restart_app`.
    install_exits: bool,
    /// Where a manual download goes; always present, used by the no-key branch.
    release_page: String,
}

/// The signing public key this build carries (minisign, as base64 text).
///
/// Empty is a supported state, not a misconfiguration: a release built before
/// someone added the key must still start, still check, and still tell the user
/// a new version exists — it simply cannot install it in place. The key is not
/// code: it lives in `tauri.conf.json` so rotating it needs no rebuild of this
/// file's logic, and no private key material ever enters the repository (the
/// release workflow signs from `TAURI_SIGNING_PRIVATE_KEY` in repository
/// secrets).
fn updater_pubkey(app: &tauri::AppHandle) -> String {
    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|cfg| cfg.get("pubkey"))
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Ask the release endpoint whether a newer build exists. Downloads nothing.
async fn lookup_update(app: &tauri::AppHandle) -> Result<UpdateView, String> {
    let current = app.package_info().version.to_string();
    let can_install = !updater_pubkey(app).is_empty();
    let update = app
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| e.to_string())?;
    Ok(match update {
        Some(update) => UpdateView {
            current,
            available: true,
            version: Some(update.version.clone()),
            notes: update.body.clone(),
            can_install,
            install_exits: cfg!(windows),
            release_page: UPDATE_RELEASE_PAGE.to_string(),
        },
        None => UpdateView {
            current,
            available: false,
            version: None,
            notes: None,
            can_install,
            install_exits: cfg!(windows),
            release_page: UPDATE_RELEASE_PAGE.to_string(),
        },
    })
}

/// Manual check behind the settings button. A failure is returned so the button
/// can say so; the automatic check below swallows it instead.
#[tauri::command]
async fn check_update(app: tauri::AppHandle) -> Result<UpdateView, String> {
    lookup_update(&app).await
}

/// Download, verify and install the announced update.
///
/// The signature is verified by the plugin against `plugins.updater.pubkey`
/// before anything is installed.
///
/// What happens afterwards is platform-specific and the surface is told via
/// `UpdateView::install_exits`: on Windows the plugin launches the installer and
/// ends this process (`Update::install_inner`), and because
/// `restart_after_install` defaults to true the installer brings the app back up
/// when it is done — so this call never returns and nothing here restarts the
/// app. On Linux and macOS the bundle is replaced in place and the call returns
/// with the old build still running, which is what the 「重启」 button is for.
///
/// `Ok(false)` means the endpoint no longer offers an update (the release was
/// withdrawn between the check and this call): nothing was installed, so the
/// surface must not claim one.
#[tauri::command]
async fn install_update(app: tauri::AppHandle) -> Result<bool, String> {
    if updater_pubkey(&app).is_empty() {
        return Err(UPDATE_UNSIGNED.to_string());
    }
    let updater = app.updater().map_err(|e| e.to_string())?;
    let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    update
        .download_and_install(|_chunk, _total| {}, || {})
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Restart into the freshly installed build. Only the 「重启」 button calls this.
#[tauri::command]
async fn restart_app(app: tauri::AppHandle) -> Result<(), String> {
    app.restart()
}

/// One update check per day at most, off the launch path.
///
/// Failure is silent by design: no release yet (404), an offline machine or a
/// proxy that eats GitHub must not interrupt someone who only wanted to read
/// mail. The reason still reaches the debug log via `eprintln!`, and the stamp is
/// written only after a lookup that actually reached the endpoint, so a launch
/// that was offline retries next time instead of waiting a day.
fn spawn_daily_update_check(app: tauri::AppHandle, data_dir: PathBuf) {
    let spawned = std::thread::Builder::new()
        .name("aoao-update-check".into())
        .spawn(move || {
            // The first pass and the window get the network first: an update
            // check must never slow a launch down.
            std::thread::sleep(Duration::from_secs(15));
            let stamp = data_dir.join(UPDATE_CHECK_STAMP);
            let last = std::fs::read_to_string(&stamp)
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let now = unix_now();
            if now.saturating_sub(last) < UPDATE_CHECK_INTERVAL.as_secs() {
                return;
            }
            match tauri::async_runtime::block_on(lookup_update(&app)) {
                Ok(view) => {
                    let _ = std::fs::write(&stamp, now.to_string());
                    if view.available {
                        let _ = app.emit("aoao://update-available", view);
                    }
                }
                Err(e) => eprintln!("update check: {e}"),
            }
        });
    if let Err(e) = spawned {
        eprintln!("update check thread: {e}");
    }
}

fn main() {
    tauri::Builder::default()
        // Single instance first, as the plugin requires: a second launch reaches
        // the running process through this callback (which focuses the existing
        // window) and then exits, instead of opening a second client over the
        // same SQLite file.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            reveal_main(app);
        }))
        // Window size / position / maximised state, restored per label.
        // Flags are explicit on purpose: `StateFlags::all()` also restores
        // VISIBLE, which would put the window on screen before `ui_ready` and
        // bring the white flash back.
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::SIZE
                        | tauri_plugin_window_state::StateFlags::POSITION
                        | tauri_plugin_window_state::StateFlags::MAXIMIZED,
                )
                .build(),
        )
        // Windows toasts. Desktop needs no permission prompt; the capability
        // still carries `notification:default` for the web-facing commands.
        .plugin(tauri_plugin_notification::init())
        // Native file picker / save dialog and the OS "open with" action. Both
        // are driven from Rust commands, so the window gains no filesystem
        // permission of its own.
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        // Launch at login and in-app updates from GitHub Releases. Both are
        // driven from Rust commands only, so the window gains no plugin
        // permission of its own and the capability list stays as narrow as it
        // was.
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_updater::Builder::new().build())
        // Closing the window hides it to the notification area instead of
        // ending the process: the maintenance loop stays up, so mail that
        // arrives while the window is closed still toasts and still moves the
        // unread count. «退出» in the notification area sets `QUIT_REQUESTED`
        // first, and the settings switch sets `QUIT_ON_CLOSE`.
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if QUIT_REQUESTED.load(Ordering::SeqCst) || QUIT_ON_CLOSE.load(Ordering::SeqCst) {
                    return;
                }
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(|app| {
            let dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("app data dir: {e}"))?;
            std::fs::create_dir_all(&dir)?;
            let client = ao_client_native::open_native(&dir.join("client.db"), &dir.join("keys"))
                .map_err(|e| format!("open client: {e}"))?;

            // One owner for the client; the window only ever sees the worker.
            let worker = Arc::new(Worker::spawn(client));
            // Connection state lives beside the worker so `runtime_status` can
            // answer without queueing behind a network pass.
            let runtime = Arc::new(Mutex::new(RuntimeStatus::default()));
            let update_dir = dir.clone();
            app.manage(AppState {
                worker: worker.clone(),
                runtime: runtime.clone(),
                notify: Arc::new(Mutex::new(
                    ao_client_core::notify::NotificationPrefs::default(),
                )),
                unread: Arc::new(AtomicU64::new(0)),
                data_dir: dir,
            });

            // Daily update check: its own thread, one lookup per day at most,
            // silent on failure. Nothing here touches the window's launch path.
            spawn_daily_update_check(app.handle().clone(), update_dir);

            // A click on a toast is the only way back into the conversation it
            // came from. The plugin reports a click only while an action
            // handler exists, so this is registered once at startup: raise the
            // window, then name the session the toast carried.
            let notify_handle = app.handle().clone();
            if let Err(e) = app.notification().on_action(move |performed| {
                if performed.action_id() != "tap" {
                    return;
                }
                reveal_main(&notify_handle);
                let target = performed
                    .notification()
                    .and_then(|n| n.extra().get(NOTIFY_SESSION))
                    .cloned();
                if let Some(target) = target {
                    let _ = notify_handle.emit("aoao://open-session", target);
                }
            }) {
                eprintln!("notification actions: {e}");
            }

            // The window was created hidden so WebView2's white first paint
            // never reaches the screen; `ui_ready` (or the fallback below) is
            // what puts it on screen.
            if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
                harden_webview(&window);
            }
            // A missing tray (odd shell, locked-down desktop) must not stop the
            // client from starting; the window is still the primary surface.
            if let Err(e) = install_tray(app.handle()) {
                eprintln!("tray: {e}");
            }

            // Fallback: a frontend that throws before it calls `ui_ready` would
            // leave a hidden process that looks exactly like a hung one. Show
            // the window after 5 s regardless. `WINDOW_SHOWN` keeps this from
            // re-focusing a window the user already has.
            let fallback = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(5));
                if !WINDOW_SHOWN.load(Ordering::SeqCst) {
                    reveal_main(&fallback);
                }
            });

            // §4: the core owns no timers. This loop is the only network
            // cadence. It waits on the backoff delay, never overlaps a pass, and
            // the worker's serialisation means a queued write runs between
            // passes, not inside one.
            //
            // `tick`'s `CoreEvent`s are forwarded to the window: a queue that
            // entered the slow phase (`outbox_failed`) or a message that finally
            // went out (`delivered`) is something the UI must be able to show.
            let handle = app.handle().clone();
            let runtime_loop = runtime.clone();
            std::thread::spawn(move || {
                let mut backoff = Backoff::new(Duration::from_secs(2), Duration::from_secs(30));
                let maintenance = Maintenance::new();
                // The first completed pass is catch-up: it drains whatever
                // arrived while the app was closed. Toasting that backlog is
                // exactly the "12 notifications at launch" behaviour users mute
                // apps for, so notifications only start after it.
                let mut catch_up = true;
                loop {
                    std::thread::sleep(backoff.current());
                    // The job outlives this stack frame, so it gets its own copy
                    // of the catch-up flag rather than a borrow.
                    let catch_up_pass = catch_up;
                    let pass = maintenance.run_once(&worker, move |c| {
                        let now = c.now();
                        let member = c.member();
                        let events = c.tick(now).map_err(|e| e.to_string())?;
                        let (pulled_ok, error) = match c.pull(member, now) {
                            // `sources` counts access points that answered this
                            // pass. `Client::pull` folds every carrier failure
                            // into `sources == 0` and still returns `Ok`, so
                            // treating that as success kept the UI "online" and
                            // the retry loop at 2 s while every AP was down.
                            Ok(out) if out.sources > 0 => (true, None),
                            Ok(_) => (false, Some(NO_SOURCE_ERROR.to_string())),
                            Err(e) => (false, Some(e.to_string())),
                        };
                        // §5.6: acknowledge what the pass brought in. A receipt
                        // that reaches no access point waits in the outbox, so a
                        // reconnect flushes it without extra state here.
                        let _ = c.send_delivered_receipts(now);
                        // Which conversation each event belongs to, for the click
                        // path. A catch-up pass never toasts, so it pays nothing
                        // for this resolution.
                        let targets = if catch_up_pass {
                            vec![None; events.len()]
                        } else {
                            session_targets(c, &events)
                        };
                        // §5.6: typing has no push channel, so the pass that
                        // pulled it is what tells the surface. The whole map is
                        // re-emitted; a hint that went stale is simply gone.
                        let typing = typing_json(c);
                        Ok((events, targets, pulled_ok, error, typing))
                    });
                    match pass {
                        Ok(Some((events, targets, pulled_ok, error, typing))) => {
                            for (event, target) in events.iter().zip(targets) {
                                let _ = handle.emit("aoao://core-event", core_event_json(event));
                                notify_inbound(&handle, &worker, event, target, catch_up);
                            }
                            let _ = handle.emit("aoao://typing", typing);
                            runtime_loop
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record(pulled_ok, error);
                            backoff.settle(pulled_ok);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let _ = handle.emit(
                                "aoao://core-event",
                                serde_json::json!({"type": "maintenance_error", "error": e}),
                            );
                            runtime_loop
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record(false, Some(e));
                            backoff.settle(false);
                        }
                    }
                    catch_up = false;
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            runtime_status,
            identity_status,
            set_display_name,
            set_profile,
            my_card,
            add_contact,
            set_home_aps,
            list_contacts,
            send_message,
            send_card,
            pick_media,
            send_media,
            media_local_path,
            upload_avatar,
            avatar_local_path,
            set_room_avatar,
            open_local,
            open_url,
            add_member,
            remove_member,
            rename_room,
            accept_invite,
            join_room,
            grant_invite,
            attach_home_ap,
            bind_home_ap,
            import_identity,
            rotate_home_ap,
            finish_rotation,
            remove_home_ap,
            propose_session,
            session_state,
            pull_now,
            tick_now,
            recent_messages,
            search_messages,
            list_rooms,
            create_room,
            room_send,
            forward_message,
            room_pull,
            room_messages,
            room_treaty,
            mark_read,
            send_typing,
            typing_stop,
            typing_state,
            room_devices,
            announce_device,
            add_device,
            remove_identity,
            invite_link,
            outbox_items,
            home_ap_view,
            contact_detail,
            app_data_dir,
            open_data_dir,
            export_room,
            open_exports_dir,
            outbox_len,
            pending_joins,
            approve_join,
            reject_join,
            snapshot,
            // Shell: the window is hidden until the frontend says it has painted,
            // and these three carry the resident-notification state the window
            // owns (mute, unread, close behaviour).
            ui_ready,
            set_notification_prefs,
            set_unread_total,
            set_quit_on_close,
            // Launch at login and updates: the switch, the manual check, the
            // install and the restart that follows it.
            autostart_status,
            set_autostart,
            app_version,
            check_update,
            install_update,
            restart_app
        ])
        .run(tauri::generate_context!())
        .expect("tauri run");
}
