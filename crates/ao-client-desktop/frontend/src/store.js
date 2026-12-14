import { computed, reactive, shallowReactive, watch } from "vue";
import { LEGACY_TERMS, SYSTEM, T, setLanguage, WIRE } from "./terms.js";
import {
  PREFS_KEY,
  applyAppearance,
  normalizeAppearance,
  watchSystemTheme,
} from "./appearance.js";
import { TYPING_HOLD_MS, TYPING_THROTTLE_MS } from "./typing.js";
import { isOpenableUrl } from "./linkify.js";
import { selectionText } from "./selection.js";
import { avatarCacheKey, prepareAvatarFile } from "./avatar.js";
import { MEDIA_LIMIT_BYTES } from "./media.js";
import {
  mergeMessages,
  messageCursor,
  oldestFirst,
  pageHasMore,
  pageRows,
} from "./history.js";

/*
 * Single source of truth for the desktop surface.
 *
 * Only presentation preferences live in localStorage: local room titles, mute
 * flags, per-session read marks, local archive flags, notification preference,
 * the optional bio field and the last successful sync time. Everything else
 * (identity, contacts, rooms, outbox, members, pending requests) comes from the
 * IPC surface on every snapshot.
 *
 * Network calls never block rendering: sends echo a local bubble immediately,
 * selection changes render before history arrives, and a refresh that is
 * already running is skipped instead of queued.
 */

const CALL_TIMEOUT_MS = 8000;

function readPrefs() {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

const saved = readPrefs();
const asObject = (v) => (v && typeof v === "object" ? v : {});
// Theme, text size, bubble density and interface language, validated here so
// a stale or hand-edited record cannot leave the root without an attribute.
const appearance = normalizeAppearance(saved);

/// Domains offered as known choices in the server picker. The project's demo
/// entry is the only built-in one; everything else comes from bindings on this
/// device (current + recently used).
const KNOWN_AP_DOMAINS = ["home-lab.aoao.app"];
const RECENT_AP_LIMIT = 8;

export const prefs = reactive({
  roomNames: asObject(saved.roomNames),
  mutedRooms: asObject(saved.mutedRooms),
  lastReadAt: asObject(saved.lastReadAt),
  archivedRooms: asObject(saved.archivedRooms),
  // Room pictures this device chose. The protocol has no room avatar field
  // (§6.1), so this is a local label like a room note: `room id -> file under
  // the client's media directory`. Another member never sees it.
  roomAvatars: asObject(saved.roomAvatars),
  // Event ids the user hid on this device. They live in prefs because "delete"
  // is a local-only action: the message still exists on the wire and at other
  // members, it must just not come back after a restart.
  hiddenEvents: asObject(saved.hiddenEvents),
  bio: typeof saved.bio === "string" ? saved.bio : "",
  lastSyncAt: Number(saved.lastSyncAt || 0),
  // Domains that bound successfully on this device, newest first. Only used to
  // prefill the picker; `state.homeAps` stays the authoritative list.
  recentAps: Array.isArray(saved.recentAps)
    ? saved.recentAps.filter((host) => typeof host === "string" && host).slice(0, RECENT_AP_LIMIT)
    : [],
  // Identity address that once had a working server on this device. A user who
  // explicitly removes the last node must stay in the chat surface with an
  // offline notice, not be thrown back into the first-run server wizard.
  // Keyed by identity so importing another identity still gets the wizard.
  apBoundFor: typeof saved.apBoundFor === "string" ? saved.apBoundFor : "",
  // Shell behaviour: 「关闭窗口时退出应用」. Off means closing hides the window
  // to the notification area and the client keeps receiving — the resident
  // notification-centre default.
  quitOnClose: saved.quitOnClose === true,
  // Unsent composer text per conversation. A draft is not a message: it never
  // leaves this device and must not look like one, so it lives here and not in
  // the log.
  drafts: asObject(saved.drafts),
  // Pinned message per conversation: `{event_id, text, name, has_media, at}`.
  // The protocol has no pin, so this is this device's own bookmark — another
  // member never learns about it, and the bar is drawn from prefs only.
  pinned: asObject(saved.pinned),
  ...appearance,
});

export function savePrefs() {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  } catch {
    /* a full quota must not break sending */
  }
}

/* ---- appearance / language ------------------------------------------- */

/*
 * Every setter writes the value, applies it to the document root and persists
 * it, so the choice survives a reload without a second store. The root
 * attributes are what `style.css` keys off (theme palette, root font size,
 * transcript density); the language is applied by `setLanguage`, which swaps
 * the reactive dictionary every component reads.
 */

export function setThemePreference(theme) {
  prefs.theme = theme;
  applyAppearance(prefs);
  savePrefs();
}

export function setFontPreference(font) {
  prefs.font = font;
  applyAppearance(prefs);
  savePrefs();
}

export function setDensityPreference(density) {
  prefs.density = density;
  applyAppearance(prefs);
  savePrefs();
}

export function setLanguagePreference(code) {
  prefs.language = code;
  setLanguage(code);
  savePrefs();
}

// "Follow the system" has to keep following after boot: the OS can switch
// palettes while the window is open, and a stored `system` would otherwise be
// frozen at whatever the boot-time query said.
watchSystemTheme(
  () => prefs.theme === "system",
  (resolved) => {
    document.documentElement.dataset.theme = resolved;
  },
)

export const state = reactive({
  ready: false,
  // Set when `identity_status` could not be served at all: the surface then
  // shows the boot error page instead of an empty chat pane.
  bootError: "",
  identity: null,
  contacts: [],
  rooms: [],
  recent: [],
  outbox: [],
  outboxLen: 0,
  sendResults: {},
  deliveredEvents: {},
  lastBySession: {},
  // Same object as `prefs.hiddenEvents`, so hiding a message is persisted by
  // `savePrefs()` and restored on the next launch.
  hiddenEvents: prefs.hiddenEvents,
  selection: { kind: null, id: null },
  messages: [],
  messagesFor: null,
  // Older history is paged; `hasMore` says another page exists, `cursor`
  // anchors the next request (the oldest message on screen).
  messagesHasMore: false,
  messagesCursor: null,
  loadingEarlier: false,
  loadingMessages: false,
  optimistic: [],
  // The message the composer is answering (§5.2 key 4): set by the transcript's
  // 「回复」 action, cleared on send or cancel. Local-only state — the quote
  // itself rides in the next message's payload.
  replyTo: null,
  // One-shot request from a quote block to scroll to an event; the transcript
  // owns the DOM, so it is the one that resolves it.
  locate: null,
  view: "chat",
  settingsSection: "profile",
  drawer: { open: false, loading: false, treaty: null, pending: [] },
  dialog: null,
  dialogPayload: {},
  plusOpen: false,
  search: "",
  // Ctrl+F overlay: the query being typed, the message hits that came back,
  // and which message the transcript should reveal next (`{event_id, at}`).
  searchOpen: false,
  searchQuery: "",
  searchHits: [],
  searchBusy: false,
  searchError: "",
  locate: null,
  folder: "all",
  memberNames: {},
  roomTitles: {},
  // §6.1 misc key 2: the room name the treaty carries, keyed by room id. This is
  // the shared name every member sees; `roomTitles` stays the fallback derived
  // from the member list and `prefs.roomNames` stays this device's note.
  roomShared: {},
  // Links generated in this session; they are not persisted.
  sentInvites: [],
  homeAps: [],
  previewMode: false,
  // Connection is derived from the shell's runtime status (did a maintenance
  // pass reach an access point?), never from a successful snapshot read.
  connection: "connecting",
  lastOkAt: 0,
  lastError: "",
  failStreak: 0,
  refreshing: false,
  toast: { text: "", kind: "info", at: 0 },
  // §5.6 typing: `<kind>:<id>` → addresses typing there right now. Filled by
  // the shell's `aoao://typing` event and cleared by the hold timer, so a lost
  // signal cannot leave the line on screen.
  typing: {},
  // Selection mode over transcript rows: `ids` is an event-id map so a toggle
  // is one property write. Purely local — a picked row is not a protocol
  // object, it only feeds 「复制」 and 「转发」.
  selecting: { active: false, ids: {} },
  // The read mark this conversation had before it was opened, captured in
  // `select()` before `markRead` moves it. The transcript places its 「未读」
  // divider from this frozen value; it is never persisted.
  unreadSince: 0,
});

/// When this surface started. Before the first maintenance pass completes there
/// is no runtime status at all, and the UI says "connecting" instead of
/// claiming both reachability and failure.
const bootAt = Math.floor(Date.now() / 1000);

let toastTimer = 0;

export function toast(text, kind = "info") {
  state.toast = { text: String(text), kind, at: Date.now() };
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = { text: "", kind: "info", at: 0 };
  }, kind === "error" ? 7000 : 3800);
}

/*
 * Transient interaction state (in-app context menu, quick switcher). Kept in a
 * shallow container so menu entries can carry closures without Vue wrapping
 * them in proxies.
 */
export const ui = shallowReactive({
  menu: { open: false, x: 0, y: 0, items: [], scope: "" },
  quickOpen: false,
});

export function openMenu(x, y, items = [], scope = "") {
  ui.quickOpen = false;
  ui.menu = { open: true, x: Number(x) || 0, y: Number(y) || 0, items, scope };
}

export function closeMenu() {
  if (!ui.menu.open) return;
  ui.menu = { open: false, x: 0, y: 0, items: [], scope: "" };
}

export function openQuick() {
  closeMenu();
  ui.quickOpen = true;
}

export function closeQuick() {
  ui.quickOpen = false;
}

export function markSessionRead(kind, id) {
  if (!kind || !id) return;
  markRead(kind, id);
}

/* ---- IPC ------------------------------------------------------------- */

const ipc = () => window.__TAURI__?.core?.invoke;

function withTimeout(promise, ms = CALL_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(() => {
      const err = new Error("IPC timeout");
      err.timeout = true;
      reject(err);
    }, ms);
    Promise.resolve(promise).then(
      (value) => {
        window.clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        window.clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export async function call(cmd, args = {}, timeoutMs = CALL_TIMEOUT_MS) {
  const invoke = ipc();
  if (!invoke) throw new Error(T.backendMissing);
  return withTimeout(invoke(cmd, args), timeoutMs);
}

/* ---- shell pushes ------------------------------------------------------ */

/*
 * The shell, not this window, draws the system notification, the unread badge
 * and the close behaviour; it cannot read `localStorage`. Everything it needs is
 * pushed over IPC: once on start and again whenever a switch moves. Every call
 * is fire-and-forget and swallows its error — an older shell without the command
 * keeps its previous behaviour instead of the surface failing to boot.
 */

export async function pushNotificationPrefs() {
  const mutedRooms = Object.keys(prefs.mutedRooms).filter((id) => prefs.mutedRooms[id]);
  try {
    await call("set_notification_prefs", { mutedRooms, quietHours: null });
  } catch {
    /* older shell: it only ever looked at window focus */
  }
}

export async function pushQuitOnClose() {
  try {
    await call("set_quit_on_close", { enabled: prefs.quitOnClose });
  } catch {
    /* older shell: closing exits, which is what it always did */
  }
}

/* ---- startup and updates --------------------------------------------- */

/*
 * Both are shell-owned: the switch writes a system-level registration and the
 * update check talks to GitHub from the Rust process, so the window only
 * mirrors what the shell reports. The state therefore lives in memory, not in
 * localStorage: the operating system is the store of record, and a user who
 * removed the startup entry from outside must see the switch follow on the next
 * read instead of a remembered lie.
 */
export const startup = reactive({
  autostart: false,
  /// False when the shell has no `autostart_status` (an older build): the
  /// settings page then hides the switch rather than showing an unknown state.
  autostartKnown: false,
  autostartError: "",
  /// This build's version, read once from the shell.
  version: "",
  /// Answer of the last successful check, manual or automatic.
  info: null,
  checking: false,
  error: "",
  installing: false,
  installed: false,
});

export async function loadAutostart() {
  try {
    const view = await call("autostart_status");
    startup.autostart = Boolean(view?.enabled);
  } catch {
    startup.autostartKnown = false;
    return;
  }
  startup.autostartKnown = true;
}

/// This build's own version, shown before the first check has run. No network,
/// so opening the section costs nothing.
export async function loadAppVersion() {
  try {
    startup.version = String(await call("app_version"));
  } catch {
    /* older shell: the update block falls back to a dash */
  }
}

export async function toggleAutostart() {
  const next = !startup.autostart;
  startup.autostartError = "";
  try {
    const view = await call("set_autostart", { enabled: next });
    startup.autostart = Boolean(view?.enabled);
    startup.autostartKnown = true;
  } catch {
    startup.autostartError = T.autostartFailed;
  }
  return startup.autostart;
}

/// The manual check reports its failure: the button was pressed on purpose.
/// The daily automatic check stays silent instead.
export async function checkUpdates() {
  if (startup.checking) return startup.info;
  startup.checking = true;
  startup.error = "";
  try {
    startup.info = await call("check_update");
    startup.installed = false;
  } catch {
    startup.error = T.updateFailed;
  } finally {
    startup.checking = false;
  }
  return startup.info;
}

export async function installUpdate() {
  if (startup.installing) return;
  startup.installing = true;
  startup.error = "";
  try {
    // True only when something was actually installed. On Windows the call
    // never returns after that point (the installer takes over and reopens the
    // app); `false` means the release disappeared and nothing was applied.
    const installed = await call("install_update");
    startup.installed = installed === true;
    if (installed !== true) startup.info = null;
  } catch (error) {
    // The shell refuses to install when the build carries no signing key. Say
    // that instead of the generic failure, so the download page is the obvious
    // next step.
    startup.error = String(error || "").includes("update:signature-not-configured")
      ? T.updateSignatureMissing
      : T.updateFailed;
  } finally {
    startup.installing = false;
  }
}

export async function restartApp() {
  try {
    await call("restart_app");
  } catch {
    /* the process is on its way out; nothing left to report */
  }
}

/// The daily check runs in the shell; its answer arrives as an event so the
/// settings page and a toast can show it without polling.
export async function subscribeUpdateEvents() {
  const listen = window.__TAURI__?.event?.listen;
  if (!listen) return;
  try {
    await listen("aoao://update-available", (event) => {
      const info = event?.payload;
      if (!info?.available) return;
      startup.info = info;
      startup.error = "";
      toast(T.updateReadyToast(info.version));
    });
  } catch {
    /* older shell: no update channel */
  }
}

/// The unread total the shell renders. A refresh re-renders the same number
/// every few seconds, so a pass in flight folds the next request into one more
/// call instead of queueing them.
let pushingUnread = false;
let unreadDirty = false;

export function pushUnreadTotal() {
  if (!ipc()) return;
  if (pushingUnread) {
    unreadDirty = true;
    return;
  }
  const n = Number(unreadTotal.value) || 0;
  pushingUnread = true;
  call("set_unread_total", { n })
    .catch(() => {})
    .finally(() => {
      pushingUnread = false;
      if (unreadDirty) {
        unreadDirty = false;
        pushUnreadTotal();
      }
    });
}

/* ---- core events ----------------------------------------------------- */

const CORE_EVENT_NAMES = [
  "OutboxFailed",
  "OutboxDelivered",
  "OutboxQueued",
  "OutboxRetry",
  "MessageReceived",
  "RoomEvent",
];

let unlistenCore = null;

function coreEventKind(payload) {
  if (!payload || typeof payload !== "object") return "";
  const direct = payload.kind ?? payload.type ?? payload.tag ?? payload.variant;
  if (typeof direct === "string" && direct) {
    const match = CORE_EVENT_NAMES.find((name) => name.toLowerCase() === direct.toLowerCase());
    return match || direct;
  }
  for (const name of CORE_EVENT_NAMES) {
    if (payload[name] !== undefined) return name;
  }
  return "";
}

function coreEventData(payload, kind) {
  if (kind && payload && payload[kind] !== undefined) return payload[kind] || {};
  return payload?.data ?? payload?.payload ?? payload ?? {};
}

function markDeliveryFailed(eventId) {
  if (!eventId) return;
  const local = state.optimistic.find((m) => m.event_id === eventId);
  if (local) local.status = "failed";
  delete state.deliveredEvents[eventId];
  state.sendResults[eventId] = { state: "queued", accepted: 0 };
  toast(T.sendFailedToast, "error");
}

function markDelivered(eventId) {
  if (!eventId) return;
  for (const local of state.optimistic) {
    if (local.event_id === eventId) local.status = "delivered";
  }
  delete state.sendResults[eventId];
  state.deliveredEvents[eventId] = true;
  const before = state.outbox.length;
  state.outbox = state.outbox.filter((row) => row.event !== eventId);
  if (state.outbox.length < before) {
    state.outboxLen = Math.max(0, state.outboxLen - 1);
  }
}

let outboxInFlight = false;

async function refreshOutbox() {
  if (outboxInFlight) return;
  outboxInFlight = true;
  try {
    const rows = await call("outbox_items");
    if (Array.isArray(rows)) {
      state.outbox = rows;
      state.outboxLen = Math.max(state.outboxLen, rows.length);
    }
  } catch {
    /* the retry banner and event path still work without the row list */
  } finally {
    outboxInFlight = false;
  }
}

let recentInFlight = false;
let recentTimer = 0;
let recentPrimed = false;

async function refreshRecent() {
  if (recentInFlight) return;
  recentInFlight = true;
  try {
    const page = await call("recent_messages", { limit: 100 });
    if (Array.isArray(page) || Array.isArray(page?.rows)) {
      state.recent = pageRows(page);
      recentPrimed = true;
    }
  } catch {
    /* previews keep the last known rows */
  } finally {
    recentInFlight = false;
  }
}

function scheduleRecent() {
  window.clearTimeout(recentTimer);
  recentTimer = window.setTimeout(() => void refreshRecent(), 500);
}

async function resolveFailedLocal(localId) {
  const known = state.outbox.find((item) => Number(item.id) === Number(localId));
  if (known?.event) {
    markDeliveryFailed(known.event);
    return;
  }
  try {
    const rows = await call("outbox_items");
    if (Array.isArray(rows)) {
      state.outbox = rows;
      state.outboxLen = Math.max(state.outboxLen, rows.length);
      const row = rows.find((item) => Number(item.id) === Number(localId));
      if (row?.event) {
        markDeliveryFailed(row.event);
        return;
      }
    }
  } catch {
    /* fall through to the generic toast */
  }
  toast(T.sendQueuedToast, "error");
}

export function handleCoreEvent(payload) {
  const kind = coreEventKind(payload);
  const data = coreEventData(payload, kind);
  const eventId = String(data.event ?? data.event_id ?? data.eventId ?? "");
  const localId = Number(data.local_id ?? data.localId ?? 0);
  if (/failed|rejected|undeliverable/i.test(kind)) {
    if (eventId) markDeliveryFailed(eventId);
    else if (localId) void resolveFailedLocal(localId);
    else toast(T.sendQueuedToast, "error");
  } else if (/delivered|sent|acked|success/i.test(kind)) {
    markDelivered(eventId);
  }
  if (/received/i.test(kind)) scheduleRecent();
  // Structural events can change lists, history or the retry banner. The
  // refresh guard folds bursts into one snapshot pass.
  void refresh();
}

async function subscribeCoreEvents() {
  const listen = window.__TAURI__?.event?.listen;
  if (!listen || unlistenCore) return;
  try {
    const registration = listen("aoao://core-event", (event) =>
      handleCoreEvent(event?.payload ?? event),
    );
    unlistenCore = await withTimeout(registration, 3000);
  } catch {
    /* older host without the event bridge keeps the polling fallback */
  }
}

let unlistenOpen = null;

/// A click on a notification names the conversation it came from; the shell has
/// already raised the window by the time this arrives.
async function subscribeOpenSession() {
  const listen = window.__TAURI__?.event?.listen;
  if (!listen || unlistenOpen) return;
  try {
    const registration = listen("aoao://open-session", (event) =>
      openSessionFromShell(event?.payload ?? event),
    );
    unlistenOpen = await withTimeout(registration, 3000);
  } catch {
    /* older host: a click only raises the window */
  }
}

/// Switch to the session a notification click named. Unknown ids are ignored —
/// the window is already in front, and an error toast for a room this device no
/// longer has would be noise.
export function openSessionFromShell(payload) {
  const kind = String(payload?.kind || "");
  const id = String(payload?.id || "");
  if (!kind || !id) return false;
  if (kind === "room" && !roomsById.value.has(id)) return false;
  if (kind === "contact" && !state.contacts.some((c) => c.address === id)) return false;
  if (kind !== "room" && kind !== "contact") return false;
  select(kind, id);
  return true;
}

let unlistenTyping = null;
const typingTimers = new Map();
/// Last time this surface handed a typing hint per conversation. The core
/// throttles too; this one keeps the IPC calls down to the same cadence.
const typingSentAt = new Map();

/**
 * Whether somebody is typing in one conversation. Empty for a session the shell
 * has no hint about, which is the normal state.
 */
export function typingMembers(kind, id) {
  if (!kind || !id) return [];
  return state.typing[`${kind}:${id}`] || [];
}

function forgetTyping(key) {
  const timer = typingTimers.get(key);
  if (timer) clearTimeout(timer);
  typingTimers.delete(key);
  delete state.typing[key];
}

/**
 * Apply one `aoao://typing` payload: the whole map of live hints. A key the
 * shell no longer sends is dropped at once (the core let it expire), and every
 * key it does send gets a fresh hold timer.
 */
export function applyTyping(map) {
  const incoming = map && typeof map === "object" ? map : {};
  for (const key of Object.keys(state.typing)) {
    if (!incoming[key]) forgetTyping(key);
  }
  for (const [key, members] of Object.entries(incoming)) {
    const list = Array.isArray(members) ? members.filter(Boolean) : [];
    if (!list.length) {
      forgetTyping(key);
      continue;
    }
    state.typing[key] = list;
    const timer = typingTimers.get(key);
    if (timer) clearTimeout(timer);
    typingTimers.set(
      key,
      setTimeout(() => forgetTyping(key), TYPING_HOLD_MS),
    );
  }
}

async function subscribeTyping() {
  const listen = window.__TAURI__?.event?.listen;
  if (!listen || unlistenTyping) return;
  try {
    const registration = listen("aoao://typing", (event) =>
      applyTyping(event?.payload ?? event),
    );
    unlistenTyping = await withTimeout(registration, 3000);
  } catch {
    /* an older host has no typing channel; the line simply never appears */
  }
}

let typingBlurBound = false;

/// §5.6: leaving the window stops our hint at once, instead of letting the
/// receiver keep it alive for another hold window.
function bindTypingBlur() {
  if (typingBlurBound || typeof window === "undefined") return;
  typingBlurBound = true;
  window.addEventListener("blur", () => stopTyping());
}

/**
 * Tell the shell this user is typing (§5.6). Called on every input event; the
 * throttle window is what turns keystrokes into one hint. A failure is silent:
 * a hint that could not be delivered is not a message.
 */
export function noteTyping() {
  const { kind, id } = state.selection;
  if (!kind || !id || state.previewMode) return;
  const key = `${kind}:${id}`;
  const now = Date.now();
  const last = typingSentAt.get(key) || 0;
  if (last && now - last < TYPING_THROTTLE_MS) return;
  typingSentAt.set(key, now);
  void call("send_typing", { kind, id }).catch(() => {});
}

/**
 * Stop the hint (§5.6): sent when the message goes out, the box is emptied, the
 * conversation is switched away from, or the window loses focus.
 */
export function stopTyping(kind = state.selection.kind, id = state.selection.id) {
  if (!kind || !id) return;
  typingSentAt.delete(`${kind}:${id}`);
  void call("typing_stop", { kind, id }).catch(() => {});
}

export function stopCoreEvents() {
  for (const off of [unlistenCore, unlistenOpen, unlistenTyping]) {
    if (typeof off === "function") {
      try {
        off();
      } catch {
        /* noop */
      }
    }
  }
  unlistenCore = null;
  unlistenOpen = null;
  unlistenTyping = null;
}

const HIDDEN_LIMIT = 500;

/// Hide one message on this device only.
///
/// The protocol has no per-member delete: the event stays in the log and at
/// other members. The menu therefore says "仅在本机隐藏", and the decision is
/// persisted so the message does not reappear after a restart.
export function dismissMessage(message) {
  if (!message) return;
  if (message.event_id) {
    const hidden = prefs.hiddenEvents;
    hidden[message.event_id] = true;
    // Keep the map bounded: drop the oldest entries by insertion order.
    const ids = Object.keys(hidden);
    if (ids.length > HIDDEN_LIMIT) {
      for (const id of ids.slice(0, ids.length - HIDDEN_LIMIT)) delete hidden[id];
    }
    savePrefs();
  }
  if (message.local) {
    state.optimistic = state.optimistic.filter((m) => m !== message);
  }
}

function isUnknownCommand(error) {
  return /not found|not implemented|unknown command|命令不存在|未实现/i.test(String(error));
}

export async function boot() {
  state.bootError = "";
  if (!ipc()) {
    if (import.meta.env.DEV) {
      const { installMock } = await import("./mock.js");
      installMock();
      state.previewMode = true;
    } else {
      // Running outside the desktop shell: there is no backend to wait for, so
      // this is the boot error page rather than a toast over an empty chat.
      state.bootError = T.backendMissing;
      state.ready = true;
      return;
    }
  }

  let identity;
  try {
    identity = await call("identity_status");
  } catch (error) {
    // No identity means nothing can be rendered: not a chat pane and not the
    // access-point onboarding either (that step needs an identity to attach
    // to). The surface shows the boot error page; 「重试」re-runs this function.
    state.bootError = String(error?.message || error || T.backendUnresponsive);
    state.ready = true;
    return;
  }
  state.identity = identity;

  // Home access points decide whether first-run binding is needed. A failed
  // read is not "no bindings" either: an already-bound user must not be pushed
  // into onboarding by one bad read, so it goes to the boot error page and
  // 「重试」re-runs this function. An older shell without `home_ap_view` reports
  // an unknown command, which loadHomeAps treats as an empty list.
  try {
    await loadHomeAps();
  } catch (error) {
    state.bootError = String(error?.message || error || T.backendUnresponsive);
    state.ready = true;
    return;
  }

  state.ready = true;
  // Tell the shell the surface has painted so it can show the window. Older
  // hosts do not have this command: it must fail silently and never delay boot.
  void call("ui_ready").catch(() => {});
  await subscribeCoreEvents();
  await subscribeOpenSession();
  await subscribeTyping();
  await subscribeUpdateEvents();
  bindTypingBlur();
  // The shell decides on toasts and draws the unread count; both need this
  // window's preferences, which live in localStorage.
  void pushNotificationPrefs();
  void pushQuitOnClose();
  // The OS owns launch-at-login; read what it currently says.
  void loadAutostart();
  pushUnreadTotal();
  if (state.previewMode) toast(T.previewDataToast);
  await refresh();
  startLoop();
}

/// Boot failed once (backend missing or unresponsive); try the whole sequence
/// again without reloading the WebView.
export async function retryBoot() {
  stopLoop();
  state.bootError = "";
  state.ready = false;
  await boot();
}

/* ---- snapshot refresh ------------------------------------------------ */

let snapshotSupported = true;
let refreshInFlight = false;
let loopTimer = 0;
let loopStarted = false;
const titleAttempts = new Set();

function applyLists({ identity, contacts, rooms, outboxLen, recent, outbox }) {
  if (identity) state.identity = identity;
  state.contacts = Array.isArray(contacts) ? contacts : state.contacts;
  state.rooms = Array.isArray(rooms) ? rooms : state.rooms;
  // The shell rebuilds the snapshot after every maintenance pass, so the room
  // name a policy revision changed shows up here without an extra round-trip.
  for (const room of state.rooms) {
    const shared = String(room?.name || "").trim();
    if (shared) state.roomShared[room.room_id] = shared;
    else delete state.roomShared[room.room_id];
  }
  state.outboxLen = Number(outboxLen) || 0;
  if (Array.isArray(recent)) {
    state.recent = recent;
    recentPrimed = true;
  }
  if (Array.isArray(outbox)) state.outbox = outbox;
  else if (state.outboxLen === 0) state.outbox = [];
  for (const c of state.contacts) {
    if (c.display_name) state.memberNames[c.address] = c.display_name;
  }
  prefs.lastSyncAt = Date.now();
  savePrefs();
}

async function readSnapshot() {
  if (snapshotSupported) {
    try {
      const snap = await call("snapshot");
      if (snap && typeof snap === "object") {
        applyLists({
          identity: snap.identity,
          contacts: snap.contacts,
          rooms: snap.rooms,
          outboxLen: snap.outbox_len ?? snap.outboxLen,
          recent: snap.recent,
          outbox: snap.outbox,
        });
        return;
      }
    } catch (error) {
      if (error.timeout) throw error;
      if (!isUnknownCommand(error)) throw error;
      snapshotSupported = false;
    }
  }
  // Fallback for a backend without the combined command. One pass, still
  // single-flight and timeout-bounded.
  const [contacts, rooms, outboxLen, outbox, recentPage] = await Promise.all([
    call("list_contacts"),
    call("list_rooms"),
    call("outbox_len"),
    call("outbox_items"),
    call("recent_messages", { limit: 200 }),
  ]);
  applyLists({ contacts, rooms, outboxLen, outbox, recent: pageRows(recentPage) });
}

const CONNECTION_FRESH_SECS = 15;
const BOOT_GRACE_SECS = 10;

let runtimeSupported = true;

/// The shell's maintenance-loop status: did the last pass reach an access point?
/// Never touches the client, so it cannot queue behind a pull.
async function readRuntimeStatus() {
  if (!runtimeSupported) return null;
  try {
    const status = await call("runtime_status");
    return status && typeof status === "object" ? status : null;
  } catch (error) {
    // A shell older than this surface has no such command; a timeout only means
    // the answer has not arrived yet.
    if (!error?.timeout && isUnknownCommand(error)) runtimeSupported = false;
    return null;
  }
}

/// Online needs evidence from the wire: a maintenance pass that reached at
/// least one access point within the last 15 seconds. A successful snapshot
/// read is served from local memory and proves nothing about reachability.
function applyConnection(status) {
  const now = Math.floor(Date.now() / 1000);
  if (status) {
    const lastOk = Number(status.last_ok_at) || 0;
    state.lastOkAt = lastOk;
    state.lastError = status.last_error ? String(status.last_error) : "";
    if (lastOk && now - lastOk <= CONNECTION_FRESH_SECS) state.connection = "online";
    else if (!lastOk && now - bootAt <= BOOT_GRACE_SECS) state.connection = "connecting";
    else state.connection = "offline";
    return;
  }
  // No status at all: none produced yet (still starting) or the shell has no
  // runtime channel. Both are "not proven online".
  state.connection = now - bootAt <= BOOT_GRACE_SECS ? "connecting" : "offline";
}

export async function refresh() {
  if (refreshInFlight) return;
  refreshInFlight = true;
  state.refreshing = true;
  // The status call is independent of the snapshot: a slow local read must not
  // delay it, and a failed status read must not fail the refresh.
  const status = await readRuntimeStatus();
  try {
    await readSnapshot();
    state.failStreak = 0;
    if (!recentPrimed) void refreshRecent();
    if (state.outboxLen > 0 && state.outbox.length !== state.outboxLen) {
      void refreshOutbox();
    }
    hydrateRoomTitles();
    if (state.selection.kind) void loadMessages();
  } catch (error) {
    state.failStreak += 1;
    if (state.failStreak === 1) {
      toast(error.timeout ? T.connectRetryToast : T.syncRetryToast, "error");
    }
  } finally {
    refreshInFlight = false;
    state.refreshing = false;
  }
  applyConnection(status);
}

function nextDelay() {
  if (state.failStreak === 0) return 5000;
  if (state.failStreak === 1) return 15000;
  return 30000;
}

function scheduleNext(ms) {
  window.clearTimeout(loopTimer);
  loopTimer = window.setTimeout(async () => {
    await refresh();
    scheduleNext(nextDelay());
  }, ms);
}

function startLoop() {
  if (loopStarted) return;
  loopStarted = true;
  scheduleNext(5000);
}

export function stopLoop() {
  window.clearTimeout(loopTimer);
  loopStarted = false;
}

/* ---- names / titles -------------------------------------------------- */

export function displayNameOf(address) {
  const addr = String(address || "");
  if (state.identity && addr === state.identity.address) {
    return state.identity.display_name || T.meFallback;
  }
  const contact = state.contacts.find((c) => c.address === addr);
  if (contact?.display_name) return contact.display_name;
  if (state.memberNames[addr]) return state.memberNames[addr];
  return T.memberFallback;
}

function rememberMembers(rows) {
  for (const row of rows || []) {
    if (!row?.address) continue;
    const label = row.display_name || state.memberNames[row.address];
    if (label) state.memberNames[row.address] = label;
  }
}

/// The room's name as every member sees it.
///
/// §6.1 misc key 2 is the shared name; a room created before the field existed
/// has none, so the member list stands in for it (the same derivation the
/// pre-name surface used) and 「群聊」 is the last resort. A local note never
/// becomes the name: it is this device's remark, rendered beside it.
export function roomName(roomId) {
  return state.roomShared[roomId] || state.roomTitles[roomId] || T.groupChatFallback;
}

/// This device's own note for the room (「备注」), never synced.
export function roomNote(roomId) {
  return prefs.roomNames[roomId] || "";
}

/// The list/header label: the shared name plus the local note in parentheses
/// when one is set, so a note still helps identify the room without pretending
/// to be its name.
function roomLabel(roomId) {
  const name = roomName(roomId);
  const note = roomNote(roomId);
  return note && note !== name ? `${name}（${note}）` : name;
}

/// Rename the room for everyone (§6.1 misc key 2). Owner-only in the shell: the
/// name lives inside the owner-signed treaty, so the backend refuses anyone else
/// and so does every access point. The revision arrives back through the
/// snapshot on the next refresh.
export async function renameRoom(roomId, name) {
  const clean = String(name || "").trim();
  await call("rename_room", { roomId, name: clean });
  state.roomShared[roomId] = clean;
  await refresh();
}

/// Set the local note for a room. An empty string clears it.
export function setRoomName(roomId, name) {
  const clean = String(name || "").trim();
  if (!clean) {
    delete prefs.roomNames[roomId];
  } else {
    prefs.roomNames[roomId] = clean;
  }
  savePrefs();
}

function titleFromMembers(rows) {
  const others = (rows || [])
    .filter((m) => !m.is_me)
    .map((m) => m.display_name || state.memberNames[m.address])
    .filter(Boolean);
  if (others.length === 0) return T.groupChatFallback;
  if (others.length === 1) return T.groupChatOf(others[0]);
  return others.slice(0, 2).join("、");
}

async function hydrateRoomTitles() {
  for (const room of state.rooms) {
    const id = room.room_id;
    // A named room needs no derived title, and one attempt per room is enough.
    if (state.roomShared[id] || state.roomTitles[id] || titleAttempts.has(id)) continue;
    titleAttempts.add(id);
    try {
      const treaty = await call("room_treaty", { roomId: id });
      rememberMembers(treaty?.members);
      const title = titleFromMembers(treaty?.members);
      if (title) state.roomTitles[id] = title;
    } catch {
      /* title stays as the local fallback */
    }
  }
}

/* ---- sessions -------------------------------------------------------- */

export const roomsById = computed(() => {
  const map = new Map();
  for (const room of state.rooms) map.set(room.room_id, room);
  return map;
});

const sessionKey = (kind, id) => `${kind}:${id}`;

// A direct message belongs to the conversation with `id` when the core
// attributed it to that peer (`peer` = the other side, filled from the event's
// session scope on both directions). Rows the core could not attribute — an
// old row, a scope with no contact — carry `peer: null` and fall back to the
// writer match, which is where they used to appear.
function inDirect(message, id) {
  if (message.room) return false;
  return message.peer != null ? message.peer === id : message.writer === id;
}

function recentFor(kind, id) {
  return state.recent.find((m) =>
    kind === "room" ? m.room === id : inDirect(m, id),
  );
}

function lastFor(kind, id) {
  const key = sessionKey(kind, id);
  const cached = state.lastBySession?.[key];
  const recent = recentFor(kind, id);
  if (!cached) return recent;
  if (!recent) return cached;
  return cached.received_at >= recent.received_at ? cached : recent;
}

function previewOf(message) {
  if (!message) return T.noMessages;
  if (message.kind !== 0) return systemText(message);
  if (message.attachment) return T.mediaPreview(message.attachment.mime);
  return String(message.text || "").replace(/\s+/g, " ").slice(0, 80);
}

function unreadCount(kind, id) {
  const since = Number(prefs.lastReadAt[sessionKey(kind, id)] || 0);
  let n = 0;
  for (const message of state.recent) {
    if (message.kind !== 0) continue;
    if (message.writer === state.identity?.address) continue;
    if (message.received_at <= since) continue;
    if (kind === "room" ? message.room === id : inDirect(message, id)) n += 1;
  }
  return n;
}

/// Every conversation as one row, before the sidebar's own text filter. The
/// sidebar narrows this list; the Ctrl+F overlay searches the full list, so a
/// leftover filter term there cannot hide a conversation from global search.
export const sessionRows = computed(() => {
  const rows = [
    ...state.rooms.map((room) => {
      const id = room.room_id;
      const last = lastFor("room", id);
      return {
        kind: "room",
        id,
        name: roomLabel(id),
        preview: previewOf(last),
        ts: last?.received_at || 0,
        unread: unreadCount("room", id),
        muted: Boolean(prefs.mutedRooms[id]),
        archived: Boolean(room.archived || prefs.archivedRooms[id]),
        // §6.1 has no room avatar field: this is the picture this device chose,
        // so a room keeps it across restarts without telling anybody.
        photo: roomAvatarSrc(id),
        search: `${roomName(id)} ${roomNote(id)}`.toLowerCase(),
      };
    }),
    ...state.contacts.map((contact) => {
      const id = contact.address;
      const last = lastFor("contact", id);
      return {
        kind: "contact",
        id,
        name: contact.display_name || T.contactFallback,
        preview: previewOf(last),
        ts: last?.received_at || 0,
        unread: unreadCount("contact", id),
        muted: false,
        archived: false,
        // The contact's own profile picture, carried by the card it handed over.
        avatar: contact.avatar || null,
        search: `${contact.display_name || ""}`.toLowerCase(),
      };
    }),
  ];
  rows.sort((a, b) => {
    if (a.archived !== b.archived) return a.archived ? 1 : -1;
    if (b.ts !== a.ts) return b.ts - a.ts;
    return a.name.localeCompare(b.name, "zh");
  });
  return rows;
});

export const sessions = computed(() => {
  const q = state.search.trim().toLowerCase();
  const rows = sessionRows.value;
  return q ? rows.filter((row) => row.search.includes(q)) : rows;
});

export const unreadTotal = computed(() =>
  sessions.value.reduce((sum, row) => sum + row.unread, 0),
);

// Every unread change reaches the shell (taskbar badge, title fallback, tooltip)
// without the polling loop having to know about it.
watch(unreadTotal, () => pushUnreadTotal());

export const activeSession = computed(() => {
  const { kind, id } = state.selection;
  if (kind === "room") {
    const room = roomsById.value.get(id);
    if (!room) return null;
    return {
      kind,
      id,
      name: roomLabel(id),
      room,
      photo: roomAvatarSrc(id),
      sub: T.membersCount(room.members),
      archived: Boolean(room.archived || prefs.archivedRooms[id]),
    };
  }
  if (kind === "contact") {
    const contact = state.contacts.find((c) => c.address === id);
    if (!contact) return null;
    return {
      kind,
      id,
      name: contact.display_name || T.contactFallback,
      contact,
      avatar: contact.avatar || null,
      sub: T.kindDirect,
      archived: false,
    };
  }
  return null;
});

export const needsApBinding = computed(
  () =>
    Boolean(state.identity) &&
    state.homeAps.length === 0 &&
    prefs.apBoundFor !== state.identity.address,
);

/// The identity had a working server before and now has none because the user
/// removed it: the chat stays usable for reading, but nothing can be sent until
/// a node is added again. The surface shows this instead of the first-run
/// wizard, which would hide local history.
export const localOnlyMode = computed(
  () =>
    Boolean(state.identity) &&
    state.ready &&
    state.homeAps.length === 0 &&
    prefs.apBoundFor === state.identity.address,
);

export const needsOnboarding = computed(
  () =>
    Boolean(state.identity) &&
    (needsApBinding.value || !String(state.identity.display_name || "").trim()),
);

/* ---- message helpers ------------------------------------------------- */

export function isMine(message) {
  return Boolean(state.identity && message.writer === state.identity.address);
}

export function messageState(message) {
  if (!isMine(message) && !message.local) return null;
  if (message.local) return message.status;
  if (state.deliveredEvents[message.event_id]) return "delivered";
  const result = state.sendResults[message.event_id];
  if (result && (result.state === "queued" || result.accepted === 0)) return "failed";
  if (state.outbox.some((row) => row.event === message.event_id)) return "sending";
  return "delivered";
}

export function systemText(message) {
  const name = displayNameOf(message.writer);
  switch (Number(message.kind)) {
    case 3:
      return SYSTEM.settings;
    case 8:
      return message.text ? SYSTEM.join(message.text) : SYSTEM.join(name);
    case 21:
      return SYSTEM.profile(name);
    case 24:
      return SYSTEM.device;
    default:
      return SYSTEM.fallback;
  }
}

function dayKey(ts) {
  const d = new Date(Number(ts) * 1000);
  return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
}

function clockTime(ts) {
  const d = new Date(Number(ts) * 1000);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export function listTime(ts) {
  if (!ts) return "";
  const d = new Date(Number(ts) * 1000);
  const today = new Date();
  if (dayKey(ts) === dayKey(today.getTime() / 1000)) return clockTime(ts);
  if (d.getFullYear() === today.getFullYear()) return `${d.getMonth() + 1}/${d.getDate()}`;
  return `${d.getFullYear()}/${d.getMonth() + 1}/${d.getDate()}`;
}

/* ---- selection ------------------------------------------------------- */

let messageRequest = 0;
let messagesLoadingFor = "";

export function select(kind, id) {
  // §5.6: leaving a conversation stops our hint and forgets what it showed;
  // coming back must not resurrect a hint that expired while we were away.
  if (state.selection.kind) {
    stopTyping(state.selection.kind, state.selection.id);
    forgetTyping(`${state.selection.kind}:${state.selection.id}`);
  }
  state.selection = { kind, id };
  state.messages = [];
  state.messagesFor = null;
  state.messagesHasMore = false;
  state.messagesCursor = null;
  state.loadingEarlier = false;
  // A quote names a row inside one scope; carrying it into another conversation
  // would send a reference the receiver cannot resolve (§5.2).
  state.replyTo = null;
  state.drawer.open = false;
  state.view = "chat";
  // Capture the previous read mark first: 「未读」 is what arrived since the last
  // time this conversation was open, and `markRead` is about to move it.
  state.unreadSince = Number(prefs.lastReadAt[sessionKey(kind, id)] || 0);
  exitSelect();
  markRead(kind, id);
  void loadMessages();
}

export function closeSelection() {
  state.selection = { kind: null, id: null };
  state.messages = [];
  state.messagesFor = null;
  state.messagesHasMore = false;
  state.messagesCursor = null;
  state.loadingEarlier = false;
  state.replyTo = null;
  state.drawer.open = false;
  state.unreadSince = 0;
  exitSelect();
}

function markRead(kind, id) {
  prefs.lastReadAt[sessionKey(kind, id)] = Math.floor(Date.now() / 1000);
  savePrefs();
}

/// One page of transcript history. The shell caps a page at 200 too; this is
/// what the surface asks for on entry and on every "load earlier" step.
const MESSAGE_PAGE = 200;

/* ---- selection mode -------------------------------------------------- */

/*
 * Multi-select over the transcript. Right-click 「选择」 or a long press starts
 * it, a click on a bubble toggles that bubble, and the bar at the bottom copies
 * or forwards the batch. Nothing here touches the protocol: a picked row only
 * names a log row this device already holds.
 */

export function beginSelect(eventId) {
  const id = String(eventId || "");
  state.selecting.active = true;
  state.selecting.ids = id ? { [id]: true } : {};
  closeMenu();
}

export function toggleSelected(eventId) {
  const id = String(eventId || "");
  if (!state.selecting.active || !id) return;
  if (state.selecting.ids[id]) delete state.selecting.ids[id];
  else state.selecting.ids[id] = true;
}

export function isSelected(eventId) {
  const id = String(eventId || "");
  return Boolean(id && state.selecting.ids[id]);
}

export function exitSelect() {
  if (!state.selecting.active) return;
  state.selecting.active = false;
  state.selecting.ids = {};
}

/// Clipboard text of the batch, one message per line.
export function copySelected(messages) {
  const rows = (messages || []).filter(Boolean);
  const text = selectionText(rows);
  if (!text) {
    toast(T.selectCopyEmpty, "error");
    return false;
  }
  const count = rows.filter((row) => String(row.text || "").trim()).length;
  void copy(text, T.selectCopied(count));
  return true;
}

/* ---- drafts ---------------------------------------------------------- */

/// Unsent text of one conversation, restored when it is reopened.
export function draftFor(kind, id) {
  if (!kind || !id) return "";
  return String(prefs.drafts[sessionKey(kind, id)] || "");
}

/// Store (or drop, when empty) the draft. Whitespace-only text is not kept: an
/// empty box and a box holding a space look the same, and the second one would
/// keep a draft forever.
export function saveDraft(kind, id, value) {
  if (!kind || !id) return;
  const key = sessionKey(kind, id);
  const text = String(value ?? "");
  if (text.trim()) prefs.drafts[key] = text;
  else delete prefs.drafts[key];
  savePrefs();
}

/// Sending clears the draft: the text is a message now, not unsent input.
export function clearDraft(kind, id) {
  if (!kind || !id) return;
  const key = sessionKey(kind, id);
  if (!prefs.drafts[key]) return;
  delete prefs.drafts[key];
  savePrefs();
}

/* ---- pinned message -------------------------------------------------- */

/// The pinned row of one conversation, or null.
export function pinnedFor(kind, id) {
  if (!kind || !id) return null;
  const row = prefs.pinned[sessionKey(kind, id)];
  return row && row.event_id ? row : null;
}

/// Whether this bubble is the one pinned in the conversation on screen.
export function isPinnedMessage(message) {
  const row = pinnedFor(state.selection.kind, state.selection.id);
  return Boolean(row && message && row.event_id === message.event_id);
}

/// Pin one row of the conversation on screen. Only rows that exist in the log
/// can be pinned: the bar jumps to a `(writer, seq)` row, and a bubble still in
/// flight has none yet.
export function pinMessage(message) {
  const { kind, id } = state.selection;
  if (!kind || !id || !message?.event_id) return false;
  prefs.pinned[sessionKey(kind, id)] = {
    event_id: message.event_id,
    text: String(message.text || ""),
    name: displayNameOf(message.writer),
    has_media: Boolean(message.attachment),
    at: Date.now(),
  };
  savePrefs();
  toast(T.pinnedDone);
  return true;
}

export function unpinMessage() {
  const { kind, id } = state.selection;
  if (!kind || !id) return false;
  const key = sessionKey(kind, id);
  if (!prefs.pinned[key]) return false;
  delete prefs.pinned[key];
  savePrefs();
  toast(T.unpinnedDone);
  return true;
}

/*
 * §5.6 read receipts: tell the core this conversation is on screen. The core
 * writes one receipt covering what the transcript shows and writes nothing when
 * there is nothing new, so reopening a conversation costs no event. A failure is
 * silent: the next open acknowledges the same events again (the core dedupes on
 * its own watermark), and no one is waiting on an acknowledgement to talk.
 */
async function sendReadReceipt(kind, id) {
  if (state.previewMode || !kind || !id) return;
  try {
    await call("mark_read", { kind, id });
  } catch {
    /* best effort: the next open retries the same cover set */
  }
}

/*
 * Rooms are refreshed when they are opened. The transcript paints from the
 * local log first, then this pulls the room in the background so new messages —
 * and everyone's read state (§5.6) — catch up without holding up the first
 * paint. Throttled per room: the surface refresh loop runs every few seconds and
 * a pull from every room's three access points costs several RTTs.
 */
const ROOM_PULL_EVERY_MS = 30_000;
const roomPullAt = {};

async function pullRoom(id) {
  if (state.previewMode || !id) return;
  const now = Date.now();
  if (now - (roomPullAt[id] || 0) < ROOM_PULL_EVERY_MS) return;
  roomPullAt[id] = now;
  try {
    await call("room_pull", { roomId: id });
  } catch {
    /* the local copy is already on screen; the next open retries */
  }
}

export async function loadMessages() {
  const { kind, id } = state.selection;
  if (!kind || !id) return;
  const key = sessionKey(kind, id);
  if (messagesLoadingFor === key) return;
  messagesLoadingFor = key;
  const request = ++messageRequest;
  state.loadingMessages = true;
  try {
    const [page, treaty] = await Promise.all([
      kind === "room"
        ? call("room_messages", { roomId: id, limit: MESSAGE_PAGE })
        : call("recent_messages", { limit: MESSAGE_PAGE }),
      // Member names arrive with the one-time title hydration; fetch them here
      // only if that pass failed.
      kind === "room" && !state.roomTitles[id]
        ? call("room_treaty", { roomId: id }).catch(() => null)
        : null,
    ]);
    if (request !== messageRequest) return;
    if (treaty?.members) {
      rememberMembers(treaty.members);
      if (!state.roomShared[id] && !state.roomTitles[id]) {
        state.roomTitles[id] = titleFromMembers(treaty.members);
      }
    }
    const rows = pageRows(page);
    const filtered =
      kind === "contact"
        ? rows.filter((m) => inDirect(m, id)).slice().reverse()
        : rows;
    if (state.messagesFor === key) {
      // A refresh: fold the newest page into the history already loaded.
      state.messages = mergeMessages(state.messages, filtered, kind);
    } else {
      state.messages = filtered;
      state.messagesHasMore = pageHasMore(page);
      state.messagesCursor = messageCursor(kind, filtered);
    }
    state.messagesFor = key;
    const events = new Set(state.messages.map((m) => m.event_id));
    state.optimistic = state.optimistic.filter((m) => !events.has(m.event_id));
    const last = state.messages[state.messages.length - 1];
    if (last) state.lastBySession[key] = last;
    markRead(kind, id);
    // The transcript is on screen now, so this is the moment 「已读」 becomes
    // true (§5.6). It never blocks rendering: the receipt is written in the
    // background and a failure is invisible.
    void sendReadReceipt(kind, id);
    // A room's contents and its members' read state arrive by pulling; the next
    // refresh re-reads the transcript with whatever landed.
    if (kind === "room") void pullRoom(id);
  } catch (error) {
    if (state.failStreak === 0) {
      toast(error.timeout ? T.messagesSlowToast : T.messagesFailedToast, "error");
    }
  } finally {
    if (request === messageRequest) {
      state.loadingMessages = false;
      messagesLoadingFor = "";
    }
  }
}

/// Fetch the page before the oldest message on screen. Returns how many new
/// rows were inserted so the caller can hold the scroll position; an empty
/// answer means the beginning of the transcript and turns `hasMore` off.
export async function loadEarlier() {
  const { kind, id } = state.selection;
  if (!kind || !id) return 0;
  const key = sessionKey(kind, id);
  if (
    state.loadingEarlier ||
    !state.messagesHasMore ||
    !state.messagesCursor ||
    state.messagesFor !== key
  ) {
    return 0;
  }
  state.loadingEarlier = true;
  try {
    const page =
      kind === "room"
        ? await call("room_messages", {
            roomId: id,
            limit: MESSAGE_PAGE,
            before: state.messagesCursor,
          })
        : await call("recent_messages", {
            limit: MESSAGE_PAGE,
            before: state.messagesCursor,
          });
    // A different conversation was opened while this page was in flight; the
    // answer belongs to a window that no longer exists.
    if (state.messagesFor !== key) return 0;
    const rows = pageRows(page);
    const older =
      kind === "contact"
        ? rows.filter((m) => inDirect(m, id)).slice().reverse()
        : rows;
    const known = new Set(state.messages.map((m) => m.event_id));
    const add = older.filter((m) => !known.has(m.event_id));
    if (add.length > 0) state.messages = [...add, ...state.messages];
    // The cursor advances even when every row of the page was filtered out of
    // the transcript, otherwise the next scroll would ask for the same window.
    // Anchor on the page's oldest raw row: for a direct page that is the last
    // row, not the first, or the cursor would jump back to the newest row and
    // the next page would repeat this one.
    const anchor = messageCursor(kind, older.length ? older : oldestFirst(kind, rows));
    if (anchor) state.messagesCursor = anchor;
    state.messagesHasMore = rows.length > 0 && pageHasMore(page);
    return add.length;
  } catch (error) {
    if (!error?.timeout) toast(T.historyLoadFailed, "error");
    return 0;
  } finally {
    state.loadingEarlier = false;
  }
}

/* ---- search (Ctrl+F) ------------------------------------------------- */

/// The first search after an upgrade also builds the local index (it decrypts
/// room history once), so it gets a longer deadline than an ordinary command:
/// timing out there would read as "search is broken" while it is working.
const SEARCH_TIMEOUT_MS = 20000;
const SEARCH_HITS_LIMIT = 50;

let searchToken = 0;

export function openSearch(initial = "") {
  closeMenu();
  closeQuick();
  state.searchOpen = true;
  if (initial) state.searchQuery = initial;
  void searchMessages(state.searchQuery);
}

export function closeSearch() {
  state.searchOpen = false;
  state.searchQuery = "";
  state.searchHits = [];
  state.searchBusy = false;
  state.searchError = "";
}

/// Search message text on this device. An empty query clears the list without
/// a round trip; a stale answer (the input changed while it was in flight) is
/// dropped instead of repainting the list under the new text.
export async function searchMessages(query) {
  const typed = String(query ?? "");
  const needle = typed.trim();
  const token = ++searchToken;
  state.searchQuery = typed;
  if (!needle) {
    state.searchHits = [];
    state.searchBusy = false;
    state.searchError = "";
    return [];
  }
  state.searchBusy = true;
  state.searchError = "";
  try {
    const rows = await call(
      "search_messages",
      { query: needle, limit: SEARCH_HITS_LIMIT },
      SEARCH_TIMEOUT_MS,
    );
    if (token !== searchToken) return state.searchHits;
    state.searchHits = Array.isArray(rows) ? rows : [];
    return state.searchHits;
  } catch (error) {
    if (token !== searchToken) return [];
    state.searchHits = [];
    state.searchError = error?.timeout ? T.searchTimeout : T.searchFailed;
    return [];
  } finally {
    // A newer query owns the flag now; it clears it when it finishes.
    if (token === searchToken) state.searchBusy = false;
  }
}

/// Wait until the transcript of `key` is loaded (or the budget runs out). The
/// selection path clears messages before it fetches, so a jump cannot inspect
/// them right after `select`.
function waitForMessages(key, budgetMs = 9000) {
  return new Promise((resolve) => {
    const started = Date.now();
    const tick = () => {
      if (state.messagesFor === key && !state.loadingMessages) {
        resolve(true);
        return;
      }
      if (Date.now() - started > budgetMs) {
        resolve(false);
        return;
      }
      window.setTimeout(tick, 40);
    };
    tick();
  });
}

/// Open the session a hit belongs to, page older history until the event is on
/// screen, then hand the transcript an event id to scroll to and flash.
///
/// Paging reuses the cursor the pager already maintains (`loadEarlier`), so a
/// hit older than the first window still lands exactly where the transcript
/// would have reached by scrolling up.
export async function jumpToHit(hit) {
  if (!hit || !hit.kind || !hit.session_id || !hit.event_id) return false;
  const key = sessionKey(hit.kind, hit.session_id);
  if (state.selection.kind !== hit.kind || state.selection.id !== hit.session_id) {
    select(hit.kind, hit.session_id);
  }
  if (!(await waitForMessages(key))) {
    toast(T.searchJumpFailed, "error");
    return false;
  }
  // A ceiling on the walk: past a few thousand messages the hit is better
  // reported than page after page of scrolling for it.
  let guard = 0;
  while (
    !state.messages.some((m) => m.event_id === hit.event_id) &&
    state.messagesHasMore &&
    guard < 60
  ) {
    const added = await loadEarlier();
    guard += 1;
    if (added === 0) break;
  }
  const found = state.messages.some((m) => m.event_id === hit.event_id);
  // Even a miss still switches the conversation; the transcript watches this
  // and is a no-op when the row is not rendered.
  state.locate = { event_id: hit.event_id, at: Date.now() };
  if (!found) toast(T.searchJumpFar, "error");
  return found;
}

/* ---- drawer / settings ---------------------------------------------- */

export function openDrawer() {
  if (!state.selection.kind) return;
  state.drawer.open = true;
  void loadDrawer();
}

export function closeDrawer() {
  state.drawer.open = false;
}

async function loadDrawer() {
  const { kind, id } = state.selection;
  if (kind !== "room") return;
  if (state.drawer.loading) return;
  state.drawer.loading = true;
  try {
    const [treaty, pending] = await Promise.all([
      call("room_treaty", { roomId: id }),
      call("pending_joins", { roomId: id }).catch(() => []),
    ]);
    rememberMembers(treaty?.members);
    state.drawer.treaty = treaty;
    state.drawer.pending = Array.isArray(pending) ? pending : [];
  } catch (error) {
    toast(error.timeout ? T.detailsSlowToast : T.detailsFailedToast, "error");
  } finally {
    state.drawer.loading = false;
  }
}

export function openSettings(section = "profile") {
  state.view = "settings";
  state.settingsSection = section;
  state.drawer.open = false;
}

export function closeSettings() {
  state.view = "chat";
}

export function setSettingsSection(section) {
  state.settingsSection = section;
}

/* ---- dialogs --------------------------------------------------------- */

export function openDialog(name, payload = {}) {
  state.plusOpen = false;
  state.dialogPayload = payload;
  state.dialog = name;
}

export function closeDialog() {
  state.dialog = null;
  state.dialogPayload = {};
}

/* ---- sending --------------------------------------------------------- */

let localSeq = 0;

/// One optimistic bubble. Media reuses the same shape so the three-state
/// footer (sending / delivered / failed) needs no second implementation.
///
/// `quote` and `forwardFrom` are the display halves of the two conversation
/// actions (§5.2) and are set before the row exists; `pendingReply` is the wire
/// reference `(writer, seq)` the send call needs.
function makeLocal(text, kind, id, { quote = null, pendingReply = null, forwardFrom = null } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return reactive({
    writer: state.identity?.address || "",
    seq: 0,
    kind: 0,
    text,
    attachment: null,
    quote,
    forward_from: forwardFrom,
    room: kind === "room" ? id : null,
    peer: kind === "contact" ? id : null,
    received_at: now,
    event_id: `local-${++localSeq}-${Date.now()}`,
    confirmed: 0,
    local: true,
    status: "sending",
    pendingReply,
  });
}

/// Why a send failed, in words a person can act on. The shell's raw media
/// errors carry per-target endpoint labels (unprintable bytes) and client
/// errors, so the bubble shows a fixed line and the detail goes to the console.
function mediaFailure(error) {
  if (error?.timeout) return T.mediaSendSlow;
  return T.mediaSendFailed;
}

async function deliver(message, kind, id) {
  if (message.attachment) return deliverMedia(message, kind, id);
  try {
    const args = { text: message.text };
    // §5.2: the reply carries the quoted row's log key. Failures below are
    // ordinary send failures — a reply is not special.
    if (message.pendingReply) args.replyTo = message.pendingReply;
    const out =
      kind === "room"
        ? await call("room_send", { roomId: id, ...args })
        : await call("send_message", { to: id, ...args });
    if (out.event) message.event_id = out.event;
    message.status = out.accepted > 0 && out.state !== "queued" ? "delivered" : "failed";
    state.sendResults[message.event_id] = out;
    if (message.status === "failed") {
      toast(T.messageNotSentToast, "error");
    } else {
      markRead(kind, id);
      // The row now exists in storage, so reloading replaces the placeholder
      // with the real one: it gains its `event_writer`/`seq`, which is what
      // 「回复」 needs to quote it.
      void loadMessages();
    }
  } catch (error) {
    message.status = "failed";
    toast(error.timeout ? T.messageSlowToast : T.messageFailedToast, "error");
  }
}

/*
 * Media send. The shell uploads the object and publishes the message in one
 * call; `pending` keeps what was handed in (a path or pasted bytes), so "retry"
 * re-sends the same file instead of asking the user to pick it again.
 */
async function deliverMedia(message, kind, id) {
  const pending = message.pending || {};
  try {
    const out = await call("send_media", {
      kind,
      id,
      path: pending.path || null,
      mime: message.attachment?.mime || pending.mime || null,
      data: pending.data || null,
    });
    if (out.event) message.event_id = out.event;
    message.status = out.accepted > 0 && out.state !== "queued" ? "delivered" : "failed";
    state.sendResults[message.event_id] = out;
    if (message.status === "failed") {
      // Raw per-target failures (endpoint labels, client errors) never reach the
      // bubble; they are kept for support in the console.
      console.warn("[media] send not accepted", out.errors || out);
      message.error = T.mediaSendFailed;
      toast(T.mediaSendFailedHint, "error");
    } else {
      markRead(kind, id);
      // The row now exists in storage: reloading replaces the placeholder with
      // the message that carries its attachment handle, so a picture shows its
      // own thumbnail from the local copy.
      void loadMessages();
    }
  } catch (error) {
    console.warn("[media] send failed", error);
    message.status = "failed";
    message.error = mediaFailure(error);
    toast(message.error, "error");
  }
}

export function sendText(text) {
  const value = String(text || "").trim();
  if (!value) return false;
  const { kind, id } = state.selection;
  if (!kind || !id) return false;
  const reply = state.replyTo;
  const local = makeLocal(value, kind, id, {
    // The optimistic bubble shows the same quote block the row will show.
    quote: reply
      ? {
          event_id: reply.eventId,
          writer: reply.author,
          text: reply.text,
          has_media: reply.hasMedia,
        }
      : null,
    pendingReply: reply ? { writer: reply.writer, seq: reply.seq } : null,
  });
  state.replyTo = null;
  state.optimistic.push(local);
  state.lastBySession[sessionKey(kind, id)] = local;
  // The box just emptied: the receiver should drop the hint now, not after its
  // hold window.
  stopTyping(kind, id);
  void deliver(local, kind, id);
  return true;
}

/* ---- replies and forwards (§5.2) ------------------------------------- */

/// Start answering one message. Only rows that exist in the log can be quoted —
/// a quote is a `(writer, seq)` reference, and a bubble still in flight has
/// neither yet.
export function startReply(message) {
  if (!message?.event_writer) return false;
  state.replyTo = {
    // The wire reference: the quoted event's log key.
    writer: message.event_writer,
    seq: Number(message.seq) || 0,
    // Display facts for the composer banner and the local echo.
    author: message.writer,
    name: displayNameOf(message.writer),
    text: message.text || "",
    hasMedia: Boolean(message.attachment),
    eventId: message.event_id,
  };
  return true;
}

export function cancelReply() {
  state.replyTo = null;
}

/// Ask the transcript to scroll to one event (§5.2 quote block). The DOM lives
/// in the pane, so this only raises a request; the pane reports a miss with a
/// toast instead of pretending the message exists.
export function locateMessage(eventId) {
  if (!eventId) return false;
  state.locate = { event_id: String(eventId), at: Date.now() };
  return true;
}

/// One forwarded copy: a new event this device signs, carrying the original text
/// and the original author's display name. Returns whether the wire accepted it;
/// the caller decides what to say about a failure.
async function postForward(message, target) {
  const from = displayNameOf(message.writer);
  const out = await call("forward_message", {
    kind: target.kind,
    id: target.id,
    text: message.text || "",
    from,
  });
  return !(out.state === "failed" || out.accepted === 0);
}

function reloadIfForwardedHere(target) {
  if (target.kind === state.selection.kind && target.id === state.selection.id) {
    void loadMessages();
  }
}

/// Forward one message into another conversation.
///
/// A forward is a new event this device signs (§5.2 key 3): it carries the
/// original text and the original author's display name, nothing else. A media
/// object would have to be re-wrapped for the new recipients, which is not
/// implemented, so that case refuses instead of sending an empty bubble.
export async function forwardMessage(message, target) {
  if (!message || !target?.kind || !target?.id) return false;
  if (message.attachment) {
    toast(T.forwardMediaUnsupported, "error");
    return false;
  }
  try {
    if (!(await postForward(message, target))) {
      toast(T.forwardFailed, "error");
      return false;
    }
    toast(T.forwardDone(target.name || T.forwardTitle));
    reloadIfForwardedHere(target);
    return true;
  } catch (error) {
    console.warn("[forward] failed", error);
    toast(T.forwardFailed, "error");
    return false;
  }
}

/// Forward a batch picked in selection mode, one event per message and in the
/// order they appear on screen. Media rows are skipped, not silently dropped:
/// the toast counts what did not go out so the batch never looks complete when
/// it is not.
export async function forwardMany(messages, target) {
  const rows = (messages || []).filter(Boolean);
  if (!rows.length || !target?.kind || !target?.id) return false;
  const sendable = rows.filter((message) => !message.attachment);
  if (!sendable.length) {
    toast(T.forwardMediaUnsupported, "error");
    return false;
  }
  let sent = 0;
  for (const message of sendable) {
    try {
      if (await postForward(message, target)) sent += 1;
    } catch (error) {
      console.warn("[forward] failed", error);
    }
  }
  if (!sent) {
    toast(T.forwardFailed, "error");
    return false;
  }
  reloadIfForwardedHere(target);
  const skipped = rows.length - sent;
  if (skipped) toast(T.forwardPartial(sent, skipped), "error");
  else toast(T.forwardDone(target.name || T.forwardTitle));
  return true;
}

/// Open a link from a message body in the system browser.
///
/// The scheme is checked twice — here and in the shell — because a body is
/// remote input: only `http`/`https` may reach the OS handler, and a failure is
/// reported instead of pretending the browser opened.
export async function openExternal(url) {
  const target = String(url || "").trim();
  if (!isOpenableUrl(target)) return false;
  try {
    await call("open_url", { url: target });
    return true;
  } catch (error) {
    console.warn("[link] failed", error);
    toast(T.linkOpenFailed, "error");
    return false;
  }
}


function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(index, index + chunk));
  }
  return btoa(binary);
}

/// Send one attachment to the current conversation.
///
/// `path` is a file the OS picker or a drop handed over; `data` is base64 for a
/// pasted clipboard image (a paste has no path). `preview` is an object URL the
/// bubble shows while the message is still local.
export function sendMedia({ path = "", mime = "", name = "", data = "", size = 0, preview = "" } = {}) {
  const { kind, id } = state.selection;
  if (!kind || !id) return false;
  if (!path && !data) return false;
  const message = makeLocal("", kind, id);
  message.attachment = {
    hash: "",
    mime: mime || "",
    size: Number(size) || 0,
    name: name || "",
    preview: preview || "",
    local: true,
  };
  message.pending = { path, data, mime };
  state.optimistic.push(message);
  state.lastBySession[sessionKey(kind, id)] = message;
  void deliver(message, kind, id);
  return true;
}

/// Attach button: ask the OS for one file, then send it.
export async function pickMedia() {
  const { kind, id } = state.selection;
  if (!kind || !id) return false;
  let picked;
  try {
    picked = await call("pick_media");
  } catch (error) {
    console.warn("[media] picker failed", error);
    toast(T.mediaPickFailed, "error");
    return false;
  }
  if (!picked) return false;
  // The shell refuses an oversized file too, but it can only say "pick failed";
  // the size comes back with the pick so the limit message is the one a person
  // reads.
  if (Number(picked.size) > MEDIA_LIMIT_BYTES) {
    toast(T.mediaTooLarge, "error");
    return false;
  }
  return sendMedia({ path: picked.path, name: picked.name, mime: picked.mime });
}

/// Drop: every path goes through the same `send_media` path as the picker.
export function sendDroppedPaths(paths) {
  if (!Array.isArray(paths) || !paths.length || !state.selection.kind) return false;
  let sent = false;
  for (const path of paths.slice(0, 8)) {
    const name = String(path).split(/[\\/]/).pop() || "";
    sent = sendMedia({ path, name }) || sent;
  }
  return sent;
}

/// Paste: a clipboard image arrives as a File, with no filesystem location.
export async function sendPastedFile(file) {
  if (!file) return false;
  const buffer = await file.arrayBuffer();
  if (buffer.byteLength > MEDIA_LIMIT_BYTES) {
    toast(T.mediaTooLarge, "error");
    return false;
  }
  const preview =
    typeof URL !== "undefined" && URL.createObjectURL ? URL.createObjectURL(file) : "";
  return sendMedia({
    data: bytesToBase64(new Uint8Array(buffer)),
    mime: file.type || "image/png",
    name: file.name || "",
    size: buffer.byteLength,
    preview,
  });
}

/// Local path of one object: the shell fetches, decrypts and verifies it, then
/// hands back a file the OS can open. `saveAs` asks the user where to put a copy.
export async function mediaPath(attachment, { saveAs = false } = {}) {
  if (!attachment?.hash) return null;
  const path = await call("media_local_path", {
    hash: attachment.hash,
    mime: attachment.mime || "",
    name: attachment.name || "",
    saveAs: Boolean(saveAs),
  });
  return path || null;
}

/// Open a materialised media file with the OS default application.
export async function openLocal(path) {
  if (!path) return;
  await call("open_local", { path });
}

/// URL an `<img>` can load. The shell serves the media directory through the
/// asset protocol, so the bytes never round-trip through IPC.
export function mediaSrc(path) {
  if (!path) return "";
  const convert = window.__TAURI__?.core?.convertFileSrc;
  return typeof convert === "function" ? convert(path) : path;
}

/* ---- avatars (§3.5) ---------------------------------------------------- */

// One resolved picture per (owner, object hash). A failed read is not cached:
// the owner's access point may simply be unreachable right now, and the next
// render is allowed to try again.
const avatarSrcs = new Map();
const avatarJobs = new Map();

/// URL for one avatar reference (`{object_hash_hex, mime, size}`) belonging to
/// `owner`. Empty means "draw the initial instead" — missing, still loading, or
/// unreadable all land there, so a broken picture never shows up as an icon.
export async function avatarSrc(owner, avatar) {
  const hash = String(avatar?.object_hash_hex || "");
  const key = avatarCacheKey(owner, hash);
  if (!key) return "";
  const cached = avatarSrcs.get(key);
  if (cached) return cached;
  if (avatarJobs.has(key)) return avatarJobs.get(key);
  const job = (async () => {
    try {
      const path = await call("avatar_local_path", {
        owner,
        hash,
        mime: avatar?.mime || "",
        size: Number(avatar?.size) || 0,
      });
      const src = mediaSrc(path);
      if (src) avatarSrcs.set(key, src);
      return src;
    } catch (error) {
      console.warn("[avatar] fetch failed", error);
      return "";
    } finally {
      avatarJobs.delete(key);
    }
  })();
  avatarJobs.set(key, job);
  return job;
}

/// Re-encode a picked picture to the protocol's ceiling (§3.5) and keep it as a
/// preview. Nothing is uploaded yet: the settings card shows this first.
export async function prepareAvatar(file) {
  return prepareAvatarFile(file);
}

/// Upload one prepared avatar and hand back the reference `saveProfile` writes.
export async function uploadAvatar(prepared) {
  if (!prepared?.data) throw new Error(T.avatarNothingToUpload);
  const view = await call("upload_avatar", { data: prepared.data, mime: prepared.mime });
  return {
    object_hash_hex: String(view?.object_hash_hex || ""),
    mime: String(view?.mime || prepared.mime || ""),
    size: Number(view?.size || prepared.size || 0),
  };
}

/// Local room picture (§6.1 has no room avatar field): ask the OS for an image,
/// copy it beside the media cache, and remember the path on this device only.
export async function pickRoomAvatar(roomId) {
  const picked = await call("pick_media");
  if (!picked) return "";
  if (!String(picked.mime || "").startsWith("image/")) {
    toast(T.roomAvatarImageOnly, "error");
    return "";
  }
  const path = await call("set_room_avatar", {
    id: roomId,
    path: picked.path,
    mime: picked.mime,
  });
  prefs.roomAvatars[roomId] = String(path || "");
  savePrefs();
  return prefs.roomAvatars[roomId];
}

/// Picture this device chose for one room, or empty when it has none.
export function roomAvatarSrc(roomId) {
  return mediaSrc(prefs.roomAvatars[roomId] || "");
}

export function retryMessage(message) {
  if (!message?.local) {
    return sendText(message?.text);
  }
  // A local bubble knows its own conversation: retrying after switching away
  // must still go where it was addressed.
  const kind = message.room ? "room" : message.peer ? "contact" : state.selection.kind;
  const id = message.room || message.peer || state.selection.id;
  if (!kind || !id) return false;
  delete state.sendResults[message.event_id];
  message.status = "sending";
  message.error = "";
  void deliver(message, kind, id);
  return true;
}

export async function retryOutbox() {
  const out = await call("tick_now");
  void refresh();
  return out;
}

/* ---- profile / card -------------------------------------------------- */

export async function saveProfile(displayName, bio, avatar) {
  const name = String(displayName || "").trim();
  if (!name) throw new Error(T.nicknameRequired);
  // `undefined` keeps the avatar this device already has; `null` clears it.
  const reference = avatar === undefined ? (state.identity?.avatar ?? null) : avatar;
  try {
    // `displayName`, not `display_name`: tauri's command macro maps each Rust
    // parameter to its lowerCamelCase key (default `argument_case: Camel`) and
    // deserializes arguments one key at a time, so the snake_case spelling is
    // never read.
    await call("set_profile", { displayName: name, avatar: reference });
  } catch (error) {
    if (!isUnknownCommand(error)) throw error;
    // Compatibility with the older single-field command.
    await call("set_display_name", { name });
  }
  if (state.identity) {
    state.identity.display_name = name;
    state.identity.avatar = reference;
  }
  prefs.bio = String(bio || "");
  savePrefs();
  toast(T.profileUpdatedToast);
}

export async function myCard() {
  return call("my_card");
}

export async function sendCard(to) {
  const target = to || (state.selection.kind === "contact" ? state.selection.id : null);
  if (!target) return false;
  const out = await call("send_card", { to: target });
  toast(out.accepted > 0 ? T.cardSentToast : T.cardQueuedToast);
  return true;
}

export async function addContact(cardHex) {
  // Copied card text often carries line wraps; hex is whitespace-insensitive.
  // The shell strips it again on its side, so either path survives a paste.
  const cleaned = String(cardHex || "").replace(/\s+/g, "");
  const address = await call("add_contact", { cardHex: cleaned });
  void refresh();
  toast(T.contactAddedToast);
  return address;
}

export async function createRoom(name, members) {
  const created = await call("create_room", { name, members });
  // §6.1 misc 2: the name the creator typed went into the genesis treaty, so it
  // is the shared name — not a local note. Show it before the next snapshot.
  if (created.name) state.roomShared[created.room_id] = created.name;
  // Show the room immediately even if the next snapshot is slow.
  if (!state.rooms.some((room) => room.room_id === created.room_id)) {
    state.rooms.push(created);
  }
  void refresh();
  select("room", created.room_id);
  toast(T.roomCreatedToast(roomName(created.room_id)));
  return created;
}

export async function acceptInvite(link) {
  const out = await call("accept_invite", { link: String(link).trim() });
  return out;
}

export async function makeInvite(roomId, ttlDays = 7) {
  const ttl = Math.max(1, Number(ttlDays) || 7) * 86400;
  const link = await call("invite_link", { roomId, ttl });
  // A link is only a token; access points admit it once an owner or admin logs
  // the grant (kind 6, §10.3). A room link stays reusable (max_uses 0), a
  // one-time invite is spent on the first approval.
  try {
    await call("grant_invite", { link, maxUses: roomId ? 0 : 1 });
  } catch (e) {
    toast(T.inviteRegistered(e));
  }
  state.sentInvites.unshift({
    id: `invite-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    room_id: roomId,
    link,
    created_at: Date.now(),
  });
  return link;
}

export async function approveJoin(roomId, requestId) {
  const out = await call("approve_join", { roomId, requestId });
  void loadDrawer();
  void refresh();
  toast(T.joinApprovedToast);
  return out;
}

export async function rejectJoin(roomId, requestId) {
  const out = await call("reject_join", { roomId, requestId });
  void loadDrawer();
  toast(T.joinRejectedToast);
  return out;
}

export async function removeMember(roomId, address) {
  const out = await call("remove_identity", { roomId, address });
  void loadDrawer();
  void refresh();
  toast(T.memberRemovedToast);
  return out;
}

export async function leaveRoom(roomId) {
  await call("remove_identity", { roomId, address: state.identity.address });
  closeSelection();
  void refresh();
  toast(T.leftRoomToast);
}

export function toggleMuteRoom(roomId) {
  prefs.mutedRooms[roomId] = !prefs.mutedRooms[roomId];
  savePrefs();
  // The shell owns the toast decision and reads its own copy of the set.
  void pushNotificationPrefs();
  return Boolean(prefs.mutedRooms[roomId]);
}

/// 「关闭窗口时退出应用」: off means the window hides to the notification area.
export function toggleQuitOnClose() {
  prefs.quitOnClose = !prefs.quitOnClose;
  savePrefs();
  void pushQuitOnClose();
  return prefs.quitOnClose;
}

export function toggleArchiveRoom(roomId) {
  prefs.archivedRooms[roomId] = !prefs.archivedRooms[roomId];
  savePrefs();
  return Boolean(prefs.archivedRooms[roomId]);
}

/* ---- settings data --------------------------------------------------- */

/// Access points this client is bound to. Shape: `{hint, ap_id, host, urls}`;
/// only `host` (or the first URL) is ever rendered.
export async function loadHomeAps() {
  try {
    const nodes = await call("home_ap_view");
    state.homeAps = Array.isArray(nodes) ? nodes : [];
    if (state.homeAps.length) markApBound();
  } catch (error) {
    // An older shell without `home_ap_view` genuinely has no bindings to show.
    // Anything else (timeout, backend error) must not be read as "no bindings":
    // a bound user would land in first-run onboarding again. Rethrow and let
    // boot route it to the boot error page.
    if (!isUnknownCommand(error)) throw error;
    state.homeAps = [];
  }
  return state.homeAps;
}

/// Remember that the current identity has a working server, and keep the
/// domain as a picker suggestion. Called after a successful bind and whenever
/// a snapshot shows at least one binding (covers upgrades).
function markApBound() {
  const address = state.identity?.address || "";
  if (address && prefs.apBoundFor !== address) {
    prefs.apBoundFor = address;
    savePrefs();
  }
}

export function rememberApDomain(host) {
  const value = String(host || "").trim().toLowerCase();
  if (!value) return;
  prefs.recentAps = [value, ...prefs.recentAps.filter((h) => h !== value)].slice(
    0,
    RECENT_AP_LIMIT,
  );
  markApBound();
  savePrefs();
}

/// Domains for the server picker: current bindings first, then recently used,
/// then the built-in demo entry. Deduplicated, order preserved.
export const apDomainChoices = computed(() => {
  const out = [];
  const seen = new Set();
  const push = (host) => {
    const value = String(host || "").trim().toLowerCase();
    if (!value || seen.has(value)) return;
    seen.add(value);
    out.push(value);
  };
  for (const node of state.homeAps) push(node?.host);
  for (const host of prefs.recentAps) push(host);
  for (const host of KNOWN_AP_DOMAINS) push(host);
  return out;
});

/// Bind a home access point by domain: the shell resolves
/// /.well-known/aoao/ap-hint on that host, verifies the hint and stores it.
export async function bindHomeAp(domain) {
  const value = String(domain || "").trim();
  if (!value) throw new Error(T.apAddressInvalid);
  const out = await call("bind_home_ap", { domain: value });
  await loadHomeAps();
  rememberApDomain(out?.host || value);
  void refresh();
  return out;
}

/// Settings keeps the same action under its older name.
export async function attachServiceNode(domain) {
  const out = await bindHomeAp(domain);
  toast(T.serviceNodeAdded);
  return out;
}

/// Drop one bound server. The core leaves a migration pointer when others
/// remain; removing the last one is allowed and puts this device into local
/// reading mode (history visible, sending paused).
export async function removeServiceNode(hint) {
  const raw = String(hint || "");
  if (!raw) throw new Error(T.serviceNodeMissing);
  const out = await call("remove_home_ap", { hint: raw });
  await loadHomeAps();
  void refresh();
  return out;
}

export async function loadDevices() {
  // The settings page names this machine and nothing else: an identity's other
  // devices are announced per room, so an identity-wide list would claim more
  // than this client knows. Rows from the rooms are filtered to `is_current`.
  const rooms = state.rooms.map((room) => room.room_id);
  const results = await Promise.all(
    rooms.map((roomId) => call("room_devices", { roomId }).catch(() => [])),
  );
  const current = results
    .flat()
    .find((row) => row && row.is_current && row.device);
  if (current) {
    return [
      {
        device: current.device,
        name: current.display_name || state.identity?.display_name || T.meFallback,
        is_current: true,
      },
    ];
  }
  if (!state.identity?.device) return [];
  return [
    {
      device: state.identity.device,
      name: state.identity.display_name || T.meFallback,
      is_current: true,
    },
  ];
}

/// Sign in on a fresh device with a recovery code: the shell imports the
/// identity seed and this machine keeps its own device seed. The returned
/// identity replaces the local one before the wizard continues, so the surface
/// moves straight to binding and naming the imported identity.
export async function importIdentity(recovery) {
  const code = String(recovery || "").trim();
  if (!code) throw new Error(T.recoveryInvalid);
  const identity = await call("import_identity", { recovery: code });
  if (identity && typeof identity === "object") state.identity = identity;
  await refresh();
  return identity;
}

/// Export one room's history. `format` is `markdown` (readable document, the
/// default), `txt` (same document without markup) or `json` (the raw wire
/// dump). The answer is `{ path, entries, undecrypted }`.
///
/// The local UTC offset travels with the call: the shell prints the
/// timestamps, and only the window knows the user's timezone.
export async function exportHistory(roomId, format = "markdown") {
  return call("export_room", {
    roomId,
    format,
    tzOffsetMinutes: -new Date().getTimezoneOffset(),
  });
}

/// Reveal the export directory the last export wrote into.
export async function openExportsDir() {
  return call("open_exports_dir");
}

export async function appDataDir() {
  return call("app_data_dir");
}

/// Reveal the app data directory in Explorer/Finder. Returns the path shown.
export async function openDataDir() {
  return call("open_data_dir");
}

export async function syncNow() {
  const results = await Promise.allSettled([call("tick_now"), call("pull_now")]);
  void refresh();
  const failed = results.filter((r) => r.status === "rejected").length;
  if (failed) toast(T.syncPartial, "error");
  else toast(T.syncDone);
}

/* ---- misc ------------------------------------------------------------ */

export async function copy(text, label = T.copied) {
  const value = String(text);
  let ok = false;
  try {
    await navigator.clipboard.writeText(value);
    ok = true;
  } catch {
    /* WebView clipboard permission can be refused; fall back to the old path */
  }
  if (!ok) ok = legacyCopy(value);
  if (ok) toast(label);
  else toast(T.copyFailedToast, "error");
}

// execCommand copy still works inside a WebView that denies the clipboard API;
// the temporary node is off-screen and removed immediately.
function legacyCopy(value) {
  try {
    const holder = document.createElement("textarea");
    holder.value = value;
    holder.setAttribute("readonly", "");
    holder.style.position = "fixed";
    holder.style.top = "-1000px";
    holder.style.opacity = "0";
    document.body.appendChild(holder);
    holder.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(holder);
    return ok;
  } catch {
    return false;
  }
}

export function stamp(ts) {
  if (!ts) return "—";
  return new Date(Number(ts) * 1000).toLocaleString();
}

export function legacyMap() {
  return LEGACY_TERMS;
}

export function wire(key) {
  return WIRE[key];
}

if (import.meta.env.DEV) {
  // Dev-only hook for layout checks and event-path tests; tree-shaken from the
  // production bundle.
  window.__aoaoDebug = { state, prefs, refresh, handleCoreEvent };
}
