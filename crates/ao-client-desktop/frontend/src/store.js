import { computed, reactive } from "vue";

/*
 * Single source of truth for the desktop surface.
 *
 * The WebView never sees keys: every call below is one of the semantic Tauri
 * commands in src/main.rs. Anything that is presentation-only (room names,
 * invite bookkeeping, last successful delivery time) lives in localStorage,
 * because the protocol has no field for it.
 */

const LS_KEY = "aoao.ui.v1";

function readPrefs() {
  try {
    const raw = localStorage.getItem(LS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

const saved = readPrefs();

export const prefs = reactive({
  roomNames: saved.roomNames && typeof saved.roomNames === "object" ? saved.roomNames : {},
  invites: Array.isArray(saved.invites) ? saved.invites : [],
  applications: Array.isArray(saved.applications) ? saved.applications : [],
  sendNotes: saved.sendNotes && typeof saved.sendNotes === "object" ? saved.sendNotes : {},
  attachments: saved.attachments && typeof saved.attachments === "object" ? saved.attachments : {},
  lastDeliveryAt: Number(saved.lastDeliveryAt || 0),
  failures: Number(saved.failures || 0),
  mutedRooms: saved.mutedRooms && typeof saved.mutedRooms === "object" ? saved.mutedRooms : {},
});

export function savePrefs() {
  try {
    localStorage.setItem(LS_KEY, JSON.stringify(prefs));
  } catch {
    /* a full quota must not break sending */
  }
}

export const state = reactive({
  ready: false,
  notice: "",
  identity: null,
  contacts: [],
  rooms: [],
  outbox: [],
  outboxLen: 0,
  selection: { kind: null, id: null },
  messages: [],
  messagesFor: null,
  loadingMessages: false,
  drawer: { open: false, tab: "members" },
  dialog: null,
  dialogPayload: {},
  plusOpen: false,
  search: "",
  toast: { text: "", kind: "info", at: 0 },
  previewMode: false,
  busy: "",
});

let toastTimer = 0;

export function toast(text, kind = "info") {
  state.toast = { text: String(text), kind, at: Date.now() };
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = { text: "", kind: "info", at: 0 };
  }, kind === "error" ? 7000 : 3800);
}

export function notify(text) {
  state.notice = text;
}

const ipc = () => window.__TAURI__?.core?.invoke;

export async function call(cmd, args = {}) {
  const invoke = ipc();
  if (!invoke) throw new Error("桌面后端不可用（请用 Tauri 应用打开）");
  return invoke(cmd, args);
}

export async function boot() {
  if (!ipc()) {
    if (import.meta.env.DEV) {
      const { installMock } = await import("./mock.js");
      installMock();
      state.previewMode = true;
    } else {
      toast("桌面后端不可用：请通过桌面应用启动", "error");
      return;
    }
  }
  try {
    state.identity = await call("identity_status");
    await refresh();
    state.ready = true;
  } catch (e) {
    toast(`初始化失败：${e}`, "error");
  }
  window.setInterval(() => {
    refresh().catch(() => {});
  }, 5000);
}

export async function refresh() {
  const [contacts, rooms, outbox, outboxLen] = await Promise.all([
    call("list_contacts"),
    call("list_rooms"),
    call("outbox_items"),
    call("outbox_len"),
  ]);
  state.contacts = contacts;
  state.rooms = rooms;
  state.outbox = outbox;
  state.outboxLen = outboxLen;
  if (state.selection.kind) await loadMessages();
}

/* ---- derived --------------------------------------------------------- */

const shortAddr = (addr) => {
  const s = String(addr || "");
  if (s.length <= 14) return s;
  return `${s.slice(0, 8)}…${s.slice(-4)}`;
};

export const displayName = (addr) => shortAddr(addr);

export function roomName(roomId) {
  return prefs.roomNames[roomId] || `房间 ${String(roomId).slice(0, 6)}`;
}

export function setRoomName(roomId, name) {
  const clean = String(name || "").trim();
  if (!clean) return;
  prefs.roomNames[roomId] = clean;
  savePrefs();
}

export const roomsById = computed(() => {
  const map = new Map();
  for (const r of state.rooms) map.set(r.room_id, r);
  return map;
});

export const sessions = computed(() => {
  const q = state.search.trim().toLowerCase();
  const rows = [
    ...state.rooms.map((r) => ({
      kind: "room",
      id: r.room_id,
      name: roomName(r.room_id),
      sub: `${r.members} 位成员 · 条约 ${r.epoch}`,
      owner: r.owner_is_me,
      archived: r.archived,
      search: `${roomName(r.room_id)} ${r.room_id} ${r.owner}`.toLowerCase(),
    })),
    ...state.contacts.map((c) => ({
      kind: "contact",
      id: c.address,
      name: displayName(c.address),
      sub: `${c.endpoints} 个接入点`,
      owner: false,
      archived: false,
      search: `${c.address}`.toLowerCase(),
    })),
  ];
  return q ? rows.filter((r) => r.search.includes(q)) : rows;
});

export const hasDirectoryContent = computed(
  () => state.contacts.length > 0 || state.rooms.length > 0,
);

export const activeSession = computed(() => {
  const { kind, id } = state.selection;
  if (kind === "room") {
    const room = roomsById.value.get(id);
    if (!room) return null;
    return {
      kind,
      id,
      name: roomName(id),
      room,
      sub: `${room.members} 位成员 · 条约 ${room.epoch}`,
    };
  }
  if (kind === "contact") {
    const contact = state.contacts.find((c) => c.address === id);
    return { kind, id, name: displayName(id), contact, sub: `${contact?.endpoints ?? 0} 个接入点` };
  }
  return null;
});

export const outboxByEvent = computed(() => {
  const map = new Map();
  for (const row of state.outbox) if (row.event) map.set(row.event, row);
  return map;
});

export function isMine(message) {
  return Boolean(state.identity && message.writer === state.identity.address);
}

export function messageState(message) {
  if (!isMine(message)) return null;
  if (outboxByEvent.value.has(message.event_id)) return "sending";
  const note = prefs.sendNotes[message.event_id];
  if (note && note.accepted === 0 && Array.isArray(note.rejected) && note.rejected.length > 0) {
    return "rejected";
  }
  return "delivered";
}

export function messageDetail(message) {
  const row = outboxByEvent.value.get(message.event_id);
  const note = prefs.sendNotes[message.event_id] || null;
  const rejected = (note?.rejected || []).map((c) => `0x${Number(c).toString(16)}`);
  return {
    state: messageState(message),
    confirmed: message.confirmed || 0,
    attempts: row?.attempts ?? note?.attempts ?? 0,
    rejected,
    errors: note?.errors || [],
    targets: row?.targets ?? note?.attempted ?? 0,
    nextTryAt: row?.next_try_at ?? 0,
    accepted: note?.accepted ?? null,
    attempted: note?.attempted ?? null,
  };
}

export const pendingApprovals = computed(() => {
  const owned = new Set(state.rooms.filter((r) => r.owner_is_me).map((r) => r.room_id));
  return prefs.invites.filter(
    (inv) => inv.state === "open" && inv.invitee && owned.has(inv.room_id),
  );
});

export const submittedApplications = computed(() =>
  prefs.applications.filter((a) => a.state === "submitted"),
);

export const requestCount = computed(
  () => pendingApprovals.value.length + submittedApplications.value.length,
);

export function inviteStage(invite) {
  if (invite.state === "joined") return "已加入";
  if (invite.state === "rejected") return "已拒绝";
  if (invite.state === "revoked") return "已撤销";
  const room = roomsById.value.get(invite.room_id);
  if (room?.owner_is_me) return invite.invitee ? "等待你批准" : "等待对方接受";
  return "等待对方接受";
}

export const myHomeAps = reactive({ list: [], loaded: false });

export async function loadHomeAps() {
  myHomeAps.list = await call("home_ap_view");
  myHomeAps.loaded = true;
  return myHomeAps.list;
}

/* ---- selection ------------------------------------------------------- */

export async function select(kind, id) {
  state.selection = { kind, id };
  state.messages = [];
  state.messagesFor = null;
  state.drawer.open = false;
  await loadMessages();
}

export function closeSelection() {
  state.selection = { kind: null, id: null };
  state.messages = [];
  state.drawer.open = false;
}

export async function loadMessages() {
  const { kind, id } = state.selection;
  if (!kind) return;
  state.loadingMessages = true;
  try {
    let rows;
    if (kind === "room") rows = await call("room_messages", { roomId: id, limit: 200 });
    else rows = await call("recent_messages", { limit: 200 });
    // room_messages is already causal (oldest first); the direct log is newest
    // first, so only that path is reversed before rendering top-to-bottom.
    const filtered =
      kind === "contact"
        ? rows
            .filter((m) => !m.room && m.writer === id)
            .slice()
            .reverse()
        : rows;
    state.messages = filtered;
    state.messagesFor = `${kind}:${id}`;
  } catch (e) {
    toast(`加载消息失败：${e}`, "error");
  } finally {
    state.loadingMessages = false;
  }
}

/* ---- drawer / dialogs ------------------------------------------------ */

export function drawerTabs() {
  if (state.selection.kind === "room") {
    return [
      { id: "members", label: "成员" },
      { id: "devices", label: "设备" },
      { id: "handoff", label: "接入点" },
      { id: "treaty", label: "条约" },
      { id: "invites", label: "邀请审批" },
    ];
  }
  if (state.selection.kind === "contact") return [{ id: "contact", label: "详情" }];
  return [];
}

export function openDrawer(tab) {
  if (!state.selection.kind) return;
  const tabs = drawerTabs();
  state.drawer.tab = tab && tabs.some((t) => t.id === tab) ? tab : tabs[0].id;
  state.drawer.open = true;
}

export function closeDrawer() {
  state.drawer.open = false;
}

export function openDialog(name, payload = {}) {
  state.plusOpen = false;
  state.dialogPayload = payload;
  state.dialog = name;
}

export function closeDialog() {
  state.dialog = null;
  state.dialogPayload = {};
}

/* ---- actions --------------------------------------------------------- */

export async function sendText(text) {
  const value = String(text || "");
  if (!value.trim()) return false;
  const { kind, id } = state.selection;
  if (!kind) {
    toast("先选择联系人或房间");
    return false;
  }
  try {
    const out =
      kind === "room"
        ? await call("room_send", { roomId: id, text: value })
        : await call("send_message", { to: id, text: value });
    prefs.sendNotes[out.event] = {
      state: out.state,
      accepted: out.accepted,
      attempted: out.attempted,
      rejected: out.rejected || [],
      errors: out.errors || [],
      at: Date.now(),
      attempts: 0,
    };
    if (out.accepted > 0) prefs.lastDeliveryAt = Date.now();
    if (out.state === "queued") prefs.failures += 1;
    savePrefs();
    await refresh();
    return true;
  } catch (e) {
    toast(`发送失败：${e}`, "error");
    return false;
  }
}

export async function sendMyCard(to) {
  const target = to || (state.selection.kind === "contact" ? state.selection.id : null);
  if (!target) return false;
  try {
    const out = await call("send_card", { to: target });
    toast(out.state === "delivered" ? "名片已送达" : "名片已入队，等待补投");
    return true;
  } catch (e) {
    toast(`名片发送失败：${e}`, "error");
    return false;
  }
}

export async function myCard() {
  return call("my_card");
}

export async function addContact(cardHex) {
  const address = await call("add_contact", { cardHex: cardHex.trim() });
  toast(`已添加 ${shortAddr(address)}`);
  await refresh();
  return address;
}

export async function addMember(roomId, address) {
  const out = await call("add_member", { roomId, address });
  if (out.accepted > 0) toast("已邀请并加入密钥组");
  else toast("邀请已入队，等待补投");
  await refresh();
  return out;
}

export async function createRoom(name, members) {
  const created = await call("create_room", { name, members });
  if (name) setRoomName(created.room_id, name);
  await refresh();
  await select("room", created.room_id);
  toast(`已创建房间「${roomName(created.room_id)}」`);
  return created;
}

export async function acceptInvite(link) {
  const out = await call("accept_invite", { link });
  prefs.applications.unshift({
    id: crypto.randomUUID(),
    room_id: out.room_id,
    inviter: out.inviter,
    expires_at: out.expires_at,
    card_sent: out.card_sent,
    state: "submitted",
    at: Date.now(),
  });
  savePrefs();
  return out;
}

export async function withdrawApplication(id) {
  const app = prefs.applications.find((a) => a.id === id);
  if (app) app.state = "withdrawn";
  savePrefs();
}

export async function makeInvite(roomId, invitee, ttlDays) {
  const ttl = Math.max(1, Number(ttlDays) || 1) * 86400;
  const link = await call("invite_link", { roomId: roomId || null, ttl });
  const invite = {
    id: crypto.randomUUID(),
    room_id: roomId || null,
    invitee: invitee || null,
    link,
    created_at: Date.now(),
    expires_at: Date.now() + ttl * 1000,
    state: "open",
  };
  prefs.invites.unshift(invite);
  savePrefs();
  return invite;
}

export function revokeInvite(id) {
  const inv = prefs.invites.find((i) => i.id === id);
  if (inv) inv.state = "revoked";
  savePrefs();
}

export async function approveInvite(id) {
  const inv = prefs.invites.find((i) => i.id === id);
  if (!inv || !inv.invitee) throw new Error("该邀请没有申请人地址，无法批准");
  await addMember(inv.room_id, inv.invitee);
  inv.state = "joined";
  savePrefs();
}

export function rejectInvite(id) {
  const inv = prefs.invites.find((i) => i.id === id);
  if (inv) inv.state = "rejected";
  savePrefs();
}

export async function removeMember(roomId, address) {
  const out = await call("remove_identity", { roomId, address });
  await refresh();
  return out;
}

export async function loadTreaty(roomId) {
  return call("room_treaty", { roomId });
}

export async function loadDevices(roomId) {
  return call("room_devices", { roomId });
}

export async function contactDetail(address) {
  return call("contact_detail", { address });
}

export async function announceDevice(roomId) {
  const out = await call("announce_device", { roomId });
  await refresh();
  return out;
}

export async function addDevice(roomId, device) {
  const out = await call("add_device", { roomId, device });
  await refresh();
  return out;
}

export async function attachAp(hint) {
  return call("attach_home_ap", { hint });
}

export async function rotateAp(hint) {
  return call("rotate_home_ap", { hint });
}

export async function finishRotation(hint) {
  return call("finish_rotation", { hint });
}

export async function retryOutbox() {
  const out = await call("tick_now");
  await refresh();
  return out;
}

export async function pullNow() {
  const { kind, id } = state.selection;
  if (kind === "room") return call("room_pull", { roomId: id });
  return call("pull_now");
}

export async function exportRoom(roomId) {
  return call("export_room", { roomId });
}

export async function appDataDir() {
  return call("app_data_dir");
}

export async function copy(text, label = "已复制") {
  try {
    await navigator.clipboard.writeText(String(text));
    toast(label);
  } catch {
    toast("复制失败：剪贴板不可用", "error");
  }
}

export function age(ts) {
  if (!ts) return "从未";
  const seconds = Math.max(0, Math.floor((Date.now() - Number(ts)) / 1000));
  if (seconds < 60) return `${seconds} 秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
  return `${Math.floor(seconds / 86400)} 天前`;
}

export function stamp(ts) {
  if (!ts) return "—";
  const d = new Date(Number(ts) * 1000);
  return d.toLocaleString();
}

export function stampMs(ts) {
  if (!ts) return "—";
  return new Date(Number(ts)).toLocaleString();
}
