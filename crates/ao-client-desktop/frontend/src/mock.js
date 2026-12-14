/*
 * Dev-only IPC stand-in used when the page is opened in a plain browser
 * (`npm run dev` without Tauri). It exists so layout and keyboard work can be
 * reviewed without a Windows build and is never bundled into a release.
 *
 * Query flags: ?empty (fresh install), ?firstrun (first-run server step with a
 * sample nickname), ?stall (snapshot never answers, to test
 * the timeout and connection indicator), ?offline (every call rejects),
 * ?slow=10000 (delay every call), ?mediafail=send (first send_media answers
 * queued with raw per-target errors, second rejects with the same raw text,
 * later ones succeed so retry can be exercised), ?mediafail=path
 * (media_local_path rejects with an IPC timeout).
 */

import { T, W_EPOCH, W_IS_OWNER, W_OWNER, W_OWNER_IS_ME, W_OWNER_ROLE } from "./terms.js";

const hex = (n) => n.toString(16).padStart(2, "0").repeat(32);
const now = () => Math.floor(Date.now() / 1000);

/// Context window around a match, shaped like the shell's snippet: the same
/// elision and window size, so previews show what the real answer looks like.
const snippetOf = (text, needle) => {
  const at = text.toLowerCase().indexOf(needle);
  if (at < 0) return text.slice(0, 40);
  const begin = Math.max(0, at - 16);
  const end = Math.min(text.length, at + needle.length + 24);
  return `${begin > 0 ? "…" : ""}${text.slice(begin, end)}${end < text.length ? "…" : ""}`;
};

const ME = "ao1qexampleselfaddress0000000000000000";
const ALICE = "ao1qexamplealiceaddress00000000000000";
const BOB = "ao1qexamplebobaddress000000000000000";
const CAROL = "ao1qexamplecaroladdress00000000000000";

const people = {
  [ME]: "林小满",
  [ALICE]: "艾琳",
  [BOB]: "鲍勃",
  [CAROL]: "卡罗",
};
const nameOf = (address) => people[address] || T.memberFallback;

const roomOne = hex(11);
const roomTwo = hex(12);
const empty = new URL(location.href).searchParams.has("empty");
// `?firstrun` previews the first-run server step while keeping the sample
// nickname: the surface blocks on binding but not on naming.
const firstrun =
  empty || new URL(location.href).searchParams.has("firstrun");
const stall = new URL(location.href).searchParams.has("stall");
const offline = new URL(location.href).searchParams.has("offline");
const slow = Number(new URL(location.href).searchParams.get("slow") || 0);
const mediafail = new URL(location.href).searchParams.get("mediafail") || "";
let mediaSendCalls = 0;

/// A picture for the preview data: an inline SVG so no binary asset is needed.
const SAMPLE_IMAGE =
  "data:image/svg+xml;utf8," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" width="320" height="200">' +
      '<rect width="320" height="200" fill="#2b5278"/>' +
      '<circle cx="160" cy="100" r="52" fill="#4b9ce2"/>' +
      '<path d="M96 168 L160 96 L224 168 Z" fill="#7ad3a6" opacity="0.7"/>' +
      "</svg>",
  );

/** Bound servers: `{hint, ap_id, host, urls}`; only host is rendered. */
let mockHomeAps = firstrun
  ? []
  : [
      {
        hint: hex(71),
        ap_id: hex(91),
        host: "home-lab.aoao.app",
        urls: ["https://home-lab.aoao.app"],
      },
      {
        hint: hex(72),
        ap_id: hex(92),
        host: "relay.aoao.app",
        urls: ["https://relay.aoao.app"],
      },
    ];

const identity = {
  address: ME,
  member: hex(81),
  device: hex(61),
  display_name: empty ? "" : "林小满",
  // A reference, not bytes: the preview resolves it through
  // `avatar_local_path` exactly like a live shell (§3.5).
  avatar: empty ? null : { object_hash_hex: hex(229), mime: "image/png", size: 4096 },
};

const contacts = empty
  ? []
  : [
      {
        address: ALICE,
        display_name: "艾琳",
        avatar: { object_hash_hex: hex(230), mime: "image/png", size: 4096 },
        endpoints: 2,
      },
      // No picture on purpose: the preview exercises the initial-letter fallback.
      { address: BOB, display_name: "鲍勃", avatar: null, endpoints: 1 },
    ];

let roomSeq = 13;
const roomDefs = empty
  ? []
  : [
      { room_id: roomOne, [W_OWNER]: ME, mine: true, [W_EPOCH]: 3, name: "周末徒步" },
      // Unnamed on purpose: the preview exercises the derived fallback too.
      { room_id: roomTwo, [W_OWNER]: ALICE, mine: false, [W_EPOCH]: 1, name: "" },
    ];

const roomMembers = {
  [roomOne]: [ME, ALICE, BOB],
  [roomTwo]: [ALICE, ME],
};

const messages = {
  [roomOne]: [
    {
      writer: BOB,
      seq: 1,
      kind: 8,
      text: "",
      room: roomOne,
      received_at: now() - 900,
      sent_at: now() - 900,
      event_id: hex(30),
      confirmed: 1,
    },
    {
      writer: ALICE,
      seq: 2,
      kind: 0,
      text: "周末的行程定下来了吗？",
      room: roomOne,
      received_at: now() - 420,
      sent_at: now() - 420,
      event_id: hex(31),
      confirmed: 2,
    },
    {
      writer: ME,
      seq: 3,
      kind: 0,
      text: "定了，周六早上出发。",
      room: roomOne,
      received_at: now() - 360,
      sent_at: now() - 360,
      event_id: hex(32),
      confirmed: 2,
      read_count: 2,
      read_by: [ALICE, BOB],
    },
    {
      writer: BOB,
      seq: 4,
      kind: 0,
      text: "我带相机，顺便看看天气。",
      room: roomOne,
      received_at: now() - 300,
      sent_at: now() - 300,
      event_id: hex(33),
      confirmed: 1,
    },
    {
      writer: ALICE,
      seq: 7,
      kind: 0,
      text: "",
      attachment: {
        hash: hex(41),
        mime: "image/png",
        size: 2411724,
        name: "",
        preview: SAMPLE_IMAGE,
      },
      room: roomOne,
      received_at: now() - 120,
      sent_at: now() - 120,
      event_id: hex(41),
      confirmed: 2,
    },
    {
      writer: BOB,
      seq: 8,
      kind: 0,
      text: "",
      attachment: {
        hash: hex(42),
        mime: "application/pdf",
        size: 482103,
        name: "",
        preview: "",
      },
      room: roomOne,
      received_at: now() - 90,
      sent_at: now() - 90,
      event_id: hex(42),
      confirmed: 1,
    },
    {
      writer: ME,
      seq: 5,
      kind: 0,
      text: "这条还在路上，马上到。",
      room: roomOne,
      received_at: now() - 60,
      sent_at: now() - 60,
      event_id: hex(99),
      confirmed: 0,
    },
    {
      writer: BOB,
      seq: 6,
      kind: 24,
      text: "",
      room: roomOne,
      received_at: now() - 30,
      sent_at: now() - 30,
      event_id: hex(34),
      confirmed: 1,
    },
  ],
  [roomTwo]: empty
    ? []
    : [
        {
          writer: ALICE,
          seq: 1,
          kind: 0,
          text: "邀请链接 24 小时内有效，接受后需要群主批准。",
          room: roomTwo,
          received_at: now() - 1500,
          sent_at: now() - 1500,
          event_id: hex(41),
          confirmed: 0,
        },
      ],
};

const direct = empty
  ? []
  : [
      {
        writer: ALICE,
        seq: 2,
        kind: 0,
        text: "名片已经发你了，记得存一下。",
        room: null,
        peer: ALICE,
        received_at: now() - 1800,
        sent_at: now() - 1800,
        event_id: hex(51),
        confirmed: 0,
      },
      {
        writer: ME,
        seq: 3,
        kind: 0,
        text: "存好了，改天一起吃饭。",
        room: null,
        peer: ALICE,
        received_at: now() - 2100,
        sent_at: now() - 2100,
        event_id: hex(53),
        confirmed: 0,
        read_count: 1,
        read_by: [ALICE],
      },
      {
        writer: BOB,
        seq: 4,
        kind: 0,
        text: "下次一起吃饭。",
        room: null,
        peer: BOB,
        received_at: now() - 2400,
        sent_at: now() - 2400,
        event_id: hex(52),
        confirmed: 0,
      },
      // §5.2 fixtures: one reply quoting an earlier bubble, one forward naming
      // its original author, so both conversation actions can be reviewed in a
      // plain browser. The reply's quote carries `event_id: null`, which is what
      // the shell sends when the quoted row is not on this device — the degraded
      // 「原消息不可用」 block.
      {
        writer: ALICE,
        seq: 5,
        kind: 0,
        text: "那就周六。",
        quote: { event_id: null, writer: null, text: "", has_media: false },
        room: null,
        peer: ALICE,
        received_at: now() - 60,
        sent_at: now() - 60,
        event_id: hex(54),
        confirmed: 2,
      },
      {
        writer: ME,
        seq: 6,
        kind: 0,
        text: "名片已经发你了，记得存一下。",
        forward_from: "鲍勃",
        quote: null,
        room: null,
        peer: BOB,
        received_at: now() - 45,
        sent_at: now() - 45,
        event_id: hex(55),
        confirmed: 2,
      },
    ];

// `?history=N` seeds N older room messages and N older direct messages, so a
// preview can page past the first window without a live access point.
const historyCount = Number(new URL(location.href).searchParams.get("history") || 0);
if (historyCount > 0 && !empty) {
  const startAt = now() - 86400;
  for (let i = 0; i < historyCount; i += 1) {
    const at = startAt + i;
    messages[roomOne].push({
      writer: i % 2 === 0 ? BOB : ALICE,
      seq: 1000 + i,
      kind: 0,
      text: `历史消息 ${i + 1}`,
      room: roomOne,
      received_at: at,
      sent_at: at,
      event_id: `room-history-${i}`,
      confirmed: 2,
    });
    direct.push({
      writer: ALICE,
      seq: 2000 + i,
      kind: 0,
      text: `历史私聊 ${i + 1}`,
      room: null,
      peer: ALICE,
      received_at: at,
      sent_at: at,
      event_id: `direct-history-${i}`,
      confirmed: 0,
    });
  }
  // The transcript pager slices these arrays as display order (oldest first),
  // so seeding older rows at the end has to be sorted back into place.
  messages[roomOne].sort(
    (a, b) => a.received_at - b.received_at || (a.seq || 0) - (b.seq || 0),
  );
  direct.sort((a, b) => a.received_at - b.received_at || (a.seq || 0) - (b.seq || 0));
}

const devices = empty
  ? []
  : [
      { member: ME, device: hex(61), hint: hex(71), has_key_package: true, is_current: true },
      { member: ME, device: hex(62), hint: null, has_key_package: true, is_current: false },
      { member: ALICE, device: hex(63), hint: hex(72), has_key_package: true, is_current: false },
      { member: BOB, device: hex(64), hint: null, has_key_package: false, is_current: false },
    ];

let pending = empty
  ? []
  : [
      {
        request_id: "req-1001",
        room_id: roomOne,
        requester: CAROL,
        display_name: "卡罗",
        avatar: null,
        created_at: now() - 600,
        inviter: ME,
        state: "pending",
      },
    ];

const sentEvents = new Set();

let outboxRows = empty
  ? []
  : [
      {
        id: 7,
        event: hex(99),
        room: roomOne,
        attempts: 2,
        next_try_at: now() + 20,
        targets: 2,
      },
    ];

const outboxView = () => outboxRows.map((row) => ({ ...row }));

function roomRows() {
  return roomDefs.map((room) => ({
    room_id: room.room_id,
    name: room.name || "",
    [W_EPOCH]: room[W_EPOCH],
    archived: false,
    [W_OWNER]: room[W_OWNER],
    [W_OWNER_IS_ME]: room.mine,
    members: (roomMembers[room.room_id] || []).length,
  }));
}

function treaty(roomId) {
  const room = roomDefs.find((r) => r.room_id === roomId);
  if (!room) throw new Error("no such room");
  const members = (roomMembers[roomId] || []).map((address) => ({
    address,
    role: address === room[W_OWNER] ? W_OWNER_ROLE : "member",
    [W_IS_OWNER]: address === room[W_OWNER],
    is_me: address === ME,
    joined_at: now() - 86400 * 10,
    display_name: nameOf(address),
    avatar: null,
  }));
  return {
    room_id: roomId,
    name: room.name || "",
    [W_OWNER]: room[W_OWNER],
    [W_OWNER_IS_ME]: room.mine,
    version: 4,
    [W_EPOCH]: room[W_EPOCH],
    archived: false,
    join_mode: room.mine ? "approval" : "open",
    approvers: room.mine ? 1 : 0,
    access_points: [hex(71), hex(72)],
    members,
  };
}

function recentRows() {
  const flat = [];
  for (const rows of Object.values(messages)) flat.push(...rows);
  flat.push(...direct);
  return flat.sort((a, b) => b.received_at - a.received_at);
}

/*
 * §5.2: a reply's quote names the quoted event by its log key (device writer +
 * seq), and the shell resolves it to the bubble the reader sees. The fixtures
 * are written without a log key, so give every message one; `quoteFrom` then
 * resolves a reply exactly as the Rust side does, including the degraded case.
 */
let fixtureDevice = 0x80;
const deviceKeys = new Map();
for (const rows of [...Object.values(messages), direct]) {
  for (const row of rows) {
    if (row.event_writer) continue;
    // One device per author, as a real log would be: the log key is
    // (writer device, seq), so a quote must name the device that wrote the row.
    if (!deviceKeys.has(row.writer)) deviceKeys.set(row.writer, hex(fixtureDevice++));
    row.event_writer = deviceKeys.get(row.writer);
  }
}

function quoteFrom(ref, rows) {
  const missing = { event_id: null, writer: null, text: "", has_media: false };
  if (!ref) return null;
  const row = rows.find(
    (r) => r.event_writer === ref.writer && Number(r.seq) === Number(ref.seq),
  );
  if (!row) return missing;
  return {
    event_id: row.event_id,
    writer: row.writer,
    text: row.text || "",
    has_media: Boolean(row.attachment),
  };
}

function nextSeq(rows) {
  return rows.reduce((max, row) => Math.max(max, row.seq), 0) + 1;
}

function sendView(ok = true, event = hex(160 + sentEvents.size)) {
  return ok
    ? { event, state: "delivered", accepted: 2, attempted: 2, rejected: [], errors: [] }
    : { event, state: "queued", accepted: 0, attempted: 2, rejected: [4], errors: [] };
}

function roomDevices(roomId) {
  // The settings page keeps only the `is_current` row: this machine names
  // itself, not an identity-wide device list.
  const members = new Set(roomMembers[roomId] || []);
  return devices
    .filter((d) => members.has(d.member))
    .map((d) => ({
      ...d,
      display_name: nameOf(d.member),
      avatar: null,
    }));
}

export function installMock() {
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const listeners = new Map();
  const emit = (name, payload) => {
    for (const handler of listeners.get(name) || []) {
      try {
        handler({ event: name, payload });
      } catch {
        /* a listener must not break the mock dispatcher */
      }
    }
  };
  self.__TAURI__ = {
    event: {
      listen: async (name, handler) => {
        const rows = listeners.get(name) || [];
        rows.push(handler);
        listeners.set(name, rows);
        return () => {
          listeners.set(
            name,
            (listeners.get(name) || []).filter((row) => row !== handler),
          );
        };
      },
      emit: async (name, payload) => emit(name, payload),
    },
    core: {
      invoke: async (cmd, args = {}) => {
        if (offline) throw new Error("network offline");
        if (stall && cmd === "snapshot") return new Promise(() => {});
        const isSend = ["send_message", "room_send", "send_card", "add_member"].includes(cmd);
        await wait(slow || (isSend ? 350 : 20));
        switch (cmd) {
          case "identity_status":
            return { ...identity };
          case "import_identity": {
            // Same normalisation and refusal as the shell: whitespace, case and
            // an optional `aoao:` prefix, then a strict 64-hex check; only a
            // store with no data may import. `?empty` is that store.
            const code = String(args.recovery || "")
              .split(/\s+/)
              .join("")
              .replace(/^aoao:/i, "")
              .toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(code)) {
              throw new Error(T.recoveryInvalid);
            }
            if (!empty) throw new Error(T.recoveryTaken);
            identity.member = code;
            identity.display_name = "";
            identity.avatar = null;
            return { ...identity };
          }
          case "runtime_status":
            // Preview data has no maintenance loop: report a fresh successful
            // pass so the connection dot shows the same state as a live shell.
            return {
              online: true,
              last_ok_at: Math.floor(Date.now() / 1000),
              last_error: null,
            };
          case "snapshot":
            return {
              identity: { ...identity },
              contacts: contacts.slice(),
              rooms: roomRows(),
              outbox_len: outboxRows.length,
              outbox: outboxView(),
              recent: recentRows(),
            };
          case "set_profile":
            // The shell's parameter is `display_name`, which tauri maps to the
            // key `displayName` (default argument_case: camelCase).
            identity.display_name = String(args.displayName ?? identity.display_name);
            identity.avatar = args.avatar ?? null;
            return null;
          case "set_display_name":
            identity.display_name = String(args.name ?? identity.display_name);
            return null;
          case "list_contacts":
            return contacts.slice();
          case "list_rooms":
            return roomRows();
          case "recent_messages": {
            const limit = Math.min(Number(args.limit) || 200, 200);
            let rows = recentRows();
            const before = args.before;
            if (before) {
              rows = rows.filter(
                (m) =>
                  m.received_at < before.received_at ||
                  (m.received_at === before.received_at && m.event_id < before.event_id),
              );
            }
            return { rows: rows.slice(0, limit), has_more: rows.length > limit };
          }
          case "room_messages": {
            const limit = Math.min(Number(args.limit) || 200, 200);
            const all = messages[args.roomId] || [];
            const before = args.before;
            const end = before
              ? Math.max(0, all.findIndex((m) => m.event_id === before.event_id))
              : all.length;
            const start = Math.max(0, end - limit);
            return { rows: all.slice(start, end), has_more: start > 0 };
          }
          case "search_messages": {
            const needle = String(args.query || "").trim().toLowerCase();
            const limit = Math.min(Number(args.limit) || 50, 50);
            if (!needle) return [];
            const hits = [];
            const file = (kind, session, row) => {
              const text = String(row.text || "");
              if (!text || Number(row.kind) !== 0) return;
              if (!text.toLowerCase().includes(needle)) return;
              hits.push({
                kind,
                session_id: session,
                event_id: row.event_id,
                snippet: snippetOf(text, needle),
                sent_at: Number(row.received_at) || 0,
              });
            };
            for (const [roomId, rows] of Object.entries(messages)) {
              for (const row of rows) file("room", roomId, row);
            }
            for (const row of direct) file("contact", row.peer, row);
            hits.sort((a, b) => b.sent_at - a.sent_at);
            return hits.slice(0, limit);
          }
          case "room_treaty":
            return treaty(args.roomId);
          case "room_devices":
            return roomDevices(args.roomId);
          case "pending_joins":
            return pending.filter((row) => !args.roomId || row.room_id === args.roomId);
          case "approve_join": {
            const row = pending.find((r) => r.request_id === args.requestId);
            if (row && !(roomMembers[row.room_id] || []).includes(row.requester)) {
              roomMembers[row.room_id] = [...(roomMembers[row.room_id] || []), row.requester];
            }
            pending = pending.filter((r) => r.request_id !== args.requestId);
            return { accepted: 1, attempted: 1, rejected: [], state: "delivered" };
          }
          case "reject_join":
            pending = pending.filter((r) => r.request_id !== args.requestId);
            return { accepted: 0, attempted: 1, rejected: [], state: "delivered" };
          case "home_ap_view":
            return mockHomeAps.slice();
          case "remove_home_ap": {
            const hint = String(args.hint || "");
            const before = mockHomeAps.length;
            mockHomeAps = mockHomeAps.filter((node) => node.hint !== hint);
            if (mockHomeAps.length === before) {
              throw new Error("not a current home access point");
            }
            return { remaining: mockHomeAps.length };
          }
          case "bind_home_ap": {
            const input = String(args.domain || "").trim();
            if (!input || !/^[\x21-\x7e]+$/.test(input)) {
              throw new Error(T.apAddressInvalid);
            }
            const host = input
              .replace(/^https?:\/\//, "")
              .replace(/[/?#].*$/, "")
              .toLowerCase();
            if (!host) throw new Error(T.apAddressInvalid);
            const apId = hex(91);
            mockHomeAps = [
              { hint: hex(71), ap_id: apId, host, urls: [`https://${host}`] },
            ];
            return { host, ap_id: apId, expires_at: now() + 86400 * 30 };
          }
          case "outbox_items":
            return outboxView();
          case "outbox_len":
            return outboxRows.length;
          case "contact_detail":
            return {
              address: args.address,
              endpoints: [hex(72)],
              has_key_package: true,
              updated_at: now() - 600,
            };
          case "my_card":
            return "a1656d656d6265725820" + hex(81);
          case "invite_link":
            return "aoao://invite/2/example-token-8f2c91";
          case "accept_invite":
            return {
              room_id: roomTwo,
              entry_aps: [hex(72)],
              inviter: ALICE,
              card_sent: true,
              expires_at: now() + 86400,
            };
          case "create_room": {
            const id = hex(roomSeq++);
            roomDefs.push({
              room_id: id,
              [W_OWNER]: ME,
              mine: true,
              [W_EPOCH]: 0,
              name: String(args.name || "").trim(),
            });
            const picked = Array.isArray(args.members) ? args.members : [];
            roomMembers[id] = [ME, ...picked.filter((m) => m !== ME)];
            messages[id] = [];
            return {
              room_id: id,
              name: String(args.name || "").trim(),
              [W_EPOCH]: 0,
              archived: false,
              [W_OWNER]: ME,
              [W_OWNER_IS_ME]: true,
              members: roomMembers[id].length,
            };
          }
          case "rename_room": {
            // §6.1 misc key 2 is owner-only; the preview refuses the same way the
            // shell does so the error path stays visible in a browser.
            const room = roomDefs.find((r) => r.room_id === args.roomId);
            if (!room) throw new Error("no such room");
            if (!room.mine) throw new Error("only the room owner may rename the room");
            room.name = String(args.name || "").trim();
            return sendView();
          }
          case "send_message": {
            const rows = direct;
            const event = hex(160 + sentEvents.size);
            const failed = String(args.text || "").startsWith("失败");
            // §5.2: a reply's quote is resolved inside this conversation only.
            const quote = quoteFrom(args.replyTo, rows.filter((r) => r.peer === args.to));
            rows.push({
              writer: ME,
              seq: nextSeq(rows),
              kind: 0,
              text: String(args.text || ""),
              quote,
              room: null,
              peer: args.to,
              received_at: now(),
              sent_at: now(),
              event_id: event,
              event_writer: hex(fixtureDevice++),
              confirmed: failed ? 0 : 2,
            });
            sentEvents.add(event);
            return sendView(!failed, event);
          }
          case "forward_message": {
            // A forward is a new event: this device signs it, the original name
            // rides along as a display hint, and no reference to the source.
            const rows =
              args.kind === "room" ? messages[args.id] || (messages[args.id] = []) : direct;
            const event = hex(160 + sentEvents.size);
            rows.push({
              writer: ME,
              seq: nextSeq(rows),
              kind: 0,
              text: String(args.text || ""),
              forward_from: String(args.from || ""),
              quote: null,
              room: args.kind === "room" ? args.id : null,
              peer: args.kind === "contact" ? args.id : null,
              received_at: now(),
              sent_at: now(),
              event_id: event,
              event_writer: hex(fixtureDevice++),
              confirmed: 2,
            });
            sentEvents.add(event);
            return sendView(true, event);
          }
          case "room_send": {
            const rows = messages[args.roomId] || (messages[args.roomId] = []);
            const event = hex(160 + sentEvents.size);
            const failed = String(args.text || "").startsWith("失败");
            const quote = quoteFrom(args.replyTo, rows);
            rows.push({
              writer: ME,
              seq: nextSeq(rows),
              kind: 0,
              text: String(args.text || ""),
              quote,
              room: args.roomId,
              received_at: now(),
              sent_at: now(),
              event_id: event,
              event_writer: hex(fixtureDevice++),
              confirmed: failed ? 0 : 2,
            });
            sentEvents.add(event);
            return sendView(!failed, event);
          }
          case "send_media": {
            // Failure fixtures reproduce what the shell really reports: the
            // first answer is a queued SendOutcome whose `errors` carry
            // unprintable endpoint labels, the second one rejects with the same
            // raw text. Both must stay out of the bubble.
            if (mediafail === "send") {
              mediaSendCalls += 1;
              if (mediaSendCalls === 1) {
                return {
                  event: hex(150),
                  state: "queued",
                  accepted: 0,
                  attempted: 2,
                  rejected: [4],
                  errors: [
                    "\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd: connection refused",
                    "media upload reached no access point",
                  ],
                };
              }
              if (mediaSendCalls === 2) {
                throw new Error(
                  "media: media upload reached no access point " +
                    "(\ufffd\ufffd\ufffd\ufffd\ufffd\ufffd: connection refused)",
                );
              }
            }
            // One row per attachment, in the shape the shell returns: the
            // picture keeps a preview so the bubble renders without a fetch.
            const event = hex(160 + sentEvents.size);
            let mime = String(args.mime || "");
            if (!mime && args.path) {
              const ext = String(args.path).split(".").pop().toLowerCase();
              mime =
                ext === "png" || ext === "jpg" || ext === "jpeg"
                  ? "image/png"
                  : ext === "pdf"
                    ? "application/pdf"
                    : "application/octet-stream";
            }
            const row = {
              writer: ME,
              seq: 0,
              kind: 0,
              text: "",
              attachment: {
                hash: hex(150 + sentEvents.size),
                mime,
                size: Number(args.size) || 0,
                name: "",
                preview: mime.startsWith("image/") ? SAMPLE_IMAGE : "",
              },
              room: args.kind === "room" ? args.id : null,
              peer: args.kind === "contact" ? args.id : null,
              received_at: now(),
              sent_at: now(),
              event_id: event,
              confirmed: 2,
            };
            if (args.kind === "room") {
              const rows = messages[args.id] || (messages[args.id] = []);
              row.seq = nextSeq(rows);
              rows.push(row);
            } else {
              row.seq = nextSeq(direct);
              direct.push(row);
            }
            sentEvents.add(event);
            return sendView(true, event);
          }
          case "pick_media":
            return {
              path: "C:\\Users\\Public\\Pictures\\sample.png",
              name: "sample.png",
              mime: "image/png",
              size: 182_344,
            };
          case "media_local_path":
            if (mediafail === "path") {
              const err = new Error("IPC timeout");
              err.timeout = true;
              throw err;
            }
            return args.saveAs
              ? "C:\\Users\\Public\\Downloads\\aoao.png"
              : "C:\\Users\\Public\\Pictures\\sample.png";
          case "upload_avatar":
            // The shell hands back the reference it stored; the preview renders
            // the sample picture for every avatar so the layout can be checked.
            if (mediafail === "send") {
              throw new Error("media: avatar upload reached no access point");
            }
            return { object_hash_hex: hex(231), mime: String(args.mime || "image/png"), size: 4096 };
          case "avatar_local_path":
            return SAMPLE_IMAGE;
          case "set_room_avatar":
            return SAMPLE_IMAGE;
          case "open_local":
            return null;
          case "send_card":
          case "add_member":
          case "announce_device":
          case "add_device":
            return sendView();
          case "remove_identity": {
            if (args.address === ME) {
              const index = roomDefs.findIndex((r) => r.room_id === args.roomId);
              if (index >= 0) roomDefs.splice(index, 1);
            } else {
              roomMembers[args.roomId] = (roomMembers[args.roomId] || []).filter(
                (m) => m !== args.address,
              );
            }
            return { devices: [], leaves: 1, outcome: sendView() };
          }
          case "attach_home_ap":
          case "rotate_home_ap":
          case "finish_rotation":
            return {
              expires_at: now() + 86400 * 30,
              home_aps: [hex(71)],
              announced: 2,
              redirect_sent: true,
            };
          case "pull_now":
          case "room_pull":
            return { applied: 2, sources: 1, acked: 1, receipts: 1 };
          case "mark_read":
            // Preview data already carries the read state it shows; opening a
            // conversation acknowledges nothing new.
            return false;
          case "tick_now":
            return { events: 1, queued: 0 };
          case "add_contact": {
            if (!contacts.some((c) => c.address === BOB)) {
              contacts.push({ address: BOB, display_name: "鲍勃", avatar: null, endpoints: 1 });
            }
            return BOB;
          }
          case "export_room": {
            const format = String(args.format || "markdown");
            const ext = format === "json" ? "json" : format === "txt" ? "txt" : "md";
            return {
              path: `/tmp/aoao/exports/room-history.${ext}`,
              entries: 50,
              undecrypted: 0,
            };
          }
          case "open_exports_dir":
            return "/tmp/aoao/exports";
          case "app_data_dir":
            return "/tmp/aoao/app-data";
          case "open_data_dir":
            return "/tmp/aoao/app-data";
          case "set_notification_prefs":
          case "set_quit_on_close":
            // The preview shell only needs the round-trip; the real shell keeps
            // these in memory.
            return null;
          case "autostart_status":
            return { enabled: false };
          case "set_autostart":
            return { enabled: Boolean(args.enabled) };
          case "app_version":
            return "0.0.0";
          case "check_update":
            // Preview data reports a newer release so the block can be reviewed
            // without publishing one; `can_install: false` is the state a build
            // without a signing key is actually in.
            return {
              current: "0.0.0",
              available: true,
              version: "0.0.1-preview",
              notes: "",
              can_install: false,
              // The preview runs in a browser, so the non-exiting branch (Linux /
              // macOS) is the one being reviewed.
              install_exits: false,
              release_page: "https://github.com/aoao-app/aoao/releases/latest",
            };
          case "install_update":
            throw new Error("update:signature-not-configured");
          case "restart_app":
            return null;
          case "set_unread_total": {
            // No taskbar badge in a browser tab: mirror the title fallback the
            // real shell uses when the badge is unavailable.
            const n = Number(args.n) || 0;
            document.title = n > 0 ? `(${n}) aoao` : "aoao";
            return null;
          }
          default:
            throw new Error(`mock: ${cmd} not implemented`);
        }
      },
    },
  };
  self.__aoaoEmit = (payload) => {
    if (payload?.type === "delivered" && payload.event_id) {
      outboxRows = outboxRows.filter((row) => row.event !== payload.event_id);
    }
    emit("aoao://core-event", payload);
  };
}

export { nameOf };
