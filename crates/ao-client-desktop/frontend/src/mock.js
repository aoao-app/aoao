/*
 * Dev-only IPC stand-in used when the page is opened in a plain browser
 * (`npm run dev` without Tauri). It exists so layout and keyboard work can be
 * reviewed without a Windows build; it is never bundled into a release, and the
 * UI shows a "预览数据" banner whenever it is active.
 */

const hex = (n) => n.toString(16).padStart(2, "0").repeat(32);

const ME = "ao1qexampleselfaddress0000000000000000";
const ALICE = "ao1qexamplealiceaddress00000000000000";
const BOB = "ao1qexamplebobaddress000000000000000";

const now = () => Math.floor(Date.now() / 1000);

const rooms = [
  {
    room_id: hex(11),
    epoch: 3,
    archived: false,
    owner: ME,
    owner_is_me: true,
    members: 3,
  },
  {
    room_id: hex(12),
    epoch: 1,
    archived: false,
    owner: ALICE,
    owner_is_me: false,
    members: 2,
  },
];

const messages = {
  [hex(11)]: [
    {
      writer: ALICE,
      seq: 4,
      kind: 0,
      text: "条约版本已更新，接入点那边应该同步了。",
      room: hex(11),
      received_at: now() - 300,
      event_id: hex(31),
      confirmed: 2,
    },
    {
      writer: ME,
      seq: 5,
      kind: 0,
      text: "收到。我这边已确认两位成员的设备。",
      room: hex(11),
      received_at: now() - 240,
      event_id: hex(32),
      confirmed: 2,
    },
    {
      writer: BOB,
      seq: 6,
      kind: 0,
      text: "新设备已加入，历史消息还能读到。",
      room: hex(11),
      received_at: now() - 120,
      event_id: hex(33),
      confirmed: 1,
    },
    {
      writer: ME,
      seq: 7,
      kind: 0,
      text: "这条还在队列里，接入点暂时不可达。",
      room: hex(11),
      received_at: now() - 20,
      event_id: hex(99),
      confirmed: 0,
    },
    {
      writer: ALICE,
      seq: 8,
      kind: 24,
      text: "",
      room: hex(11),
      received_at: now() - 10,
      event_id: hex(34),
      confirmed: 1,
    },
  ],
  [hex(12)]: [
    {
      writer: ALICE,
      seq: 1,
      kind: 0,
      text: "邀请链接 24 小时内有效，接受后需要 owner 批准。",
      room: hex(12),
      received_at: now() - 900,
      event_id: hex(41),
      confirmed: 0,
    },
  ],
};

const direct = [
  {
    writer: ALICE,
    seq: 2,
    kind: 0,
    text: "这是我的名片，先加联系人。",
    room: null,
    received_at: now() - 1800,
    event_id: hex(51),
    confirmed: 0,
  },
];

const devices = [
  { member: ME, device: hex(61), hint: hex(71), has_key_package: true, is_current: true },
  { member: ME, device: hex(62), hint: null, has_key_package: true, is_current: false },
  { member: ALICE, device: hex(63), hint: hex(72), has_key_package: true, is_current: false },
  { member: BOB, device: hex(64), hint: null, has_key_package: false, is_current: false },
];

const treaty = (roomId) => {
  const room = rooms.find((r) => r.room_id === roomId) || rooms[0];
  return {
    room_id: room.room_id,
    owner: room.owner,
    owner_is_me: room.owner_is_me,
    version: 4,
    epoch: room.epoch,
    archived: room.archived,
    join_mode: room.owner_is_me ? "approval" : "open",
    approvers: room.owner_is_me ? 1 : 0,
    access_points: [hex(71), hex(72)],
    members: [
      {
        address: room.owner,
        role: "owner",
        is_owner: true,
        is_me: room.owner === ME,
        joined_at: now() - 86400 * 30,
      },
      {
        address: ALICE,
        role: "member",
        is_owner: false,
        is_me: false,
        joined_at: now() - 86400 * 12,
      },
      {
        address: BOB,
        role: "member",
        is_owner: false,
        is_me: false,
        joined_at: now() - 86400 * 3,
      },
    ].slice(0, room.members),
  };
};

export function installMock() {
  const empty = new URL(location.href).searchParams.has("empty");
  self.__TAURI__ = {
    core: {
      invoke: async (cmd, args = {}) => {
        await new Promise((r) => setTimeout(r, 40));
        switch (cmd) {
          case "identity_status":
            return { address: ME, member: hex(81), device: hex(61), display_name: "本机" };
          case "list_contacts":
            return empty
              ? []
              : [
                  { address: ALICE, endpoints: 2 },
                  { address: BOB, endpoints: 1 },
                ];
          case "list_rooms":
            return empty ? [] : rooms;
          case "recent_messages":
            return direct;
          case "room_messages":
            return messages[args.roomId] || [];
          case "room_treaty":
            return treaty(args.roomId);
          case "room_devices":
            return devices;
          case "home_ap_view":
            return [
              { hint: hex(71), ap_id: hex(91) },
              { hint: hex(72), ap_id: hex(92) },
            ];
          case "outbox_items":
            return args.unused
              ? []
              : [
                  {
                    id: 7,
                    event: hex(99),
                    room: hex(11),
                    attempts: 3,
                    next_try_at: now() + 30,
                    targets: 2,
                  },
                ];
          case "outbox_len":
            return empty ? 0 : 1;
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
              room_id: hex(12),
              entry_aps: [hex(72)],
              inviter: ALICE,
              card_sent: true,
              expires_at: now() + 86400,
            };
          case "create_room":
            return {
              room_id: hex(13),
              epoch: 0,
              archived: false,
              owner: ME,
              owner_is_me: true,
              members: (args.members || []).length + 1,
            };
          case "send_message":
          case "room_send":
          case "send_card":
          case "add_member":
          case "announce_device":
          case "add_device":
            return {
              event: hex(99),
              state: "delivered",
              accepted: 2,
              attempted: 2,
              rejected: [],
              errors: [],
            };
          case "remove_identity":
            return {
              devices: [hex(63)],
              leaves: 1,
              outcome: {
                event: hex(98),
                state: "delivered",
                accepted: 1,
                attempted: 1,
                rejected: [],
                errors: [],
              },
            };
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
            return { applied: 2, sources: 1, acked: 1 };
          case "tick_now":
            return { events: 1, queued: 0 };
          case "add_contact":
            return BOB;
          case "export_room":
            return "/tmp/aoao/exports/example-room.json";
          case "app_data_dir":
            return "/tmp/aoao/app-data";
          default:
            throw new Error(`mock: ${cmd} not implemented`);
        }
      },
    },
  };
}
