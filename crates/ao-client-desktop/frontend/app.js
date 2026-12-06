const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

const state = { identity: null, contacts: [], rooms: [], peer: null, room: null };

function notice(text) {
  $("notice").textContent = text;
}

async function refresh() {
  state.identity = await invoke("identity_status");
  $("address").textContent = state.identity.address;
  $("queue").textContent = `${await invoke("outbox_len")} 待投递`;
  state.contacts = await invoke("list_contacts");
  state.rooms = await invoke("list_rooms");
  renderContacts();
  renderRooms();
  await renderMessages();
}

function renderContacts() {
  const list = $("contacts");
  list.innerHTML = "";
  for (const c of state.contacts) {
    const li = document.createElement("li");
    li.textContent = c.address;
    li.title = `${c.endpoints} 个接入点`;
    li.className = state.peer === c.address ? "active" : "";
    li.onclick = () => {
      state.peer = c.address;
      state.room = null;
      $("peer").textContent = c.address;
      renderContacts();
      renderRooms();
    };
    list.appendChild(li);
  }
}

function renderRooms() {
  const list = $("rooms");
  list.innerHTML = "";
  for (const r of state.rooms) {
    const li = document.createElement("li");
    li.textContent = `${r.room_id.slice(0, 16)}… epoch ${r.epoch}`;
    li.className = state.room === r.room_id ? "active" : "";
    li.onclick = async () => {
      state.room = r.room_id;
      state.peer = null;
      $("peer").textContent = `房间 ${r.room_id.slice(0, 16)}…`;
      renderRooms();
      renderContacts();
      await renderMessages();
    };
    list.appendChild(li);
  }
}

async function renderMessages() {
  const rows = state.room
    ? await invoke("room_messages", { roomId: state.room, limit: 100 })
    : await invoke("recent_messages", { limit: 100 });
  const list = $("messages");
  list.innerHTML = "";
  for (const m of rows.slice().reverse()) {
    const li = document.createElement("li");
    const mine = state.identity && m.writer === state.identity.device;
    if (mine) li.className = "mine";
    const who = document.createElement("div");
    who.className = "who";
    who.textContent = `${mine ? "我" : m.writer} · #${m.seq}`;
    const bubble = document.createElement("div");
    bubble.className = "bubble";
    bubble.textContent = m.text;
    li.append(who, bubble);
    list.appendChild(li);
  }
  list.scrollTop = list.scrollHeight;
}

$("pull").onclick = async () => {
  try {
    if (state.room) {
      const r = await invoke("room_pull", { roomId: state.room });
      notice(`房间拉取完成：新增 ${r.applied}，来源 ${r.sources}`);
    } else {
      const r = await invoke("pull_now");
      notice(`拉取完成：新增 ${r.applied}，来源 ${r.sources}，确认 ${r.acked}`);
    }
    await refresh();
  } catch (e) {
    notice(`拉取失败：${e}`);
  }
};

$("tick").onclick = async () => {
  try {
    const r = await invoke("tick_now");
    notice(`补投：处理 ${r.events}，队列 ${r.queued}`);
    await refresh();
  } catch (e) {
    notice(`补投失败：${e}`);
  }
};

$("copy-address").onclick = async () => {
  await navigator.clipboard.writeText(state.identity.address);
  notice("地址已复制");
};

$("add-contact").onsubmit = async (ev) => {
  ev.preventDefault();
  try {
    const addr = await invoke("add_contact", { cardHex: $("card-hex").value.trim() });
    $("card-hex").value = "";
    notice(`已添加 ${addr}`);
    await refresh();
  } catch (e) {
    notice(`名片无效：${e}`);
  }
};

$("attach-aps").onsubmit = async (ev) => {
  ev.preventDefault();
  try {
    const hints = $("aps-hex").value.split(",").map((s) => s.trim()).filter(Boolean);
    let expires = 0;
    for (const hint of hints) {
      expires = await invoke("attach_home_ap", { hint });
    }
    $("aps-hex").value = "";
    notice(`已登记 ${hints.length} 个接入点，凭证到 ${new Date(expires * 1000).toLocaleString()}`);
    await refresh();
  } catch (e) {
    notice(`登记失败：${e}`);
  }
};

$("finish-rotation").onclick = async () => {
  const hint = $("aps-hex").value.trim();
  if (!hint) {
    notice("先填入要移除的旧 AP hint");
    return;
  }
  try {
    const r = await invoke("finish_rotation", { hint });
    $("aps-hex").value = "";
    notice(
      `旧 AP 已移除，剩余 ${r.home_aps.length} 个；迁移指针${r.redirect_sent ? "已提交" : "未提交"}`,
    );
    await refresh();
  } catch (e) {
    notice(`收尾失败：${e}`);
  }
};

$("send").onsubmit = async (ev) => {
  ev.preventDefault();
  const text = $("text").value;
  if (!text) return;
  try {
    let r;
    if (state.room) {
      r = await invoke("room_send", { roomId: state.room, text });
    } else if (state.peer) {
      r = await invoke("send_message", { to: state.peer, text });
    } else {
      notice("先选择联系人或房间");
      return;
    }
    $("text").value = "";
    let msg = r.state === "delivered" ? `已投递 ${r.accepted}/${r.attempted}` : `已入队，等待补投`;
    if (r.rejected && r.rejected.length) {
      msg += `；拒绝码 ${r.rejected.map((c) => "0x" + c.toString(16)).join(",")}`;
    }
    if (r.errors && r.errors.length) {
      msg += `；${r.errors.slice(0, 2).join(" | ")}`;
    }
    notice(msg);
    await refresh();
  } catch (e) {
    notice(`发送失败：${e}`);
  }
};

$("create-room").onsubmit = async (ev) => {
  ev.preventDefault();
  const members = $("room-members").value.split(",").map((s) => s.trim()).filter(Boolean);
  try {
    const r = await invoke("create_room", { name: $("room-name").value.trim(), members });
    $("room-name").value = "";
    $("room-members").value = "";
    notice(`已建群 ${r.room_id.slice(0, 16)}…`);
    await refresh();
  } catch (e) {
    notice(`建群失败：${e}`);
  }
};

refresh().catch((e) => notice(`初始化失败：${e}`));
