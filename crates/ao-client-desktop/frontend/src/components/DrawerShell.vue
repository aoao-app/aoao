<script setup>
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import { T, W_IS_OWNER, W_OWNER_IS_ME } from "../terms.js";
import {
  activeSession,
  approveJoin,
  closeDrawer,
  copy,
  leaveRoom,
  listTime,
  makeInvite,
  openDialog,
  pickRoomAvatar,
  prefs,
  rejectJoin,
  renameRoom,
  roomName,
  roomNote,
  sendCard,
  setRoomName,
  state,
  toast,
  toggleArchiveRoom,
  toggleMuteRoom,
} from "../store.js";

const panelEl = ref(null);
const closeEl = ref(null);
const nameEl = ref(null);
const noteEl = ref(null);
const inviteBusy = ref(false);
const cardBusy = ref(false);
const busyRequest = ref("");
const avatarBusy = ref(false);
const confirmLeave = ref(false);
// Inline rename of the shared room name (§6.1 misc key 2). The revision is
// owner-signed and travels as a policy event, so members see it on their next
// pull — this is not a local label.
const renaming = ref(false);
const nameDraft = ref("");
// The local note (「备注」): this device only, never sent to anyone.
const editingNote = ref(false);
const noteDraft = ref("");
let lastFocus = null;

const session = computed(() => activeSession.value);
const treaty = computed(() => (state.drawer.open ? state.drawer.treaty : null));
const pending = computed(() => state.drawer.pending || []);
const sentInvites = computed(() =>
  session.value ? state.sentInvites.filter((row) => row.room_id === session.value.id) : [],
);
const isOwner = computed(() => Boolean(treaty.value?.[W_OWNER_IS_ME]));

function isHead(member) {
  return Boolean(member?.[W_IS_OWNER]);
}
const muted = computed(() => Boolean(session.value && prefs.mutedRooms[session.value.id]));
const archived = computed(() => Boolean(session.value?.archived));

function onKeydown(event) {
  if (event.key !== "Tab" || !panelEl.value) return;
  const list = Array.from(
    panelEl.value.querySelectorAll(
      'button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])',
    ),
  );
  if (!list.length) return;
  const first = list[0];
  const last = list[list.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

watch(
  () => state.drawer.open,
  async (open) => {
    if (open) {
      lastFocus = document.activeElement;
      await nextTick();
      closeEl.value?.focus();
    } else {
      confirmLeave.value = false;
      if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
    }
  },
);

onBeforeUnmount(() => {
  if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
});

async function generateInvite() {
  if (!session.value || inviteBusy.value) return;
  inviteBusy.value = true;
  try {
    await makeInvite(session.value.id);
    toast("邀请链接已生成，点复制发给对方");
  } catch (e) {
    toast(`生成失败：${e}`, "error");
  } finally {
    inviteBusy.value = false;
  }
}

async function decide(request, approve) {
  if (!session.value || busyRequest.value) return;
  busyRequest.value = request.request_id;
  try {
    if (approve) await approveJoin(session.value.id, request.request_id);
    else await rejectJoin(session.value.id, request.request_id);
  } catch (e) {
    toast(`操作失败：${e}`, "error");
  } finally {
    busyRequest.value = "";
  }
}

function toggleMute() {
  const next = toggleMuteRoom(session.value.id);
  toast(next ? "已静音" : "已取消静音");
}

function startRename() {
  if (!session.value) return;
  nameDraft.value = roomName(session.value.id);
  renaming.value = true;
  nextTick(() => nameEl.value?.focus());
}

async function saveRename() {
  const value = nameDraft.value.trim();
  if (!session.value) return;
  // §6.1 misc 2 carries at most 64 bytes; say so before the round-trip.
  if (new TextEncoder().encode(value).length > 64) {
    toast("房间名太长，请缩短", "error");
    return;
  }
  if (value === roomName(session.value.id)) {
    renaming.value = false;
    return;
  }
  try {
    await renameRoom(session.value.id, value);
    renaming.value = false;
    toast("房间名称已更新，成员同步后可见");
  } catch (e) {
    toast(`改名失败：${e}`, "error");
  }
}

function cancelRename() {
  renaming.value = false;
  nameDraft.value = "";
}

function startNote() {
  if (!session.value) return;
  noteDraft.value = roomNote(session.value.id);
  editingNote.value = true;
  nextTick(() => noteEl.value?.focus());
}

function saveNote() {
  if (!session.value) return;
  setRoomName(session.value.id, noteDraft.value);
  editingNote.value = false;
  noteDraft.value = "";
  toast(roomNote(session.value.id) ? "备注已更新" : "备注已清除");
}

function cancelNote() {
  editingNote.value = false;
  noteDraft.value = "";
}

/// Room picture: a local label, like the note. The protocol has no room avatar
/// field (§6.1), so the choice is copied into this device's media directory and
/// only this device ever shows it.
async function chooseRoomAvatar() {
  if (!session.value || avatarBusy.value) return;
  avatarBusy.value = true;
  try {
    await pickRoomAvatar(session.value.id);
  } catch (e) {
    toast(`设置房间头像失败：${e}`, "error");
  } finally {
    avatarBusy.value = false;
  }
}

function toggleArchive() {
  const next = toggleArchiveRoom(session.value.id);
  toast(next ? "已归档" : "已取消归档");
}

async function sendMyCard() {
  if (!session.value || cardBusy.value) return;
  cardBusy.value = true;
  try {
    await sendCard(session.value.id);
  } catch (e) {
    toast(`名片发送失败：${e}`, "error");
  } finally {
    cardBusy.value = false;
  }
}

async function doLeave() {
  try {
    await leaveRoom(session.value.id);
  } catch (e) {
    toast(`退出失败：${e}`, "error");
  } finally {
    confirmLeave.value = false;
  }
}
</script>

<template>
  <div>
    <div class="overlay" :class="{ show: state.drawer.open }" @click="closeDrawer"></div>
    <aside
      ref="panelEl"
      class="drawer"
      :class="{ open: state.drawer.open }"
      role="dialog"
      aria-modal="true"
      :aria-label="T.chatDetails"
      :aria-hidden="!state.drawer.open"
      :inert="!state.drawer.open"
      @keydown="onKeydown"
    >
      <template v-if="session">
        <header class="drawer-head">
          <Avatar
            :name="session.name"
            :seed="session.id"
            :size="54"
            :photo="session.photo || ''"
            :owner="session.kind === 'contact' ? session.id : ''"
            :object-hash="session.avatar?.object_hash_hex || ''"
            :mime="session.avatar?.mime || ''"
            :object-size="session.avatar?.size || 0"
          />
          <div class="drawer-title">
            <h2>{{ session.name }}</h2>
            <p>{{ session.sub }}</p>
          </div>
          <button ref="closeEl" class="icon" aria-label="关闭详情" @click="closeDrawer">✕</button>
        </header>

        <div class="drawer-body">
          <template v-if="session.kind === 'room'">
            <section class="drawer-section">
              <div class="section-head">
                <h3>房间名称</h3>
                <button v-if="isOwner && !renaming" class="ghost small" @click="startRename">改名</button>
              </div>
              <div v-if="renaming" class="inline-form">
                <input
                  ref="nameEl"
                  v-model="nameDraft"
                  maxlength="64"
                  aria-label="房间名称"
                  autocomplete="off"
                  @keydown.enter.prevent="saveRename"
                  @keydown.esc.stop="cancelRename"
                />
                <button class="primary small" @click="saveRename">保存</button>
                <button class="ghost small" @click="cancelRename">取消</button>
              </div>
              <p v-else class="muted small">{{ roomName(session.id) }}</p>
              <p class="muted small">
                {{ isOwner ? "名称对所有成员生效，成员同步后看到新名字。" : "只有群主可以改名。" }}
              </p>
            </section>

            <section class="drawer-section">
              <div class="section-head">
                <h3>备注</h3>
                <button v-if="!editingNote" class="ghost small" @click="startNote">编辑</button>
              </div>
              <div v-if="editingNote" class="inline-form">
                <input
                  ref="noteEl"
                  v-model="noteDraft"
                  maxlength="48"
                  aria-label="房间备注"
                  autocomplete="off"
                  @keydown.enter.prevent="saveNote"
                  @keydown.esc.stop="cancelNote"
                />
                <button class="primary small" @click="saveNote">保存</button>
                <button class="ghost small" @click="cancelNote">取消</button>
              </div>
              <p v-else class="muted small">{{ roomNote(session.id) || "未设置" }}</p>
              <p class="muted small">只有这个设备上显示，不同步给其他成员。</p>
            </section>

            <section class="drawer-section">
              <div class="section-head">
                <h3>房间头像</h3>
                <button class="ghost small" :disabled="avatarBusy" @click="chooseRoomAvatar">
                  {{ avatarBusy ? "处理中…" : session.photo ? "更换" : "设置" }}
                </button>
              </div>
              <p class="muted small">
                {{ session.photo ? "已设置，只显示在本机。" : "未设置，先用房间名首字。" }}
              </p>
              <p class="muted small">协议里没有房间头像，所以选了也只在这个设备上显示。</p>
            </section>

            <section class="drawer-section">
              <h3>{{ T.members }}</h3>
              <p v-if="state.drawer.loading && !treaty" class="muted small">正在加载…</p>
              <ul v-else-if="treaty" class="member-list">
                <li v-for="m in treaty.members" :key="m.address" class="member-row">
                  <Avatar
                    :name="m.display_name || '成员'"
                    :seed="m.address"
                    :size="38"
                    :owner="m.address"
                    :object-hash="m.avatar?.object_hash_hex || ''"
                    :mime="m.avatar?.mime || ''"
                    :object-size="m.avatar?.size || 0"
                  />
                  <div class="member-meta">
                    <span class="member-name">
                      {{ m.display_name || "成员" }}
                      <span v-if="m.is_me" class="tag">{{ T.meTag }}</span>
                      <span v-if="isHead(m)" class="tag head-tag">{{ T.leadTag }}</span>
                    </span>
                  </div>
                  <button
                    v-if="isOwner && !isHead(m) && !m.is_me"
                    class="ghost small"
                    @click="openDialog('remove-member', { roomId: session.id, address: m.address, name: m.display_name })"
                  >
                    {{ T.remove }}
                  </button>
                </li>
              </ul>
            </section>

            <section class="drawer-section">
              <div class="section-head">
                <h3>{{ T.invites }}</h3>
                <button class="ghost small" :disabled="inviteBusy" @click="generateInvite">
                  {{ inviteBusy ? "生成中…" : T.generateInvite }}
                </button>
              </div>

              <template v-if="pending.length">
                <h4 class="subhead">{{ T.pendingRequests }}</h4>
                <ul class="member-list">
                  <li v-for="request in pending" :key="request.request_id" class="member-row">
                    <Avatar :name="request.display_name || '申请人'" :seed="request.requester" :size="38" />
                    <div class="member-meta">
                      <span class="member-name">{{ request.display_name || "申请人" }}</span>
                      <span class="muted small">{{ listTime(request.created_at) }}</span>
                    </div>
                    <div class="row-actions">
                      <button
                        class="ghost small"
                        :disabled="busyRequest === request.request_id"
                        @click="decide(request, false)"
                      >
                        {{ T.reject }}
                      </button>
                      <button
                        class="primary small"
                        :disabled="busyRequest === request.request_id"
                        @click="decide(request, true)"
                      >
                        {{ T.approve }}
                      </button>
                    </div>
                  </li>
                </ul>
              </template>

              <template v-if="sentInvites.length">
                <h4 class="subhead">{{ T.sentInvites }}</h4>
                <ul class="invite-list">
                  <li v-for="invite in sentInvites" :key="invite.id" class="invite-row">
                    <span class="invite-time">{{ listTime(invite.created_at / 1000) }}</span>
                    <button class="ghost small" @click="copy(invite.link, '邀请链接已复制')">
                      {{ T.copy }}
                    </button>
                  </li>
                </ul>
              </template>
              <p v-if="!pending.length && !sentInvites.length" class="muted small">
                还没有待处理申请。生成链接后可发给想加入的人。
              </p>
            </section>

            <section class="drawer-section">
              <h3>{{ T.notifications }}</h3>
              <label class="switch-row">
                <span>
                  <span class="switch-title">{{ T.mute }}</span>
                  <span class="muted small">静音后仍有未读计数，不弹出提醒。</span>
                </span>
                <input
                  type="checkbox"
                  role="switch"
                  :checked="muted"
                  aria-label="静音此房间"
                  @change="toggleMute"
                />
              </label>
            </section>

            <section class="drawer-section danger-zone">
              <h3>{{ T.dangerZone }}</h3>
              <div class="danger-row">
                <div>
                  <span class="switch-title">{{ archived ? T.unarchive : T.archive }}</span>
                  <span class="muted small">归档后会话移到列表底部，历史仍可浏览。</span>
                </div>
                <button class="ghost small" @click="toggleArchive">
                  {{ archived ? T.unarchive : T.archive }}
                </button>
              </div>
              <div class="danger-row">
                <div>
                  <span class="switch-title">{{ T.leave }}</span>
                  <span class="muted small">退出后不再接收这个房间的新消息。</span>
                </div>
                <button v-if="!confirmLeave" class="danger small" @click="confirmLeave = true">
                  {{ T.leave }}
                </button>
                <div v-else class="row-actions">
                  <button class="ghost small" @click="confirmLeave = false">取消</button>
                  <button class="danger small" @click="doLeave">确认退出</button>
                </div>
              </div>
            </section>
          </template>

          <template v-else>
            <section class="drawer-section">
              <h3>资料</h3>
              <p class="muted small">联系人只通过名片建立，不显示手机号或邮箱。</p>
              <button class="primary" :disabled="cardBusy" @click="sendMyCard">
                {{ cardBusy ? "发送中…" : "发送我的名片" }}
              </button>
            </section>
            <section class="drawer-section">
              <h3>{{ T.notifications }}</h3>
              <p class="muted small">单聊通知跟随系统设置；房间静音在房间详情里调整。</p>
            </section>
          </template>
        </div>
      </template>
    </aside>
  </div>
</template>
