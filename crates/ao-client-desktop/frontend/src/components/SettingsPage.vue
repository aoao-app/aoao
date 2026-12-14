<script setup>
import { computed, reactive, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import ApPicker from "./ApPicker.vue";
import { T } from "../terms.js";
import {
  appDataDir,
  apDomainChoices,
  attachServiceNode,
  closeSettings,
  copy,
  exportHistory,
  loadDevices,
  loadHomeAps,
  localOnlyMode,
  myCard,
  openDataDir,
  openDialog,
  openMenu,
  prefs,
  prepareAvatar,
  roomName,
  saveProfile,
  stamp,
  state,
  syncNow,
  toast,
  toggleMuteRoom,
  toggleQuitOnClose,
  uploadAvatar,
} from "../store.js";
import { textFieldMenu } from "../interaction.js";

const sections = [
  { id: "profile", label: T.sectionProfile },
  { id: "card", label: T.sectionCard },
  { id: "devices", label: T.sectionDevices },
  { id: "notifications", label: T.sectionNotifications },
  { id: "backup", label: T.sectionBackup },
  { id: "advanced", label: T.sectionAdvanced },
  { id: "about", label: T.sectionAbout },
];

const profile = reactive({
  name: state.identity?.display_name || "",
  bio: prefs.bio || "",
  busy: false,
  error: "",
});

/// A picture the user picked but has not saved yet (`{data, mime, size,
/// preview}`). Showing it before saving is what makes the button feel like it
/// worked; the profile still points at the old avatar until 保存.
const pickedAvatar = ref(null);
const droppedAvatar = ref(false);
const avatarBusy = ref(false);
const avatarError = ref("");
const avatarInput = ref(null);

/// Any picture is re-encoded to the protocol's ceiling (§3.5) as soon as it is
/// picked: the reference caps at 256 KiB, so a phone photo would otherwise be
/// refused after the user thinks they are done.
async function onAvatarFile(event) {
  const input = event?.target;
  const file = input?.files?.[0];
  if (input) input.value = "";
  if (!file) return;
  avatarBusy.value = true;
  avatarError.value = "";
  droppedAvatar.value = false;
  try {
    pickedAvatar.value = await prepareAvatar(file);
  } catch (e) {
    pickedAvatar.value = null;
    avatarError.value = String(e?.message || e || "无法处理这张图片");
    toast(avatarError.value, "error");
  } finally {
    avatarBusy.value = false;
  }
}

function removeAvatar() {
  pickedAvatar.value = null;
  droppedAvatar.value = true;
  avatarError.value = "";
}

function clearAvatarChoice() {
  pickedAvatar.value = null;
  droppedAvatar.value = false;
  avatarError.value = "";
}

const card = ref("");
const cardLoading = ref(false);
const devices = ref([]);
const devicesLoading = ref(false);
const backupPath = ref("");
const backupError = ref("");
const backupBusy = ref(false);
const nodeDomain = ref("");
const nodesLoaded = ref(false);
const nodesBusy = ref(false);
const syncBusy = ref(false);
const exportRoomId = ref(state.rooms[0]?.room_id || "");
const exportPath = ref("");
const exportError = ref("");

const me = computed(() => state.identity || {});
const lastSyncLabel = computed(() =>
  prefs.lastSyncAt ? stamp(prefs.lastSyncAt / 1000) : "尚未同步",
);

function choose(id) {
  state.settingsSection = id;
}

function onTextMenu(event, value) {
  event.preventDefault();
  openMenu(
    event.clientX,
    event.clientY,
    [{ label: "复制", run: () => copy(String(value || ""), "已复制") }],
    "card",
  );
}

function onFieldMenu(event) {
  event.preventDefault();
  const field = event.currentTarget;
  openMenu(event.clientX, event.clientY, textFieldMenu(field), "field");
}

function onBlockMenu(event) {
  event.preventDefault();
  const text = String(event.currentTarget.innerText || "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .join(" ");
  openMenu(event.clientX, event.clientY, [{ label: "复制信息", run: () => copy(text, "已复制") }], "diag");
}

async function save() {
  if (profile.busy) return;
  profile.busy = true;
  profile.error = "";
  avatarError.value = "";
  // Upload first: `set_profile` only records the reference. An upload that
  // reaches no access point leaves the old avatar in place — and the name is
  // still saved, because losing a nickname edit to a picture problem would be
  // the wrong trade.
  let reference = droppedAvatar.value ? null : (state.identity?.avatar ?? null);
  let uploaded = null;
  if (pickedAvatar.value) {
    try {
      uploaded = await uploadAvatar(pickedAvatar.value);
      reference = uploaded;
    } catch (e) {
      avatarError.value = String(e?.message || e || "头像上传失败");
      toast(`头像上传失败，保留原头像：${avatarError.value}`, "error");
      // Drop the preview so the profile shows the avatar that is still stored:
      // a picture that never reached an access point is not what peers see.
      pickedAvatar.value = null;
    }
  }
  try {
    await saveProfile(profile.name, profile.bio, reference);
    if (uploaded) pickedAvatar.value = null;
    droppedAvatar.value = false;
  } catch (e) {
    profile.error = String(e);
  } finally {
    profile.busy = false;
  }
}

async function loadCard() {
  if (card.value || cardLoading.value) return;
  cardLoading.value = true;
  try {
    card.value = await myCard();
  } catch {
    card.value = "";
  } finally {
    cardLoading.value = false;
  }
}

async function loadDeviceRows() {
  if (devicesLoading.value) return;
  devicesLoading.value = true;
  try {
    devices.value = await loadDevices();
  } catch {
    devices.value = [];
  } finally {
    devicesLoading.value = false;
  }
}

async function loadNodes() {
  if (nodesBusy.value) return;
  nodesBusy.value = true;
  try {
    await loadHomeAps();
    nodesLoaded.value = true;
  } catch {
    /* the section shows the empty state */
  } finally {
    nodesBusy.value = false;
  }
}

async function loadBackup() {
  if (backupBusy.value) return;
  backupBusy.value = true;
  backupError.value = "";
  try {
    const path = await appDataDir();
    if (!path) throw new Error("后端没有返回应用数据目录");
    backupPath.value = String(path);
  } catch (e) {
    // A silent failure looks like a dead button: always say something.
    backupError.value = String(e?.message || e || "读取失败");
    toast(`读取备份位置失败：${backupError.value}`, "error");
  } finally {
    backupBusy.value = false;
  }
}

/// The path is already on screen; this button's job is to take the user there.
async function openBackupDir() {
  if (backupBusy.value) return;
  backupBusy.value = true;
  backupError.value = "";
  try {
    const path = await openDataDir();
    if (path) backupPath.value = String(path);
  } catch (e) {
    backupError.value = String(e?.message || e || "打开失败");
    toast(`打开备份目录失败：${backupError.value}`, "error");
  } finally {
    backupBusy.value = false;
  }
}

function nodeAddress(node) {
  return node?.host || node?.urls?.[0] || "";
}

async function registerNode() {
  const value = nodeDomain.value.trim();
  if (!value || nodesBusy.value) return;
  nodesBusy.value = true;
  try {
    await attachServiceNode(value);
    nodeDomain.value = "";
  } catch (e) {
    toast(`添加失败：${e}`, "error");
  } finally {
    nodesBusy.value = false;
  }
}

async function runSync() {
  if (syncBusy.value) return;
  syncBusy.value = true;
  try {
    await syncNow();
  } catch (e) {
    toast(`同步失败：${e}`, "error");
  } finally {
    syncBusy.value = false;
  }
}

async function runExport() {
  if (!exportRoomId.value) return;
  exportError.value = "";
  try {
    exportPath.value = await exportHistory(exportRoomId.value);
    await copy(exportPath.value, "导出路径已复制");
  } catch (e) {
    exportError.value = String(e);
  }
}

function setMute(roomId) {
  toggleMuteRoom(roomId);
}

/// Removing a server is a two-step action: the dialog explains the consequence
/// (especially for the last node) before the shell drops it.
function askRemoveNode(node) {
  openDialog("remove-service-node", {
    hint: node.hint,
    host: nodeAddress(node) || node.ap_id,
    last: state.homeAps.length <= 1,
  });
}

function loadSection(id) {
  if (id === "card") loadCard();
  else if (id === "devices") loadDeviceRows();
  else if (id === "backup") loadBackup();
  else if (id === "advanced") loadNodes();
}

watch(() => state.settingsSection, loadSection, { immediate: true });
watch(
  () => state.rooms.map((r) => r.room_id).join(","),
  () => {
    if (!exportRoomId.value && state.rooms[0]) exportRoomId.value = state.rooms[0].room_id;
  },
);
</script>

<template>
  <section class="settings" aria-label="设置">
    <header class="settings-head">
      <button class="icon" aria-label="返回聊天" @click="closeSettings">‹</button>
      <h1>{{ T.settings }}</h1>
    </header>

    <div class="settings-body">
      <nav class="settings-nav" aria-label="设置分节">
        <button
          v-for="section in sections"
          :key="section.id"
          class="settings-link"
          :class="{ active: state.settingsSection === section.id }"
          :aria-current="state.settingsSection === section.id ? 'page' : undefined"
          @click="choose(section.id)"
        >
          {{ section.label }}
        </button>
      </nav>

      <div class="settings-content">
        <section v-if="state.settingsSection === 'profile'" class="settings-card">
          <h2>{{ T.sectionProfile }}</h2>
          <div class="profile-head">
            <img
              v-if="pickedAvatar"
              class="avatar-edit-preview"
              :src="pickedAvatar.preview"
              alt="新头像预览"
            />
            <Avatar
              v-else
              :name="profile.name || '我'"
              :seed="me.address || 'me'"
              :size="76"
              :owner="me.address"
              :object-hash="state.identity?.avatar?.object_hash_hex || ''"
              :mime="state.identity?.avatar?.mime || ''"
              :object-size="state.identity?.avatar?.size || 0"
            />
            <div class="profile-avatar-actions">
              <button class="ghost small" :disabled="avatarBusy" @click="avatarInput?.click()">
                {{ avatarBusy ? "处理中…" : pickedAvatar ? "更换图片" : "上传头像" }}
              </button>
              <button
                v-if="pickedAvatar || droppedAvatar"
                class="ghost small"
                @click="clearAvatarChoice"
              >
                取消
              </button>
              <button
                v-else-if="state.identity?.avatar"
                class="ghost small"
                @click="removeAvatar"
              >
                移除头像
              </button>
              <span class="muted small">PNG 或 JPEG，大图会自动缩小到 256 KB 以内。</span>
              <span v-if="pickedAvatar" class="muted small">保存后生效。</span>
              <span v-if="avatarError" class="danger-text small">{{ avatarError }}</span>
            </div>
            <input
              ref="avatarInput"
              type="file"
              accept="image/png,image/jpeg"
              hidden
              aria-hidden="true"
              @change="onAvatarFile"
            />
          </div>

          <label class="field">
            <span>昵称</span>
            <input v-model="profile.name" maxlength="32" data-autofocus aria-label="昵称" />
          </label>
          <label class="field">
            <span>简介</span>
            <textarea v-model="profile.bio" rows="3" maxlength="140" aria-label="简介" placeholder="一句话介绍自己"></textarea>
          </label>

          <div v-if="profile.error" class="note danger" role="alert">{{ profile.error }}</div>
          <button class="primary" :disabled="!profile.name.trim() || profile.busy" @click="save">
            {{ profile.busy ? "保存中…" : "保存" }}
          </button>
        </section>

        <section v-else-if="state.settingsSection === 'card'" class="settings-card">
          <h2>{{ T.sectionCard }}</h2>
          <p class="muted">
            把名片文本发给对方，对方粘贴后即可添加你。名片不含手机号或邮箱，也不需要二维码。
          </p>
          <div class="copy-box">
            <textarea
              readonly
              :value="card"
              aria-label="我的名片"
              placeholder="正在生成…"
              @contextmenu="onFieldMenu"
            ></textarea>
            <button class="ghost" :disabled="!card" @click="copy(card, '名片已复制')">
              {{ T.copy }}
            </button>
          </div>
          <details class="fold">
            <summary>显示身份地址</summary>
            <code class="addr-text selectable" @contextmenu="onTextMenu($event, me.address)">{{ me.address || "—" }}</code>
            <button class="ghost small" :disabled="!me.address" @click="copy(me.address, '地址已复制')">
              复制地址
            </button>
          </details>
        </section>

        <section v-else-if="state.settingsSection === 'devices'" class="settings-card">
          <h2>{{ T.sectionDevices }}</h2>
          <p class="muted">{{ T.deviceIntro }}</p>
          <p v-if="devicesLoading" class="muted small">正在加载…</p>
          <ul v-else-if="devices.length" class="device-list">
            <li v-for="device in devices" :key="device.device" class="device-row">
              <Avatar :name="device.name" :seed="device.device" :size="40" />
              <div class="device-meta">
                <span class="device-name">
                  {{ device.name }}
                  <span class="tag">{{ T.meTag }}</span>
                </span>
                <span class="muted small">{{ T.deviceThis }}</span>
                <details class="fold device-id">
                  <summary>{{ T.deviceId }}</summary>
                  <code class="addr-text selectable" @contextmenu="onTextMenu($event, device.device)">
                    {{ device.device }}
                  </code>
                </details>
              </div>
            </li>
          </ul>
          <p v-else class="muted small">{{ T.deviceEmpty }}</p>
        </section>

        <section v-else-if="state.settingsSection === 'notifications'" class="settings-card">
          <h2>{{ T.sectionNotifications }}</h2>
          <p class="muted">
            系统通知只显示「有新消息」，不显示正文或地址。
          </p>

          <h3 class="subhead">房间静音</h3>
          <p v-if="!state.rooms.length" class="muted small">还没有房间。</p>
          <label v-for="room in state.rooms" :key="room.room_id" class="switch-row room-switch">
            <span class="switch-title">{{ roomName(room.room_id) }}</span>
            <input
              type="checkbox"
              role="switch"
              :checked="Boolean(prefs.mutedRooms[room.room_id])"
              :aria-label="`静音 ${roomName(room.room_id)}`"
              @change="setMute(room.room_id)"
            />
          </label>

          <h3 class="subhead">{{ T.notifyWindowSection }}</h3>
          <label class="switch-row">
            <span class="switch-title">{{ T.notifyQuitOnClose }}</span>
            <input
              type="checkbox"
              role="switch"
              :checked="prefs.quitOnClose"
              :aria-label="T.notifyQuitOnClose"
              @change="toggleQuitOnClose()"
            />
          </label>
          <p class="muted small">{{ T.notifyQuitHint }}</p>
        </section>

        <section v-else-if="state.settingsSection === 'backup'" class="settings-card">
          <h2>{{ T.sectionBackup }}</h2>
          <div class="note warn">
            <strong>群主密钥丢失 = 房间停止更新。</strong>
            历史仍可读，但成员变更、房间设置升级与加入审批都会停止。
          </div>
          <p class="muted">
            备份方式是退出应用后，离线复制本机应用数据目录中的身份文件。不要把密钥文件放进公开链接或聊天记录。
          </p>
          <div class="copy-box">
            <input readonly :value="backupPath" aria-label="应用数据目录" placeholder="点击下方按钮读取" />
            <button class="ghost" :disabled="!backupPath" @click="copy(backupPath, '路径已复制')">
              复制路径
            </button>
          </div>
          <div v-if="backupError" class="note danger" role="alert">{{ backupError }}</div>
          <button class="ghost" :disabled="backupBusy" @click="openBackupDir">
            {{ backupBusy ? T.backupOpening : T.backupOpen }}
          </button>
          <p v-if="backupPath && !backupError" class="muted small">
            退出应用后再复制上面的目录，密钥文件就在其中。
          </p>
          <ul class="plain-list">
            <li>换机前先备份，再在新机恢复，最后用旧机确认房间状态。</li>
            <li>密钥文件等同身份，不要发送给任何人。</li>
          </ul>
        </section>

        <section v-else-if="state.settingsSection === 'advanced'" class="settings-card">
          <h2>{{ T.sectionAdvanced }}</h2>

          <details class="fold">
            <summary>身份地址</summary>
            <code class="addr-text selectable" @contextmenu="onTextMenu($event, me.address)">{{ me.address || "—" }}</code>
            <button class="ghost small" :disabled="!me.address" @click="copy(me.address, '地址已复制')">
              复制地址
            </button>
          </details>

          <h3 class="subhead">{{ T.serviceNodes }}</h3>
          <p class="muted small">消息通过这里列出的服务节点投递。地址只在本页显示。</p>
          <ul v-if="state.homeAps.length" class="node-list">
            <li v-for="node in state.homeAps" :key="node.ap_id" class="node-row">
              <code>{{ nodeAddress(node) }}</code>
              <button
                class="ghost small"
                :disabled="!nodeAddress(node)"
                @click="copy(nodeAddress(node), '服务地址已复制')"
              >
                {{ T.copy }}
              </button>
              <button
                class="danger small"
                :disabled="nodesBusy"
                @click="askRemoveNode(node)"
              >
                {{ T.remove }}
              </button>
            </li>
          </ul>
          <p v-else-if="nodesLoaded" class="muted small">
            {{ localOnlyMode ? T.apOfflineBanner : T.apEmpty }}
          </p>
          <form class="inline-form" @submit.prevent="registerNode">
            <ApPicker
              v-model="nodeDomain"
              :options="apDomainChoices"
              :placeholder="T.apPlaceholder"
              :aria-label="T.apPlaceholder"
              :disabled="nodesBusy"
            />
            <button :disabled="!nodeDomain.trim() || nodesBusy">{{ T.apAdd }}</button>
          </form>
          <p class="muted small">{{ T.apPickHint }}</p>

          <h3 class="subhead">消息诊断</h3>
          <div class="kv selectable" @contextmenu="onBlockMenu">
            <span class="k">连接状态</span>
            <span class="v">
              {{ state.connection === "online" ? T.connectionOnline : state.connection === "connecting" ? T.connectionConnecting : T.connectionOffline }}
            </span>
            <span class="k">队列</span><span class="v">{{ state.outboxLen }} 条</span>
            <span class="k">最近同步</span><span class="v">{{ lastSyncLabel }}</span>
          </div>
          <button class="ghost" :disabled="syncBusy" @click="runSync">
            {{ syncBusy ? "同步中…" : "立即同步" }}
          </button>

          <h3 class="subhead">导出房间历史</h3>
          <div class="inline-form">
            <select v-model="exportRoomId" aria-label="选择要导出的房间">
              <option v-for="room in state.rooms" :key="room.room_id" :value="room.room_id">
                {{ roomName(room.room_id) }}
              </option>
            </select>
            <button :disabled="!exportRoomId" @click="runExport">导出</button>
          </div>
          <p v-if="exportPath" class="muted small">已导出：{{ exportPath }}</p>
          <p v-if="exportError" class="danger-text small">{{ exportError }}</p>
        </section>

        <section v-else class="settings-card">
          <h2>{{ T.sectionAbout }}</h2>
          <div class="about-mark">aoao</div>
          <p class="muted">桌面预览版 · 本地优先</p>
          <ul class="plain-list">
            <li>消息在参与者设备之间端到端加密。</li>
            <li>身份与密钥只保存在本机，不设账号系统。</li>
            <li>联系人靠名片或邀请码建立。</li>
          </ul>
          <p class="muted small">版本 {{ "0.0.0-preview" }}</p>
        </section>
      </div>
    </div>
  </section>
</template>
