<script setup>
import { computed, reactive, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import ApPicker from "./ApPicker.vue";
import { LANGUAGES, T } from "../terms.js";
import {
  appDataDir,
  apDomainChoices,
  attachServiceNode,
  checkUpdates,
  closeSettings,
  copy,
  exportHistory,
  installUpdate,
  loadAppVersion,
  loadAutostart,
  loadDevices,
  loadHomeAps,
  localOnlyMode,
  myCard,
  openDataDir,
  openDialog,
  openExportsDir,
  openExternal,
  openMenu,
  prefs,
  prepareAvatar,
  restartApp,
  roomName,
  saveProfile,
  setDensityPreference,
  setFontPreference,
  setLanguagePreference,
  setThemePreference,
  stamp,
  state,
  startup,
  syncNow,
  toast,
  toggleAutostart,
  toggleMuteRoom,
  toggleQuitOnClose,
  uploadAvatar,
} from "../store.js";
import { textFieldMenu } from "../interaction.js";

// Recomputed on every language switch: the labels are read from the reactive
// dictionary, so the page updates in place without a reload.
const sections = computed(() => [
  { id: "appearance", label: T.sectionAppearance },
  { id: "language", label: T.sectionLanguage },
  { id: "profile", label: T.sectionProfile },
  { id: "card", label: T.sectionCard },
  { id: "devices", label: T.sectionDevices },
  { id: "notifications", label: T.sectionNotifications },
  { id: "backup", label: T.sectionBackup },
  { id: "advanced", label: T.sectionAdvanced },
  { id: "about", label: T.sectionAbout },
]);

// The three appearance choices. Same shape as the settings sections: a list of
// ids with a label that follows the interface language.
const themeOptions = computed(() => [
  { id: "light", label: T.themeLight },
  { id: "dark", label: T.themeDark },
  { id: "system", label: T.themeSystem },
]);

const fontOptions = computed(() => [
  { id: "small", label: T.fontSmall },
  { id: "standard", label: T.fontStandard },
  { id: "large", label: T.fontLarge },
]);

const densityOptions = computed(() => [
  { id: "compact", label: T.densityCompact },
  { id: "standard", label: T.densityStandard },
]);

// Readable by default: the JSON dump is for diagnostics, not for reading.
const exportFormatOptions = computed(() => [
  { id: "markdown", label: T.exportFormatMarkdown },
  { id: "txt", label: T.exportFormatText },
  { id: "json", label: T.exportFormatJson },
]);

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
/// picked: the reference caps at 256 KiB, so a photo would otherwise be refused
/// after the user thinks they are done.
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
    avatarError.value = String(e?.message || e || T.avatarFailed);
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
const exportFormat = ref("markdown");
const exportPath = ref("");
const exportUnreadable = ref(0);
const exportBusy = ref(false);
const exportError = ref("");

const me = computed(() => state.identity || {});
const lastSyncLabel = computed(() =>
  prefs.lastSyncAt ? stamp(prefs.lastSyncAt / 1000) : T.neverSynced,
);

// The update block states one line: what the last check found. `installed` wins
// over everything else because the running build is already the old one.
const updateLabel = computed(() => {
  if (startup.installed) return T.updateInstalled;
  if (startup.checking) return T.updateChecking;
  if (startup.info?.available) return T.updateAvailable(startup.info.version);
  if (startup.info) return T.updateLatest;
  return T.updateCurrent(startup.version || "—");
});
// In-place install needs a signing key baked into the build; without one the
// only honest action is the download page, so the two buttons never coexist.
const canInstall = computed(
  () => Boolean(startup.info?.available && startup.info?.can_install && !startup.installed),
);
const downloadPage = computed(() => startup.info?.release_page || "");
// Windows hands the update to the installer and ends this process, so there is
// no 「安装完成」 moment in this window and no restart button to show; the
// installer brings the app back up on its own.
const installExits = computed(() => Boolean(startup.info?.install_exits));

function choose(id) {
  state.settingsSection = id;
}

function onTextMenu(event, value) {
  event.preventDefault();
  openMenu(
    event.clientX,
    event.clientY,
    [{ label: T.copy, run: () => copy(String(value || ""), T.copied) }],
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
  openMenu(event.clientX, event.clientY, [{ label: T.copyInfo, run: () => copy(text, T.copied) }], "diag");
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
      avatarError.value = String(e?.message || e || T.avatarUploadFailed);
      toast(T.avatarUploadKept(avatarError.value), "error");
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
    if (!path) throw new Error(T.backupPathMissing);
    backupPath.value = String(path);
  } catch (e) {
    // A silent failure looks like a dead button: always say something.
    backupError.value = String(e?.message || e || T.backupReadFailed);
    toast(T.backupReadToast(backupError.value), "error");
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
    backupError.value = String(e?.message || e || T.backupOpenFailed);
    toast(T.backupOpenToast(backupError.value), "error");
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
    toast(T.serviceNodeAddFailed(e), "error");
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
    toast(T.syncFailed(e), "error");
  } finally {
    syncBusy.value = false;
  }
}

async function runExport() {
  if (!exportRoomId.value || exportBusy.value) return;
  exportError.value = "";
  exportBusy.value = true;
  try {
    const view = await exportHistory(exportRoomId.value, exportFormat.value);
    exportPath.value = view.path;
    exportUnreadable.value = view.undecrypted;
    await copy(view.path, T.exportPathCopied);
  } catch (e) {
    exportError.value = String(e);
  } finally {
    exportBusy.value = false;
  }
}

/// 「打开目录」: the export page prints a path; this takes the user there
/// instead of asking them to paste it into a file manager.
async function openExportFolder() {
  try {
    await openExportsDir();
  } catch (e) {
    toast(T.actionFailed(String(e)), "error");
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
  else if (id === "advanced") {
    loadNodes();
    // The startup entry and the build version live in the shell; neither is a
    // network read, so the section can ask for them as it opens.
    void loadAutostart();
    void loadAppVersion();
  }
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
  <section class="settings" :aria-label="T.settings">
    <header class="settings-head">
      <button class="icon" :aria-label="T.backToChat" @click="closeSettings">‹</button>
      <h1>{{ T.settings }}</h1>
    </header>

    <div class="settings-body">
      <nav class="settings-nav" :aria-label="T.settingsSections">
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
        <section v-if="state.settingsSection === 'appearance'" class="settings-card">
          <h2>{{ T.sectionAppearance }}</h2>

          <h3 class="subhead">{{ T.appearanceTheme }}</h3>
          <div class="choice-row" role="radiogroup" :aria-label="T.appearanceTheme">
            <button
              v-for="option in themeOptions"
              :key="option.id"
              class="choice"
              :class="{ active: prefs.theme === option.id }"
              role="radio"
              :aria-checked="prefs.theme === option.id"
              @click="setThemePreference(option.id)"
            >
              {{ option.label }}
            </button>
          </div>

          <h3 class="subhead">{{ T.appearanceFont }}</h3>
          <div class="choice-row" role="radiogroup" :aria-label="T.appearanceFont">
            <button
              v-for="option in fontOptions"
              :key="option.id"
              class="choice"
              :class="{ active: prefs.font === option.id }"
              role="radio"
              :aria-checked="prefs.font === option.id"
              @click="setFontPreference(option.id)"
            >
              {{ option.label }}
            </button>
          </div>

          <h3 class="subhead">{{ T.appearanceDensity }}</h3>
          <div class="choice-row" role="radiogroup" :aria-label="T.appearanceDensity">
            <button
              v-for="option in densityOptions"
              :key="option.id"
              class="choice"
              :class="{ active: prefs.density === option.id }"
              role="radio"
              :aria-checked="prefs.density === option.id"
              @click="setDensityPreference(option.id)"
            >
              {{ option.label }}
            </button>
          </div>
        </section>

        <section v-else-if="state.settingsSection === 'language'" class="settings-card">
          <h2>{{ T.sectionLanguage }}</h2>
          <div class="choice-row" role="radiogroup" :aria-label="T.sectionLanguage">
            <button
              v-for="option in LANGUAGES"
              :key="option.id"
              class="choice"
              :class="{ active: prefs.language === option.id }"
              role="radio"
              :aria-checked="prefs.language === option.id"
              @click="setLanguagePreference(option.id)"
            >
              {{ option.label }}
            </button>
          </div>
          <p class="muted small">{{ T.languageHint }}</p>
        </section>

        <section v-else-if="state.settingsSection === 'profile'" class="settings-card">
          <h2>{{ T.sectionProfile }}</h2>
          <div class="profile-head">
            <img
              v-if="pickedAvatar"
              class="avatar-edit-preview"
              :src="pickedAvatar.preview"
              :alt="T.avatarPreviewAlt"
            />
            <Avatar
              v-else
              :name="profile.name || T.meFallback"
              :seed="me.address || 'me'"
              :size="76"
              :owner="me.address"
              :object-hash="state.identity?.avatar?.object_hash_hex || ''"
              :mime="state.identity?.avatar?.mime || ''"
              :object-size="state.identity?.avatar?.size || 0"
            />
            <div class="profile-avatar-actions">
              <button class="ghost small" :disabled="avatarBusy" @click="avatarInput?.click()">
                {{ avatarBusy ? T.processing : pickedAvatar ? T.avatarReplace : T.avatarUpload }}
              </button>
              <button
                v-if="pickedAvatar || droppedAvatar"
                class="ghost small"
                @click="clearAvatarChoice"
              >
                {{ T.cancel }}
              </button>
              <button
                v-else-if="state.identity?.avatar"
                class="ghost small"
                @click="removeAvatar"
              >
                {{ T.avatarRemove }}
              </button>
              <span class="muted small">{{ T.avatarHint }}</span>
              <span v-if="pickedAvatar" class="muted small">{{ T.avatarSavedHint }}</span>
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
            <span>{{ T.fieldName }}</span>
            <input v-model="profile.name" maxlength="32" data-autofocus :aria-label="T.fieldName" />
          </label>
          <label class="field">
            <span>{{ T.fieldBio }}</span>
            <textarea v-model="profile.bio" rows="3" maxlength="140" :aria-label="T.fieldBio" :placeholder="T.bioPlaceholder"></textarea>
          </label>

          <div v-if="profile.error" class="note danger" role="alert">{{ profile.error }}</div>
          <button class="primary" :disabled="!profile.name.trim() || profile.busy" @click="save">
            {{ profile.busy ? T.saving : T.save }}
          </button>
        </section>

        <section v-else-if="state.settingsSection === 'card'" class="settings-card">
          <h2>{{ T.sectionCard }}</h2>
          <p class="muted">
            {{ T.cardIntro }}
          </p>
          <div class="copy-box">
            <textarea
              readonly
              :value="card"
              :aria-label="T.sectionCard"
              :placeholder="T.cardGenerating"
              @contextmenu="onFieldMenu"
            ></textarea>
            <button class="ghost" :disabled="!card" @click="copy(card, T.cardCopied)">
              {{ T.copy }}
            </button>
          </div>
          <details class="fold">
            <summary>{{ T.showAddress }}</summary>
            <code class="addr-text selectable" @contextmenu="onTextMenu($event, me.address)">{{ me.address || "—" }}</code>
            <button class="ghost small" :disabled="!me.address" @click="copy(me.address, T.addressCopied)">
              {{ T.copyAddress }}
            </button>
          </details>
        </section>

        <section v-else-if="state.settingsSection === 'devices'" class="settings-card">
          <h2>{{ T.sectionDevices }}</h2>
          <p class="muted">{{ T.deviceIntro }}</p>
          <p v-if="devicesLoading" class="muted small">{{ T.loading }}</p>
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
            {{ T.notifyIntro }}
          </p>

          <h3 class="subhead">{{ T.roomMuteSection }}</h3>
          <p v-if="!state.rooms.length" class="muted small">{{ T.noRooms }}</p>
          <label v-for="room in state.rooms" :key="room.room_id" class="switch-row room-switch">
            <span class="switch-title">{{ roomName(room.room_id) }}</span>
            <input
              type="checkbox"
              role="switch"
              :checked="Boolean(prefs.mutedRooms[room.room_id])"
              :aria-label="T.muteRoomAria(roomName(room.room_id))"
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
            <strong>{{ T.backupWarnTitle }}</strong>
            {{ T.backupWarnBody }}
          </div>
          <p class="muted">
            {{ T.backupIntro }}
          </p>
          <div class="copy-box">
            <input readonly :value="backupPath" :aria-label="T.backupPathLabel" :placeholder="T.backupPathPlaceholder" />
            <button class="ghost" :disabled="!backupPath" @click="copy(backupPath, T.pathCopied)">
              {{ T.copyPath }}
            </button>
          </div>
          <div v-if="backupError" class="note danger" role="alert">{{ backupError }}</div>
          <button class="ghost" :disabled="backupBusy" @click="openBackupDir">
            {{ backupBusy ? T.backupOpening : T.backupOpen }}
          </button>
          <p v-if="backupPath && !backupError" class="muted small">
            {{ T.backupHint }}
          </p>
          <ul class="plain-list">
            <li>{{ T.backupStepOne }}</li>
            <li>{{ T.backupStepTwo }}</li>
          </ul>
        </section>

        <section v-else-if="state.settingsSection === 'advanced'" class="settings-card">
          <h2>{{ T.sectionAdvanced }}</h2>

          <details class="fold">
            <summary>{{ T.identityAddress }}</summary>
            <code class="addr-text selectable" @contextmenu="onTextMenu($event, me.address)">{{ me.address || "—" }}</code>
            <button class="ghost small" :disabled="!me.address" @click="copy(me.address, T.addressCopied)">
              {{ T.copyAddress }}
            </button>
          </details>

          <h3 class="subhead">{{ T.serviceNodes }}</h3>
          <p class="muted small">{{ T.serviceNodesIntro }}</p>
          <ul v-if="state.homeAps.length" class="node-list">
            <li v-for="node in state.homeAps" :key="node.ap_id" class="node-row">
              <code>{{ nodeAddress(node) }}</code>
              <button
                class="ghost small"
                :disabled="!nodeAddress(node)"
                @click="copy(nodeAddress(node), T.serviceAddressCopied)"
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

          <h3 class="subhead">{{ T.diagnostics }}</h3>
          <div class="kv selectable" @contextmenu="onBlockMenu">
            <span class="k">{{ T.kvConnection }}</span>
            <span class="v">
              {{ state.connection === "online" ? T.connectionOnline : state.connection === "connecting" ? T.connectionConnecting : T.connectionOffline }}
            </span>
            <span class="k">{{ T.kvQueue }}</span><span class="v">{{ T.queueCount(state.outboxLen) }}</span>
            <span class="k">{{ T.kvLastSync }}</span><span class="v">{{ lastSyncLabel }}</span>
          </div>
          <button class="ghost" :disabled="syncBusy" @click="runSync">
            {{ syncBusy ? T.syncing : T.syncNowButton }}
          </button>

          <h3 class="subhead">{{ T.exportSection }}</h3>
          <div class="inline-form">
            <select v-model="exportRoomId" :aria-label="T.exportPick">
              <option v-for="room in state.rooms" :key="room.room_id" :value="room.room_id">
                {{ roomName(room.room_id) }}
              </option>
            </select>
            <select v-model="exportFormat" :aria-label="T.exportFormat">
              <option v-for="option in exportFormatOptions" :key="option.id" :value="option.id">
                {{ option.label }}
              </option>
            </select>
            <button :disabled="!exportRoomId || exportBusy" @click="runExport">
              {{ T.exportAction }}
            </button>
          </div>
          <p v-if="exportPath" class="muted small selectable">
            {{ T.exportedPath(exportPath) }}
          </p>
          <p v-if="exportPath && exportUnreadable" class="muted small">
            {{ T.exportedUndecrypted(exportUnreadable) }}
          </p>
          <p v-if="exportError" class="danger-text small">{{ exportError }}</p>
          <button v-if="exportPath" class="ghost" @click="openExportFolder">
            {{ T.exportOpenDir }}
          </button>

          <h3 class="subhead">{{ T.startupSection }}</h3>
          <label v-if="startup.autostartKnown" class="switch-row">
            <span class="switch-title">{{ T.autostartLabel }}</span>
            <input
              type="checkbox"
              role="switch"
              :checked="startup.autostart"
              :aria-label="T.autostartLabel"
              @change="toggleAutostart()"
            />
          </label>
          <p v-if="startup.autostartKnown" class="muted small">{{ T.autostartHint }}</p>
          <p v-if="startup.autostartError" class="danger-text small">{{ startup.autostartError }}</p>

          <h3 class="subhead">{{ T.updateSection }}</h3>
          <p class="muted small">{{ updateLabel }}</p>
          <div class="inline-form">
            <button class="ghost" :disabled="startup.checking || startup.installing" @click="checkUpdates()">
              {{ startup.checking ? T.updateChecking : T.updateCheck }}
            </button>
            <button v-if="canInstall" :disabled="startup.installing" @click="installUpdate()">
              {{ startup.installing ? T.updateInstalling : T.updateInstall }}
            </button>
            <button
              v-else-if="downloadPage"
              class="ghost"
              :disabled="startup.installing"
              @click="openExternal(downloadPage)"
            >
              {{ T.updateDownload }}
            </button>
            <button v-if="startup.installed && !installExits" @click="restartApp()">
              {{ T.updateRestart }}
            </button>
          </div>
          <p v-if="installExits && startup.info?.available" class="muted small">
            {{ T.updateInstallExits }}
          </p>
          <p v-if="startup.error" class="danger-text small">{{ startup.error }}</p>
          <p v-if="startup.info?.available && !startup.info?.can_install" class="muted small">
            {{ T.updateSignatureMissing }}
          </p>
        </section>

        <section v-else class="settings-card">
          <h2>{{ T.sectionAbout }}</h2>
          <div class="about-mark">aoao</div>
          <p class="muted">{{ T.aboutTagline }}</p>
          <ul class="plain-list">
            <li>{{ T.aboutBulletOne }}</li>
            <li>{{ T.aboutBulletTwo }}</li>
            <li>{{ T.aboutBulletThree }}</li>
          </ul>
          <p class="muted small">{{ T.aboutVersion("0.0.0-preview") }}</p>
        </section>
      </div>
    </div>
  </section>
</template>
