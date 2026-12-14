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
    toast(T.inviteGenerated);
  } catch (e) {
    toast(T.inviteFailed(e), "error");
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
    toast(T.actionFailed(e), "error");
  } finally {
    busyRequest.value = "";
  }
}

function toggleMute() {
  const next = toggleMuteRoom(session.value.id);
  toast(next ? T.mutedDone : T.unmutedDone);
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
    toast(T.roomNameTooLong, "error");
    return;
  }
  if (value === roomName(session.value.id)) {
    renaming.value = false;
    return;
  }
  try {
    await renameRoom(session.value.id, value);
    renaming.value = false;
    toast(T.roomNameUpdated);
  } catch (e) {
    toast(T.renameFailed(e), "error");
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
  toast(roomNote(session.value.id) ? T.noteSaved : T.noteCleared);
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
    toast(T.roomAvatarFailed(e), "error");
  } finally {
    avatarBusy.value = false;
  }
}

function toggleArchive() {
  const next = toggleArchiveRoom(session.value.id);
  toast(next ? T.archivedDone : T.unarchivedDone);
}

async function sendMyCard() {
  if (!session.value || cardBusy.value) return;
  cardBusy.value = true;
  try {
    await sendCard(session.value.id);
  } catch (e) {
    toast(T.cardSendFailed(e), "error");
  } finally {
    cardBusy.value = false;
  }
}

async function doLeave() {
  try {
    await leaveRoom(session.value.id);
  } catch (e) {
    toast(T.leaveFailed(e), "error");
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
          <button ref="closeEl" class="icon" :aria-label="T.closeDetails" @click="closeDrawer">✕</button>
        </header>

        <div class="drawer-body">
          <template v-if="session.kind === 'room'">
            <section class="drawer-section">
              <div class="section-head">
                <h3>{{ T.roomNameLabel }}</h3>
                <button v-if="isOwner && !renaming" class="ghost small" @click="startRename">{{ T.rename }}</button>
              </div>
              <div v-if="renaming" class="inline-form">
                <input
                  ref="nameEl"
                  v-model="nameDraft"
                  maxlength="64"
                  :aria-label="T.roomNameLabel"
                  autocomplete="off"
                  @keydown.enter.prevent="saveRename"
                  @keydown.esc.stop="cancelRename"
                />
                <button class="primary small" @click="saveRename">{{ T.save }}</button>
                <button class="ghost small" @click="cancelRename">{{ T.cancel }}</button>
              </div>
              <p v-else class="muted small">{{ roomName(session.id) }}</p>
              <p class="muted small">
                {{ isOwner ? T.roomNameOwnerHint : T.roomNameMemberHint }}
              </p>
            </section>

            <section class="drawer-section">
              <div class="section-head">
                <h3>{{ T.roomNote }}</h3>
                <button v-if="!editingNote" class="ghost small" @click="startNote">{{ T.edit }}</button>
              </div>
              <div v-if="editingNote" class="inline-form">
                <input
                  ref="noteEl"
                  v-model="noteDraft"
                  maxlength="48"
                  :aria-label="T.roomNoteAria"
                  autocomplete="off"
                  @keydown.enter.prevent="saveNote"
                  @keydown.esc.stop="cancelNote"
                />
                <button class="primary small" @click="saveNote">{{ T.save }}</button>
                <button class="ghost small" @click="cancelNote">{{ T.cancel }}</button>
              </div>
              <p v-else class="muted small">{{ roomNote(session.id) || T.notSet }}</p>
              <p class="muted small">{{ T.roomNoteHint }}</p>
            </section>

            <section class="drawer-section">
              <div class="section-head">
                <h3>{{ T.roomAvatar }}</h3>
                <button class="ghost small" :disabled="avatarBusy" @click="chooseRoomAvatar">
                  {{ avatarBusy ? T.processing : session.photo ? T.change : T.set }}
                </button>
              </div>
              <p class="muted small">
                {{ session.photo ? T.roomAvatarSet : T.roomAvatarUnset }}
              </p>
              <p class="muted small">{{ T.roomAvatarHint }}</p>
            </section>

            <section class="drawer-section">
              <h3>{{ T.members }}</h3>
              <p v-if="state.drawer.loading && !treaty" class="muted small">{{ T.loading }}</p>
              <ul v-else-if="treaty" class="member-list">
                <li v-for="m in treaty.members" :key="m.address" class="member-row">
                  <Avatar
                    :name="m.display_name || T.memberFallback"
                    :seed="m.address"
                    :size="38"
                    :owner="m.address"
                    :object-hash="m.avatar?.object_hash_hex || ''"
                    :mime="m.avatar?.mime || ''"
                    :object-size="m.avatar?.size || 0"
                  />
                  <div class="member-meta">
                    <span class="member-name">
                      {{ m.display_name || T.memberFallback }}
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
                  {{ inviteBusy ? T.generating : T.generateInvite }}
                </button>
              </div>

              <template v-if="pending.length">
                <h4 class="subhead">{{ T.pendingRequests }}</h4>
                <ul class="member-list">
                  <li v-for="request in pending" :key="request.request_id" class="member-row">
                    <Avatar :name="request.display_name || T.requesterFallback" :seed="request.requester" :size="38" />
                    <div class="member-meta">
                      <span class="member-name">{{ request.display_name || T.requesterFallback }}</span>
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
                    <button class="ghost small" @click="copy(invite.link, T.inviteCopied)">
                      {{ T.copy }}
                    </button>
                  </li>
                </ul>
              </template>
              <p v-if="!pending.length && !sentInvites.length" class="muted small">
                {{ T.noPendingRequests }}
              </p>
            </section>

            <section class="drawer-section">
              <h3>{{ T.notifications }}</h3>
              <label class="switch-row">
                <span>
                  <span class="switch-title">{{ T.mute }}</span>
                  <span class="muted small">{{ T.muteHint }}</span>
                </span>
                <input
                  type="checkbox"
                  role="switch"
                  :checked="muted"
                  :aria-label="T.muteRoomLabel"
                  @change="toggleMute"
                />
              </label>
            </section>

            <section class="drawer-section danger-zone">
              <h3>{{ T.dangerZone }}</h3>
              <div class="danger-row">
                <div>
                  <span class="switch-title">{{ archived ? T.unarchive : T.archive }}</span>
                  <span class="muted small">{{ T.archiveHint }}</span>
                </div>
                <button class="ghost small" @click="toggleArchive">
                  {{ archived ? T.unarchive : T.archive }}
                </button>
              </div>
              <div class="danger-row">
                <div>
                  <span class="switch-title">{{ T.leave }}</span>
                  <span class="muted small">{{ T.leaveHint }}</span>
                </div>
                <button v-if="!confirmLeave" class="danger small" @click="confirmLeave = true">
                  {{ T.leave }}
                </button>
                <div v-else class="row-actions">
                  <button class="ghost small" @click="confirmLeave = false">{{ T.cancel }}</button>
                  <button class="danger small" @click="doLeave">{{ T.confirmLeave }}</button>
                </div>
              </div>
            </section>
          </template>

          <template v-else>
            <section class="drawer-section">
              <h3>{{ T.profileSection }}</h3>
              <p class="muted small">{{ T.contactNote }}</p>
              <button class="primary" :disabled="cardBusy" @click="sendMyCard">
                {{ cardBusy ? T.sending : T.sendMyCard }}
              </button>
            </section>
            <section class="drawer-section">
              <h3>{{ T.notifications }}</h3>
              <p class="muted small">{{ T.directNotifyHint }}</p>
            </section>
          </template>
        </div>
      </template>
    </aside>
  </div>
</template>
