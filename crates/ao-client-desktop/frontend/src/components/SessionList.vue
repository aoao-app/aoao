<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import Avatar from "./Avatar.vue";
import { T } from "../terms.js";
import {
  markSessionRead,
  openDialog,
  openDrawer,
  openMenu,
  openSettings,
  select,
  sessions,
  state,
  toast,
  toggleMuteRoom,
  unreadTotal,
} from "../store.js";
import { registerSearchFocus } from "../interaction.js";

const menuEl = ref(null);
const searchEl = ref(null);

const meName = computed(() => state.identity?.display_name || T.meFallback);
// 「全部」 means the conversations actually in use: archived ones live only in
// their own segment. 「未读」 keeps the old rule (unread count, archived or not).
const visible = computed(() => {
  if (state.folder === "unread") return sessions.value.filter((row) => row.unread > 0);
  if (state.folder === "archived") return sessions.value.filter((row) => row.archived);
  return sessions.value.filter((row) => !row.archived);
});
const searching = computed(() => Boolean(state.search.trim()));
const hasAny = computed(() => state.rooms.length > 0 || state.contacts.length > 0);
const hasArchived = computed(() => sessions.value.some((row) => row.archived));

const connectionText = computed(() => {
  if (state.connection === "connecting") return T.connectionConnecting;
  if (state.connection === "offline") return T.connectionOffline;
  return "";
});

function onDocumentClick(event) {
  if (state.plusOpen && menuEl.value && !menuEl.value.contains(event.target)) {
    state.plusOpen = false;
  }
}

function open(kind, id) {
  select(kind, id);
}

function onSessionMenu(event, row) {
  event.preventDefault();
  const rows = [
    {
      label: T.markRead,
      disabled: row.unread === 0,
      run: () => {
        markSessionRead(row.kind, row.id);
        toast(T.markedRead);
      },
    },
    {
      label: row.muted ? T.unmute : T.mute,
      disabled: row.kind !== "room",
      run: () => {
        const next = toggleMuteRoom(row.id);
        toast(next ? T.mutedDone : T.unmutedDone);
      },
    },
    { separator: true },
    {
      label: T.chatDetails,
      run: () => {
        select(row.kind, row.id);
        openDrawer();
      },
    },
  ];
  openMenu(event.clientX, event.clientY, rows, "session");
}

function focusSearch() {
  const el = searchEl.value;
  if (!el) return;
  el.focus();
  el.select();
}

let unregisterSearch = null;
onMounted(() => {
  document.addEventListener("mousedown", onDocumentClick);
  unregisterSearch = registerSearchFocus(focusSearch);
});
onBeforeUnmount(() => {
  document.removeEventListener("mousedown", onDocumentClick);
  if (typeof unregisterSearch === "function") unregisterSearch();
});
</script>

<template>
  <aside class="rail" :aria-label="T.conversationsAria">
    <div class="rail-head">
      <div v-if="connectionText" class="conn" role="status" aria-live="polite">
        <span class="conn-dot" :class="state.connection"></span>
        <span>{{ connectionText }}</span>
      </div>

      <div class="rail-top">
        <label class="search">
          <span class="icon-left" aria-hidden="true">⌕</span>
          <input
            ref="searchEl"
            v-model="state.search"
            type="search"
            :placeholder="T.searchPlaceholder"
            :aria-label="T.searchPlaceholder"
            autocomplete="off"
          />
        </label>

        <div ref="menuEl" class="new-wrap">
          <button
            class="icon plus"
            :aria-label="T.newAction"
            aria-haspopup="menu"
            :aria-expanded="state.plusOpen"
            @click="state.plusOpen = !state.plusOpen"
          >
            ＋
          </button>
          <div v-if="state.plusOpen" class="menu" role="menu">
            <button role="menuitem" @click="openDialog('add-contact')">{{ T.addContact }}</button>
            <button role="menuitem" @click="openDialog('new-room')">{{ T.createRoom }}</button>
            <button role="menuitem" @click="openDialog('join')">{{ T.joinByInvite }}</button>
          </div>
        </div>
      </div>

      <div class="folders" role="tablist" :aria-label="T.conversations">
        <button
          class="folder"
          :class="{ active: state.folder === 'all' }"
          role="tab"
          :aria-selected="state.folder === 'all'"
          @click="state.folder = 'all'"
        >
          {{ T.folderAll }}
        </button>
        <button
          class="folder"
          :class="{ active: state.folder === 'unread' }"
          role="tab"
          :aria-selected="state.folder === 'unread'"
          @click="state.folder = 'unread'"
        >
          {{ T.folderUnread }}
          <span v-if="unreadTotal > 0" class="folder-count">{{ unreadTotal > 99 ? "99+" : unreadTotal }}</span>
        </button>
        <button
          class="folder"
          :class="{ active: state.folder === 'archived' }"
          role="tab"
          :aria-selected="state.folder === 'archived'"
          @click="state.folder = 'archived'"
        >
          {{ T.folderArchived }}
        </button>
      </div>
    </div>

    <div class="rail-scroll">
      <div v-if="visible.length === 0" class="rail-empty">
        <template v-if="searching">
          <p>{{ T.noSearchResults }}</p>
          <button class="ghost small" @click="openDialog('add-contact')">{{ T.addContactByCard }}</button>
        </template>
        <template v-else-if="state.folder === 'unread'">
          <p>{{ T.noUnread }}</p>
        </template>
        <template v-else-if="state.folder === 'archived'">
          <p>{{ T.noArchived }}</p>
        </template>
        <template v-else-if="hasArchived">
          <p>{{ T.noActiveChats }}</p>
        </template>
        <template v-else>
          <p>{{ hasAny ? T.noConversations : T.noConversationsHint }}</p>
        </template>
      </div>

      <button
        v-for="row in visible"
        :key="`${row.kind}-${row.id}`"
        class="session"
        :class="{ active: state.selection.kind === row.kind && state.selection.id === row.id, archived: row.archived }"
        :aria-label="T.sessionLabel(row.name, row.preview)"
        @click="open(row.kind, row.id)"
        @contextmenu="onSessionMenu($event, row)"
      >
        <Avatar
          :name="row.name"
          :seed="row.id"
          :size="52"
          :photo="row.photo || ''"
          :owner="row.kind === 'contact' ? row.id : ''"
          :object-hash="row.avatar?.object_hash_hex || ''"
          :mime="row.avatar?.mime || ''"
          :object-size="row.avatar?.size || 0"
        />
        <span class="session-meta">
          <span class="session-line">
            <span class="session-name">{{ row.name }}</span>
          </span>
          <span class="session-line">
            <span class="session-preview">{{ row.preview }}</span>
            <span v-if="row.unread > 0" class="unread" :class="{ muted: row.muted }">
              {{ row.unread > 99 ? "99+" : row.unread }}
            </span>
          </span>
        </span>
      </button>
    </div>

    <div class="rail-foot">
      <button class="me" :aria-label="T.profileLabel(meName)" @click="openSettings('profile')">
        <Avatar
          :name="meName"
          :seed="state.identity?.address || meName"
          :size="38"
          :owner="state.identity?.address || ''"
          :object-hash="state.identity?.avatar?.object_hash_hex || ''"
          :mime="state.identity?.avatar?.mime || ''"
          :object-size="state.identity?.avatar?.size || 0"
        />
        <span class="me-meta">
          <span class="me-name">{{ meName }}</span>
          <span class="me-sub">{{ T.myProfile }}</span>
        </span>
        <span class="me-chev" aria-hidden="true">›</span>
      </button>
      <span class="conn-dot rail-dot" :class="state.connection" :title="connectionText || T.connectionOnline"></span>
    </div>
  </aside>
</template>
