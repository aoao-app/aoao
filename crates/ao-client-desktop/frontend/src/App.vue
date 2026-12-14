<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import AddContactDialog from "./components/AddContactDialog.vue";
import ChatPane from "./components/ChatPane.vue";
import ContextMenu from "./components/ContextMenu.vue";
import DrawerShell from "./components/DrawerShell.vue";
import EmptyChat from "./components/EmptyChat.vue";
import ForwardDialog from "./components/ForwardDialog.vue";
import JoinDialog from "./components/JoinDialog.vue";
import MessageInfoDialog from "./components/MessageInfoDialog.vue";
import NewRoomDialog from "./components/NewRoomDialog.vue";
import Onboarding from "./components/Onboarding.vue";
import QuickSwitch from "./components/QuickSwitch.vue";
import RemoveMemberDialog from "./components/RemoveMemberDialog.vue";
import RemoveServiceNodeDialog from "./components/RemoveServiceNodeDialog.vue";
import SearchOverlay from "./components/SearchOverlay.vue";
import SessionList from "./components/SessionList.vue";
import SettingsPage from "./components/SettingsPage.vue";
import Toast from "./components/Toast.vue";
import { T } from "./terms.js";
import {
  installShellGuards,
  isSelectable,
  stepSession,
} from "./interaction.js";
import {
  activeSession,
  boot,
  closeDialog,
  closeDrawer,
  closeMenu,
  closeQuick,
  closeSearch,
  closeSettings,
  exitSelect,
  localOnlyMode,
  needsOnboarding,
  openQuick,
  openSearch,
  openSettings,
  retryBoot,
  state,
  stopCoreEvents,
  stopLoop,
  ui,
} from "./store.js";

const session = computed(() => activeSession.value);

// Kept while a retry is in flight so the error page does not flash back to an
// empty chat shell between the click and the new identity_status answer.
const retrying = ref(false);

async function retry() {
  retrying.value = true;
  try {
    await retryBoot();
  } finally {
    retrying.value = false;
  }
}

/*
 * The surface is an application, not a page: reload, print, save, caret
 * browsing and native text selection in the chrome are all refused here.
 */
function onKeydown(event) {
  const mod = event.ctrlKey || event.metaKey;
  const key = event.key;
  const lower = typeof key === "string" ? key.toLowerCase() : "";

  if (key === "F5" || key === "F7" || (mod && (lower === "r" || lower === "p" || lower === "s"))) {
    event.preventDefault();
    return;
  }

  if (mod && lower === "a") {
    // Select-all belongs to fields and message text only.
    if (!isSelectable(event.target)) event.preventDefault();
    return;
  }

  if (mod && lower === "f") {
    event.preventDefault();
    openSearch();
    return;
  }

  if (mod && lower === "k") {
    event.preventDefault();
    if (ui.quickOpen) closeQuick();
    else openQuick();
    return;
  }

  if (event.altKey && (key === "ArrowUp" || key === "ArrowDown")) {
    event.preventDefault();
    stepSession(key === "ArrowDown" ? 1 : -1);
    return;
  }

  if (key !== "Escape") return;
  // Esc closes one layer at a time: the search overlay is modal and sits above
  // everything, so it goes first.
  if (state.searchOpen) {
    closeSearch();
    return;
  }
  if (ui.menu.open) {
    closeMenu();
    return;
  }
  if (ui.quickOpen) {
    closeQuick();
    return;
  }
  if (state.dialog) {
    closeDialog();
    return;
  }
  // Selection mode sits inside the transcript: Esc drops the batch before it
  // would close the drawer behind it.
  if (state.selecting.active) {
    exitSelect();
    return;
  }
  if (state.drawer.open) {
    closeDrawer();
    return;
  }
  if (state.plusOpen) {
    state.plusOpen = false;
    return;
  }
  if (state.view === "settings") closeSettings();
}

let disposeGuards = null;

onMounted(async () => {
  disposeGuards = installShellGuards();
  window.addEventListener("keydown", onKeydown);
  await boot();
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onKeydown);
  if (typeof disposeGuards === "function") disposeGuards();
  stopLoop();
  stopCoreEvents();
});
</script>

<template>
  <div v-if="(state.ready && state.bootError) || retrying" class="boot-error" role="alert">
    <template v-if="state.bootError">
      <h1>{{ T.bootFailedTitle }}</h1>
      <p>{{ T.bootFailedBody }}</p>
    </template>
    <p v-else class="muted">{{ T.bootRetrying }}</p>
    <button class="primary" :disabled="retrying" @click="retry">{{ T.bootRetry }}</button>
  </div>

  <div v-else class="app">
    <SessionList />

    <main class="main">
      <div v-if="state.ready && localOnlyMode && !needsOnboarding" class="offline-banner" role="status">
        <span>{{ T.apOfflineBanner }}</span>
        <button class="ghost small" type="button" @click="openSettings('advanced')">
          {{ T.apOfflineAction }}
        </button>
      </div>
      <Onboarding v-if="state.ready && needsOnboarding" />
      <SettingsPage v-else-if="state.ready && state.view === 'settings'" />
      <ChatPane v-else-if="session" />
      <EmptyChat v-else />
    </main>

    <DrawerShell />

    <AddContactDialog v-if="state.dialog === 'add-contact'" />
    <NewRoomDialog v-if="state.dialog === 'new-room'" />
    <JoinDialog v-if="state.dialog === 'join'" />
    <RemoveMemberDialog v-if="state.dialog === 'remove-member'" />
    <RemoveServiceNodeDialog v-if="state.dialog === 'remove-service-node'" />
    <MessageInfoDialog
      v-if="state.dialog === 'message-info'"
      :message="state.dialogPayload.message"
    />
    <ForwardDialog v-if="state.dialog === 'forward'" />

    <QuickSwitch v-if="ui.quickOpen" />
    <SearchOverlay v-if="state.searchOpen" />
    <ContextMenu />

    <Toast />
  </div>
</template>
