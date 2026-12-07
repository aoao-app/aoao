<script setup>
import { computed, onBeforeUnmount, onMounted } from "vue";
import AddContactDialog from "./components/AddContactDialog.vue";
import ChatPane from "./components/ChatPane.vue";
import DrawerShell from "./components/DrawerShell.vue";
import EmptyChat from "./components/EmptyChat.vue";
import JoinDialog from "./components/JoinDialog.vue";
import NewRoomDialog from "./components/NewRoomDialog.vue";
import Onboarding from "./components/Onboarding.vue";
import RemoveMemberDialog from "./components/RemoveMemberDialog.vue";
import SessionList from "./components/SessionList.vue";
import SettingsPage from "./components/SettingsPage.vue";
import Toast from "./components/Toast.vue";
import {
  activeSession,
  boot,
  closeDialog,
  closeDrawer,
  closeSettings,
  needsOnboarding,
  state,
  stopCoreEvents,
  stopLoop,
} from "./store.js";

const session = computed(() => activeSession.value);

function onKeydown(event) {
  if (event.key !== "Escape") return;
  if (state.dialog) {
    closeDialog();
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

onMounted(async () => {
  window.addEventListener("keydown", onKeydown);
  await boot();
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onKeydown);
  stopLoop();
  stopCoreEvents();
});
</script>

<template>
  <div class="app">
    <SessionList />

    <main class="main">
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

    <Toast />
  </div>
</template>
