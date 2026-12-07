<script setup>
import { onBeforeUnmount, onMounted } from "vue";
import AppHeader from "./components/AppHeader.vue";
import AddContactDialog from "./components/AddContactDialog.vue";
import BackupKeyDialog from "./components/BackupKeyDialog.vue";
import CardDialog from "./components/CardDialog.vue";
import ChatPane from "./components/ChatPane.vue";
import DrawerShell from "./components/DrawerShell.vue";
import EmptyState from "./components/EmptyState.vue";
import EndpointsDialog from "./components/EndpointsDialog.vue";
import JoinDialog from "./components/JoinDialog.vue";
import NewRoomDialog from "./components/NewRoomDialog.vue";
import RemoveMemberDialog from "./components/RemoveMemberDialog.vue";
import RotateApDialog from "./components/RotateApDialog.vue";
import SessionList from "./components/SessionList.vue";
import Toast from "./components/Toast.vue";
import { activeSession, boot, closeDialog, closeDrawer, state, toast } from "./store.js";

function onKeydown(event) {
  if (event.key !== "Escape") return;
  if (state.dialog) {
    closeDialog();
    return;
  }
  if (state.drawer.open) closeDrawer();
  else if (state.plusOpen) state.plusOpen = false;
}

onMounted(async () => {
  window.addEventListener("keydown", onKeydown);
  await boot();
  if (state.previewMode) toast("预览模式：数据为示例");
});

onBeforeUnmount(() => window.removeEventListener("keydown", onKeydown));
</script>

<template>
  <div class="app">
    <AppHeader />
    <div class="workspace">
      <SessionList />
      <ChatPane v-if="activeSession" />
      <EmptyState v-else />
    </div>

    <DrawerShell />

    <CardDialog v-if="state.dialog === 'card'" />
    <AddContactDialog v-if="state.dialog === 'add-contact'" />
    <NewRoomDialog v-if="state.dialog === 'new-room'" />
    <JoinDialog v-if="state.dialog === 'join'" />
    <RotateApDialog v-if="state.dialog === 'rotate-ap'" />
    <EndpointsDialog v-if="state.dialog === 'endpoints'" />
    <BackupKeyDialog v-if="state.dialog === 'backup'" />
    <RemoveMemberDialog v-if="state.dialog === 'remove-member'" />

    <Toast />
  </div>
</template>
