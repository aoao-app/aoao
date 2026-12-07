<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import ApprovalsPanel from "./ApprovalsPanel.vue";
import ContactPanel from "./ContactPanel.vue";
import DevicesPanel from "./DevicesPanel.vue";
import EndpointsPanel from "./EndpointsPanel.vue";
import MembersPanel from "./MembersPanel.vue";
import TreatyPanel from "./TreatyPanel.vue";
import {
  activeSession,
  closeDrawer,
  drawerTabs,
  roomName,
  state,
} from "../store.js";

const panelEl = ref(null);
const closeEl = ref(null);
let lastFocus = null;

const tabs = computed(() => drawerTabs());
const session = computed(() => activeSession.value);
const tab = computed(() => state.drawer.tab);

const title = computed(() => {
  if (!session.value) return "详情";
  return session.value.kind === "room"
    ? `「${roomName(session.value.id)}」详情`
    : `与 ${session.value.name} 的单聊`;
});

const subtitle = computed(() => {
  if (!session.value) return "";
  return session.value.kind === "room"
    ? "成员、设备、接入点与条约都在这里"
    : "联系人详情与投递路径";
});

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
    } else if (lastFocus && typeof lastFocus.focus === "function") {
      lastFocus.focus();
    }
  },
);

onMounted(() => {
  if (state.drawer.open) closeEl.value?.focus();
});

onBeforeUnmount(() => {
  if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
});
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
      :aria-label="title"
      :aria-hidden="!state.drawer.open"
      :inert="!state.drawer.open"
      @keydown="onKeydown"
    >
      <div class="drawer-head">
        <div class="grow">
          <h2>{{ title }}</h2>
          <p class="muted small" style="margin: 0 0 10px">{{ subtitle }}</p>
        </div>
        <button ref="closeEl" class="icon" aria-label="关闭详情" @click="closeDrawer">✕</button>
      </div>

      <div class="tabs" role="tablist" aria-label="详情分页">
        <button
          v-for="item in tabs"
          :key="item.id"
          class="tab"
          :class="{ active: tab === item.id }"
          role="tab"
          :aria-selected="tab === item.id"
          @click="state.drawer.tab = item.id"
        >
          {{ item.label }}
        </button>
      </div>

      <div v-if="state.drawer.open" class="drawer-body" role="tabpanel">
        <template v-if="session">
          <template v-if="session.kind === 'room'">
            <MembersPanel v-if="tab === 'members'" :room-id="session.id" />
            <DevicesPanel v-else-if="tab === 'devices'" :room-id="session.id" />
            <EndpointsPanel v-else-if="tab === 'handoff'" :room-id="session.id" />
            <TreatyPanel v-else-if="tab === 'treaty'" :room-id="session.id" />
            <ApprovalsPanel v-else-if="tab === 'invites'" :room-id="session.id" />
          </template>
          <ContactPanel v-else :address="session.id" />
        </template>
      </div>
    </aside>
  </div>
</template>
