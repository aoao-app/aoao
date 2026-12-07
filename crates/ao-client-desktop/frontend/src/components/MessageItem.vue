<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import {
  clockTime,
  dismissMessage,
  displayNameOf,
  isMine,
  messageState,
  retryMessage,
  systemText,
} from "../store.js";
import { T } from "../terms.js";

const props = defineProps({
  message: { type: Object, required: true },
  showName: { type: Boolean, default: false },
  grouped: { type: Boolean, default: false },
});

const rootEl = ref(null);
const menuOpen = ref(false);

const mine = computed(() => isMine(props.message));
const status = computed(() => messageState(props.message));
const system = computed(() => Number(props.message.kind) !== 0);
const author = computed(() => displayNameOf(props.message.writer));

const statusText = computed(() => {
  if (status.value === "sending") return T.statusSending;
  if (status.value === "failed") return T.statusFailed;
  return T.statusDelivered;
});

function onDocumentClick(event) {
  if (menuOpen.value && rootEl.value && !rootEl.value.contains(event.target)) {
    menuOpen.value = false;
  }
}

function retry() {
  menuOpen.value = false;
  retryMessage(props.message);
}

function remove() {
  menuOpen.value = false;
  dismissMessage(props.message);
}

onMounted(() => document.addEventListener("mousedown", onDocumentClick));
onBeforeUnmount(() => document.removeEventListener("mousedown", onDocumentClick));
</script>

<template>
  <div v-if="system" class="system" role="note">{{ systemText(message) }}</div>

  <div
    v-else
    ref="rootEl"
    class="msg"
    :class="{ mine, grouped, failed: status === 'failed' }"
  >
    <div class="bubble">
      <div v-if="showName" class="msg-author">{{ author }}</div>
      <div class="msg-text">{{ message.text }}</div>
      <div class="msg-meta">
        <span class="msg-time">{{ clockTime(message.received_at) }}</span>
        <template v-if="mine && status">
          <span v-if="status === 'sending'" class="spinner" role="img" :aria-label="statusText"></span>
          <span v-else-if="status === 'delivered'" class="tick" role="img" :aria-label="statusText">✓</span>
          <template v-else>
            <span class="msg-fail-text">{{ statusText }}</span>
            <button
              class="fail"
              :aria-label="`${statusText}，打开操作菜单`"
              aria-haspopup="menu"
              :aria-expanded="menuOpen"
              @click="menuOpen = !menuOpen"
            >
              !
            </button>
          </template>
        </template>
      </div>
    </div>
    <div v-if="menuOpen && status === 'failed'" class="retry-menu" role="menu">
      <button role="menuitem" @click="retry">{{ T.retryFailed }}</button>
      <button role="menuitem" class="menu-danger" @click="remove">{{ T.delete }}</button>
    </div>
  </div>
</template>
