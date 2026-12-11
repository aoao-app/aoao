<script setup>
import { computed, ref } from "vue";
import {
  copy,
  dismissMessage,
  displayNameOf,
  isMine,
  messageState,
  openDialog,
  openMenu,
  retryMessage,
  systemText,
} from "../store.js";
import { T } from "../terms.js";
import Attachment from "./Attachment.vue";

const props = defineProps({
  message: { type: Object, required: true },
  showName: { type: Boolean, default: false },
  grouped: { type: Boolean, default: false },
});

const rootEl = ref(null);

const mine = computed(() => isMine(props.message));
const status = computed(() => messageState(props.message));
const system = computed(() => Number(props.message.kind) !== 0);
const author = computed(() => displayNameOf(props.message.writer));

const statusText = computed(() => {
  if (status.value === "sending") return T.statusSending;
  if (status.value === "failed") return T.statusFailed;
  return T.statusDelivered;
});

function menuEntries() {
  const rows = [
    { label: "复制文本", run: () => copy(props.message.text || "") },
    { label: "查看详情", run: () => openDialog("message-info", { message: props.message }) },
  ];
  if (mine.value) {
    rows.push({ separator: true });
    if (status.value === "failed") {
      rows.push({ label: T.retryFailed, run: () => retryMessage(props.message) });
    }
    rows.push({ label: T.hideLocal, danger: true, run: () => dismissMessage(props.message) });
  }
  return rows;
}

function showMenuAt(x, y) {
  openMenu(x, y, menuEntries(), "message");
}

function onContextMenu(event) {
  event.preventDefault();
  showMenuAt(event.clientX, event.clientY);
}

function onFailClick(event) {
  event.preventDefault();
  const rect = event.currentTarget.getBoundingClientRect();
  showMenuAt(rect.left, rect.bottom + 4);
}
</script>

<template>
  <div v-if="system" class="system" role="note">{{ systemText(message) }}</div>

  <div
    v-else
    ref="rootEl"
    class="msg"
    :class="{ mine, grouped, failed: status === 'failed' }"
    @contextmenu="onContextMenu"
  >
    <div class="bubble">
      <div v-if="showName" class="msg-author">{{ author }}</div>
      <Attachment v-if="message.attachment" :message="message" />
      <div v-if="message.text" class="msg-text">{{ message.text }}</div>
      <div v-if="message.error && status === 'failed'" class="msg-error">{{ message.error }}</div>
      <div class="msg-meta">
        <template v-if="mine && status">
          <span v-if="status === 'sending'" class="spinner" role="img" :aria-label="statusText"></span>
          <span v-else-if="status === 'delivered'" class="tick" role="img" :aria-label="statusText">✓</span>
          <template v-else>
            <span class="msg-fail-text">{{ statusText }}</span>
            <button
              class="fail"
              :aria-label="`${statusText}，打开操作菜单`"
              aria-haspopup="menu"
              @click="onFailClick"
            >
              !
            </button>
          </template>
        </template>
      </div>
    </div>
  </div>
</template>
