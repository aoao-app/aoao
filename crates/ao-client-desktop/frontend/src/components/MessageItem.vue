<script setup>
import { computed, ref } from "vue";
import {
  copy,
  dismissMessage,
  displayNameOf,
  isMine,
  locateMessage,
  messageState,
  openDialog,
  openMenu,
  retryMessage,
  startReply,
  systemText,
  toast,
} from "../store.js";
import { T } from "../terms.js";
import { canJump, forwardLine, quoteHead, quoteLine } from "../quote.js";
import { readState } from "../receipt.js";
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
// §5.6: `delivered` is what the access point confirmed, `read` is what a person
// did. The rule for ticks and 「已读」 labels lives in `../receipt.js`.
const receipt = computed(() => readState(props.message, displayNameOf));
const read = computed(() => status.value === "delivered" && receipt.value.read);
const readLabel = computed(() => (status.value === "delivered" ? receipt.value.label : ""));
const tickText = computed(() => receipt.value.ticks);

// §5.2: the message this bubble answers. `event_id: null` means the shell could
// not resolve the quoted row — the block still renders and says so. The display
// rules live in `../quote.js`.
const quote = computed(() => props.message.quote || null);
const quoteName = computed(() => quoteHead(quote.value, displayNameOf));
const quoteText = computed(() => quoteLine(quote.value));
const forwardFrom = computed(() => forwardLine(props.message.forward_from));

function jumpToQuote() {
  if (!canJump(quote.value)) return;
  locateMessage(quote.value.event_id);
}

const statusText = computed(() => {
  if (status.value === "sending") return T.statusSending;
  if (status.value === "failed") return T.statusFailed;
  return read.value && !props.message.room ? T.statusRead : T.statusDelivered;
});

/// Forward opens the target picker; a media message would need its object key
/// re-wrapped for new recipients, so that case says so instead of sending an
/// empty bubble.
function openForward() {
  if (props.message.attachment) {
    toast(T.forwardMediaUnsupported, "error");
    return;
  }
  openDialog("forward", { message: props.message });
}

function menuEntries() {
  const rows = [{ label: "复制文本", run: () => copy(props.message.text || "") }];
  // A reply quotes a log row, so only rows that exist can be quoted: a bubble
  // still in flight has no (writer, seq) yet.
  if (props.message.event_writer) {
    rows.push({ label: T.menuReply, run: () => startReply(props.message) });
  }
  rows.push({ label: T.menuForward, run: openForward });
  rows.push({ label: "查看详情", run: () => openDialog("message-info", { message: props.message }) });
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
    :data-event-id="message.event_id"
    @contextmenu="onContextMenu"
  >
    <div class="bubble">
      <div v-if="showName" class="msg-author">{{ author }}</div>
      <div v-if="message.forward_from" class="forward-from">{{ forwardFrom }}</div>
      <div
        v-if="quote"
        class="quote"
        :class="{ missing: !quote.event_id, jumpable: canJump(quote) }"
        :role="canJump(quote) ? 'button' : null"
        :tabindex="canJump(quote) ? 0 : null"
        @click.stop="jumpToQuote"
        @keydown.enter.prevent="jumpToQuote"
      >
        <div class="quote-name">{{ quoteName }}</div>
        <div v-if="quoteText" class="quote-text">{{ quoteText }}</div>
      </div>
      <Attachment v-if="message.attachment" :message="message" />
      <div v-if="message.text" class="msg-text">{{ message.text }}</div>
      <div v-if="message.error && status === 'failed'" class="msg-error">{{ message.error }}</div>
      <div class="msg-meta">
        <template v-if="mine && status">
          <span v-if="status === 'sending'" class="spinner" role="img" :aria-label="statusText"></span>
          <span v-else-if="status === 'delivered'" class="tick" role="img" :aria-label="statusText">{{ tickText }}</span>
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
        <span v-if="readLabel" class="read-state">{{ readLabel }}</span>
      </div>
    </div>
  </div>
</template>
