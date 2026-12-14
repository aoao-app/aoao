<script setup>
import { computed, ref } from "vue";
import {
  beginSelect,
  copy,
  dismissMessage,
  displayNameOf,
  isMine,
  isPinnedMessage,
  isSelected,
  locateMessage,
  messageState,
  openDialog,
  openExternal,
  openMenu,
  pinMessage,
  retryMessage,
  startReply,
  state,
  systemText,
  toast,
  toggleSelected,
  unpinMessage,
} from "../store.js";
import { T } from "../terms.js";
import { canJump, forwardLine, quoteHead, quoteLine } from "../quote.js";
import { linkify } from "../linkify.js";
import { readState } from "../receipt.js";
import Attachment from "./Attachment.vue";

const props = defineProps({
  message: { type: Object, required: true },
  showName: { type: Boolean, default: false },
  grouped: { type: Boolean, default: false },
  /// Set while a search hit is being revealed: the bubble flashes its outline.
  highlight: { type: Boolean, default: false },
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

/// A body is remote input: only web links are turned into clickable runs, so a
/// peer cannot hand any other scheme to the system browser.
const bodyRuns = computed(() => linkify(props.message.text || ""));

// Selection mode picks log rows; a bubble still in flight has no event id yet.
const picking = computed(() => state.selecting.active);
const picked = computed(() => picking.value && isSelected(props.message.event_id));

function jumpToQuote() {
  // While selecting, a click anywhere on the bubble picks the row instead of
  // running the bubble's own actions.
  if (picking.value) {
    toggleSelected(props.message.event_id);
    return;
  }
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
  openDialog("forward", { messages: [props.message] });
}

const pinnedHere = computed(() => isPinnedMessage(props.message));

function togglePin() {
  if (pinnedHere.value) unpinMessage();
  else pinMessage(props.message);
}

function menuEntries() {
  const rows = [{ label: T.copyText, run: () => copy(props.message.text || "") }];
  // Selecting needs a log row too: a bubble still in flight has no event id to
  // name in a batch.
  if (props.message.event_id) {
    rows.push({ label: T.menuSelect, run: () => beginSelect(props.message.event_id) });
  }
  // A reply quotes a log row, so only rows that exist can be quoted: a bubble
  // still in flight has no (writer, seq) yet.
  if (props.message.event_writer) {
    rows.push({ label: T.menuReply, run: () => startReply(props.message) });
  }
  rows.push({ label: T.menuForward, run: openForward });
  rows.push({ label: T.viewInfo, run: () => openDialog("message-info", { message: props.message }) });
  if (props.message.event_id) {
    rows.push({ label: pinnedHere.value ? T.pinClear : T.pinAdd, run: togglePin });
  }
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
  if (picking.value) return;
  showMenuAt(event.clientX, event.clientY);
}

function onFailClick(event) {
  event.preventDefault();
  const rect = event.currentTarget.getBoundingClientRect();
  showMenuAt(rect.left, rect.bottom + 4);
}

/// A click on the bubble while selecting toggles this row instead of running the
/// bubble's normal actions.
function onPick() {
  if (suppressClick) {
    suppressClick = false;
    return;
  }
  if (!picking.value) return;
  toggleSelected(props.message.event_id);
}

function openLink(href) {
  if (picking.value) {
    toggleSelected(props.message.event_id);
    return;
  }
  void openExternal(href);
}

/*
 * Long press is the touch half of 「选择」: pointer down starts the timer, any
 * move or release cancels it. The click that follows a fired long press is
 * swallowed so the row it just picked does not get toggled straight back off.
 */
const LONG_PRESS_MS = 500;
let pressTimer = 0;
let suppressClick = false;

function clearPress() {
  if (pressTimer) {
    window.clearTimeout(pressTimer);
    pressTimer = 0;
  }
}

function onPointerDown(event) {
  // Long press is the touch half of 「选择」; a mouse already has right-click, and
  // holding the button over text is how a person starts a selection.
  if (event.button !== 0 || picking.value || event.pointerType === "mouse") return;
  clearPress();
  pressTimer = window.setTimeout(() => {
    pressTimer = 0;
    suppressClick = true;
    beginSelect(props.message.event_id);
    // A long press has no click of its own to swallow if the finger lifts
    // somewhere else; clear the guard so the next tap is not lost.
    window.setTimeout(() => {
      suppressClick = false;
    }, 800);
  }, LONG_PRESS_MS);
}

function onPointerUp() {
  clearPress();
}

function onPointerLeave() {
  clearPress();
  suppressClick = false;
}
</script>

<template>
  <div v-if="system" class="system" role="note">{{ systemText(message) }}</div>

  <div
    v-else
    ref="rootEl"
    class="msg"
    :class="{ mine, grouped, failed: status === 'failed', picking, picked, 'msg-flash': highlight }"
    :data-event-id="message.event_id"
    @contextmenu="onContextMenu"
    @click="onPick"
    @pointerdown="onPointerDown"
    @pointerup="onPointerUp"
    @pointercancel="onPointerLeave"
    @pointerleave="onPointerLeave"
  >
    <span v-if="picking && message.event_id" class="pick-box" :class="{ on: picked }" aria-hidden="true"></span>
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
      <div v-if="message.text" class="msg-text">
        <template v-for="(run, index) in bodyRuns" :key="index">
          <span v-if="run.type === 'text'">{{ run.text }}</span>
          <span
            v-else
            class="msg-link"
            role="link"
            tabindex="0"
            :title="run.href"
            @click.stop="openLink(run.href)"
            @keydown.enter.prevent="openLink(run.href)"
          >{{ run.text }}</span>
        </template>
      </div>
      <div v-if="message.error && status === 'failed'" class="msg-error">{{ message.error }}</div>
      <div class="msg-meta">
        <template v-if="mine && status">
          <span v-if="status === 'sending'" class="spinner" role="img" :aria-label="statusText"></span>
          <span v-else-if="status === 'delivered'" class="tick" role="img" :aria-label="statusText">{{ tickText }}</span>
          <template v-else>
            <span class="msg-fail-text">{{ statusText }}</span>
            <button
              class="fail"
              :aria-label="T.openMessageMenu(statusText)"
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
