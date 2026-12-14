<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import MessageItem from "./MessageItem.vue";
import { T } from "../terms.js";
import {
  activeSession,
  beginSelect,
  cancelReply,
  clearDraft,
  copySelected,
  displayNameOf,
  draftFor,
  exitSelect,
  isMine,
  isSelected,
  loadEarlier,
  locateMessage,
  noteTyping,
  openDialog,
  openDrawer,
  openMenu,
  pickMedia,
  pinnedFor,
  saveDraft,
  sendDroppedPaths,
  sendPastedFile,
  sendText,
  state,
  stopTyping,
  toast,
  typingMembers,
  unpinMessage,
} from "../store.js";
import { sortMessages } from "../order.js";
import { firstUnreadId } from "../selection.js";
import { typingHint } from "../typing.js";
import { registerComposerFocus, textFieldMenu } from "../interaction.js";

const listEl = ref(null);
const inputEl = ref(null);
const text = ref("");
const showJump = ref(false);
const swap = ref(false);
// Event id of the message a search hit just revealed; its bubble flashes until
// the timer clears it.
const highlighted = ref("");
let highlightTimer = 0;
/// Long enough to notice after the scroll stops: the outline holds for the
/// first 60% of the 1.8 s animation, then fades out.
const HIGHLIGHT_MS = 1800;
// True while a file from the OS is over the window: the messages area shows
// where a drop will land.
const dragging = ref(false);
let unlistenDrop = [];

const session = computed(() => activeSession.value);

const combined = computed(() => {
  const { kind, id } = state.selection;
  const local = state.optimistic.filter((m) =>
    kind === "room" ? m.room === id : m.peer === id,
  );
  // Order by when the author wrote the message (`sent_at`), not by arrival or
  // per-writer `seq`: two senders interleave correctly only on the sender
  // clock (see `../order.js`). Room rows carry `sent_at` from the core (the
  // sender's `client_time`), so a loaded page joins the order the live window
  // already shows instead of the dict order a per-writer counter would give.
  return sortMessages(
    [...state.messages, ...local].filter(
      (message) => !state.hiddenEvents[message.event_id],
    ),
  );
});

const feed = computed(() => {
  const rows = [];
  for (const message of combined.value) {
    if (Number(message.kind) !== 0) {
      rows.push({ type: "system", key: `sys-${message.event_id}-${message.seq}`, message });
      continue;
    }
    rows.push({
      type: "msg",
      key: message.event_id || `msg-${message.writer}-${message.seq}`,
      message,
      // No date separators remain, so consecutive bubbles cannot be merged
      // by time: adjacent messages of one writer may be days apart.
      grouped: false,
      showName:
        session.value?.kind === "room" &&
        message.writer !== state.identity?.address,
    });
  }
  return rows;
});

/// The pinned row of this conversation, if any. Pinning is local: the bar shows
/// what this device stored and a click jumps to that message.
const pinned = computed(() => pinnedFor(state.selection.kind, state.selection.id));
const pinnedLine = computed(() => {
  const row = pinned.value;
  if (!row) return "";
  return row.text || (row.has_media ? T.quoteMedia : "");
});

function jumpPinned() {
  const row = pinned.value;
  if (!row) return;
  locateMessage(row.event_id);
}

/*
 * 「未读」 divider: the first message this machine stored after the previous read
 * mark. The mark is frozen when the conversation opens (see `select`), so a
 * message arriving while the pane is open never moves the line; jumping clears
 * it for good.
 */
const dividerId = ref("");

watch(
  () => state.messagesFor,
  async () => {
    await nextTick();
    dividerId.value = firstUnreadId(combined.value, state.unreadSince, (message) => isMine(message));
  },
  { immediate: true },
);

async function jumpUnread() {
  const id = dividerId.value;
  dividerId.value = "";
  state.unreadSince = 0;
  if (!id) return;
  await nextTick();
  const el = listEl.value?.querySelector(`[data-event-id="${id}"]`);
  if (!el) return;
  el.scrollIntoView({ block: "center" });
  el.classList.add("flash");
  window.setTimeout(() => el.classList.remove("flash"), 1200);
}

/* ---- selection mode ------------------------------------------------- */

const pickedMessages = computed(() =>
  state.selecting.active ? combined.value.filter((row) => isSelected(row.event_id)) : [],
);
const pickedCount = computed(() => Object.keys(state.selecting.ids).length);

function copyPicked() {
  copySelected(pickedMessages.value);
}

function forwardPicked() {
  const rows = pickedMessages.value;
  if (!rows.length) return;
  openDialog("forward", { messages: rows.map((row) => ({ ...row })) });
}

/// Clicking the empty area around the bubbles leaves selection mode; a click on
/// a bubble toggles that bubble instead (the bubble handles it).
function onListClick(event) {
  if (!state.selecting.active) return;
  const target = event.target;
  if (target instanceof Element && target.closest(".msg")) return;
  exitSelect();
}

/// ↑/↓ walk the transcript one message at a time and pick that row, so the
/// keyboard drives the same batch the mouse does. Ctrl+C copies it, Esc leaves.
function movePicked(delta) {
  const rows = feed.value.filter((row) => row.type === "msg" && row.message.event_id);
  if (!rows.length) return;
  const current = rows.findIndex((row) => isSelected(row.message.event_id));
  const index =
    current < 0
      ? delta > 0
        ? 0
        : rows.length - 1
      : Math.min(rows.length - 1, Math.max(0, current + delta));
  const row = rows[index];
  if (!row) return;
  if (!state.selecting.active) beginSelect(row.message.event_id);
  else state.selecting.ids = { [row.message.event_id]: true };
  nextTick(() => {
    listEl.value
      ?.querySelector(`[data-event-id="${row.message.event_id}"]`)
      ?.scrollIntoView({ block: "nearest" });
  });
}

function onListKeydown(event) {
  if (event.isComposing) return;
  if (event.key === "ArrowUp" || event.key === "ArrowDown") {
    event.preventDefault();
    movePicked(event.key === "ArrowDown" ? 1 : -1);
    return;
  }
  if (event.key === "Escape" && state.selecting.active) {
    event.preventDefault();
    event.stopPropagation();
    exitSelect();
    return;
  }
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "c" && state.selecting.active) {
    event.preventDefault();
    copySelected(pickedMessages.value);
  }
}

/// §5.6: who is typing in the conversation on screen. One name reads as a
/// sentence, several fold into a count; the line is absent when nobody is.
const typingText = computed(() => {
  const { kind, id } = state.selection;
  if (!kind || !id) return "";
  return typingHint(typingMembers(kind, id), displayNameOf);
});

/// §5.2: the composer banner while a reply is being written. One line of the
/// quoted body is enough context; the full text lives in the bubble.
const replyBanner = computed(() => {
  const reply = state.replyTo;
  if (!reply) return null;
  const text = reply.text || (reply.hasMedia ? T.quoteMedia : "");
  return { name: reply.name, text };
});

/*
 * A quote block asks to be scrolled to (§5.2). The pane owns the DOM, so it
 * resolves the request: found → bring it into view and flash it; not loaded →
 * say so instead of silently doing nothing.
 */
watch(
  () => state.locate,
  async (request) => {
    if (!request) return;
    await nextTick();
    const el = listEl.value?.querySelector(`[data-event-id="${request.event_id}"]`);
    if (!el) {
      toast(T.quoteJumpMissing, "error");
      return;
    }
    el.scrollIntoView({ block: "center" });
    el.classList.add("flash");
    window.setTimeout(() => el.classList.remove("flash"), 1200);
  },
);

const connectionText = computed(() => {
  if (state.connection === "connecting") return T.connectionConnecting;
  if (state.connection === "offline") return T.connectionOffline;
  return T.connectionOnline;
});

watch(
  () => state.messagesFor,
  async () => {
    await nextTick();
    scrollToBottom();
  },
);

watch(
  () => feed.value.length,
  () => {
    const el = listEl.value;
    if (!el) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 160;
    if (nearBottom) scrollToBottom();
  },
);

/*
 * Drafts: the composer text belongs to the conversation it was typed in. It is
 * kept in prefs (local only) and moved on every switch, so walking away and
 * coming back restores the line instead of silently dropping it.
 */
let draftOwner = null;
let draftTimer = 0;

function flushDraft() {
  if (draftTimer) {
    window.clearTimeout(draftTimer);
    draftTimer = 0;
  }
  if (draftOwner) saveDraft(draftOwner.kind, draftOwner.id, text.value);
}

function switchDraft() {
  flushDraft();
  const { kind, id } = state.selection;
  draftOwner = kind && id ? { kind, id } : null;
  text.value = draftOwner ? draftFor(kind, id) : "";
  nextTick(resize);
}

// Switching conversations fades the feed in; the list, not the shell, moves.
watch(
  () => `${state.selection.kind}:${state.selection.id}`,
  () => {
    swap.value = false;
    nextTick(() => {
      swap.value = true;
    });
    exitSelect();
    switchDraft();
  },
);

/// Reveal one message: scroll it into view and flash it. The store has already
/// paged the transcript until the row is loaded (`jumpToHit`), so a missing
/// node here only means a still-unpainted page — one extra frame covers it.
async function revealMessage(eventId) {
  const el = listEl.value;
  if (!el || !eventId) return;
  let node = el.querySelector(`[data-event-id="${eventId}"]`);
  if (!node) {
    await nextTick();
    node = el.querySelector(`[data-event-id="${eventId}"]`);
  }
  if (!node) return;
  node.scrollIntoView({ block: "center" });
  highlighted.value = eventId;
  window.clearTimeout(highlightTimer);
  highlightTimer = window.setTimeout(() => {
    if (highlighted.value === eventId) highlighted.value = "";
  }, HIGHLIGHT_MS);
}

watch(
  () => state.locate,
  (target) => {
    if (target?.event_id) void revealMessage(target.event_id);
  },
);

let unregisterComposer = null;
onMounted(() => {
  unregisterComposer = registerComposerFocus(() => {
    inputEl.value?.focus();
  });
  switchDraft();
  void listenDrops();
});
onBeforeUnmount(() => {
  window.clearTimeout(highlightTimer);
  // Leaving the chat stops our own hint instead of letting it linger, and keeps
  // whatever was half-typed as a draft.
  stopTyping();
  flushDraft();
  if (typeof unregisterComposer === "function") unregisterComposer();
  for (const off of unlistenDrop) {
    try {
      off();
    } catch {
      /* a listener already gone must not break unmount */
    }
  }
  unlistenDrop = [];
});

/*
 * Files dragged in from Explorer come through Tauri's drag events, not DOM
 * drop: the shell holds the real path, which is what `send_media` takes. The
 * veil only appears while a conversation is open — a drop with nothing selected
 * has nowhere to go, so it is ignored instead of silently sent.
 */
async function listenDrops() {
  const bus = window.__TAURI__?.event;
  if (!bus?.listen) return;
  const offEnter = await bus.listen("tauri://drag-enter", () => {
    dragging.value = Boolean(state.selection.kind);
  });
  const offOver = await bus.listen("tauri://drag-over", () => {
    dragging.value = Boolean(state.selection.kind);
  });
  const offLeave = await bus.listen("tauri://drag-leave", () => {
    dragging.value = false;
  });
  const offDrop = await bus.listen("tauri://drag-drop", (event) => {
    dragging.value = false;
    const paths = event?.payload?.paths ?? event?.payload ?? [];
    if (sendDroppedPaths(paths)) nextTick(scrollToBottom);
  });
  unlistenDrop = [offEnter, offOver, offLeave, offDrop].filter((off) => typeof off === "function");
}

async function attach() {
  const sent = await pickMedia();
  if (sent) nextTick(scrollToBottom);
}

function onPaste(event) {
  const files = Array.from(event.clipboardData?.items || [])
    .filter((item) => item.kind === "file" && String(item.type || "").startsWith("image/"))
    .map((item) => item.getAsFile())
    .filter(Boolean);
  if (!files.length) return;
  // The image goes out as an attachment; nothing textual is inserted.
  event.preventDefault();
  for (const file of files) void sendPastedFile(file);
  nextTick(scrollToBottom);
}

/// How close to the top (pixels) the reader must scroll before one older page
/// is fetched. One page is a local read, so a shallow trigger keeps scrolling
/// smooth without prefetching the whole log.
const EARLIER_TRIGGER = 200;

let earlierInFlight = false;

async function maybeLoadEarlier() {
  const el = listEl.value;
  if (!el || earlierInFlight) return;
  if (!state.messagesHasMore || state.loadingEarlier) return;
  if (el.scrollTop > EARLIER_TRIGGER) return;
  earlierInFlight = true;
  const beforeHeight = el.scrollHeight;
  const beforeTop = el.scrollTop;
  try {
    const added = await loadEarlier();
    if (added > 0) {
      await nextTick();
      // Hold the reader's place: the inserted page grew the content above the
      // viewport, so scroll by exactly that much instead of jumping to a
      // message index.
      el.scrollTop = beforeTop + (el.scrollHeight - beforeHeight);
    }
  } finally {
    earlierInFlight = false;
  }
}

function onScroll() {
  const el = listEl.value;
  if (!el) return;
  showJump.value = el.scrollHeight - el.scrollTop - el.clientHeight > 300;
  void maybeLoadEarlier();
}

function scrollToBottom() {
  const el = listEl.value;
  if (el) el.scrollTop = el.scrollHeight;
  showJump.value = false;
}

function submit() {
  const value = text.value;
  if (!value.trim()) return;
  if (!sendText(value)) return;
  text.value = "";
  // The draft is a message now; nothing unsent is left behind.
  if (draftTimer) {
    window.clearTimeout(draftTimer);
    draftTimer = 0;
  }
  if (draftOwner) clearDraft(draftOwner.kind, draftOwner.id);
  resize();
  nextTick(scrollToBottom);
}

/// Every input event is a typing signal, throttled by the store (§5.6). The
/// draft is written on a short delay: one localStorage write per pause, not one
/// per keystroke.
function onInput() {
  resize();
  // A space is still someone typing; only an empty box stops the hint.
  if (text.value) noteTyping();
  else stopTyping();
  if (!draftOwner) return;
  if (draftTimer) window.clearTimeout(draftTimer);
  const owner = draftOwner;
  draftTimer = window.setTimeout(() => {
    draftTimer = 0;
    saveDraft(owner.kind, owner.id, text.value);
  }, 250);
}

function onKeydown(event) {
  if (event.isComposing) return;
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    submit();
  }
}

function onFieldMenu(event) {
  event.preventDefault();
  const field = event.currentTarget;
  openMenu(event.clientX, event.clientY, textFieldMenu(field), "field");
}

function resize() {
  const el = inputEl.value;
  if (!el) return;
  el.style.height = "auto";
  el.style.height = `${Math.min(el.scrollHeight, 132)}px`;
}
</script>

<template>
  <section v-if="session" class="chat" :aria-label="T.messagesAria">
    <div v-if="dragging" class="drop-veil" role="status">
      <div class="drop-card">{{ T.dropHint }}</div>
    </div>
    <header class="chat-head">
      <Avatar
        :name="session.name"
        :seed="session.id"
        :size="42"
        :photo="session.photo || ''"
        :owner="session.kind === 'contact' ? session.id : ''"
        :object-hash="session.avatar?.object_hash_hex || ''"
        :mime="session.avatar?.mime || ''"
        :object-size="session.avatar?.size || 0"
      />
      <div class="chat-title">
        <div class="chat-name">{{ session.name }}</div>
        <div class="chat-sub">{{ session.sub }}</div>
      </div>
      <span
        class="conn-dot chat-dot"
        :class="state.connection"
        role="img"
        :aria-label="connectionText"
        :title="connectionText"
      ></span>
      <button class="detail-btn" :aria-label="T.chatDetails" @click="openDrawer()">
        {{ T.details }}
      </button>
    </header>

    <div v-if="session.archived" class="banner" role="status">{{ T.roomArchivedBanner }}</div>

    <div v-if="pinned" class="pinned-bar">
      <button class="pinned-main" type="button" :title="pinnedLine" @click="jumpPinned">
        <span class="pinned-title">{{ T.pinnedTitle }}</span>
        <span v-if="pinnedLine" class="pinned-text">{{ pinnedLine }}</span>
      </button>
      <button
        class="pinned-close"
        type="button"
        :aria-label="T.pinClear"
        :title="T.pinClear"
        @click="unpinMessage"
      >
        ✕
      </button>
    </div>

    <div class="messages-wrap">
      <div
        ref="listEl"
        class="messages"
        :class="{ 'swap-in': swap }"
        role="log"
        tabindex="0"
        aria-live="polite"
        @scroll.passive="onScroll"
        @animationend="swap = false"
        @keydown="onListKeydown"
        @click="onListClick"
      >
        <p v-if="combined.length === 0" class="chat-empty muted">
          {{ state.loadingMessages ? T.loadingMessages : T.noMessagesHint }}
        </p>
        <p v-else-if="!state.messagesHasMore" class="history-start muted">
          {{ T.historyStart }}
        </p>
        <template v-for="item in feed" :key="item.key">
          <div
            v-if="dividerId && item.type === 'msg' && item.message.event_id === dividerId"
            class="unread-divider"
            role="separator"
          >
            <span>{{ T.unreadDivider }}</span>
          </div>
          <MessageItem
            v-if="item.type === 'msg'"
            :message="item.message"
            :grouped="item.grouped"
            :show-name="item.showName"
            :highlight="highlighted === item.message.event_id"
          />
          <MessageItem v-else :message="item.message" />
        </template>
      </div>

      <button v-if="dividerId" class="jump-unread" type="button" @click="jumpUnread">
        {{ T.jumpUnread }}
      </button>

      <button
        v-if="showJump"
        class="jump-bottom"
        type="button"
        :aria-label="T.toLatest"
        @click="scrollToBottom"
      >
        ↓
      </button>
    </div>

    <div v-if="state.outboxLen > 0" class="retry-note" role="status">
      {{ T.retrying(state.outboxLen) }}
    </div>

    <div v-if="typingText" class="typing-hint" role="status" aria-live="polite">
      {{ typingText }}
    </div>

    <div v-if="replyBanner" class="reply-bar" role="status">
      <div class="reply-bar-main">
        <div class="reply-bar-name">{{ T.replyReplyingTo(replyBanner.name) }}</div>
        <div v-if="replyBanner.text" class="reply-bar-text">{{ replyBanner.text }}</div>
      </div>
      <button
        class="reply-bar-close"
        type="button"
        :aria-label="T.replyCancel"
        :title="T.replyCancel"
        @click="cancelReply"
      >
        ✕
      </button>
    </div>

    <div v-if="state.selecting.active" class="pick-bar" role="toolbar" :aria-label="T.selectedMessages">
      <span class="pick-count">{{ T.selectCount(pickedCount) }}</span>
      <button type="button" class="ghost small" :disabled="!pickedCount" @click="copyPicked">
        {{ T.selectCopy }}
      </button>
      <button type="button" class="ghost small" :disabled="!pickedCount" @click="forwardPicked">
        {{ T.selectForward }}
      </button>
      <button type="button" class="ghost small" @click="exitSelect">{{ T.selectCancel }}</button>
    </div>

    <form class="composer" @submit.prevent="submit">
      <button class="attach-btn" type="button" :aria-label="T.attach" :title="T.attach" @click="attach">
        ＋
      </button>
      <textarea
        ref="inputEl"
        v-model="text"
        rows="1"
        :placeholder="T.composerPlaceholder"
        :aria-label="T.composerAria"
        autocomplete="off"
        @keydown="onKeydown"
        @input="onInput"
        @paste="onPaste"
        @contextmenu="onFieldMenu"
      ></textarea>
      <button class="send" type="submit" :disabled="!text.trim()" :aria-label="T.sendAria">➤</button>
    </form>
  </section>
</template>
