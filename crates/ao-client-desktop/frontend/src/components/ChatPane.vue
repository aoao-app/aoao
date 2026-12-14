<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import MessageItem from "./MessageItem.vue";
import { T } from "../terms.js";
import {
  activeSession,
  cancelReply,
  displayNameOf,
  noteTyping,
  openDrawer,
  openMenu,
  pickMedia,
  sendDroppedPaths,
  sendPastedFile,
  sendText,
  state,
  stopTyping,
  toast,
  typingMembers,
} from "../store.js";
import { sortMessages } from "../order.js";
import { typingHint } from "../typing.js";
import { registerComposerFocus, textFieldMenu } from "../interaction.js";

const listEl = ref(null);
const inputEl = ref(null);
const text = ref("");
const showJump = ref(false);
const swap = ref(false);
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
  // clock (see `../order.js`).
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

// Switching conversations fades the feed in; the list, not the shell, moves.
watch(
  () => `${state.selection.kind}:${state.selection.id}`,
  () => {
    swap.value = false;
    nextTick(() => {
      swap.value = true;
    });
  },
);

let unregisterComposer = null;
onMounted(() => {
  unregisterComposer = registerComposerFocus(() => {
    inputEl.value?.focus();
  });
  void listenDrops();
});
onBeforeUnmount(() => {
  // Leaving the chat stops our own hint instead of letting it linger.
  stopTyping();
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

function onScroll() {
  const el = listEl.value;
  if (!el) return;
  showJump.value = el.scrollHeight - el.scrollTop - el.clientHeight > 300;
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
  resize();
  nextTick(scrollToBottom);
}

/// Every input event is a typing signal, throttled by the store (§5.6).
function onInput() {
  resize();
  // A space is still someone typing; only an empty box stops the hint.
  if (text.value) noteTyping();
  else stopTyping();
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
  <section v-if="session" class="chat" aria-label="消息">
    <div v-if="dragging" class="drop-veil" role="status">
      <div class="drop-card">{{ T.dropHint }}</div>
    </div>
    <header class="chat-head">
      <Avatar :name="session.name" :seed="session.id" :size="42" />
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

    <div v-if="session.archived" class="banner" role="status">房间已归档，历史仍可浏览。</div>

    <div class="messages-wrap">
      <div
        ref="listEl"
        class="messages"
        :class="{ 'swap-in': swap }"
        role="log"
        aria-live="polite"
        @scroll.passive="onScroll"
        @animationend="swap = false"
      >
        <p v-if="combined.length === 0" class="chat-empty muted">
          {{ state.loadingMessages ? "正在加载消息…" : "还没有消息，从一句问候开始吧。" }}
        </p>
        <template v-for="item in feed" :key="item.key">
          <MessageItem
            v-if="item.type === 'msg'"
            :message="item.message"
            :grouped="item.grouped"
            :show-name="item.showName"
          />
          <MessageItem v-else :message="item.message" />
        </template>
      </div>

      <button
        v-if="showJump"
        class="jump-bottom"
        type="button"
        aria-label="回到最新消息"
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

    <form class="composer" @submit.prevent="submit">
      <button class="attach-btn" type="button" :aria-label="T.attach" :title="T.attach" @click="attach">
        ＋
      </button>
      <textarea
        ref="inputEl"
        v-model="text"
        rows="1"
        placeholder="写消息…"
        aria-label="消息输入框"
        autocomplete="off"
        @keydown="onKeydown"
        @input="onInput"
        @paste="onPaste"
        @contextmenu="onFieldMenu"
      ></textarea>
      <button class="send" type="submit" :disabled="!text.trim()" aria-label="发送消息">➤</button>
    </form>
  </section>
</template>
