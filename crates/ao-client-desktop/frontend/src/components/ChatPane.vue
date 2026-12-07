<script setup>
import { computed, nextTick, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import MessageItem from "./MessageItem.vue";
import { T } from "../terms.js";
import {
  activeSession,
  dayKey,
  dayLabel,
  openDrawer,
  sendText,
  state,
} from "../store.js";

const listEl = ref(null);
const inputEl = ref(null);
const text = ref("");

const session = computed(() => activeSession.value);

const combined = computed(() => {
  const { kind, id } = state.selection;
  const local = state.optimistic.filter((m) =>
    kind === "room" ? m.room === id : m.peer === id,
  );
  return [...state.messages, ...local]
    .filter((message) => !state.hiddenEvents[message.event_id])
    .sort((a, b) => a.received_at - b.received_at || (a.seq || 0) - (b.seq || 0));
});

const feed = computed(() => {
  const rows = [];
  let lastDay = "";
  let previous = null;
  for (const message of combined.value) {
    const day = dayKey(message.received_at);
    if (day !== lastDay) {
      rows.push({ type: "date", key: `day-${day}`, label: dayLabel(message.received_at) });
      lastDay = day;
      previous = null;
    }
    if (Number(message.kind) !== 0) {
      rows.push({ type: "system", key: `sys-${message.event_id}-${message.seq}`, message });
      previous = null;
      continue;
    }
    const grouped =
      previous &&
      previous.writer === message.writer &&
      message.received_at - previous.received_at <= 300;
    rows.push({
      type: "msg",
      key: message.event_id || `msg-${message.writer}-${message.seq}`,
      message,
      grouped: Boolean(grouped),
      showName:
        session.value?.kind === "room" &&
        message.writer !== state.identity?.address &&
        !grouped,
    });
    previous = message;
  }
  return rows;
});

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

function scrollToBottom() {
  const el = listEl.value;
  if (el) el.scrollTop = el.scrollHeight;
}

function submit() {
  const value = text.value;
  if (!value.trim()) return;
  if (!sendText(value)) return;
  text.value = "";
  resize();
  nextTick(scrollToBottom);
}

function onKeydown(event) {
  if (event.isComposing) return;
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    submit();
  }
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

    <div ref="listEl" class="messages" role="log" aria-live="polite">
      <p v-if="combined.length === 0" class="chat-empty muted">
        {{ state.loadingMessages ? "正在加载消息…" : "还没有消息，从一句问候开始吧。" }}
      </p>
      <template v-for="item in feed" :key="item.key">
        <div v-if="item.type === 'date'" class="day" role="separator">{{ item.label }}</div>
        <MessageItem
          v-else-if="item.type === 'msg'"
          :message="item.message"
          :grouped="item.grouped"
          :show-name="item.showName"
        />
        <MessageItem v-else :message="item.message" />
      </template>
    </div>

    <div v-if="state.outboxLen > 0" class="retry-note" role="status">
      {{ T.retrying(state.outboxLen) }}
    </div>

    <form class="composer" @submit.prevent="submit">
      <textarea
        ref="inputEl"
        v-model="text"
        rows="1"
        placeholder="写消息…"
        aria-label="消息输入框"
        autocomplete="off"
        @keydown="onKeydown"
        @input="resize"
      ></textarea>
      <button class="send" type="submit" :disabled="!text.trim()" aria-label="发送消息">➤</button>
    </form>
  </section>
</template>
