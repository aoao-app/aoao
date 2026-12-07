<script setup>
import { computed, nextTick, ref, watch } from "vue";
import MessageItem from "./MessageItem.vue";
import {
  activeSession,
  closeSelection,
  exportRoom,
  openDrawer,
  pullNow,
  sendText,
  state,
  toast,
} from "../store.js";

const listEl = ref(null);
const text = ref("");
const sending = ref(false);

const session = computed(() => activeSession.value);

const archived = computed(() => Boolean(session.value?.room?.archived));

watch(
  () => state.messagesFor,
  async () => {
    await nextTick();
    scrollToBottom();
  },
);

watch(
  () => state.messages.length,
  () => {
    const el = listEl.value;
    if (!el) return;
    // Only follow new messages when the reader is already at the bottom.
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 120;
    if (nearBottom) scrollToBottom();
  },
);

function scrollToBottom() {
  const el = listEl.value;
  if (el) el.scrollTop = el.scrollHeight;
}

async function submit() {
  const value = text.value;
  if (!value.trim() || sending.value) return;
  sending.value = true;
  try {
    const ok = await sendText(value);
    if (ok) text.value = "";
  } finally {
    sending.value = false;
  }
}

function onKeydown(event) {
  if (event.isComposing) return;
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    submit();
  }
}

async function onPull() {
  try {
    const out = await pullNow();
    toast(`已同步：新增 ${out.applied} 条`);
  } catch (e) {
    toast(`同步失败：${e}`, "error");
  }
}

async function onExport() {
  try {
    const path = await exportRoom(session.value.id);
    toast(`已导出条约与历史：${path}`);
  } catch (e) {
    toast(`导出失败：${e}`, "error");
  }
}
</script>

<template>
  <section v-if="session" class="chat" aria-label="消息">
    <div class="chat-head">
      <button class="icon" aria-label="返回会话列表" @click="closeSelection">‹</button>
      <div class="grow">
        <div class="title">
          {{ session.name }}
          <span v-if="session.kind === 'room'" class="pill lock" aria-label="端到端加密">🔒 端到端加密</span>
          <span v-if="session.room?.owner_is_me" class="pill owner">owner</span>
          <span v-if="archived" class="pill">已归档</span>
        </div>
        <div class="sub">
          {{ session.kind === "room" ? session.sub : "单聊 · 端到端加密" }}
        </div>
      </div>
      <button class="ghost" @click="onPull">同步</button>
      <button class="primary" @click="openDrawer(session.kind === 'room' ? 'members' : 'contact')">
        详情
      </button>
    </div>

    <div v-if="archived" class="banner warn" role="status">
      <span class="grow">房间已归档：政策不再更新，历史仍可读。</span>
      <button class="ghost small" @click="onExport">导出条约与历史</button>
    </div>
    <div v-else-if="session.kind === 'room' && !session.room?.owner_is_me" class="banner info">
      <span class="grow">房间政策由 owner 维护；owner 长期不可达时政策可能停止更新。</span>
      <button class="ghost small" @click="onExport">导出条约与历史</button>
    </div>

    <div ref="listEl" class="messages" role="log" aria-live="polite">
      <p v-if="state.messages.length === 0" class="muted" style="text-align: center; margin-top: 40px">
        {{ state.loadingMessages ? "正在加载…" : "还没有消息" }}
      </p>
      <MessageItem v-for="m in state.messages" :key="`${m.writer}-${m.seq}`" :message="m" />
    </div>

    <form class="composer" @submit.prevent="submit">
      <textarea
        v-model="text"
        rows="1"
        placeholder="输入消息"
        aria-label="输入消息"
        autocomplete="off"
        @keydown="onKeydown"
      ></textarea>
      <div class="hint">
        <span><kbd>Enter</kbd> 发送 · <kbd>Shift</kbd>+<kbd>Enter</kbd> 换行 · <kbd>Esc</kbd> 关闭详情</span>
        <button class="primary" type="submit" :disabled="!text.trim() || sending">发送</button>
      </div>
    </form>
  </section>
</template>
