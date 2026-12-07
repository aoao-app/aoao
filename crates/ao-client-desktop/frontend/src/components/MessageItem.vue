<script setup>
import { computed, ref } from "vue";
import {
  displayName,
  isMine,
  messageDetail,
  messageState,
  stampMs,
} from "../store.js";

const props = defineProps({
  message: { type: Object, required: true },
});

const open = ref(false);

const mine = computed(() => isMine(props.message));
const status = computed(() => messageState(props.message));
const detail = computed(() => (open.value ? messageDetail(props.message) : null));

const systemLabel = computed(() => {
  switch (props.message.kind) {
    case 3:
      return "条约已更新";
    case 8:
      return "成员加入已审批";
    case 24:
      return "有设备加入房间";
    default:
      return null;
  }
});

const statusText = computed(() => {
  if (status.value === "sending") return "发送中";
  if (status.value === "rejected") return "被拒绝";
  return "已送达";
});

const statusIcon = computed(() => {
  if (status.value === "sending") return "◷";
  if (status.value === "rejected") return "⊘";
  return "✓";
});

function toggle() {
  open.value = !open.value;
}
</script>

<template>
  <div v-if="systemLabel" class="system-row" role="note">
    <span>{{ systemLabel }}</span>
    <span class="muted small">#{{ message.seq }}</span>
  </div>

  <div v-else class="message" :class="{ mine }">
    <div class="who">
      {{ mine ? "我" : displayName(message.writer) }}
      <span class="muted">· #{{ message.seq }}</span>
    </div>
    <div class="bubble">{{ message.text }}</div>

    <div class="message-foot">
      <button
        v-if="mine && status"
        class="status-badge"
        :class="status"
        :aria-expanded="open"
        :aria-label="`${statusText}，查看消息详情`"
        @click="toggle"
      >
        <span aria-hidden="true">{{ statusIcon }}</span>
        <span>{{ statusText }}</span>
      </button>
      <button
        v-else
        class="status-badge"
        :aria-expanded="open"
        aria-label="查看消息详情"
        @click="toggle"
      >
        详情
      </button>
    </div>

    <div v-if="detail" class="msg-detail" role="group" aria-label="消息详情">
      <div v-if="detail.confirmed > 0">已由 {{ detail.confirmed }} 个接入点确认</div>
      <div v-else>暂无接入点确认记录</div>
      <div v-if="detail.accepted !== null">
        投递结果：{{ detail.accepted }} / {{ detail.attempted }} 个接入点接受
      </div>
      <div v-if="detail.attempts > 0">重试次数：{{ detail.attempts }}</div>
      <div v-if="detail.nextTryAt > 0">下次重试：{{ stampMs(detail.nextTryAt * 1000) }}</div>
      <div v-if="detail.rejected.length">拒绝码：<span class="mono">{{ detail.rejected.join(", ") }}</span></div>
      <div v-for="(err, i) in detail.errors" :key="i">接入点错误：{{ err }}</div>
      <div v-if="detail.state === 'sending'" class="warn">已排队，等待接入点可达</div>
    </div>
  </div>
</template>
