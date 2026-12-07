<script setup>
import { computed } from "vue";
import BaseDialog from "./BaseDialog.vue";
import { T } from "../terms.js";
import {
  clockTime,
  closeDialog,
  displayNameOf,
  isMine,
  messageState,
  stamp,
  systemText,
} from "../store.js";

const props = defineProps({
  message: { type: Object, default: null },
});

const message = computed(() => props.message || {});
const author = computed(() => displayNameOf(message.value.writer));
const system = computed(() => Number(message.value.kind) !== 0);

const stateLabel = computed(() => {
  if (system.value) return "房间动态";
  if (!isMine(message.value) && !message.value.local) return "已收到";
  const state = messageState(message.value);
  if (state === "sending") return T.statusSending;
  if (state === "failed") return T.statusFailed;
  return T.statusDelivered;
});
</script>

<template>
  <BaseDialog title="消息详情" @close="closeDialog">
    <div class="kv selectable">
      <span class="k">发送者</span>
      <span class="v">{{ author }}</span>
      <span class="k">时间</span>
      <span class="v">{{ stamp(message.received_at) }} · {{ clockTime(message.received_at) }}</span>
      <span class="k">状态</span>
      <span class="v">{{ stateLabel }}</span>
      <span class="k">会话</span>
      <span class="v">{{ message.room ? "群聊" : "单聊" }}</span>
    </div>
    <p v-if="system" class="muted small">{{ systemText(message) }}</p>
    <template #actions>
      <button class="primary" @click="closeDialog">关闭</button>
    </template>
  </BaseDialog>
</template>
