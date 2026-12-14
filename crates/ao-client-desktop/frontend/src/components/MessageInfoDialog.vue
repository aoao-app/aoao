<script setup>
import { computed } from "vue";
import BaseDialog from "./BaseDialog.vue";
import { T } from "../terms.js";
import {
  closeDialog,
  displayNameOf,
  isMine,
  messageState,
  systemText,
} from "../store.js";

const props = defineProps({
  message: { type: Object, default: null },
});

const message = computed(() => props.message || {});
const author = computed(() => displayNameOf(message.value.writer));
const system = computed(() => Number(message.value.kind) !== 0);

const stateLabel = computed(() => {
  if (system.value) return T.msgSystemKind;
  if (!isMine(message.value) && !message.value.local) return T.msgReceived;
  const state = messageState(message.value);
  if (state === "sending") return T.statusSending;
  if (state === "failed") return T.statusFailed;
  return T.statusDelivered;
});
</script>

<template>
  <BaseDialog :title="T.msgDetailTitle" @close="closeDialog">
    <div class="kv selectable">
      <span class="k">{{ T.msgSender }}</span>
      <span class="v">{{ author }}</span>
      <span class="k">{{ T.msgStatus }}</span>
      <span class="v">{{ stateLabel }}</span>
      <span class="k">{{ T.msgSession }}</span>
      <span class="v">{{ message.room ? T.kindRoom : T.kindDirect }}</span>
    </div>
    <p v-if="system" class="muted small">{{ systemText(message) }}</p>
    <template #actions>
      <button class="primary" @click="closeDialog">{{ T.close }}</button>
    </template>
  </BaseDialog>
</template>
