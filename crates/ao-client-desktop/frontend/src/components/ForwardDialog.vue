<script setup>
import BaseDialog from "./BaseDialog.vue";
import { computed, ref } from "vue";
import { T } from "../terms.js";
import { closeDialog, forwardMessage, sessions, state } from "../store.js";

const message = state.dialogPayload.message;
const busy = ref("");
const error = ref("");

// Every conversation is a valid target, including the one on screen: sending a
// copy to the same chat is a legitimate action, not a mistake to prevent.
const targets = computed(() => sessions.value.filter((row) => row.kind && row.id));

async function pick(row) {
  if (busy.value) return;
  busy.value = `${row.kind}:${row.id}`;
  error.value = "";
  const ok = await forwardMessage(message, row);
  busy.value = "";
  if (ok) closeDialog();
  else error.value = T.forwardFailed;
}
</script>

<template>
  <BaseDialog :title="T.forwardTitle" :lead="T.forwardPick" :busy="Boolean(busy)" @close="closeDialog">
    <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    <p v-if="!targets.length" class="muted">{{ T.forwardEmpty }}</p>
    <div v-else class="forward-targets" role="list">
      <button
        v-for="row in targets"
        :key="`${row.kind}:${row.id}`"
        class="forward-target"
        type="button"
        role="listitem"
        :disabled="Boolean(busy)"
        @click="pick(row)"
      >
        <span class="forward-target-name">{{ row.name }}</span>
        <span class="forward-target-kind">{{ row.kind === "room" ? T.kindRoom : T.kindDirect }}</span>
      </button>
    </div>

    <template #actions>
      <button class="ghost" :disabled="Boolean(busy)" @click="closeDialog">取消</button>
    </template>
  </BaseDialog>
</template>
