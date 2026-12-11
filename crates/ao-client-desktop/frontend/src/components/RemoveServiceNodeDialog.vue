<script setup>
import BaseDialog from "./BaseDialog.vue";
import { closeDialog, removeServiceNode, state, toast } from "../store.js";
import { computed, ref } from "vue";
import { T } from "../terms.js";

const payload = state.dialogPayload;
const busy = ref(false);
const done = ref(false);
const error = ref("");

const host = computed(() => payload.host || "这个服务节点");
const last = computed(() => Boolean(payload.last));

const doneText = computed(() => (last.value ? T.apRemoveLastDone : T.apRemoveDone));

async function confirm() {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await removeServiceNode(payload.hint);
    done.value = true;
    toast(last.value ? T.apRemoveLastDone : T.apRemoveDone);
  } catch (e) {
    error.value = String(e?.message || e);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    :title="T.apRemoveTitle"
    :lead="T.apRemoveLead(host)"
    :busy="busy"
    @close="closeDialog"
  >
    <div v-if="!done" class="stack">
      <div class="note" :class="{ danger: last }">
        {{ last ? T.apRemoveLastNote : T.apRemoveNote }}
      </div>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </div>
    <div v-else class="note" role="status">{{ doneText }}</div>

    <template #actions>
      <button v-if="!done" class="ghost" :disabled="busy" @click="closeDialog">取消</button>
      <button v-if="!done" class="danger" :disabled="busy" @click="confirm">
        {{ busy ? "处理中…" : T.remove }}
      </button>
      <button v-else class="primary" @click="closeDialog">完成</button>
    </template>
  </BaseDialog>
</template>
