<script setup>
import BaseDialog from "./BaseDialog.vue";
import { T } from "../terms.js";
import { closeDialog, removeMember, state } from "../store.js";
import { computed, ref } from "vue";

const payload = state.dialogPayload;
const busy = ref(false);
const done = ref(false);
const error = ref("");

const displayName = computed(() => payload.name || T.removeMemberFallback);

async function confirm() {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await removeMember(payload.roomId, payload.address);
    done.value = true;
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    :title="T.removeMemberTitle"
    :lead="T.removeMemberLead(displayName)"
    :busy="busy"
    @close="closeDialog"
  >
    <div v-if="!done" class="stack">
      <div class="note danger">
        {{ T.removeMemberBody }}
      </div>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </div>
    <div v-else class="note" role="status">{{ T.removedMember(displayName) }}</div>

    <template #actions>
      <button v-if="!done" class="ghost" :disabled="busy" @click="closeDialog">{{ T.cancel }}</button>
      <button v-if="!done" class="danger" :disabled="busy" @click="confirm">
        {{ busy ? T.processing : T.remove }}
      </button>
      <button v-else class="primary" @click="closeDialog">{{ T.done }}</button>
    </template>
  </BaseDialog>
</template>
