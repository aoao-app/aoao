<script setup>
import BaseDialog from "./BaseDialog.vue";
import { T } from "../terms.js";
import { acceptInvite, closeDialog, displayNameOf, roomName, state } from "../store.js";
import { computed, ref } from "vue";

const link = ref("");
const busy = ref(false);
const error = ref("");
const result = ref(null);

const inviterName = computed(() =>
  result.value?.inviter ? displayNameOf(result.value.inviter) : T.inviterFallback,
);

async function submit() {
  if (!link.value.trim() || busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    result.value = await acceptInvite(link.value.trim());
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

function finish() {
  closeDialog();
  state.folder = "all";
}
</script>

<template>
  <BaseDialog
    :title="T.joinByInvite"
    :lead="T.joinLead"
    @close="closeDialog"
  >
    <form v-if="!result" class="stack" @submit.prevent="submit">
      <input
        v-model="link"
        data-autofocus
        :placeholder="T.invitePlaceholder"
        :aria-label="T.inviteLabel"
        autocomplete="off"
      />
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>

    <div v-else class="stack">
      <div v-if="result.join_state === 'Pending'" class="note" role="status">
        {{ T.joinPending }}
      </div>
      <div v-else-if="result.join_state === 'Approved'" class="note" role="status">
        {{ T.joinApproved }}
      </div>
      <div v-else-if="result.join_state === 'Rejected'" class="note danger" role="alert">
        {{ T.joinRejected }}
      </div>
      <div v-else-if="result.join_error" class="note danger" role="alert">
        {{ T.joinUndelivered(result.join_error) }}
      </div>
      <div class="kv">
        <span class="k">{{ T.joinRoom }}</span><span class="v">{{ roomName(result.room_id) }}</span>
        <span class="k">{{ T.joinInviter }}</span><span class="v">{{ inviterName }}</span>
      </div>
      <p class="muted small">{{ T.joinHint }}</p>
    </div>

    <template #actions>
      <button v-if="!result" class="ghost" @click="closeDialog">{{ T.cancel }}</button>
      <button v-if="!result" class="primary" :disabled="!link.trim() || busy" @click="submit">
        {{ busy ? T.joinSubmitting : T.joinSubmit }}
      </button>
      <button v-else class="primary" @click="finish">{{ T.done }}</button>
    </template>
  </BaseDialog>
</template>
