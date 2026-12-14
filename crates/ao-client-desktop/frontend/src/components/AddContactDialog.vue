<script setup>
import BaseDialog from "./BaseDialog.vue";
import { T } from "../terms.js";
import { addContact, closeDialog } from "../store.js";
import { ref } from "vue";

const cardHex = ref("");
const error = ref("");
const busy = ref(false);

async function submit() {
  error.value = "";
  busy.value = true;
  try {
    await addContact(cardHex.value);
    closeDialog();
  } catch {
    // The pasted text is usually what is wrong (truncated, wrong card), not the
    // transport. Give the user one clear action instead of the shell's error.
    error.value = T.cardUnreadable;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    :title="T.addContact"
    :lead="T.addContactLead"
    @close="closeDialog"
  >
    <form class="stack" @submit.prevent="submit">
      <textarea
        v-model="cardHex"
        data-autofocus
        :placeholder="T.pasteCardPlaceholder"
        :aria-label="T.peerCardLabel"
        class="card-input"
      ></textarea>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>
    <template #actions>
      <button class="ghost" @click="closeDialog">{{ T.cancel }}</button>
      <button class="primary" :disabled="!cardHex.trim() || busy" @click="submit">{{ T.add }}</button>
    </template>
  </BaseDialog>
</template>
