<script setup>
import BaseDialog from "./BaseDialog.vue";
import { T } from "../terms.js";
import { createRoom, closeDialog, state } from "../store.js";
import { computed, ref } from "vue";

const name = ref("");
const picked = ref([]);
const busy = ref(false);
const error = ref("");

const contacts = computed(() => state.contacts);

function toggle(address) {
  const index = picked.value.indexOf(address);
  if (index >= 0) picked.value.splice(index, 1);
  else picked.value.push(address);
}

async function submit() {
  const value = name.value.trim();
  if (!value || busy.value) return;
  // §6.1 misc 2 carries at most 64 bytes; check before the round-trip.
  if (new TextEncoder().encode(value).length > 64) {
    error.value = T.roomNameTooLong;
    return;
  }
  busy.value = true;
  error.value = "";
  try {
    await createRoom(value, picked.value);
    closeDialog();
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    :title="T.createRoom"
    :lead="T.createLead"
    @close="closeDialog"
  >
    <form class="stack" @submit.prevent="submit">
      <label class="field">
        <span>{{ T.roomNameLabel }}</span>
        <input v-model="name" data-autofocus maxlength="48" :aria-label="T.roomNameLabel" :placeholder="T.roomNamePlaceholder" />
      </label>

      <div v-if="contacts.length" class="pick-list">
        <h3 class="subhead">{{ T.chooseMembers }}</h3>
        <label v-for="contact in contacts" :key="contact.address" class="pick-row">
          <input
            type="checkbox"
            :checked="picked.includes(contact.address)"
            @change="toggle(contact.address)"
          />
          <span>{{ contact.display_name || T.contactFallback }}</span>
        </label>
      </div>
      <p v-else class="muted small">{{ T.createNoContacts }}</p>

      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>
    <template #actions>
      <button class="ghost" @click="closeDialog">{{ T.cancel }}</button>
      <button class="primary" :disabled="!name.trim() || busy" @click="submit">
        {{ busy ? T.creating : T.create }}
      </button>
    </template>
  </BaseDialog>
</template>
