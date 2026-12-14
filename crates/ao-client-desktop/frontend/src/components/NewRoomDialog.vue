<script setup>
import BaseDialog from "./BaseDialog.vue";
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
    error.value = "房间名太长，请缩短";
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
    title="创建房间"
    lead="给房间起个名字，再选择想一起聊的联系人。创建后你就是群主。"
    @close="closeDialog"
  >
    <form class="stack" @submit.prevent="submit">
      <label class="field">
        <span>房间名</span>
        <input v-model="name" data-autofocus maxlength="48" aria-label="房间名" placeholder="例如：周末徒步" />
      </label>

      <div v-if="contacts.length" class="pick-list">
        <h3 class="subhead">选择成员</h3>
        <label v-for="contact in contacts" :key="contact.address" class="pick-row">
          <input
            type="checkbox"
            :checked="picked.includes(contact.address)"
            @change="toggle(contact.address)"
          />
          <span>{{ contact.display_name || "联系人" }}</span>
        </label>
      </div>
      <p v-else class="muted small">还没有联系人，可以先创建房间，再用邀请链接请人加入。</p>

      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>
    <template #actions>
      <button class="ghost" @click="closeDialog">取消</button>
      <button class="primary" :disabled="!name.trim() || busy" @click="submit">
        {{ busy ? "创建中…" : "创建" }}
      </button>
    </template>
  </BaseDialog>
</template>
