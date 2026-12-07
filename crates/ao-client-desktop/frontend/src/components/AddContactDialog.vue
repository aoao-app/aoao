<script setup>
import BaseDialog from "./BaseDialog.vue";
import { addContact, closeDialog } from "../store.js";
import { ref } from "vue";

const hex = ref("");
const error = ref("");
const busy = ref(false);

async function submit() {
  error.value = "";
  busy.value = true;
  try {
    await addContact(hex.value);
    closeDialog();
  } catch (e) {
    error.value = `名片无效：${e}`;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    title="加联系人"
    lead="粘贴对方发给你的名片。aoao 没有用户搜索，关系只能凭名片或邀请码建立。"
    @close="closeDialog"
  >
    <form class="stack" @submit.prevent="submit">
      <textarea
        v-model="hex"
        data-autofocus
        placeholder="名片内容（hex）"
        aria-label="对方名片"
        style="min-height: 110px; font-family: 'Cascadia Mono', monospace; font-size: 11px"
      ></textarea>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>
    <template #actions>
      <button class="ghost" @click="closeDialog">取消</button>
      <button class="primary" :disabled="!hex.trim() || busy" @click="submit">添加联系人</button>
    </template>
  </BaseDialog>
</template>
