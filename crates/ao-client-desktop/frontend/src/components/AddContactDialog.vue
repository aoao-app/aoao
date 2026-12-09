<script setup>
import BaseDialog from "./BaseDialog.vue";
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
    error.value = "名片无法识别，请确认复制完整后重试";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    title="加联系人"
    lead="把对方发来的名片文本粘贴到这里。联系人只能靠交换名片建立，没有用户搜索。"
    @close="closeDialog"
  >
    <form class="stack" @submit.prevent="submit">
      <textarea
        v-model="cardHex"
        data-autofocus
        placeholder="粘贴名片文本"
        aria-label="对方名片"
        class="card-input"
      ></textarea>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>
    <template #actions>
      <button class="ghost" @click="closeDialog">取消</button>
      <button class="primary" :disabled="!cardHex.trim() || busy" @click="submit">添加</button>
    </template>
  </BaseDialog>
</template>
