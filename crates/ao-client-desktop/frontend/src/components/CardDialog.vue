<script setup>
import BaseDialog from "./BaseDialog.vue";
import { closeDialog, copy, myCard, openDialog } from "../store.js";
import { ref } from "vue";

const card = ref("");
const error = ref("");
const busy = ref(false);

async function load() {
  busy.value = true;
  try {
    card.value = await myCard();
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

load();
</script>

<template>
  <BaseDialog
    title="出示我的名片"
    lead="名片包含身份地址与登记的接入点，用任意渠道发给对方即可。对方粘贴后即可与你建立单聊。"
    @close="closeDialog"
  >
    <div v-if="error" class="note danger">{{ error }}</div>
    <div v-else class="copybox">
      <textarea readonly :value="card" aria-label="我的名片（hex）" placeholder="正在生成…"></textarea>
      <button class="ghost" :disabled="!card" @click="copy(card, '名片已复制')">复制</button>
    </div>
    <p class="muted small" style="margin-top: 10px">
      名片不含手机号、邮箱或密钥。接入点只用于投递，不会变成社交身份。
    </p>
    <template #actions>
      <button class="ghost" @click="openDialog('add-contact')">改为粘贴对方名片</button>
      <button class="primary" @click="closeDialog">完成</button>
    </template>
  </BaseDialog>
</template>
