<script setup>
import BaseDialog from "./BaseDialog.vue";
import { appDataDir, closeDialog, copy } from "../store.js";
import { ref } from "vue";

const path = ref("");
const error = ref("");

async function load() {
  try {
    path.value = await appDataDir();
  } catch (e) {
    error.value = String(e);
  }
}

load();
</script>

<template>
  <BaseDialog
    title="owner 密钥备份"
    lead="客户端不提供密钥导出命令；备份的是本机应用数据目录下的钥匙文件。"
    @close="closeDialog"
  >
    <div class="stack">
      <div class="note danger">
        owner 密钥丢失 = 房间停止演化。历史仍可读，但成员变更、条约升级与加入审批都会停止。
      </div>
      <div v-if="error" class="note danger">{{ error }}</div>
      <div v-else class="copybox">
        <input readonly :value="path" aria-label="应用数据目录" />
        <button class="ghost" :disabled="!path" @click="copy(path, '路径已复制')">复制路径</button>
      </div>
      <ul class="feature-list" style="margin: 0; max-width: none">
        <li>备份前请退出应用，复制整个数据目录更稳妥。</li>
        <li>钥匙文件等同身份：不要放进云盘公开链接或聊天记录。</li>
        <li>换机时先备份，再在新机恢复，最后用旧机确认房间状态。</li>
      </ul>
    </div>
    <template #actions>
      <button class="primary" @click="closeDialog">我知道了</button>
    </template>
  </BaseDialog>
</template>
