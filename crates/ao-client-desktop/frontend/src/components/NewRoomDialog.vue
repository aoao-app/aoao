<script setup>
import BaseDialog from "./BaseDialog.vue";
import {
  appDataDir,
  attachAp,
  closeDialog,
  copy,
  createRoom,
  displayName,
  loadHomeAps,
  myHomeAps,
  savePrefs,
  prefs,
  state,
  stamp,
} from "../store.js";
import { computed, onMounted, ref } from "vue";

const step = ref(1);
const name = ref("");
const picked = ref([]);
const acknowledged = ref(false);
const busy = ref(false);
const error = ref("");
const backupPath = ref("");
const apHint = ref("");
const apMessage = ref("");

const hasAp = computed(() => myHomeAps.list.length > 0);

function toggle(address) {
  const i = picked.value.indexOf(address);
  if (i >= 0) picked.value.splice(i, 1);
  else picked.value.push(address);
}

async function loadBackupPath() {
  if (backupPath.value) return;
  try {
    backupPath.value = await appDataDir();
  } catch (e) {
    backupPath.value = `读取失败：${e}`;
  }
}

async function attach() {
  const value = apHint.value.trim();
  if (!value) return;
  busy.value = true;
  apMessage.value = "";
  try {
    const expires = await attachAp(value);
    prefs.attachments[value] = expires * 1000;
    savePrefs();
    apHint.value = "";
    apMessage.value = `已登记，凭证到 ${stamp(expires)}`;
    await loadHomeAps();
  } catch (e) {
    apMessage.value = `登记失败：${e}`;
  } finally {
    busy.value = false;
  }
}

async function submit() {
  error.value = "";
  busy.value = true;
  try {
    await createRoom(name.value.trim(), picked.value);
    closeDialog();
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

onMounted(loadHomeAps);
</script>

<template>
  <BaseDialog
    title="创建房间"
    :lead="step === 1 ? '房间即条约：成员、角色与加密策略写在签名条约里。' : '最后一步：owner 密钥与房间的未来绑定。'"
    @close="closeDialog"
  >
    <div class="step-dots">
      <span :class="{ on: step === 1 }"></span>
      <span :class="{ on: step === 2 }"></span>
    </div>

    <div v-if="step === 1" class="stack">
      <input v-model="name" data-autofocus placeholder="房间名（仅本机显示）" aria-label="房间名" />

      <div class="panel-section">
        <h3>从联系人中选择成员</h3>
        <div v-if="state.contacts.length" class="list">
          <label v-for="c in state.contacts" :key="c.address" class="list-item" style="cursor: pointer">
            <input
              type="checkbox"
              style="width: 16px; height: 16px; margin-top: 3px; flex: none"
              :checked="picked.includes(c.address)"
              @change="toggle(c.address)"
            />
            <div class="body">
              <div class="title">{{ displayName(c.address) }}</div>
              <div class="sub mono">{{ c.address }}</div>
            </div>
          </label>
        </div>
        <p v-else class="muted small">还没有联系人。可以先创建房间，再通过邀请链接让 owner 批准加入。</p>
      </div>

      <div v-if="!hasAp" class="panel-section">
        <div class="note warn">还没有接入点：房间需要至少一个归属接入点才能创建。</div>
        <form class="inline-form" style="margin-top: 8px" @submit.prevent="attach">
          <input v-model="apHint" placeholder="接入点 hint（hex）" aria-label="接入点 hint" />
          <button :disabled="busy">登记</button>
        </form>
        <p v-if="apMessage" class="muted small">{{ apMessage }}</p>
      </div>
    </div>

    <div v-else class="stack">
      <div class="note danger">
        <strong>owner 密钥丢失 = 房间停止演化。</strong>
        已发生的历史仍然可读，但成员变更、条约升级与加入审批都会停止。
      </div>
      <ul class="feature-list" style="margin: 0; max-width: none">
        <li>owner 身份由本机密钥文件决定，客户端不提供密钥导出命令。</li>
        <li>备份方式是离线复制应用数据目录下的钥匙目录，并妥善保管。</li>
        <li>更换设备不会自动带走 owner 身份；请先备份再迁移。</li>
      </ul>
      <div class="stack">
        <button class="ghost" @click="loadBackupPath">查看备份位置</button>
        <div v-if="backupPath" class="copybox">
          <input readonly :value="backupPath" aria-label="应用数据目录" />
          <button class="ghost" @click="copy(backupPath, '路径已复制')">复制</button>
        </div>
      </div>
      <label class="checkline">
        <input v-model="acknowledged" type="checkbox" />
        <span>我明白 owner 密钥丢失的后果，并会自行备份本机密钥文件。</span>
      </label>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </div>

    <template #actions>
      <button v-if="step === 1" class="ghost" @click="closeDialog">取消</button>
      <button v-else class="ghost" @click="step = 1">上一步</button>
      <button
        v-if="step === 1"
        class="primary"
        :disabled="!name.trim() || !hasAp"
        @click="step = 2"
      >
        下一步
      </button>
      <button
        v-else
        class="primary"
        :disabled="!acknowledged || busy"
        @click="submit"
      >
        创建房间
      </button>
    </template>
  </BaseDialog>
</template>
