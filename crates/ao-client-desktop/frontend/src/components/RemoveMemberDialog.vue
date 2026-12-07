<script setup>
import BaseDialog from "./BaseDialog.vue";
import {
  closeDialog,
  displayName,
  loadDevices,
  loadTreaty,
  removeMember,
  retryOutbox,
  state,
} from "../store.js";
import { computed, onMounted, ref } from "vue";

const payload = state.dialogPayload;
const devices = ref([]);
const treaty = ref(null);
const busy = ref(false);
const progress = ref("");
const result = ref(null);
const error = ref("");
const retryNote = ref("");

const memberDevices = computed(() =>
  devices.value.filter((d) => d.member === payload.address),
);

async function load() {
  try {
    devices.value = await loadDevices(payload.roomId);
    treaty.value = await loadTreaty(payload.roomId);
  } catch (e) {
    error.value = String(e);
  }
}

async function confirm() {
  busy.value = true;
  error.value = "";
  progress.value = "正在更新房间密钥…";
  try {
    result.value = await removeMember(payload.roomId, payload.address);
    progress.value = "";
  } catch (e) {
    progress.value = "";
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function retry() {
  try {
    const out = await retryOutbox();
    retryNote.value = `已重试投递：处理 ${out.events} 条，队列 ${out.queued}`;
  } catch (e) {
    retryNote.value = `重试失败：${e}`;
  }
}

onMounted(load);
</script>

<template>
  <BaseDialog
    title="移除成员"
    :lead="`将同时移除 ${displayName(payload.address)} 及其全部设备。`"
    :busy="busy"
    @close="closeDialog"
  >
    <div v-if="error && !result" class="note danger" role="alert">{{ error }}</div>

    <div v-if="progress" class="note" role="status">{{ progress }}</div>

    <template v-if="!result">
      <div class="panel-section">
        <h3>该成员的设备（{{ memberDevices.length }} 台）</h3>
        <div v-if="memberDevices.length" class="list">
          <div v-for="d in memberDevices" :key="d.device" class="list-item">
            <div class="body">
              <div class="title mono">{{ d.device.slice(0, 16) }}…</div>
              <div class="sub">
                {{ d.is_current ? "当前设备" : "成员设备" }} ·
                {{ d.has_key_package ? "有密钥包" : "无密钥包" }}
              </div>
            </div>
          </div>
        </div>
        <p v-else class="muted small">
          该成员还没有设备声明；移除仍会更新条约，并按已有密钥组成员移除。
        </p>
      </div>

      <div class="note danger">
        移除会做两件事：更新条约成员列表，并提交一次密钥更新让被移除者失去后续消息的密钥。
        历史消息仍在双方本地，不会消失。
      </div>
    </template>

    <template v-else>
      <div class="note" role="status">
        已移除 {{ displayName(payload.address) }}：{{ result.devices.length }} 台设备、
        {{ result.leaves }} 个密钥组成员。
      </div>
      <div class="kv">
        <span class="k">投递结果</span>
        <span class="v">{{ result.outcome.accepted }} / {{ result.outcome.attempted }} 个接入点接受</span>
        <span class="k">状态</span>
        <span class="v">{{ result.outcome.state === "delivered" ? "已送达" : "已入队" }}</span>
      </div>
      <div v-if="result.outcome.rejected.length" class="note warn">
        被拒绝的接入点：<span class="mono">{{ result.outcome.rejected.map((c) => "0x" + c.toString(16)).join(", ") }}</span>
      </div>
      <div v-if="result.outcome.errors.length" class="note warn">
        <div v-for="(e, i) in result.outcome.errors" :key="i">{{ e }}</div>
        <button class="ghost small" style="margin-top: 8px" @click="retry">重试密钥更新投递</button>
      </div>
      <p v-if="retryNote" class="muted small">{{ retryNote }}</p>
    </template>

    <template #actions>
      <button v-if="!result" class="ghost" :disabled="busy" @click="closeDialog">取消</button>
      <button v-if="!result" class="danger" :disabled="busy" @click="confirm">
        移除成员与全部设备
      </button>
      <button v-else class="primary" @click="closeDialog">完成</button>
    </template>
  </BaseDialog>
</template>
