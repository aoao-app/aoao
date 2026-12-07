<script setup>
import BaseDialog from "./BaseDialog.vue";
import { closeDialog, removeMember, state } from "../store.js";
import { computed, ref } from "vue";

const payload = state.dialogPayload;
const busy = ref(false);
const done = ref(false);
const error = ref("");

const displayName = computed(() => payload.name || "该成员");

async function confirm() {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await removeMember(payload.roomId, payload.address);
    done.value = true;
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <BaseDialog
    title="移除成员"
    :lead="`把 ${displayName} 移出房间？`"
    :busy="busy"
    @close="closeDialog"
  >
    <div v-if="!done" class="stack">
      <div class="note danger">
        移除后对方不再收到这个房间的新消息，其设备也会一起移出。历史消息不会被删除。
      </div>
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </div>
    <div v-else class="note" role="status">已移除 {{ displayName }}。</div>

    <template #actions>
      <button v-if="!done" class="ghost" :disabled="busy" @click="closeDialog">取消</button>
      <button v-if="!done" class="danger" :disabled="busy" @click="confirm">
        {{ busy ? "处理中…" : "移除" }}
      </button>
      <button v-else class="primary" @click="closeDialog">完成</button>
    </template>
  </BaseDialog>
</template>
