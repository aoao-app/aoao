<script setup>
import BaseDialog from "./BaseDialog.vue";
import { acceptInvite, closeDialog, displayNameOf, roomName, state } from "../store.js";
import { computed, ref } from "vue";

const link = ref("");
const busy = ref(false);
const error = ref("");
const result = ref(null);

const inviterName = computed(() =>
  result.value?.inviter ? displayNameOf(result.value.inviter) : "邀请人",
);

async function submit() {
  if (!link.value.trim() || busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    result.value = await acceptInvite(link.value.trim());
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

function finish() {
  closeDialog();
  state.folder = "all";
}
</script>

<template>
  <BaseDialog
    title="用邀请码加入"
    lead="粘贴邀请链接或邀请码。申请会先送到邀请人，群主批准后房间才会出现在会话列表。"
    @close="closeDialog"
  >
    <form v-if="!result" class="stack" @submit.prevent="submit">
      <input
        v-model="link"
        data-autofocus
        placeholder="邀请链接 / 邀请码"
        aria-label="邀请链接"
        autocomplete="off"
      />
      <div v-if="error" class="note danger" role="alert">{{ error }}</div>
    </form>

    <div v-else class="stack">
      <div v-if="result.join_state === 'Pending'" class="note" role="status">
        申请已提交，等待群主批准。
      </div>
      <div v-else-if="result.join_state === 'Approved'" class="note" role="status">
        群主已批准，房间即将出现。
      </div>
      <div v-else-if="result.join_state === 'Rejected'" class="note danger" role="alert">
        申请被拒绝。
      </div>
      <div v-else-if="result.join_error" class="note danger" role="alert">
        申请未送达：{{ result.join_error }}
      </div>
      <div class="kv">
        <span class="k">房间</span><span class="v">{{ roomName(result.room_id) }}</span>
        <span class="k">邀请人</span><span class="v">{{ inviterName }}</span>
      </div>
      <p class="muted small">批准前不会收到房间消息，也不会出现在会话列表。</p>
    </div>

    <template #actions>
      <button v-if="!result" class="ghost" @click="closeDialog">取消</button>
      <button v-if="!result" class="primary" :disabled="!link.trim() || busy" @click="submit">
        {{ busy ? "提交中…" : "提交申请" }}
      </button>
      <button v-else class="primary" @click="finish">完成</button>
    </template>
  </BaseDialog>
</template>
