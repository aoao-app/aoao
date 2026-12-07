<script setup>
import BaseDialog from "./BaseDialog.vue";
import {
  acceptInvite,
  closeDialog,
  displayName,
  roomName,
  stamp,
  toast,
  withdrawApplication,
  prefs,
} from "../store.js";
import { ref } from "vue";

const link = ref("");
const busy = ref(false);
const error = ref("");
const result = ref(null);

async function submit() {
  error.value = "";
  busy.value = true;
  try {
    result.value = await acceptInvite(link.value.trim());
    toast("申请已提交，等待 owner 审批");
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

function withdraw() {
  const app = prefs.applications.find(
    (a) => a.room_id === result.value.room_id && a.state === "submitted",
  );
  if (app) {
    withdrawApplication(app.id);
    toast("已撤回本地申请记录");
  }
  closeDialog();
}
</script>

<template>
  <BaseDialog
    title="用邀请码加入"
    lead="粘贴邀请链接或邀请码。提交后会先把你的名片送到邀请人，再等待 owner 审批。"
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
      <div class="note">
        未加入的房间会进入左侧「请求」，不会直接混进会话列表；审批通过后才出现。
      </div>
    </form>

    <div v-else class="stack">
      <div class="note" role="status">
        已提交，等待 owner 审批。审批通过前房间不会出现在会话列表。
      </div>
      <div class="kv">
        <span class="k">房间</span><span class="v">{{ roomName(result.room_id) }}</span>
        <span class="k">邀请人</span>
        <span class="v">{{ result.inviter ? displayName(result.inviter) : "未知（名片已保留）" }}</span>
        <span class="k">名片</span>
        <span class="v">{{ result.card_sent ? "已发送" : "未发送（邀请人未知）" }}</span>
        <span class="k">邀请到期</span><span class="v">{{ stamp(result.expires_at) }}</span>
        <span class="k">入口接入点</span><span class="v">{{ result.entry_aps.length }} 个</span>
      </div>
      <p class="muted small">
        可以撤回本地记录，但请求已送达对方接入点；协议层没有撤回命令。
      </p>
    </div>

    <template #actions>
      <button v-if="!result" class="ghost" @click="closeDialog">取消</button>
      <button v-if="!result" class="primary" :disabled="!link.trim() || busy" @click="submit">
        提交申请
      </button>
      <template v-else>
        <button class="ghost" @click="withdraw">撤回</button>
        <button class="primary" @click="closeDialog">完成</button>
      </template>
    </template>
  </BaseDialog>
</template>
