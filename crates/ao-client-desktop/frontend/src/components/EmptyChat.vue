<script setup>
import { computed } from "vue";
import { openDialog, state } from "../store.js";
import { T } from "../terms.js";

const hasAny = computed(() => state.rooms.length > 0 || state.contacts.length > 0);
</script>

<template>
  <section class="empty" aria-label="空状态">
    <div class="empty-hero">
      <div class="empty-mark" aria-hidden="true">aoao</div>
      <h1>{{ hasAny ? "选择一个会话" : "开始你的第一个对话" }}</h1>
      <p v-if="hasAny">从左侧打开联系人单聊或房间。</p>
      <p v-else>用名片或邀请码建立联系，消息只保存在参与者的设备上。</p>
      <p v-if="state.connection !== 'online'" class="muted small">
        {{ state.connection === "connecting" ? T.connectionConnecting : T.connectionOffline }}
      </p>
    </div>

    <div v-if="!hasAny" class="empty-actions" role="group" aria-label="开始使用">
      <button class="primary" @click="openDialog('add-contact')">{{ T.addContact }}</button>
      <button @click="openDialog('new-room')">{{ T.createRoom }}</button>
      <button @click="openDialog('join')">{{ T.joinByInvite }}</button>
    </div>
  </section>
</template>
