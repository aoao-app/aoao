<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import {
  copy,
  displayName,
  openDialog,
  pullNow,
  retryOutbox,
  state,
  toast,
} from "../store.js";

const menu = ref(null);

const identityLabel = computed(() => {
  const id = state.identity;
  if (!id) return "…";
  return id.display_name ? id.display_name : displayName(id.address);
});

const queueLabel = computed(() =>
  state.outboxLen > 0 ? `${state.outboxLen} 待投递` : "已同步",
);

async function onRetry() {
  try {
    const out = await retryOutbox();
    toast(`补投：处理 ${out.events} 条，队列 ${out.queued}`);
  } catch (e) {
    toast(`补投失败：${e}`, "error");
  }
}

async function onPull() {
  try {
    const out = await pullNow();
    toast(`拉取完成：新增 ${out.applied} 条，来源 ${out.sources}`);
  } catch (e) {
    toast(`拉取失败：${e}`, "error");
  }
}

function onDocumentClick(event) {
  if (state.plusOpen && menu.value && !menu.value.contains(event.target)) {
    state.plusOpen = false;
  }
}

onMounted(() => document.addEventListener("mousedown", onDocumentClick));
onBeforeUnmount(() => document.removeEventListener("mousedown", onDocumentClick));
</script>

<template>
  <header class="topbar">
    <span class="brand">aoao</span>

    <button
      v-if="state.identity"
      class="identity ghost"
      :title="state.identity.address"
      @click="copy(state.identity.address, '地址已复制')"
    >
      <span>{{ identityLabel }}</span>
      <span class="addr mono">{{ state.identity.address }}</span>
    </button>

    <div class="grow"></div>

    <div class="status" aria-live="polite">
      <span class="queue-dot" :class="{ pending: state.outboxLen > 0 }"></span>
      <span>{{ queueLabel }}</span>
      <button class="ghost" @click="onRetry">补投</button>
      <button class="ghost" @click="onPull">拉取</button>
      <button class="ghost" @click="openDialog('endpoints')">接入点</button>
    </div>

    <div ref="menu" class="menu-wrap">
      <button
        class="icon"
        aria-label="新建"
        aria-haspopup="menu"
        :aria-expanded="state.plusOpen"
        @click="state.plusOpen = !state.plusOpen"
      >
        ＋
      </button>
      <div v-if="state.plusOpen" class="menu" role="menu">
        <button role="menuitem" @click="openDialog('add-contact')">
          <span>🎫</span><span>加联系人</span>
        </button>
        <button role="menuitem" @click="openDialog('new-room')">
          <span>🏛</span><span>创建房间</span>
        </button>
        <button role="menuitem" @click="openDialog('join')">
          <span>🔗</span><span>用邀请码加入</span>
        </button>
        <div class="menu-note">aoao 没有目录：只能凭名片或邀请码建立关系。</div>
      </div>
    </div>
  </header>
</template>
