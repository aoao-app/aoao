<script setup>
import { computed } from "vue";
import {
  displayName,
  openDrawer,
  pendingApprovals,
  requestCount,
  roomName,
  select,
  sessions,
  state,
  submittedApplications,
  withdrawApplication,
  toast,
} from "../store.js";

const selected = computed(() => state.selection);

function initials(name) {
  const text = String(name || "?");
  return text.slice(0, 1).toUpperCase();
}

function isActive(row) {
  return selected.value.kind === row.kind && selected.value.id === row.id;
}

async function openApproval(invite) {
  await select("room", invite.room_id);
  openDrawer("invites");
}

async function openApplication(app) {
  if (state.rooms.some((r) => r.room_id === app.room_id)) {
    await select("room", app.room_id);
    openDrawer("invites");
  } else {
    toast("房间尚未加入：等待 owner 批准后才会出现在会话列表");
  }
}

async function withdraw(app) {
  await withdrawApplication(app.id);
  toast("已撤回本地申请记录");
}
</script>

<template>
  <aside class="rail">
    <div class="rail-head">
      <div class="search">
        <span class="icon-left" aria-hidden="true">⌕</span>
        <input
          v-model="state.search"
          type="search"
          placeholder="搜索本地会话与联系人"
          aria-label="搜索本地会话与联系人"
        />
      </div>
    </div>

    <div class="rail-scroll">
      <template v-if="requestCount > 0">
        <div class="section-title">
          <span>请求</span>
          <span class="count">{{ requestCount }}</span>
        </div>
        <div class="list">
          <button
            v-for="inv in pendingApprovals"
            :key="`p-${inv.id}`"
            class="session"
            @click="openApproval(inv)"
          >
            <span class="avatar">审</span>
            <span class="meta">
              <span class="name">{{ displayName(inv.invitee) }}</span>
              <span class="sub">申请加入「{{ roomName(inv.room_id) }}」· 等待你批准</span>
            </span>
          </button>
          <div v-for="app in submittedApplications" :key="`a-${app.id}`" class="session">
            <span class="avatar">申</span>
            <span class="meta">
              <button class="name ghost" style="padding: 0; border: 0; background: none" @click="openApplication(app)">
                {{ roomName(app.room_id) }}
              </button>
              <span class="sub">已提交 · 等待 owner 审批</span>
            </span>
            <button class="ghost small" @click="withdraw(app)">撤回</button>
          </div>
        </div>
      </template>

      <div class="section-title">
        <span>会话</span>
        <span class="muted">{{ sessions.length }}</span>
      </div>

      <div v-if="sessions.length === 0" class="rail-empty">
        <p v-if="state.search.trim()">本地没有匹配的会话。用对方的名片添加联系人。</p>
        <p v-else>还没有会话。用对方的名片添加联系人，或创建 / 加入一个房间。</p>
      </div>

      <button
        v-for="row in sessions"
        :key="`${row.kind}-${row.id}`"
        class="session"
        :class="{ active: isActive(row), archived: row.archived }"
        @click="select(row.kind, row.id)"
      >
        <span class="avatar">{{ initials(row.name) }}</span>
        <span class="meta">
          <span class="name">
            {{ row.name }}
            <span v-if="row.archived" class="pill">已归档</span>
          </span>
          <span class="sub">{{ row.sub }}</span>
        </span>
        <span v-if="row.kind === 'room' && row.owner" class="pill owner">owner</span>
        <span v-else-if="row.kind === 'room'" class="pill lock" aria-label="端到端加密">🔒</span>
      </button>

      <div v-if="submittedApplications.length > 0" class="rail-empty">
        已提交的加入申请不会出现在会话列表，owner 批准后才会加入。
      </div>
    </div>
  </aside>
</template>
