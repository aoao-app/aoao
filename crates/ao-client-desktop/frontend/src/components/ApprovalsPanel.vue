<script setup>
import { computed, ref } from "vue";
import {
  approveInvite,
  copy,
  displayName,
  inviteStage,
  makeInvite,
  prefs,
  rejectInvite,
  revokeInvite,
  roomName,
  roomsById,
  stampMs,
  state,
  submittedApplications,
  toast,
  withdrawApplication,
} from "../store.js";

const props = defineProps({ roomId: { type: String, default: "" } });

const form = ref({
  roomId: props.roomId || "",
  invitee: "",
  ttlDays: 1,
});
const created = ref(null);
const busy = ref(false);
const error = ref("");

const scopedInvites = computed(() =>
  props.roomId ? prefs.invites.filter((i) => i.room_id === props.roomId) : prefs.invites,
);

const approvals = computed(() =>
  scopedInvites.value.filter(
    (inv) =>
      inv.state === "open" &&
      inv.invitee &&
      roomsById.value.get(inv.room_id)?.owner_is_me,
  ),
);

const outgoing = computed(() => scopedInvites.value);

const applications = computed(() =>
  props.roomId
    ? submittedApplications.value.filter((a) => a.room_id === props.roomId)
    : submittedApplications.value,
);

const inviteableRooms = computed(() => state.rooms.filter((r) => !r.archived));

const isOwnerView = computed(() => {
  const id = props.roomId || form.value.roomId;
  return Boolean(id && roomsById.value.get(id)?.owner_is_me);
});

async function generate() {
  error.value = "";
  busy.value = true;
  created.value = null;
  try {
    created.value = await makeInvite(
      form.value.roomId || null,
      form.value.invitee || null,
      form.value.ttlDays,
    );
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function approve(inv) {
  busy.value = true;
  error.value = "";
  try {
    await approveInvite(inv.id);
    toast("已批准并发出加入邀请");
  } catch (e) {
    error.value = `批准失败：${e}`;
  } finally {
    busy.value = false;
  }
}

function reject(inv) {
  rejectInvite(inv.id);
  toast("已拒绝该申请（本地记录）");
}

async function withdraw(app) {
  await withdrawApplication(app.id);
  toast("已撤回本地申请记录");
}

function stageFlow(inv) {
  const room = roomsById.value.get(inv.room_id);
  if (inv.state !== "open") return null;
  if (room?.owner_is_me) return "对方接受后由你批准";
  return "等待对方接受 → 等待 owner 审批";
}
</script>

<template>
  <div class="panel-section">
    <template v-if="approvals.length">
      <h3>待你批准</h3>
      <div class="list">
        <div v-for="inv in approvals" :key="inv.id" class="list-item">
          <div class="body">
            <div class="title">{{ displayName(inv.invitee) }}</div>
            <div class="sub">「{{ roomName(inv.room_id) }}」· 申请人名片已提交</div>
          </div>
          <div class="row">
            <button class="primary small" :disabled="busy" @click="approve(inv)">批准</button>
            <button class="danger small" @click="reject(inv)">拒绝</button>
          </div>
        </div>
      </div>
      <p class="muted small" style="margin-top: 6px">
        批准会调用加入语义命令并把对方设备加入密钥组；拒绝只关闭本条申请记录。
      </p>
    </template>

    <h3>生成邀请</h3>
    <div class="stack">
      <select
        v-model="form.roomId"
        aria-label="邀请加入的房间"
        style="width: 100%; padding: 8px; border-radius: 8px; background: #12141a; border: 1px solid var(--line)"
      >
        <option value="">一次性邀请（不含房间）</option>
        <option v-for="r in inviteableRooms" :key="r.room_id" :value="r.room_id">
          {{ roomName(r.room_id) }}
        </option>
      </select>
      <select
        v-model="form.invitee"
        aria-label="邀请对象"
        style="width: 100%; padding: 8px; border-radius: 8px; background: #12141a; border: 1px solid var(--line)"
      >
        <option value="">不指定（只出示链接）</option>
        <option v-for="c in state.contacts" :key="c.address" :value="c.address">
          {{ displayName(c.address) }}
        </option>
      </select>
      <div class="row">
        <select
          v-model.number="form.ttlDays"
          aria-label="有效期"
          style="padding: 8px; border-radius: 8px; background: #12141a; border: 1px solid var(--line)"
        >
          <option :value="1">1 天</option>
          <option :value="7">7 天</option>
          <option :value="30">30 天</option>
        </select>
        <button class="primary" :disabled="busy" @click="generate">生成邀请链接</button>
      </div>
      <p class="muted small">
        指定邀请对象后，你作为 owner 可以在「待你批准」里直接批准；不指定时只能等对方把名片送到你的接入点。
      </p>
    </div>

    <div v-if="error" class="note danger" role="alert">{{ error }}</div>

    <div v-if="created" class="note" role="status">
      <div class="row" style="justify-content: space-between">
        <span>邀请链接（{{ inviteStage(created) }}）</span>
        <button class="ghost small" @click="copy(created.link, '邀请链接已复制')">复制</button>
      </div>
      <textarea readonly :value="created.link" aria-label="邀请链接"></textarea>
    </div>

    <h3 style="margin-top: 18px">我发出的邀请</h3>
    <div v-if="outgoing.length" class="list">
      <div v-for="inv in outgoing" :key="inv.id" class="list-item">
        <div class="body">
          <div class="title">
            <span>{{ inv.room_id ? roomName(inv.room_id) : "一次性邀请" }}</span>
            <span class="pill">{{ inviteStage(inv) }}</span>
          </div>
          <div class="sub">
            对象：{{ inv.invitee ? displayName(inv.invitee) : "未指定" }} ·
            到期 {{ stampMs(inv.expires_at) }}
          </div>
          <div class="sub">{{ stageFlow(inv) }}</div>
        </div>
        <div class="stack" style="gap: 6px">
          <button class="ghost small" @click="copy(inv.link, '邀请链接已复制')">复制</button>
          <button
            v-if="inv.state === 'open'"
            class="ghost small"
            @click="revokeInvite(inv.id)"
          >
            撤销
          </button>
        </div>
      </div>
    </div>
    <p v-else class="muted small">还没有发出邀请。</p>

    <h3 style="margin-top: 18px">我提交的申请</h3>
    <div v-if="applications.length" class="list">
      <div v-for="app in applications" :key="app.id" class="list-item">
        <div class="body">
          <div class="title">
            <span>{{ roomName(app.room_id) }}</span>
            <span class="pill">已提交</span>
          </div>
          <div class="sub">邀请人：{{ app.inviter ? displayName(app.inviter) : "未知" }} · 等待 owner 审批</div>
        </div>
        <button class="ghost small" @click="withdraw(app)">撤回</button>
      </div>
    </div>
    <p v-else class="muted small">没有待审批的加入申请。</p>

    <div class="note warn">
      撤销与撤回都是本地记录操作：邀请令牌可能在接入点仍然有效，申请也已经送达对方接入点。
      协议层撤销入口未开放。
    </div>

    <p v-if="isOwnerView" class="muted small">
      你是该房间 owner，可以直接批准指定对象的邀请；其他申请需要对方先送达名片。
    </p>
  </div>
</template>
