<script setup>
import { computed, onMounted, ref, watch } from "vue";
import {
  displayName,
  loadDevices,
  loadTreaty,
  openDialog,
  openDrawer,
  prefs,
  roomName,
  state,
  toast,
} from "../store.js";

const props = defineProps({ roomId: { type: String, required: true } });

const treaty = ref(null);
const devices = ref([]);
const loading = ref(false);

const deviceCount = computed(() => {
  const map = new Map();
  for (const d of devices.value) map.set(d.member, (map.get(d.member) || 0) + 1);
  return map;
});

const pending = computed(() =>
  prefs.invites.filter(
    (inv) => inv.room_id === props.roomId && inv.state === "open" && inv.invitee,
  ),
);

const ownerView = computed(() => Boolean(treaty.value?.owner_is_me));

async function load() {
  loading.value = true;
  try {
    treaty.value = await loadTreaty(props.roomId);
    devices.value = await loadDevices(props.roomId);
  } catch (e) {
    toast(`加载成员失败：${e}`, "error");
  } finally {
    loading.value = false;
  }
}

function remove(address) {
  openDialog("remove-member", { roomId: props.roomId, address });
}

onMounted(load);
watch(() => props.roomId, load);
watch(() => state.rooms.length, load);
</script>

<template>
  <div class="panel-section">
    <div class="row" style="justify-content: space-between">
      <h3 style="margin: 0">成员</h3>
      <button v-if="ownerView" class="ghost small" @click="openDrawer('invites')">邀请成员</button>
    </div>

    <p v-if="loading" class="muted small">正在加载…</p>

    <div v-if="treaty" class="list">
      <div v-for="m in treaty.members" :key="m.address" class="list-item">
        <span class="avatar">{{ displayName(m.address).slice(0, 1) }}</span>
        <div class="body">
          <div class="title">
            <span>{{ m.is_me ? "我" : displayName(m.address) }}</span>
            <span class="pill" :class="{ owner: m.is_owner }">{{ m.is_owner ? "owner" : m.role }}</span>
            <span class="pill">{{ deviceCount.get(m.address) || 0 }} 台设备</span>
          </div>
          <div class="sub mono">{{ m.address }}</div>
        </div>
        <button
          v-if="ownerView && !m.is_owner && !m.is_me"
          class="danger small"
          @click="remove(m.address)"
        >
          移除
        </button>
      </div>
    </div>

    <template v-if="pending.length">
      <h3 style="margin-top: 16px">待审批</h3>
      <div class="list">
        <div v-for="inv in pending" :key="inv.id" class="list-item">
          <div class="body">
            <div class="title">{{ displayName(inv.invitee) }}</div>
            <div class="sub">申请加入「{{ roomName(inv.room_id) }}」· 批准后才会出现在成员列表</div>
          </div>
          <button v-if="ownerView" class="ghost small" @click="openDrawer('invites')">去审批</button>
        </div>
      </div>
    </template>

    <p class="muted small" style="margin-top: 14px">
      设备数来自房间内 kind 24 设备声明；移除成员会同时移除其全部设备。
    </p>
  </div>
</template>
