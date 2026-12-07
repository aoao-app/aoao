<script setup>
import { computed, onMounted, ref, watch } from "vue";
import {
  addDevice,
  announceDevice,
  displayName,
  loadDevices,
  loadTreaty,
  retryOutbox,
  toast,
} from "../store.js";

const props = defineProps({ roomId: { type: String, required: true } });

const devices = ref([]);
const treaty = ref(null);
const busy = ref("");
const progress = ref(null);
const failure = ref(null);

const ownerView = computed(() => Boolean(treaty.value?.owner_is_me));
const grouped = computed(() => {
  const map = new Map();
  for (const d of devices.value) {
    if (!map.has(d.member)) map.set(d.member, []);
    map.get(d.member).push(d);
  }
  return Array.from(map, ([member, rows]) => ({ member, rows }));
});

async function load() {
  try {
    devices.value = await loadDevices(props.roomId);
    treaty.value = await loadTreaty(props.roomId);
  } catch (e) {
    toast(`加载设备失败：${e}`, "error");
  }
}

async function declare() {
  busy.value = "announce";
  progress.value = "正在声明本设备…";
  failure.value = null;
  try {
    const out = await announceDevice(props.roomId);
    progress.value =
      out.state === "delivered" ? "本设备已声明" : "声明已入队，等待接入点可达";
    await load();
  } catch (e) {
    progress.value = null;
    failure.value = String(e);
  } finally {
    busy.value = "";
  }
}

async function include(device) {
  busy.value = device.device;
  progress.value = "正在更新房间密钥…";
  failure.value = null;
  try {
    const out = await addDevice(props.roomId, device.device);
    progress.value =
      out.state === "delivered"
        ? "密钥组已更新"
        : "密钥更新已入队，等待接入点可达";
    await load();
  } catch (e) {
    progress.value = null;
    failure.value = String(e);
  } finally {
    busy.value = "";
  }
}

async function retry() {
  try {
    const out = await retryOutbox();
    progress.value = `已重试：处理 ${out.events} 条，队列 ${out.queued}`;
    failure.value = null;
    await load();
  } catch (e) {
    failure.value = String(e);
  }
}

onMounted(load);
watch(() => props.roomId, load);
</script>

<template>
  <div class="panel-section">
    <div class="row" style="justify-content: space-between">
      <h3 style="margin: 0">设备</h3>
      <button class="ghost small" :disabled="busy === 'announce'" @click="declare">
        声明本设备
      </button>
    </div>

    <div v-if="progress" class="note" role="status">{{ progress }}</div>
    <div v-if="failure" class="note danger" role="alert">
      <div>设备操作失败：{{ failure }}</div>
      <button class="ghost small" style="margin-top: 6px" @click="retry">重试</button>
    </div>

    <div v-for="group in grouped" :key="group.member" class="panel-section" style="margin-top: 12px">
      <div class="row" style="justify-content: space-between">
        <span class="small muted">
          {{ displayName(group.member) }} · {{ group.rows.length }} 台
        </span>
      </div>
      <div class="list">
        <div v-for="d in group.rows" :key="d.device" class="list-item">
          <div class="body">
            <div class="title">
              <span class="mono">{{ d.device.slice(0, 12) }}…</span>
              <span v-if="d.is_current" class="pill lock">当前设备</span>
              <span v-if="d.has_key_package" class="pill">有密钥包</span>
              <span v-else class="pill">无密钥包</span>
            </div>
            <div class="sub">
              接入点：{{ d.hint ? d.hint.slice(0, 16) + "…" : "未声明" }}
            </div>
          </div>
          <button
            v-if="ownerView && !d.is_current && d.has_key_package"
            class="ghost small"
            :disabled="busy === d.device"
            @click="include(d)"
          >
            加入密钥组
          </button>
        </div>
      </div>
    </div>

    <p v-if="devices.length === 0" class="muted small">
      还没有设备声明。成员首次加入房间时会自动声明本设备。
    </p>
    <p class="muted small">
      移除设备会触发一次密钥更新；失败时不要重复声明，先补投队列。
    </p>
  </div>
</template>
