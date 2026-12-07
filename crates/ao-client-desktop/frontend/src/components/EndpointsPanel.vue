<script setup>
import { computed, onMounted, ref, watch } from "vue";
import {
  age,
  attachAp,
  loadHomeAps,
  loadTreaty,
  myHomeAps,
  openDialog,
  prefs,
  retryOutbox,
  savePrefs,
  state,
  toast,
  stamp,
} from "../store.js";

const props = defineProps({ roomId: { type: String, default: "" } });

const hint = ref("");
const busy = ref(false);
const treaty = ref(null);
const message = ref("");

const targets = computed(() => treaty.value?.access_points || []);

function expiry(h) {
  const ts = prefs.attachments[h];
  return ts ? stamp(ts / 1000) : "未记录";
}

async function load() {
  try {
    await loadHomeAps();
    if (props.roomId) treaty.value = await loadTreaty(props.roomId);
  } catch (e) {
    toast(`加载接入点失败：${e}`, "error");
  }
}

async function attach() {
  const value = hint.value.trim();
  if (!value) return;
  busy.value = true;
  message.value = "";
  try {
    const expires = await attachAp(value);
    prefs.attachments[value] = expires * 1000;
    savePrefs();
    hint.value = "";
    message.value = `已登记接入点，凭证有效期至 ${stamp(expires)}`;
    await load();
  } catch (e) {
    message.value = `登记失败：${e}`;
  } finally {
    busy.value = false;
  }
}

async function retry() {
  try {
    const out = await retryOutbox();
    message.value = `已重试投递：处理 ${out.events} 条，队列 ${out.queued}`;
  } catch (e) {
    message.value = `重试失败：${e}`;
  }
}

onMounted(load);
watch(() => props.roomId, load);
</script>

<template>
  <div class="panel-section">
    <h3>我的接入点</h3>
    <div v-if="myHomeAps.list.length" class="list">
      <div v-for="ap in myHomeAps.list" :key="ap.hint" class="list-item">
        <div class="body">
          <div class="title">
            <span class="mono">{{ ap.ap_id.slice(0, 12) }}…</span>
            <span class="pill lock">home AP</span>
          </div>
          <div class="sub mono">hint {{ ap.hint.slice(0, 16) }}…</div>
          <div class="sub">凭证到期：{{ expiry(ap.hint) }}</div>
        </div>
      </div>
    </div>
    <p v-else class="note warn">
      还没有登记接入点。收发消息与创建房间都需要至少一个接入点。
    </p>

    <form class="inline-form" style="margin-top: 10px" @submit.prevent="attach">
      <input
        v-model="hint"
        placeholder="接入点 hint（hex）"
        aria-label="接入点 hint"
        autocomplete="off"
      />
      <button :disabled="busy">登记</button>
    </form>

    <div v-if="message" class="note" role="status">{{ message }}</div>

    <h3 style="margin-top: 18px">投递健康</h3>
    <div class="kv">
      <span class="k">最近成功投递</span><span class="v">{{ age(prefs.lastDeliveryAt) }}</span>
      <span class="k">待补投</span><span class="v">{{ state.outboxLen }} 条</span>
      <span class="k">失败计数</span><span class="v">{{ prefs.failures }}</span>
    </div>
    <div class="row" style="margin-top: 8px">
      <button class="ghost small" @click="retry">立即重试</button>
      <button class="primary small" @click="openDialog('rotate-ap')">更换接入点</button>
    </div>

    <h3 style="margin-top: 18px">离线队列</h3>
    <div v-if="state.outbox.length" class="list">
      <div v-for="row in state.outbox" :key="row.id" class="list-item">
        <div class="body">
          <div class="title">
            <span class="mono">{{ row.event.slice(0, 12) }}…</span>
            <span class="pill">{{ row.attempts }} 次尝试</span>
          </div>
          <div class="sub">
            目标 {{ row.targets }} 个 · 下次重试 {{ stamp(row.next_try_at) }}
          </div>
        </div>
        <button class="ghost small" disabled title="协议层未提供单条取消">取消</button>
      </div>
    </div>
    <p v-else class="muted small">队列为空。</p>
    <div class="row" style="margin-top: 8px">
      <button class="ghost small" :disabled="!state.outbox.length" @click="retry">全部重试</button>
    </div>

    <template v-if="targets.length">
      <h3 style="margin-top: 18px">房间投递目标</h3>
      <div class="list">
        <div v-for="ap in targets" :key="ap" class="list-item">
          <div class="body">
            <div class="title mono">{{ ap.slice(0, 12) }}…</div>
            <div class="sub">条约登记的接入点；最近成功时间按本机投递记录</div>
          </div>
        </div>
      </div>
    </template>

    <p class="muted small" style="margin-top: 14px">
      接入点信息只出现在详情抽屉，不进入会话行。更换接入点时旧地址会保留迁移指针，
      未更新联系人的一方可能继续投旧地址。
    </p>
  </div>
</template>
