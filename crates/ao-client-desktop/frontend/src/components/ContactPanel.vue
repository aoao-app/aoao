<script setup>
import { computed, onMounted, ref, watch } from "vue";
import {
  contactDetail,
  copy,
  displayName,
  sendMyCard,
  stampMs,
  state,
  toast,
} from "../store.js";

const props = defineProps({ address: { type: String, required: true } });

const detail = ref(null);
const busy = ref(false);

const contact = computed(() => state.contacts.find((c) => c.address === props.address));

async function load() {
  try {
    detail.value = await contactDetail(props.address);
  } catch (e) {
    toast(`加载联系人失败：${e}`, "error");
  }
}

async function sendCard() {
  busy.value = true;
  try {
    await sendMyCard(props.address);
  } finally {
    busy.value = false;
  }
}

onMounted(load);
watch(() => props.address, load);
</script>

<template>
  <div class="panel-section">
    <h3>联系人</h3>
    <div class="stack">
      <div class="row">
        <span class="avatar">{{ displayName(props.address).slice(0, 1) }}</span>
        <div class="grow">
          <div class="title" style="font-weight: 600">{{ displayName(props.address) }}</div>
          <div class="sub mono" style="word-break: break-all">{{ props.address }}</div>
        </div>
      </div>

      <div class="kv">
        <span class="k">接入点</span>
        <span class="v">{{ contact?.endpoints ?? 0 }} 个</span>
        <span class="k">密钥包</span>
        <span class="v">{{ detail?.has_key_package ? "已附带" : "未附带" }}</span>
        <span class="k">名片更新</span>
        <span class="v">{{ detail ? stampMs(detail.updated_at * 1000) : "—" }}</span>
        <span class="k">加密</span>
        <span class="v">端到端加密已开启</span>
      </div>

      <div v-if="detail?.endpoints?.length" class="list">
        <div v-for="ap in detail.endpoints" :key="ap" class="list-item">
          <div class="body">
            <div class="title mono">{{ ap.slice(0, 14) }}…</div>
            <div class="sub">对方登记的接入点</div>
          </div>
        </div>
      </div>

      <div class="row">
        <button class="primary" :disabled="busy" @click="sendCard">发送我的名片</button>
        <button class="ghost" @click="copy(props.address, '地址已复制')">复制地址</button>
      </div>

      <div class="note">
        名片里的接入点只用于投递；对方换接入点后会发来新名片，旧地址可能继续可用一段时间。
      </div>
    </div>
  </div>
</template>
