<script setup>
import BaseDialog from "./BaseDialog.vue";
import {
  closeDialog,
  finishRotation,
  loadHomeAps,
  myHomeAps,
  prefs,
  rotateAp,
  savePrefs,
  stamp,
} from "../store.js";
import { computed, onMounted, ref } from "vue";

const step = ref(1);
const newHint = ref("");
const acknowledged = ref(false);
const busy = ref(false);
const error = ref("");
const rotation = ref(null);
const oldAps = ref([]);
const oldHint = ref("");
const finishResult = ref(null);
const finishError = ref("");

const canFinish = computed(() => oldAps.value.length > 0 && oldHint.value);

async function load() {
  await loadHomeAps();
  oldAps.value = myHomeAps.list.map((ap) => ap.hint);
  oldHint.value = oldAps.value[0] || "";
}

async function confirm() {
  error.value = "";
  busy.value = true;
  try {
    rotation.value = await rotateAp(newHint.value.trim());
    prefs.attachments[newHint.value.trim()] = rotation.value.expires_at * 1000;
    savePrefs();
    oldAps.value = oldAps.value.filter((h) => h !== newHint.value.trim());
    oldHint.value = oldAps.value[0] || "";
    step.value = 4;
    await loadHomeAps();
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function finish() {
  finishError.value = "";
  busy.value = true;
  try {
    finishResult.value = await finishRotation(oldHint.value.trim());
    await loadHomeAps();
  } catch (e) {
    finishError.value = String(e);
  } finally {
    busy.value = false;
  }
}

onMounted(load);
</script>

<template>
  <BaseDialog
    title="更换接入点"
    lead="三步完成：选择新接入点 → 看清影响 → 确认切换。旧接入点会保留迁移指针。"
    @close="closeDialog"
  >
    <div class="step-dots">
      <span :class="{ on: step >= 1 }"></span>
      <span :class="{ on: step >= 2 }"></span>
      <span :class="{ on: step >= 3 }"></span>
    </div>

    <div v-if="step === 1" class="stack">
      <input
        v-model="newHint"
        data-autofocus
        placeholder="新接入点 hint（hex）"
        aria-label="新接入点 hint"
      />
      <p class="muted small">
        新接入点必须先在线并接受归属凭证，失败时不会改动当前地址。
      </p>
      <div v-if="error" class="note danger">{{ error }}</div>
    </div>

    <div v-else-if="step === 2" class="stack">
      <div class="note warn">
        <strong>切换后会发生什么：</strong>
        <ul style="margin: 8px 0 0; padding-left: 18px; line-height: 1.8">
          <li>旧接入点会保留一个迁移指针（redirect），最长 30 天。</li>
          <li>还没收到你新名片的联系人，可能继续投递到旧地址。</li>
          <li>旧地址到期后，未更新的联系需要重新交换名片才能恢复投递。</li>
          <li>房间与条约不受影响；变更的只是你的归属接入点。</li>
        </ul>
      </div>
      <label class="checkline">
        <input v-model="acknowledged" type="checkbox" />
        <span>我已理解旧地址仍可能继续收到投递，且需要通知联系人更新名片。</span>
      </label>
    </div>

    <div v-else-if="step === 3" class="stack">
      <div class="kv">
        <span class="k">新接入点</span><span class="v mono">{{ newHint }}</span>
        <span class="k">当前接入点</span>
        <span class="v">{{ oldAps.length }} 个（切换后保留 redirect）</span>
      </div>
      <div class="note">
        确认后会先登记新接入点并发送名片更新；收尾步骤再移除旧接入点。
      </div>
      <div v-if="error" class="note danger">{{ error }}</div>
    </div>

    <div v-else class="stack">
      <div class="note" role="status">
        新接入点已登记，凭证有效期到 {{ stamp(rotation?.expires_at) }}。
        已通知 {{ rotation?.announced ?? 0 }} 位联系人。
      </div>
      <div class="kv">
        <span class="k">当前接入点</span><span class="v">{{ rotation?.home_aps.length }} 个</span>
        <span class="k">迁移指针</span>
        <span class="v">{{ rotation?.redirect_sent ? "已提交" : "尚未提交" }}</span>
      </div>

      <template v-if="!finishResult">
        <h3>收尾：移除旧接入点</h3>
        <div class="stack">
          <select
            v-model="oldHint"
            aria-label="选择要移除的旧接入点"
            style="padding: 8px; border-radius: 8px; background: #12141a; border: 1px solid var(--line)"
          >
            <option v-for="h in oldAps" :key="h" :value="h">{{ h }}</option>
          </select>
          <p class="muted small">
            收尾会移除旧接入点的归属凭证；迁移指针仍会保留到到期，避免正在投递的一方立刻失败。
          </p>
          <button class="primary" :disabled="!canFinish || busy" @click="finish">
            完成替换
          </button>
          <div v-if="finishError" class="note danger">{{ finishError }}</div>
        </div>
      </template>

      <div v-else class="note" role="status">
        旧接入点已移除，当前 {{ finishResult.home_aps.length }} 个接入点；
        迁移指针{{ finishResult.redirect_sent ? "已提交" : "未提交" }}。
      </div>
    </div>

    <template #actions>
      <button class="ghost" @click="closeDialog">
        {{ step === 4 ? "稍后收尾" : "取消" }}
      </button>
      <button v-if="step === 1" class="primary" :disabled="!newHint.trim()" @click="step = 2">
        下一步
      </button>
      <button
        v-else-if="step === 2"
        class="primary"
        :disabled="!acknowledged"
        @click="step = 3"
      >
        下一步
      </button>
      <button v-else-if="step === 3" class="primary" :disabled="busy" @click="confirm">
        确认切换
      </button>
      <button v-else class="primary" @click="closeDialog">完成</button>
    </template>
  </BaseDialog>
</template>
