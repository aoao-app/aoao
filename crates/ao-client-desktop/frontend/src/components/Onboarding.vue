<script setup>
import { computed, ref } from "vue";
import Avatar from "./Avatar.vue";
import { bindHomeAp, needsApBinding, saveProfile, state } from "../store.js";
import { T } from "../terms.js";

/*
 * First run has two blocking segments, in order:
 *   1. connect a server (the access point this client sends through);
 *   2. choose a nickname.
 * The server segment has no skip: without it nothing can be sent or received.
 * Neither segment uses protocol words — it is a domain, not a key or a hint.
 */

const domain = ref("");
const apBusy = ref(false);
const apError = ref("");

const name = ref("");
const busy = ref(false);
const error = ref("");

const previewName = computed(() => name.value.trim() || "你");

async function submitAp() {
  const value = domain.value.trim();
  if (!value || apBusy.value) return;
  apBusy.value = true;
  apError.value = "";
  try {
    await bindHomeAp(value);
    // With a nickname already saved the surface drops straight into chat;
    // otherwise this form swaps to the nickname segment on its own.
  } catch (e) {
    apError.value = String(e);
  } finally {
    apBusy.value = false;
  }
}

async function submit() {
  if (!name.value.trim() || busy.value) return;
  busy.value = true;
  error.value = "";
  try {
    await saveProfile(name.value, "");
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <section class="wizard" aria-label="首次设置">
    <form v-if="needsApBinding" class="wizard-card" @submit.prevent="submitAp">
      <h1>{{ T.apTitle }}</h1>
      <p class="muted">{{ T.apIntro }}</p>

      <label class="field">
        <span>{{ T.apLabel }}</span>
        <input
          v-model="domain"
          data-autofocus
          :placeholder="T.apPlaceholder"
          :aria-label="T.apLabel"
          autocomplete="url"
          spellcheck="false"
          :disabled="apBusy"
        />
      </label>
      <p class="muted small">{{ T.apHelp }}</p>

      <div v-if="apError" class="note danger" role="alert">{{ apError }}</div>

      <button class="primary wide" type="submit" :disabled="!domain.trim() || apBusy">
        {{ apBusy ? T.apConnecting : T.apConnect }}
      </button>
    </form>

    <form v-else class="wizard-card" @submit.prevent="submit">
      <Avatar :name="previewName" :seed="state.identity?.address || 'me'" :size="88" />
      <h1>设置你的昵称</h1>
      <p class="muted">昵称用来显示给联系人和房间成员，可以随时修改。</p>

      <label class="field">
        <span>昵称</span>
        <input
          v-model="name"
          data-autofocus
          placeholder="例如：小满"
          aria-label="昵称"
          maxlength="32"
          autocomplete="nickname"
        />
      </label>

      <div class="avatar-placeholder">
        <span class="muted small">头像暂未开放，先用昵称首字母。</span>
      </div>

      <div v-if="error" class="note danger" role="alert">{{ error }}</div>

      <button class="primary wide" type="submit" :disabled="!name.trim() || busy">
        {{ busy ? "保存中…" : "开始使用" }}
      </button>
    </form>
  </section>
</template>
