<script setup>
import { computed, ref } from "vue";
import Avatar from "./Avatar.vue";
import { saveProfile, state, toast } from "../store.js";

const name = ref("");
const busy = ref(false);
const error = ref("");

const previewName = computed(() => name.value.trim() || "你");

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

function skipAvatar() {
  toast("头像可以稍后在设置里补充");
}
</script>

<template>
  <section class="wizard" aria-label="设置昵称">
    <form class="wizard-card" @submit.prevent="submit">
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
        <button type="button" class="ghost small" disabled aria-label="上传头像（暂未开放）">
          上传头像
        </button>
        <span class="muted small">暂时用昵称首字母作为头像，可跳过。</span>
      </div>

      <div v-if="error" class="note danger" role="alert">{{ error }}</div>

      <button class="primary wide" type="submit" :disabled="!name.trim() || busy">
        {{ busy ? "保存中…" : "开始使用" }}
      </button>
      <button type="button" class="ghost small" @click="skipAvatar">稍后设置头像</button>
    </form>
  </section>
</template>
