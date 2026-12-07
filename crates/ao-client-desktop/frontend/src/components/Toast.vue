<script setup>
import { computed } from "vue";
import { state } from "../store.js";

const visible = computed(() => Boolean(state.toast.text));
</script>

<template>
  <div
    v-if="visible"
    class="toast"
    :class="state.toast.kind"
    role="status"
    aria-live="polite"
  >
    {{ state.toast.text }}
  </div>
</template>
