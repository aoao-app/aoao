<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref } from "vue";

const props = defineProps({
  title: { type: String, required: true },
  lead: { type: String, default: "" },
  width: { type: String, default: "" },
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(["close"]);

const panel = ref(null);
let lastFocus = null;

function focusables() {
  if (!panel.value) return [];
  return Array.from(
    panel.value.querySelectorAll(
      'button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), [tabindex]:not([tabindex="-1"])',
    ),
  );
}

function onKeydown(event) {
  if (event.key === "Escape") {
    event.stopPropagation();
    event.preventDefault();
    if (!props.busy) emit("close");
    return;
  }
  if (event.key !== "Tab") return;
  const list = focusables();
  if (!list.length) return;
  const first = list[0];
  const last = list[list.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

onMounted(async () => {
  lastFocus = document.activeElement;
  await nextTick();
  const list = focusables();
  const preferred = panel.value?.querySelector("[data-autofocus]");
  (preferred || list[0])?.focus();
});

onBeforeUnmount(() => {
  if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
});

function onOverlay() {
  if (!props.busy) emit("close");
}
</script>

<template>
  <div class="dialog-overlay" @mousedown.self="onOverlay">
    <div
      ref="panel"
      class="dialog"
      role="dialog"
      aria-modal="true"
      :aria-label="title"
      :style="width ? { width } : null"
      @keydown="onKeydown"
    >
      <h2>{{ title }}</h2>
      <p v-if="lead" class="lead">{{ lead }}</p>
      <slot />
      <div class="dialog-actions">
        <slot name="actions" />
      </div>
    </div>
  </div>
</template>
