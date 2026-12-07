<script setup>
import { computed } from "vue";

const props = defineProps({
  name: { type: String, default: "?" },
  seed: { type: String, default: "" },
  size: { type: Number, default: 48 },
});

const colors = [
  "hsl(210 44% 40%)",
  "hsl(160 34% 36%)",
  "hsl(28 52% 42%)",
  "hsl(330 38% 42%)",
  "hsl(265 38% 44%)",
  "hsl(190 40% 36%)",
  "hsl(10 46% 42%)",
  "hsl(45 40% 38%)",
];

const initial = computed(() => {
  const chars = Array.from(String(props.name || "?"));
  return (chars[0] || "?").toUpperCase();
});

const background = computed(() => {
  const text = String(props.seed || props.name || "");
  let hash = 0;
  for (let i = 0; i < text.length; i += 1) {
    hash = (hash * 31 + text.charCodeAt(i)) >>> 0;
  }
  return colors[hash % colors.length];
});

const style = computed(() => ({
  width: `${props.size}px`,
  height: `${props.size}px`,
  background: background.value,
  fontSize: `${Math.round(props.size * 0.4)}px`,
}));
</script>

<template>
  <span class="avatar" :style="style" aria-hidden="true" draggable="false">{{ initial }}</span>
</template>
