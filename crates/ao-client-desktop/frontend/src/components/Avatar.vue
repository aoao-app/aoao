<script setup>
import { computed, ref, watch } from "vue";
import { avatarSrc } from "../store.js";
import { avatarRequestKey, avatarResultApplies } from "../avatar.js";

/*
 * One person or room mark.
 *
 * A picture wins over the initial block, but only once the shell can hand over
 * bytes: a profile carries a reference (§3.5), so the component asks the store
 * for it and keeps drawing the initial until that resolves. A missing object,
 * an unreachable access point or a picture the WebView cannot decode all end in
 * the same place — the initial — never a torn image.
 *
 * `photo` is a URL this device already resolved (a room's local picture);
 * `owner` + `objectHash` is a profile reference fetched through the shell.
 */
const props = defineProps({
  name: { type: String, default: "?" },
  seed: { type: String, default: "" },
  size: { type: Number, default: 48 },
  photo: { type: String, default: "" },
  owner: { type: String, default: "" },
  objectHash: { type: String, default: "" },
  mime: { type: String, default: "" },
  objectSize: { type: Number, default: 0 },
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

const photoStyle = computed(() => ({
  width: `${props.size}px`,
  height: `${props.size}px`,
}));

const src = ref(String(props.photo || ""));

async function resolve() {
  const request = avatarRequestKey(props);
  if (props.photo) {
    src.value = String(props.photo);
    return;
  }
  if (!request) {
    src.value = "";
    return;
  }
  // Back to the initial while this person's picture is on the way: the same
  // instance is reused when another conversation is picked (the chat header is
  // one node), and holding the previous picture there would show the wrong
  // person until the new fetch lands.
  src.value = "";
  try {
    const next = await avatarSrc(props.owner, {
      object_hash_hex: props.objectHash,
      mime: props.mime,
      size: props.objectSize,
    });
    // The props may have moved on while the fetch was in flight: a result for
    // the previous person must be dropped, not painted onto this one.
    if (!avatarResultApplies(request, props)) return;
    src.value = next;
  } catch {
    if (!avatarResultApplies(request, props)) return;
    src.value = "";
  }
}

/// An asset the WebView drops (file gone from the media directory, protocol
/// scope changed) falls back to the initial instead of leaving a torn image.
function onImageError() {
  src.value = "";
}

watch(
  () => avatarRequestKey(props),
  () => {
    void resolve();
  },
  { immediate: true },
);
</script>

<template>
  <span v-if="!src" class="avatar" :style="style" aria-hidden="true" draggable="false">{{ initial }}</span>
  <span v-else class="avatar avatar-photo" :style="photoStyle" aria-hidden="true">
    <img :src="src" alt="" draggable="false" @error="onImageError" />
  </span>
</template>
