<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { mediaPath, mediaSrc, openLocal, toast } from "../store.js";
import { T } from "../terms.js";

/*
 * One attachment inside a message bubble.
 *
 * A picture renders as a thumbnail that opens full screen; everything else as a
 * file card with "download" and "open". Both actions go through the shell's
 * `media_local_path`, which fetches, decrypts and verifies the object, so this
 * component never holds bytes or a key. The object hash stays internal: it is
 * only the argument the shell needs.
 */
const props = defineProps({
  message: { type: Object, required: true },
});

const attachment = computed(() => props.message.attachment || {});
const isImage = computed(() => String(attachment.value.mime || "").startsWith("image/"));
const published = computed(() => Boolean(attachment.value.hash));

const src = ref("");
const loading = ref(false);
const error = ref("");
const zoom = ref(false);

const sizeText = computed(() =>
  attachment.value.size ? T.fileSize(attachment.value.size) : "",
);
const label = computed(() => attachment.value.name || T.fileKind(attachment.value.mime));

async function resolve() {
  // Only a picture needs bytes to render: a file card shows type and size from
  // the message itself, and the file is fetched when the user asks for it.
  if (!isImage.value) return;
  const current = attachment.value;
  // A bubble that has not been published yet has no object to fetch: show the
  // local preview while the shell uploads it. A preview also wins when one is
  // present, since it is the exact bytes that were handed in.
  if (current.preview) {
    src.value = current.preview;
    error.value = "";
    return;
  }
  if (!current.hash) {
    src.value = "";
    error.value = "";
    return;
  }
  if (src.value && !error.value) return;
  loading.value = true;
  error.value = "";
  try {
    const path = await mediaPath(current);
    if (path) src.value = mediaSrc(path);
    else error.value = T.mediaFailed;
  } catch (e) {
    // The shell's error text (IPC timeout, client errors) stays in the console;
    // the bubble only says the file cannot be fetched right now.
    console.warn("[media] fetch failed", e);
    error.value = T.mediaFailed;
  } finally {
    loading.value = false;
  }
}

function retry() {
  src.value = "";
  error.value = "";
  void resolve();
}

async function openWith() {
  try {
    const path = await mediaPath(attachment.value);
    if (!path) return;
    await openLocal(path);
  } catch (e) {
    console.warn("[media] open failed", e);
    toast(T.mediaOpenFailed, "error");
  }
}

async function download() {
  try {
    const saved = await mediaPath(attachment.value, { saveAs: true });
    if (saved) toast(T.downloadDone);
  } catch (e) {
    console.warn("[media] download failed", e);
    toast(T.mediaFailed, "error");
  }
}

function closeZoom() {
  zoom.value = false;
}

/// A source the WebView cannot decode (asset protocol blocked, file gone) turns
/// into the same "取不到 · 重新获取" state instead of a broken image icon.
function onImageError() {
  zoom.value = false;
  src.value = "";
  error.value = T.mediaFailed;
}

function onKey(event) {
  if (event.key === "Escape" && zoom.value) {
    event.preventDefault();
    closeZoom();
  }
}

onMounted(() => {
  window.addEventListener("keydown", onKey);
  void resolve();
});
onBeforeUnmount(() => window.removeEventListener("keydown", onKey));
watch(
  () => attachment.value.hash,
  () => {
    src.value = "";
    void resolve();
  },
);
</script>

<template>
  <div v-if="isImage" class="attach-image">
    <button v-if="loading" class="attach-placeholder" type="button" disabled>
      {{ T.mediaLoading }}
    </button>
    <button v-else-if="error" class="attach-placeholder failed" type="button" @click="retry">
      {{ T.mediaFailed }} · {{ T.mediaRetry }}
    </button>
    <button v-else-if="!src" class="attach-placeholder" type="button" disabled>
      {{ T.statusSending }}
    </button>
    <button v-else class="attach-thumb" type="button" :aria-label="T.imageAlt" @click="zoom = true">
      <img :src="src" :alt="T.imageAlt" @error="onImageError" />
    </button>

    <Teleport to="body">
      <div
        v-if="zoom"
        class="attach-zoom"
        role="dialog"
        aria-modal="true"
        :aria-label="T.imageAlt"
        @click.self="closeZoom"
      >
        <img :src="src" :alt="T.imageAlt" @error="onImageError" />
        <button class="attach-zoom-close" type="button" :aria-label="T.previewClose" @click="closeZoom">
          ×
        </button>
      </div>
    </Teleport>
  </div>

  <div v-else class="attach-file">
    <div class="attach-badge" aria-hidden="true">{{ T.fileBadge(attachment.mime) }}</div>
    <div class="attach-body">
      <div class="attach-name">{{ label }}</div>
      <div class="attach-size">{{ sizeText }}</div>
    </div>
    <div v-if="published" class="attach-actions">
      <button type="button" @click="download">{{ T.download }}</button>
      <button type="button" @click="openWith">{{ T.openWith }}</button>
    </div>
    <div v-else class="attach-state">{{ T.statusSending }}</div>
  </div>

  <div v-if="error && isImage" class="attach-error">{{ error }}</div>
</template>
