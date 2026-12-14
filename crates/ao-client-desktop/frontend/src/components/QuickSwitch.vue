<script setup>
import { computed, nextTick, onMounted, ref, watch } from "vue";
import Avatar from "./Avatar.vue";
import { T } from "../terms.js";
import { closeQuick, select, sessions, ui } from "../store.js";

const inputEl = ref(null);
const query = ref("");
const cursor = ref(0);

const rows = computed(() => {
  const all = sessions.value.slice(0, 60);
  const q = query.value.trim().toLowerCase();
  if (!q) return all;
  return all.filter((row) => row.name.toLowerCase().includes(q) || row.search.includes(q));
});

function jump(row) {
  if (!row) return;
  closeQuick();
  select(row.kind, row.id);
}

function onKeydown(event) {
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    closeQuick();
    return;
  }
  if (event.key === "ArrowDown") {
    event.preventDefault();
    cursor.value = Math.min(rows.value.length - 1, cursor.value + 1);
    return;
  }
  if (event.key === "ArrowUp") {
    event.preventDefault();
    cursor.value = Math.max(0, cursor.value - 1);
    return;
  }
  if (event.key === "Enter") {
    event.preventDefault();
    jump(rows.value[cursor.value]);
  }
}

watch(query, () => {
  cursor.value = 0;
});

watch(
  () => ui.quickOpen,
  async (open) => {
    if (!open) return;
    query.value = "";
    cursor.value = 0;
    await nextTick();
    inputEl.value?.focus();
  },
);

onMounted(async () => {
  await nextTick();
  inputEl.value?.focus();
});
</script>

<template>
  <div class="quick-overlay" @mousedown.self="closeQuick">
    <div class="quick" role="dialog" aria-modal="true" :aria-label="T.quickSwitchAria">
      <input
        ref="inputEl"
        v-model="query"
        class="quick-input"
        type="text"
        :placeholder="T.quickSwitchPlaceholder"
        :aria-label="T.quickSwitchPlaceholder"
        autocomplete="off"
        @keydown="onKeydown"
      />
      <ul v-if="rows.length" class="quick-list" role="listbox" :aria-label="T.conversations">
        <li v-for="(row, index) in rows" :key="`${row.kind}-${row.id}`">
          <button
            type="button"
            class="quick-row"
            :class="{ active: index === cursor }"
            role="option"
            :aria-selected="index === cursor"
            @mouseenter="cursor = index"
            @click="jump(row)"
          >
            <Avatar :name="row.name" :seed="row.id" :size="26" />
            <span class="quick-name">{{ row.name }}</span>
            <span class="quick-kind muted">{{ row.kind === 'room' ? T.kindRoom : T.kindDirect }}</span>
          </button>
        </li>
      </ul>
      <p v-else class="quick-empty muted">{{ T.quickEmpty }}</p>
    </div>
  </div>
</template>
