<script setup>
import { computed, nextTick, onBeforeUnmount, ref, watch } from "vue";
import { T } from "../terms.js";
import {
  closeSearch,
  displayNameOf,
  jumpToHit,
  roomName,
  searchMessages,
  select,
  sessionRows,
  state,
} from "../store.js";

const inputEl = ref(null);
let debounceTimer = 0;

/// The field is the store's query, so reopening the overlay keeps the text and
/// the last answer. Typing debounces: one request per pause, not per keystroke.
const query = computed({
  get: () => state.searchQuery,
  set: (value) => {
    state.searchQuery = String(value ?? "");
    window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => {
      void searchMessages(state.searchQuery);
    }, 180);
  },
});

const hasQuery = computed(() => Boolean(state.searchQuery.trim()));

/// Conversation names reuse the sidebar's own row data (before its text
/// filter), so the two groups always agree on what a conversation is called.
const sessionHits = computed(() => {
  const needle = state.searchQuery.trim().toLowerCase();
  if (!needle) return [];
  return sessionRows.value
    .filter((row) => row.search.includes(needle))
    .slice(0, 6)
    .map((row) => ({ kind: row.kind, id: row.id, name: row.name }));
});

const messageHits = computed(() =>
  state.searchHits.map((hit) => ({
    ...hit,
    name:
      hit.kind === "room"
        ? roomName(hit.session_id)
        : displayNameOf(hit.session_id),
  })),
);

const nothingFound = computed(
  () =>
    hasQuery.value &&
    !state.searchBusy &&
    !state.searchError &&
    !sessionHits.value.length &&
    !messageHits.value.length,
);

watch(
  () => state.searchOpen,
  async (open) => {
    if (!open) return;
    await nextTick();
    inputEl.value?.focus();
    inputEl.value?.select();
  },
  // The overlay is mounted on `open`, so the first open happens before the
  // watcher could observe a change; run once on mount as well.
  { immediate: true },
);

onBeforeUnmount(() => window.clearTimeout(debounceTimer));

function pickMessage(hit) {
  closeSearch();
  void jumpToHit(hit);
}

function pickSession(row) {
  closeSearch();
  select(row.kind, row.id);
}

/// Enter takes the first result: a message hit wins over a conversation name,
/// because the user typed text they expect to find inside a message.
function onEnter() {
  const hit = messageHits.value[0];
  if (hit) {
    pickMessage(hit);
    return;
  }
  const row = sessionHits.value[0];
  if (row) pickSession(row);
}
</script>

<template>
  <div
    v-if="state.searchOpen"
    class="search-layer"
    role="dialog"
    aria-modal="true"
    :aria-label="T.searchTitle"
    @mousedown.self="closeSearch()"
  >
    <div class="search-panel">
      <div class="search-field">
        <span class="search-icon" aria-hidden="true">⌕</span>
        <input
          ref="inputEl"
          v-model="query"
          type="text"
          :placeholder="T.searchHint"
          :aria-label="T.searchHint"
          autocomplete="off"
          spellcheck="false"
          @keydown.enter.prevent="onEnter"
        />
        <span class="search-esc" aria-hidden="true">Esc</span>
      </div>

      <div class="search-results" role="list">
        <section v-if="sessionHits.length" class="search-group">
          <h3>{{ T.searchSessions }}</h3>
          <button
            v-for="row in sessionHits"
            :key="`${row.kind}:${row.id}`"
            class="search-row"
            type="button"
            role="listitem"
            @click="pickSession(row)"
          >
            <span class="search-row-name">{{ row.name }}</span>
          </button>
        </section>

        <section v-if="messageHits.length" class="search-group">
          <h3>{{ T.searchMessages }}</h3>
          <button
            v-for="hit in messageHits"
            :key="hit.event_id"
            class="search-row"
            type="button"
            role="listitem"
            @click="pickMessage(hit)"
          >
            <span class="search-row-name">{{ hit.name }}</span>
            <span class="search-row-snippet">{{ hit.snippet }}</span>
          </button>
        </section>

        <p v-if="state.searchBusy" class="search-note muted">{{ T.searchSearching }}</p>
        <p v-else-if="state.searchError" class="search-note error">{{ state.searchError }}</p>
        <p v-else-if="nothingFound" class="search-note muted">{{ T.searchEmpty }}</p>
        <p v-else-if="!hasQuery" class="search-note muted">{{ T.searchIndexing }}</p>
      </div>
    </div>
  </div>
</template>
