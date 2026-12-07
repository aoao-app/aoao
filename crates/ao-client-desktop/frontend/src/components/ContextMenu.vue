<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { closeMenu, ui } from "../store.js";

const panel = ref(null);
const pos = ref({ left: 0, top: 0 });
const active = ref(-1);

const menu = computed(() => ui.menu);
const rows = computed(() => menu.value.items || []);

const usable = (row) => Boolean(row) && !row.separator && !row.disabled;

async function place() {
  await nextTick();
  const node = panel.value;
  if (!node) return;
  const pad = 8;
  const rect = node.getBoundingClientRect();
  let left = menu.value.x;
  let top = menu.value.y;
  // Flip instead of clipping: a menu opened near the right/bottom edge grows
  // back toward the pointer.
  if (left + rect.width + pad > window.innerWidth) {
    left = Math.max(pad, menu.value.x - rect.width);
  }
  if (top + rect.height + pad > window.innerHeight) {
    top = Math.max(pad, menu.value.y - rect.height);
  }
  pos.value = { left: Math.round(left), top: Math.round(top) };
}

function firstUsable() {
  return rows.value.findIndex(usable);
}

function move(step) {
  const total = rows.value.length;
  if (!total) return;
  let index = active.value;
  for (let tries = 0; tries < total; tries += 1) {
    index = (index + step + total) % total;
    if (usable(rows.value[index])) {
      active.value = index;
      return;
    }
  }
}

function choose(row) {
  if (!usable(row)) return;
  closeMenu();
  try {
    row.run?.();
  } catch {
    /* a failing menu action must not leave the menu stuck open */
  }
}

function onKeydown(event) {
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    move(event.key === "ArrowDown" ? 1 : -1);
    return;
  }
  if (event.key === "Enter") {
    event.preventDefault();
    choose(rows.value[active.value]);
    return;
  }
  if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    closeMenu();
    return;
  }
  if (event.key === "Tab") {
    event.preventDefault();
    closeMenu();
  }
}

function onPointerDown(event) {
  if (panel.value && !panel.value.contains(event.target)) closeMenu();
}

function onViewportChange() {
  closeMenu();
}

onMounted(() => {
  active.value = firstUsable();
  pos.value = { left: menu.value.x, top: menu.value.y };
  void place();
  void nextTick(() => panel.value?.focus());
  document.addEventListener("pointerdown", onPointerDown, true);
  window.addEventListener("blur", onViewportChange);
  window.addEventListener("resize", onViewportChange);
  document.addEventListener("scroll", onViewportChange, true);
});

onBeforeUnmount(() => {
  document.removeEventListener("pointerdown", onPointerDown, true);
  window.removeEventListener("blur", onViewportChange);
  window.removeEventListener("resize", onViewportChange);
  document.removeEventListener("scroll", onViewportChange, true);
});

watch(
  () => menu.value,
  async (next) => {
    if (!next.open) return;
    active.value = firstUsable();
    pos.value = { left: next.x, top: next.y };
    await place();
    await nextTick();
    panel.value?.focus();
  },
);

watch(
  () => menu.value.scope,
  () => {
    active.value = firstUsable();
    pos.value = { left: menu.value.x, top: menu.value.y };
    void place();
  },
);
</script>

<template>
  <Teleport to="body">
    <div
      v-if="menu.open"
      ref="panel"
      class="ctx-menu"
      role="menu"
      tabindex="-1"
      :style="{ left: `${pos.left}px`, top: `${pos.top}px` }"
      @keydown="onKeydown"
      @contextmenu.prevent
    >
      <template v-for="(row, index) in rows" :key="`${index}-${row.label || 'sep'}`">
        <div v-if="row.separator" class="ctx-sep" role="separator"></div>
        <button
          v-else
          type="button"
          role="menuitem"
          class="ctx-item"
          :class="{ danger: row.danger, active: active === index }"
          :disabled="row.disabled"
          :aria-disabled="row.disabled ? 'true' : undefined"
          @mousemove="active = index"
          @click="choose(row)"
        >
          {{ row.label }}
        </button>
      </template>
    </div>
  </Teleport>
</template>
