<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { textFieldMenu } from "../interaction.js";
import { openMenu } from "../store.js";
import { T } from "../terms.js";

/*
 * A server field that is both a typed input and a picker: known domains
 * (current bindings, recent ones, the built-in demo entry) can be chosen from a
 * list, while any other domain can still be typed in place. No UI library and
 * no native datalist: the list renders in flow, so a scroll container never
 * clips it and the popup is keyboard reachable.
 */

const props = defineProps({
  modelValue: { type: String, default: "" },
  options: { type: Array, default: () => [] },
  placeholder: { type: String, default: "" },
  ariaLabel: { type: String, default: () => T.apPlaceholder },
  invalid: { type: Boolean, default: false },
  disabled: { type: Boolean, default: false },
});
const emit = defineEmits(["update:modelValue"]);

const listId = `ap-picker-${Math.random().toString(36).slice(2, 9)}`;

const root = ref(null);
const input = ref(null);
const open = ref(false);
const active = ref(-1);

const choices = computed(() =>
  props.options.map((value) => String(value || "").trim()).filter(Boolean),
);

const query = computed(() => String(props.modelValue || "").trim().toLowerCase());

/// While typing, only show options that match; an untouched field shows all.
const visible = computed(() => {
  if (!query.value) return choices.value;
  return choices.value.filter((value) => value.toLowerCase().includes(query.value));
});

const showList = computed(() => open.value && visible.value.length > 0);

function setValue(value) {
  emit("update:modelValue", String(value || ""));
}

function onInput(event) {
  setValue(event.target.value);
  active.value = -1;
  open.value = true;
}

function toggle() {
  if (props.disabled) return;
  open.value = !open.value;
  active.value = -1;
  if (open.value) input.value?.focus();
}

function pick(index) {
  const value = visible.value[index];
  if (value === undefined) return;
  setValue(value);
  open.value = false;
  active.value = -1;
  input.value?.focus();
}

function onKeydown(event) {
  if (props.disabled) return;
  if (event.key === "Escape") {
    if (!open.value) return;
    event.preventDefault();
    event.stopPropagation();
    open.value = false;
    active.value = -1;
    return;
  }
  if (event.key === "Tab") {
    open.value = false;
    return;
  }
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    if (!choices.value.length) return;
    event.preventDefault();
    if (!open.value) {
      open.value = true;
      active.value = -1;
    }
    const delta = event.key === "ArrowDown" ? 1 : -1;
    const count = visible.value.length;
    if (!count) return;
    active.value = (active.value + delta + count) % count;
    return;
  }
  if (event.key === "Enter" && open.value && active.value >= 0) {
    // Pick the highlighted entry instead of submitting the surrounding form.
    event.preventDefault();
    pick(active.value);
  }
}

function onFocus() {
  if (!props.disabled && !query.value && choices.value.length) open.value = true;
}

/// Same field menu as every other text input: cut/copy/paste/select all.
function onContextMenu(event) {
  event.preventDefault();
  openMenu(event.clientX, event.clientY, textFieldMenu(input.value), "field");
}

function onDocumentDown(event) {
  if (!root.value || root.value.contains(event.target)) return;
  open.value = false;
  active.value = -1;
}

onMounted(() => document.addEventListener("mousedown", onDocumentDown, true));
onBeforeUnmount(() => document.removeEventListener("mousedown", onDocumentDown, true));

defineExpose({ focus: () => input.value?.focus() });
</script>

<template>
  <div ref="root" class="ap-picker" :class="{ open: showList }">
    <div class="ap-picker-control">
      <input
        ref="input"
        :value="modelValue"
        :placeholder="placeholder"
        :aria-label="ariaLabel"
        role="combobox"
        aria-autocomplete="list"
        :aria-expanded="showList"
        :aria-controls="listId"
        :aria-activedescendant="active >= 0 ? `${listId}-${active}` : undefined"
        :aria-invalid="invalid || undefined"
        autocomplete="off"
        spellcheck="false"
        :disabled="disabled"
        @input="onInput"
        @focus="onFocus"
        @keydown="onKeydown"
        @contextmenu="onContextMenu"
      />
      <button
        type="button"
        class="ap-picker-toggle"
        :disabled="disabled || !choices.length"
        :aria-label="T.apPickToggle"
        :aria-expanded="showList"
        @click="toggle"
      >
        ▾
      </button>
    </div>
    <ul v-if="showList" :id="listId" class="ap-picker-list" role="listbox" :aria-label="ariaLabel">
      <li
        v-for="(choice, index) in visible"
        :id="`${listId}-${index}`"
        :key="choice"
        class="ap-picker-option"
        :class="{ active: index === active, current: choice === modelValue }"
        role="option"
        :aria-selected="index === active"
        @mousedown.prevent
        @click="pick(index)"
      >
        {{ choice }}
      </li>
    </ul>
  </div>
</template>
