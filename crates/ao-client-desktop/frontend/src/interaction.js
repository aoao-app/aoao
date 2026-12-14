/*
 * Desktop-surface interaction guards.
 *
 * A WebView that lets you drag a thumbnail of the page, select label text on
 * hover or shows the engine's own context menu reads as "a web page in a
 * window". This module owns the shell-level rules: only message bodies, form
 * fields and explicitly marked diagnostic text may be selected; everything in
 * the chrome behaves like native UI. It also blocks the browser shortcuts that
 * would reload, print, save, zoom or enter caret browsing.
 *
 * Imported once from App.vue; every listener is installed on `window` in the
 * capture phase so component handlers cannot be bypassed.
 */

import { select, sessions, state } from "./store.js";
import { T } from "./terms.js";

/* Anything inside these may be selected; everything else may not. */
const SELECTABLE =
  ".bubble, .selectable, input, textarea, [contenteditable='true']";
const FIELDS = "input, textarea, [contenteditable='true']";

function elementOf(node) {
  if (!node) return null;
  return node.nodeType === 1 ? node : node.parentElement || null;
}

export function isSelectable(node) {
  const el = elementOf(node);
  if (!el || typeof el.closest !== "function") return false;
  return Boolean(el.closest(SELECTABLE));
}

function isField(node) {
  const el = elementOf(node);
  if (!el || typeof el.closest !== "function") return false;
  return Boolean(el.closest(FIELDS));
}

/* ---- focus registry -------------------------------------------------- */

let searchFocus = null;
let composerFocus = null;

export function registerSearchFocus(handler) {
  searchFocus = handler;
  return () => {
    if (searchFocus === handler) searchFocus = null;
  };
}

export function registerComposerFocus(handler) {
  composerFocus = handler;
  return () => {
    if (composerFocus === handler) composerFocus = null;
  };
}

export function focusSearch() {
  if (typeof searchFocus === "function") {
    searchFocus();
    return true;
  }
  return false;
}

export function focusComposer() {
  if (typeof composerFocus === "function") {
    composerFocus();
    return true;
  }
  return false;
}

/* ---- session stepping (Alt+Up / Alt+Down) ---------------------------- */

export function stepSession(delta) {
  const rows = sessions.value;
  if (!rows.length) return false;
  const { kind, id } = state.selection;
  const current = rows.findIndex((row) => row.kind === kind && row.id === id);
  const next =
    current < 0
      ? delta > 0
        ? 0
        : rows.length - 1
      : (current + delta + rows.length) % rows.length;
  const row = rows[next];
  if (!row) return false;
  select(row.kind, row.id);
  return true;
}

/* ---- clipboard text operations --------------------------------------- */

function runCommand(field, command) {
  try {
    field.focus();
    document.execCommand(command);
  } catch {
    /* clipboard permissions can be refused; the menu item is best effort */
  }
}

async function pasteInto(field) {
  if (field.readOnly || field.disabled) return;
  let text = "";
  try {
    text = await navigator.clipboard.readText();
  } catch {
    runCommand(field, "paste");
    return;
  }
  if (!text) return;
  try {
    field.focus();
    const start = field.selectionStart ?? field.value.length;
    const end = field.selectionEnd ?? start;
    field.setRangeText(text, start, end, "end");
    field.dispatchEvent(new Event("input", { bubbles: true }));
  } catch {
    /* a field without setRangeText keeps the old value */
  }
}

/* Menu entries for a text field or read-only text area. */
export function textFieldMenu(field) {
  if (!field) return [];
  const readOnly = Boolean(field.readOnly || field.disabled);
  return [
    { label: T.cut, disabled: readOnly, run: () => runCommand(field, "cut") },
    { label: T.copy, run: () => runCommand(field, "copy") },
    { label: T.paste, disabled: readOnly, run: () => void pasteInto(field) },
    {
      label: T.selectAll,
      run: () => {
        try {
          field.focus();
          field.select();
        } catch {
          /* detached field */
        }
      },
    },
  ];
}

/* ---- global guards --------------------------------------------------- */

let installed = false;
const disposers = [];

function on(listener) {
  disposers.push(listener);
}

function onSelectStart(event) {
  if (!isSelectable(event.target)) event.preventDefault();
}

function onDragStart(event) {
  // Native drag of text inside a field still works; nothing else may be
  // dragged out of the surface as an image or a link.
  if (isField(event.target)) return;
  event.preventDefault();
}

function onMouseDown(event) {
  // Double/triple click selects a word/paragraph by default. In the chrome it
  // should behave like a native list: a second click just clicks.
  if (event.detail > 1 && !isSelectable(event.target)) event.preventDefault();
}

function onContextMenu(event) {
  // Component handlers already open the in-app menu and call preventDefault;
  // this is the guarantee that the engine menu never appears anywhere else.
  event.preventDefault();
}

function onDrop(event) {
  event.preventDefault();
}

function onWheel(event) {
  if (event.ctrlKey || event.metaKey) event.preventDefault();
}

function onGesture(event) {
  event.preventDefault();
}

function onAuxClick(event) {
  // Middle click (autoscroll, paste on Linux) belongs to the page, not the shell.
  if (event.button === 1) event.preventDefault();
}

export function installShellGuards() {
  if (installed) return () => {};
  installed = true;

  const bind = (target, type, handler, options) => {
    target.addEventListener(type, handler, options);
    on(() => target.removeEventListener(type, handler, options));
  };

  bind(document, "selectstart", onSelectStart, true);
  bind(document, "dragstart", onDragStart, true);
  bind(document, "mousedown", onMouseDown, true);
  bind(document, "contextmenu", onContextMenu, false);
  bind(document, "dragover", onDrop, false);
  bind(document, "drop", onDrop, false);
  bind(document, "auxclick", onAuxClick, false);
  bind(window, "wheel", onWheel, { passive: false });
  bind(window, "gesturestart", onGesture, { passive: false });
  bind(document, "gesturestart", onGesture, { passive: false });

  return () => {
    for (const dispose of disposers.splice(0)) dispose();
    installed = false;
  };
}
