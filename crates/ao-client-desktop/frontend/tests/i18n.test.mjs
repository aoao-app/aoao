/*
 * The interface ships two complete dictionaries. These tests are the reason a
 * half-translated build cannot reach a person: the key sets must match, every
 * entry must be renderable, the protocol vocabulary must stay out of the copy,
 * and no component may keep a hardcoded Chinese string of its own.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DICTS,
  LANGUAGES,
  LANG,
  missingKeys,
  extraKeys,
  setLanguage,
  T,
} from "../src/terms.js";
import {
  DENSITIES,
  FONTS,
  THEMES,
  normalizeAppearance,
  resolveTheme,
} from "../src/appearance.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, "..", "src");

const CODES = LANGUAGES.map((l) => l.id);

test("both dictionaries carry exactly the same keys", () => {
  for (const code of CODES) {
    assert.deepEqual(missingKeys(code), [], `${code} is missing keys`);
    assert.deepEqual(extraKeys(code), [], `${code} has keys zh-CN does not`);
  }
});

test("every entry is renderable, and a function in one language is a function in the other", () => {
  const base = DICTS["zh-CN"];
  for (const code of CODES) {
    const dict = DICTS[code];
    for (const key of Object.keys(base)) {
      const value = dict[key];
      assert.notEqual(value, undefined, `${code}.${key} is undefined`);
      assert.notEqual(value, null, `${code}.${key} is null`);
      assert.equal(typeof value, typeof base[key], `${code}.${key} has the wrong type`);
      if (typeof value === "string") {
        assert.ok(value.trim().length > 0, `${code}.${key} is blank`);
      } else {
        assert.equal(typeof value, "function", `${code}.${key} is not a string or function`);
      }
    }
  }
});

test("switching the language re-renders the live dictionary and back", () => {
  setLanguage("zh-CN");
  assert.equal(T.settings, DICTS["zh-CN"].settings);
  setLanguage("en");
  assert.equal(LANG.code, "en");
  assert.equal(T.settings, DICTS.en.settings);
  assert.equal(T.kindRoom, "Room");
  assert.equal(T.statusFailed, "Not sent");
  setLanguage("zh-CN");
  assert.equal(LANG.code, "zh-CN");
  assert.equal(T.settings, DICTS["zh-CN"].settings);
});

test("an unknown language falls back to zh-CN instead of leaving the surface blank", () => {
  setLanguage("fr");
  assert.equal(LANG.code, "zh-CN");
  assert.equal(T.settings, DICTS["zh-CN"].settings);
});

test("no protocol vocabulary leaks into either dictionary", () => {
  // Words the interface must never show a person: the protocol object names and
  // the internal mechanisms behind them. `LEGACY_TERMS` documents the mapping
  // and is deliberately not scanned.
  const forbidden = [
    "接入点",
    "条约",
    "补投",
    "拉取",
    "待投递",
    "拒绝码",
    "owner",
    "access point",
    "treaty",
    "relay",
    "quorum",
    "finalize",
    "epoch",
    "mls",
    "sealed",
    "tombstone",
  ];
  for (const code of CODES) {
    const dict = DICTS[code];
    for (const [key, value] of Object.entries(dict)) {
      const text = (typeof value === "function" ? String(value) : value).toLowerCase();
      for (const word of forbidden) {
        assert.ok(
          !text.includes(word.toLowerCase()),
          `${code}.${key} shows the forbidden word "${word}": ${text}`,
        );
      }
    }
  }
});

test("the interface language never appears as a hardcoded string in a component", () => {
  // Sample conversation content lives in mock.js (dev preview only, not copy).
  // The one allowlisted line is a matcher, not copy: it recognises the backend's
  // Chinese "unknown command" error so an older shell degrades gracefully.
  const allowed = [{ file: "store.js", contains: "unknown command" }];
  const cjk = /[\u4e00-\u9fff]/;
  const offenders = [];

  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) {
        walk(path);
        continue;
      }
      const rel = relative(SRC, path).replaceAll("\\", "/");
      if (rel === "terms.js" || rel === "mock.js") continue;
      if (!/\.(vue|js)$/.test(rel)) continue;
      readFileSync(path, "utf8")
        .split("\n")
        .forEach((line, index) => {
          if (!cjk.test(line)) return;
          const trimmed = line.trim();
          if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) return;
          const code = line.replace(/\/\/.*$/, "").replace(/\/\*.*?\*\//g, "");
          if (!cjk.test(code)) return;
          if (allowed.some((rule) => rule.file === rel && line.includes(rule.contains))) return;
          offenders.push(`${rel}:${index + 1}: ${trimmed}`);
        });
    }
  };
  walk(SRC);
  assert.deepEqual(offenders, [], `hardcoded interface text found:\n${offenders.join("\n")}`);
});

test("appearance preferences reject stale values instead of leaving the root unset", () => {
  assert.deepEqual(normalizeAppearance({}), {
    theme: "system",
    font: "standard",
    density: "standard",
    language: "zh-CN",
  });
  assert.deepEqual(normalizeAppearance({ theme: "sepia", font: "huge", density: "airy", language: "fr" }), {
    theme: "system",
    font: "standard",
    density: "standard",
    language: "zh-CN",
  });
  assert.deepEqual(normalizeAppearance({ theme: "light", font: "large", density: "compact", language: "en" }), {
    theme: "light",
    font: "large",
    density: "compact",
    language: "en",
  });
  for (const value of THEMES) assert.ok(typeof resolveTheme(value) === "string");
  assert.equal(resolveTheme("light"), "light");
  assert.equal(resolveTheme("dark"), "dark");
  // No `matchMedia` outside a window: "follow the system" resolves to dark.
  assert.equal(resolveTheme("system"), "dark");
  assert.deepEqual(FONTS, ["small", "standard", "large"]);
  assert.deepEqual(DENSITIES, ["compact", "standard"]);
});
