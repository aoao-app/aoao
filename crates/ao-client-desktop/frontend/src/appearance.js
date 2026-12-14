/*
 * Appearance is a device preference, like the rest of `prefs`: theme, text
 * size, bubble density and interface language. This module is the only place
 * that writes the values onto the document root, and it runs before the app
 * mounts so a stored theme never flashes the wrong palette.
 *
 * The theme is resolved to a concrete `dark` or `light` here — "follow the
 * system" is stored as `system` but applied as the palette the OS asks for,
 * which keeps the stylesheet to two variable sets instead of four.
 */
import { setLanguage } from "./terms.js";

/// Same record as `store.js`: one localStorage entry holds every device
/// preference, so a partial write never splits appearance from the rest.
export const PREFS_KEY = "aoao.ui.v2";

export const THEMES = ["system", "dark", "light"];
export const FONTS = ["small", "standard", "large"];
export const DENSITIES = ["compact", "standard"];
export const LANGUAGE_IDS = ["zh-CN", "en"];

const APPEARANCE_DEFAULTS = {
  theme: "system",
  font: "standard",
  density: "standard",
  language: "zh-CN",
};

export function readSavedPrefs() {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

/// Unknown values (an older build, a hand-edited record) fall back to the
/// default instead of leaving the root without an attribute.
export function normalizeAppearance(saved) {
  const pick = (value, allowed, fallback) => (allowed.includes(value) ? value : fallback);
  return {
    theme: pick(saved?.theme, THEMES, APPEARANCE_DEFAULTS.theme),
    font: pick(saved?.font, FONTS, APPEARANCE_DEFAULTS.font),
    density: pick(saved?.density, DENSITIES, APPEARANCE_DEFAULTS.density),
    language: pick(saved?.language, LANGUAGE_IDS, APPEARANCE_DEFAULTS.language),
  };
}

export function systemTheme() {
  if (typeof window === "undefined" || !window.matchMedia) return "dark";
  return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function resolveTheme(theme) {
  return theme === "light" || theme === "dark" ? theme : systemTheme();
}

/// Root attributes drive everything in `style.css`: `data-theme` swaps the
/// palette, `data-font` sets the root font size the text is expressed in rem
/// against, `data-density` tightens the transcript.
export function applyAppearance({ theme, font, density }) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.theme = resolveTheme(theme);
  root.dataset.font = FONTS.includes(font) ? font : APPEARANCE_DEFAULTS.font;
  root.dataset.density = DENSITIES.includes(density) ? density : APPEARANCE_DEFAULTS.density;
}

/// Called before `createApp` so the first paint already carries the stored
/// choices, and the interface language is in place before any component reads
/// a term.
export function applySavedAppearance() {
  const appearance = normalizeAppearance(readSavedPrefs());
  setLanguage(appearance.language);
  applyAppearance(appearance);
  return appearance;
}

/// Reports the resolved palette while the preference is "follow the system",
/// so a light/dark switch in the OS is honoured without a restart. Returns a
/// disposer; a host without `matchMedia` keeps the boot-time palette.
export function watchSystemTheme(isFollowing, onChange) {
  if (typeof window === "undefined" || !window.matchMedia) return () => {};
  const query = window.matchMedia("(prefers-color-scheme: light)");
  const listener = () => {
    if (isFollowing()) onChange(query.matches ? "light" : "dark");
  };
  if (query.addEventListener) query.addEventListener("change", listener);
  else if (query.addListener) query.addListener(listener);
  return () => {
    if (query.removeEventListener) query.removeEventListener("change", listener);
    else if (query.removeListener) query.removeListener(listener);
  };
}
