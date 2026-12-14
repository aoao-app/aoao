/*
 * The composer's media ceiling has one source of truth, and the copy that tells
 * a person about it must not drift from it. Both are asserted here because a UI
 * that accepts 64 MiB while the message says 8 MB is worse than either limit
 * alone: the file is picked, sent, and then fails somewhere invisible.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  MEDIA_LIMIT_BYTES,
  MEDIA_LIMIT_MB,
  MEDIA_OBJECT_LIMIT_BYTES,
  MEDIA_SEAL_OVERHEAD_BYTES,
} from "../src/media.js";
import { DICTS } from "../src/terms.js";

test("the media ceiling is the stored-object cap minus the sealing overhead", () => {
  assert.equal(MEDIA_OBJECT_LIMIT_BYTES, 64 * 1024 * 1024);
  assert.equal(MEDIA_SEAL_OVERHEAD_BYTES, 12 + 16);
  assert.equal(MEDIA_LIMIT_BYTES, MEDIA_OBJECT_LIMIT_BYTES - MEDIA_SEAL_OVERHEAD_BYTES);
  assert.equal(MEDIA_LIMIT_MB, 64, "a person reads the limit in whole MB");
});

test("both dictionaries state the ceiling the composer enforces", () => {
  for (const [code, dict] of Object.entries(DICTS)) {
    const text = dict.mediaTooLarge;
    assert.ok(text, `${code} carries the media-too-large message`);
    assert.match(
      text,
      new RegExp(`${MEDIA_LIMIT_MB} MB`),
      `${code} must name the ${MEDIA_LIMIT_MB} MB limit: ${text}`,
    );
    assert.doesNotMatch(
      text,
      /\b8 MB\b/,
      `${code} must not advertise the old 8 MB ceiling: ${text}`,
    );
  }
});
