import assert from "node:assert/strict";
import test from "node:test";

import {
  typingDue,
  typingHint,
  TYPING_HOLD_MS,
  TYPING_THROTTLE_MS,
} from "../src/typing.js";

const names = { a1: "张三", a2: "李四" };
const resolve = (address) => names[address] || address;

test("nobody typing renders nothing at all", () => {
  assert.equal(typingHint([], resolve), "");
  assert.equal(typingHint(null, resolve), "");
  assert.equal(typingHint(undefined, resolve), "");
});

test("one typist reads as a sentence", () => {
  assert.equal(typingHint(["a1"], resolve), "张三 正在输入…");
  // An unnamed address never produces a dangling " 正在输入…".
  assert.equal(typingHint(["a9"], () => ""), "1 人正在输入…");
});

test("several typists fold into a count, never a name list", () => {
  assert.equal(typingHint(["a1", "a2"], resolve), "2 人正在输入…");
  assert.equal(typingHint(["a1", "a2", "a3"], resolve), "3 人正在输入…");
});

test("the first keystroke is always due, the next ones wait for the window", () => {
  assert.equal(typingDue(0, 1_000), true);
  assert.equal(typingDue(0), true);
  assert.equal(typingDue(1_000, 1_000), false);
  assert.equal(typingDue(1_000, 1_000 + TYPING_THROTTLE_MS - 1), false);
  assert.equal(typingDue(1_000, 1_000 + TYPING_THROTTLE_MS), true);
});

test("the hold window is 3.5 seconds, longer than the throttle", () => {
  // The receiver must keep showing a hint that the sender may still refresh;
  // a hold shorter than the throttle would flicker.
  assert.equal(TYPING_HOLD_MS, 3500);
  assert.ok(TYPING_HOLD_MS >= TYPING_THROTTLE_MS);
});
