import assert from "node:assert/strict";
import test from "node:test";

import { firstUnreadId, selectionText } from "../src/selection.js";

const mine = (row) => row.writer === "me";

const rows = [
  { event_id: "a", kind: 0, writer: "them", text: "第一条", received_at: 100 },
  { event_id: "b", kind: 0, writer: "them", text: "第二条", received_at: 200 },
  { event_id: "c", kind: 0, writer: "them", text: "第三条", received_at: 300 },
];

test("multi-select copies one message per line, in the order on screen", () => {
  assert.equal(selectionText(rows), "第一条\n第二条\n第三条");
});

test("empty bodies and media-only bubbles do not leave blank lines", () => {
  const picked = [
    { text: " 有文字 " },
    { text: "" },
    { text: null },
    { attachment: { hash: "x" } },
    { text: "最后" },
  ];
  assert.equal(selectionText(picked), "有文字\n最后");
  assert.equal(selectionText([]), "");
  assert.equal(selectionText(null), "");
});

test("the divider sits on the first message stored after the read mark", () => {
  assert.equal(firstUnreadId(rows, 150, mine), "b");
  assert.equal(firstUnreadId(rows, 99, mine), "a");
});

test("nothing is unread without a previous mark, or after the last message", () => {
  assert.equal(firstUnreadId(rows, 0, mine), "");
  assert.equal(firstUnreadId(rows, 300, mine), "");
  assert.equal(firstUnreadId(rows, 999, mine), "");
});

test("own messages and system rows never start the unread block", () => {
  const mixed = [
    { event_id: "own", kind: 0, writer: "me", received_at: 200 },
    { event_id: "sys", kind: 3, writer: "them", received_at: 250 },
    { event_id: "peer", kind: 0, writer: "them", received_at: 300 },
  ];
  assert.equal(firstUnreadId(mixed, 100, mine), "peer");
  // Without the ownership callback the first stored row wins; callers always
  // pass it.
  assert.equal(firstUnreadId(mixed, 100), "own");
});
