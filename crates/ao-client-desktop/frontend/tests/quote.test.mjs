import assert from "node:assert/strict";
import test from "node:test";

import { canJump, forwardLine, quoteHead, quoteLine } from "../src/quote.js";
import { T } from "../src/terms.js";

const names = { a1: "张三", a2: "李四" };
const resolve = (address) => names[address] || "成员";

test("nothing to quote renders nothing", () => {
  assert.equal(quoteHead(null, resolve), "");
  assert.equal(quoteLine(null), "");
  assert.equal(canJump(null), false);
});

test("a resolved quote names the quoted author", () => {
  const quote = { event_id: "ev-1", writer: "a1", text: "原话", has_media: false };
  assert.equal(quoteHead(quote, resolve), "张三");
  assert.equal(quoteLine(quote), "原话");
  assert.equal(canJump(quote), true);
});

test("an unresolved quote says the original is unavailable and cannot jump", () => {
  const quote = { event_id: null, writer: null, text: "", has_media: false };
  assert.equal(quoteHead(quote, resolve), T.quoteMissing);
  assert.equal(canJump(quote), false);
});

test("a media-only quote is not an empty box", () => {
  const quote = { event_id: "ev-2", writer: "a2", text: "", has_media: true };
  assert.equal(quoteHead(quote, resolve), "李四");
  assert.equal(quoteLine(quote), T.quoteMedia);
});

test("an unnamed author still yields a readable header", () => {
  const quote = { event_id: "ev-3", writer: "zz", text: "", has_media: false };
  assert.equal(quoteHead(quote, () => ""), T.quoteMissing);
});

test("a forward is attributed by name, and an empty name is not rendered", () => {
  assert.equal(forwardLine("王五"), "转发自 王五");
  assert.equal(forwardLine(""), "");
  assert.equal(forwardLine(undefined), "");
  // Whitespace is not a name.
  assert.equal(forwardLine("   "), "");
});
