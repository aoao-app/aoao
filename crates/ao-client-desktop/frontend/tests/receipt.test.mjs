import assert from "node:assert/strict";
import test from "node:test";

import { readState, TICK_DELIVERED, TICK_READ } from "../src/receipt.js";

const names = { a1: "张三", a2: "李四", a3: "王五", a4: "赵六" };
const resolve = (address) => names[address] || address;

test("a direct message shows the second tick only once the peer has read it", () => {
  const unread = readState({ peer: "p1", read_count: 0 }, resolve);
  assert.deepEqual(unread, { read: false, ticks: TICK_DELIVERED, label: "", count: 0 });

  const read = readState({ peer: "p1", read_count: 1, read_by: ["p1"] }, resolve);
  assert.equal(read.read, true);
  assert.equal(read.ticks, TICK_READ);
  // A direct conversation has no list of readers: the tick says it all.
  assert.equal(read.label, "");
});

test("a room names one or two readers", () => {
  const one = readState({ room: "r1", read_count: 1, read_by: ["a1"] }, resolve);
  assert.equal(one.ticks, TICK_DELIVERED, "rooms keep the single tick");
  assert.equal(one.label, "张三已读");

  const two = readState({ room: "r1", read_count: 2, read_by: ["a2", "a1"] }, resolve);
  assert.equal(two.label, "李四、张三已读");
});

test("a room folds more than two readers into a count", () => {
  const three = readState(
    { room: "r1", read_count: 3, read_by: ["a1", "a2"] },
    resolve,
  );
  assert.equal(three.label, "3 人已读");
  assert.equal(three.count, 3);
});

test("an unnamed reader falls back to the count instead of a blank name", () => {
  // The shell only sends names while the group is small; if a name is missing
  // the label must still say something true.
  const state = readState({ room: "r1", read_count: 1, read_by: [] }, resolve);
  assert.equal(state.label, "1 人已读");
});

test("read state never appears without a count", () => {
  assert.equal(readState({ room: "r1" }, resolve).read, false);
  assert.equal(readState({ room: "r1", read_count: "1", read_by: ["a1"] }, resolve).read, true);
});
