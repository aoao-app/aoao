import assert from "node:assert/strict";
import test from "node:test";

import { sortMessages } from "../src/order.js";

const row = (eventId, sentAt, seq, extra = {}) => ({
  event_id: eventId,
  sent_at: sentAt,
  seq,
  ...extra,
});

test("a room interleaves two writers by the sender clock, not by seq", () => {
  // writer A: 100 -> 300, writer B: 200 -> 400. Per-writer seq would put A's
  // two messages together and B's after them; the transcript must not.
  const rows = [
    row("a1", 100, 1, { room: "r1" }),
    row("a2", 300, 2, { room: "r1" }),
    row("b1", 200, 1, { room: "r1" }),
    row("b2", 400, 2, { room: "r1" }),
  ];
  assert.deepEqual(
    sortMessages(rows).map((m) => m.sent_at),
    [100, 200, 300, 400],
  );
  // The input array is left alone.
  assert.deepEqual(
    rows.map((m) => m.sent_at),
    [100, 300, 200, 400],
  );
});

test("a direct conversation uses the same order", () => {
  // Our own message (seq 9) and the peer's (seq 1) arrive by sender clock,
  // even though seq says the peer's is older.
  const rows = [
    row("mine", 500, 9, { peer: "p1" }),
    row("theirs", 400, 1, { peer: "p1" }),
  ];
  assert.deepEqual(
    sortMessages(rows).map((m) => m.event_id),
    ["theirs", "mine"],
  );
});

test("a local bubble without sent_at goes last", () => {
  const rows = [
    { event_id: "local-1-1700000000000", seq: 0, local: true },
    row("a1", 100, 1),
  ];
  assert.deepEqual(
    sortMessages(rows).map((m) => m.event_id),
    ["a1", "local-1-1700000000000"],
  );
});

test("equal sender clocks break on event id as bytes", () => {
  // Hex ids sort in byte order, so the tiebreak is the same on every machine.
  const rows = [row("ff", 100, 2), row("0a", 100, 1), row("00", 100, 3)];
  assert.deepEqual(
    sortMessages(rows).map((m) => m.event_id),
    ["00", "0a", "ff"],
  );
});
