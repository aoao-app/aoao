import assert from "node:assert/strict";
import test from "node:test";

import {
  mergeMessages,
  messageCursor,
  oldestFirst,
  pageHasMore,
  pageRows,
} from "../src/history.js";

const row = (eventId, extra = {}) => ({ event_id: eventId, seq: 1, ...extra });

test("a room refresh keeps the loaded prefix in place and replaces rows in place", () => {
  // Three pages already on screen; the newest page overlaps the last row.
  const loaded = [row("e1"), row("e2"), row("e3", { text: "old" })];
  const fresh = [row("e3", { text: "new" }), row("e4")];
  const merged = mergeMessages(loaded, fresh, "room");
  assert.deepEqual(
    merged.map((m) => m.event_id),
    ["e1", "e2", "e3", "e4"],
  );
  // The row the window already held is replaced where it was, not appended.
  assert.equal(merged[2].text, "new");
});

test("a room refresh never re-sorts rows the window already shows", () => {
  // Room rows arrive in the log's causal order, which the surface renders. A
  // per-writer seq sort would interleave two devices' counters and move rows.
  const loaded = [
    row("a1", { seq: 1, received_at: 0 }),
    row("b1", { seq: 5, received_at: 0 }),
    row("a2", { seq: 2, received_at: 0 }),
  ];
  const merged = mergeMessages(loaded, [], "room");
  assert.deepEqual(
    merged.map((m) => m.event_id),
    ["a1", "b1", "a2"],
  );
});

test("a direct refresh folds by event id and sorts by timestamp then seq", () => {
  const loaded = [row("d2", { received_at: 20, seq: 2 }), row("d1", { received_at: 10, seq: 1 })];
  const fresh = [row("d3", { received_at: 30, seq: 3 }), row("d1", { received_at: 10, seq: 1, text: "new" })];
  const merged = mergeMessages(loaded, fresh, "contact");
  assert.deepEqual(
    merged.map((m) => m.event_id),
    ["d1", "d2", "d3"],
  );
  assert.equal(merged[0].text, "new");
});

test("the cursor of a room page is its oldest event id", () => {
  assert.deepEqual(messageCursor("room", [row("e1"), row("e2")]), { event_id: "e1" });
  assert.equal(messageCursor("room", []), null);
});

test("the cursor of a direct page carries the storage tie-break pair", () => {
  assert.deepEqual(
    messageCursor("contact", [row("d1", { received_at: 12 }), row("d2", { received_at: 30 })]),
    { received_at: 12, event_id: "d1" },
  );
  assert.equal(messageCursor("contact", []), null);
});

test("a page with no displayable row still moves the direct cursor back", () => {
  // A direct page arrives newest first; its oldest raw row is the last one.
  // When receipts fill the page and no message survives the filter, anchoring
  // on the first row would point the next request at the newest row again.
  const page = [
    row("d3", { received_at: 30 }),
    row("d2", { received_at: 20 }),
    row("d1", { received_at: 10 }),
  ];
  const anchor = messageCursor("contact", oldestFirst("contact", page));
  assert.deepEqual(anchor, { received_at: 10, event_id: "d1" });
  // Reversing is a copy: the caller's page order is untouched.
  assert.deepEqual(page.map((m) => m.event_id), ["d3", "d2", "d1"]);
});

test("a room page is already oldest first, so the fallback keeps its order", () => {
  const page = [row("e1"), row("e2"), row("e3")];
  const anchor = messageCursor("room", oldestFirst("room", page));
  assert.deepEqual(anchor, { event_id: "e1" });
});

test("a page object and a legacy array both yield rows, only the page has more", () => {
  assert.deepEqual(pageRows({ rows: [row("e1")], has_more: true }).map((m) => m.event_id), ["e1"]);
  assert.deepEqual(pageRows([row("e1")]).map((m) => m.event_id), ["e1"]);
  assert.deepEqual(pageRows(null), []);
  assert.equal(pageHasMore({ rows: [], has_more: true }), true);
  assert.equal(pageHasMore({ rows: [], has_more: false }), false);
  assert.equal(pageHasMore([row("e1")]), false);
  assert.equal(pageHasMore(null), false);
});
