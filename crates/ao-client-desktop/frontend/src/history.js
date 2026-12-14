/*
 * Transcript paging helpers.
 *
 * Kept out of `store.js` so the rules a paged window relies on can be tested in
 * node: which cursor the next page asks for, and how a freshly fetched newest
 * page folds into the history already on screen.
 */

/// Cursor for the page before the ones already on screen: the oldest message
/// of the current window. Direct events page on `(received_at, id)`, room
/// transcripts on the event id (their display order is the room log's causal
/// order, not seq order).
export function messageCursor(kind, rows) {
  const oldest = rows[0];
  if (!oldest) return null;
  return kind === "room"
    ? { event_id: oldest.event_id }
    : { received_at: Number(oldest.received_at) || 0, event_id: oldest.event_id };
}

/// Transcript rows in the order `messageCursor` expects: oldest first.
/// Direct pages arrive newest first; room pages already come in log order.
export function oldestFirst(kind, rows) {
  return kind === "contact" ? rows.slice().reverse() : rows.slice();
}

/// Union of a freshly fetched newest page and the history already on screen.
/// A periodic refresh must not throw away loaded pages, and rows updated by the
/// core (same event id) replace their stale copies.
///
/// Room transcripts arrive from IPC in the room log's causal order, and that is
/// the order the surface renders; `seq` is per-writer, so a `(received_at, seq)`
/// sort would interleave each device's own counter and put the page back in
/// dictionary order. Rooms therefore keep the loaded prefix in place, replace
/// rows the window already holds and append unseen ones in page order. Direct
/// events keep the timestamp sort.
export function mergeMessages(current, fresh, kind = "contact") {
  if (kind === "room") {
    const ordered = current.slice();
    const index = new Map(ordered.map((m, at) => [m.event_id, at]));
    for (const row of fresh) {
      const at = index.get(row.event_id);
      if (at === undefined) {
        index.set(row.event_id, ordered.length);
        ordered.push(row);
      } else {
        ordered[at] = row;
      }
    }
    return ordered;
  }
  const merged = new Map(current.map((m) => [m.event_id, m]));
  for (const row of fresh) merged.set(row.event_id, row);
  return [...merged.values()].sort(
    (a, b) => (a.received_at || 0) - (b.received_at || 0) || (a.seq || 0) - (b.seq || 0),
  );
}

/// Rows of one transcript page.
export function pageRows(page) {
  // Older shells answered with a bare array; a page object is the current
  // shape. Both keep the first-screen path working through an upgrade.
  return Array.isArray(page) ? page : Array.isArray(page?.rows) ? page.rows : [];
}

/// Whether an older page exists behind this one.
export function pageHasMore(page) {
  return !Array.isArray(page) && Boolean(page?.has_more);
}
