/*
 * Rules for a batch of transcript rows picked in selection mode, and for where
 * the 「未读」 divider belongs. Both are pure functions over the rows the
 * transcript already holds, so they can be asserted without a DOM.
 */

/// The clipboard text of a multi-select: one message per line, in transcript
/// order, empty bodies skipped. A media-only bubble contributes nothing — it
/// has no text to copy, and a blank line would read as a broken message.
export function selectionText(rows) {
  const lines = [];
  for (const row of rows || []) {
    const text = String(row?.text ?? "").trim();
    if (text) lines.push(text);
  }
  return lines.join("\n");
}

/// Event id of the first message the reader has not seen yet, or `""`.
///
/// The watermark is this device's previous read mark, and the comparison is
/// against `received_at` — when this machine stored the row — never the
/// author's clock. Own messages never start the block, and system rows are not
/// messages. The same rule as the session list's unread count.
export function firstUnreadId(rows, since, mine) {
  const mark = Number(since) || 0;
  if (!mark) return "";
  for (const row of rows || []) {
    if (!row || Number(row.kind) !== 0) continue;
    if (typeof mine === "function" && mine(row)) continue;
    if (Number(row.received_at) <= mark) continue;
    return String(row.event_id || "");
  }
  return "";
}
