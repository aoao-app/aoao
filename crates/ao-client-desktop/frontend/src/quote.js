/*
 * Display rules for the two conversation actions (§5.2), kept out of the
 * component so they can be asserted without a DOM:
 *
 *  - a reply's quote block names the quoted author and shows one line,
 *  - an unresolved quote says the original is unavailable instead of showing a
 *    blank box, and offers no jump,
 *  - a forward says 「转发自 X」 above the body.
 */

import { T } from "./terms.js";

/// Header line of a quote block: the quoted author's name, or the degraded
/// label when the shell could not resolve the referenced row.
export function quoteHead(quote, nameOf) {
  if (!quote) return "";
  if (!canJump(quote)) return T.quoteMissing;
  const name = nameOf ? nameOf(quote.writer) : "";
  return name || T.quoteMissing;
}

/// The one line of quoted body. A media-only message has no text, so it says
/// what it is rather than showing an empty box.
export function quoteLine(quote) {
  if (!quote) return "";
  if (quote.text) return String(quote.text);
  return quote.has_media ? T.quoteMedia : "";
}

/// Whether the block can scroll to the original: only a resolved reference has
/// an event id.
export function canJump(quote) {
  return Boolean(quote && quote.event_id);
}

/// Attribution line of a forwarded message.
export function forwardLine(from) {
  const name = String(from || "").trim();
  return name ? T.forwardFrom(name) : "";
}
