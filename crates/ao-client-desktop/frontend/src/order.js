/*
 * Transcript order.
 *
 * `sent_at` is `Event.client_time` — the moment the author wrote the message,
 * in seconds. The protocol forbids it as a causal order (§4.2: clocks can be
 * wrong or replayed, so only (writer, seq) and checkpoints decide delivery),
 * which is exactly what a transcript needs and delivery must not use: `seq` is
 * per writer, so sorting by it interleaves two senders wrongly.
 *
 * A local bubble that has not left the machine carries no `sent_at`; it takes
 * "now", which is what the person who just pressed send expects to see at the
 * bottom of the conversation.
 */

/// Sender clock of one message, falling back to the current clock for a local
/// bubble that has not been sent yet.
function sentAt(message, fallback) {
  const sent = Number(message?.sent_at);
  return Number.isFinite(sent) ? sent : fallback;
}

/// Event id as a stable tiebreak. Ids reach the UI as hex, and hexadecimal
/// digits sort in byte order, so a plain string compare is the byte compare.
function compareId(a, b) {
  const left = String(a?.event_id ?? "");
  const right = String(b?.event_id ?? "");
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

/// Ordered copy of a conversation's rows: sender clock first, event id second.
export function sortMessages(messages) {
  const now = Date.now() / 1000;
  return messages
    .slice()
    .sort(
      (a, b) => sentAt(a, now) - sentAt(b, now) || compareId(a, b),
    );
}
