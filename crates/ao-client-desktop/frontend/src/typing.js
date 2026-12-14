/*
 * "Someone is typing" (§5.6).
 *
 * The hint itself is a few seconds of state, so what matters is the two timing
 * rules and how the line reads:
 *
 *  - the sender hands at most one signal to the shell per throttle window, no
 *    matter how fast the keystrokes arrive;
 *  - a hint nobody refreshed disappears after the hold window, so a dropped
 *    signal can never leave the line stuck on screen;
 *  - one name reads as a sentence, several fold into a count — the room never
 *    lists every active typist.
 *
 * Vocabulary comes from `terms.js`: the surface never says "signal", "frame" or
 * "typing indicator event".
 */
import { T } from "./terms.js";

/// One outgoing hint per this many milliseconds.
export const TYPING_THROTTLE_MS = 3000;
/// A hint with no follow-up is dropped after this long (3.5 s, §5.6).
export const TYPING_HOLD_MS = 3500;

/**
 * The composer's typing line.
 *
 * @param members addresses the shell says are typing right now
 * @param resolveName address → display name
 * @returns {string} empty when nobody is typing
 */
export function typingHint(members, resolveName = (address) => address) {
  const list = Array.isArray(members) ? members.filter(Boolean) : [];
  if (!list.length) return "";
  if (list.length === 1) {
    const name = resolveName(list[0]) || "";
    if (!name) return T.typingMany(1);
    return T.typingOne(name);
  }
  return T.typingMany(list.length);
}

/**
 * Whether one more outgoing hint is due.
 *
 * @param lastSentAt milliseconds of the previous send for this conversation;
 *        0 when none was sent yet
 * @param now milliseconds
 */
export function typingDue(lastSentAt, now = Date.now()) {
  const last = Number(lastSentAt) || 0;
  if (!last) return true;
  return now - last >= TYPING_THROTTLE_MS;
}
