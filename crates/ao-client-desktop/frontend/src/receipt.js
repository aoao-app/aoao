/*
 * Read receipts as a bubble renders them (§5.6).
 *
 * The core hands the surface two facts: `read_count` — how many other people's
 * read receipts cover this message — and `read_by`, the addresses of those
 * readers, filled only while the group is small enough to name. How that reads
 * on screen lives here, so the rule is testable without a DOM:
 *
 *  - a direct message gets the second tick once the peer has read it;
 *  - a room names one or two readers and folds a larger group into a count,
 *    because 「张三、李四、王五、赵六已读」 under every bubble is noise.
 *
 * Vocabulary comes from `terms.js`: the surface never says "receipt", "ack" or
 * "delivered event".
 */
import { T } from "./terms.js";

export const TICK_DELIVERED = "✓";
export const TICK_READ = "✓✓";

/**
 * Read state of one bubble.
 *
 * @param message  one `MessageView` from the shell
 * @param resolveName address → display name (falls back to whatever the caller
 *        has; an unknown name never invents one)
 * @returns {{ read: boolean, ticks: string, label: string, count: number }}
 */
export function readState(message, resolveName = (address) => address) {
  const inRoom = Boolean(message?.room);
  const count = Number(message?.read_count) || 0;
  if (count <= 0) return { read: false, ticks: TICK_DELIVERED, label: "", count: 0 };
  if (!inRoom) return { read: true, ticks: TICK_READ, label: "", count };
  const names = (message.read_by || []).map(resolveName).filter(Boolean);
  if (count <= 2 && names.length === count) {
    return { read: true, ticks: TICK_DELIVERED, label: T.readByNames(names), count };
  }
  return { read: true, ticks: TICK_DELIVERED, label: T.readByCount(count), count };
}
