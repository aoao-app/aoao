/*
 * Link detection for message bodies.
 *
 * A transcript is remote input, so the rule is deliberately narrow: only
 * `http`/`https` URLs become clickable, and only the exact scheme the regex
 * matched is ever handed to the shell. No markdown parser is involved — a link
 * is a run of non-space characters that starts with a web scheme, with trailing
 * sentence punctuation left as text.
 *
 * Split out of `MessageItem.vue` so the rules can be asserted without a DOM.
 */

/// The URL body is restricted to the ASCII characters a URL actually uses, so a
/// link ends where a Chinese sentence continues (`https://x/a。还有…` keeps its
/// `。还有` as text) instead of swallowing the following prose.
const URL_RE = /\bhttps?:\/\/[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+/gi;

/// Punctuation that ends a sentence rather than a URL. Only ASCII marks can reach
/// this point — the character class above stops at anything else.
const TRAILING_RE = /[.,;:!?'")\]]+$/;

/// Whether the shell should hand this string to the OS browser. Parsing, not a
/// prefix test: `https://` with no host is not a link, and `javascript:` must
/// never pass.
export function isOpenableUrl(value) {
  const url = String(value ?? "").trim();
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/// Split one message body into `{type: "text" | "link"}` runs, in order.
///
/// Adjacent text stays one segment so the bubble renders the same characters it
/// would without linkification; an empty body yields no segments.
export function linkify(text) {
  const source = String(text ?? "");
  if (!source) return [];
  const out = [];
  let last = 0;
  URL_RE.lastIndex = 0;
  let match = URL_RE.exec(source);
  while (match) {
    const raw = match[0];
    const href = raw.replace(TRAILING_RE, "");
    if (href && isOpenableUrl(href)) {
      if (match.index > last) {
        out.push({ type: "text", text: source.slice(last, match.index) });
      }
      out.push({ type: "link", text: href, href });
      last = match.index + href.length;
      // Resume after the trimmed tail so the punctuation becomes plain text.
      URL_RE.lastIndex = last;
    }
    match = URL_RE.exec(source);
  }
  if (last < source.length) out.push({ type: "text", text: source.slice(last) });
  return out;
}
