import assert from "node:assert/strict";
import test from "node:test";

import { isOpenableUrl, linkify } from "../src/linkify.js";

const links = (text) => linkify(text).filter((seg) => seg.type === "link");

test("only web links become clickable", () => {
  assert.deepEqual(links("看这个 https://aoao.app/a?b=1 吧"), [
    { type: "link", text: "https://aoao.app/a?b=1", href: "https://aoao.app/a?b=1" },
  ]);
  assert.equal(links("ftp://files.example.com/x").length, 0);
  assert.equal(links("mailto:someone@example.com").length, 0);
  assert.equal(links("javascript:alert(1)").length, 0);
  assert.equal(links("file:///C:/Windows/System32").length, 0);
});

test("http and https both qualify, case-insensitively", () => {
  assert.equal(links("http://example.com").length, 1);
  assert.equal(links("HTTPS://Example.com/Path").length, 1);
});

test("sentence punctuation stays text, not part of the link", () => {
  const segs = linkify("见 https://example.com/a。");
  assert.deepEqual(segs, [
    { type: "text", text: "见 " },
    { type: "link", text: "https://example.com/a", href: "https://example.com/a" },
    { type: "text", text: "。" },
  ]);
  // Half-width marks close a parenthesis-heavy URL without eating the bracket
  // that belongs to it.
  assert.equal(links("(https://example.com/x)").length, 1);
  assert.equal(links("(https://example.com/x)")[0].href, "https://example.com/x");
});

test("a link ends where Chinese prose continues, with no space in between", () => {
  const segs = linkify("见 https://example.com/a。还有下文");
  assert.deepEqual(segs, [
    { type: "text", text: "见 " },
    { type: "link", text: "https://example.com/a", href: "https://example.com/a" },
    { type: "text", text: "。还有下文" },
  ]);
});

test("a bare scheme is prose, not a link", () => {
  assert.equal(links("https:// 后面还没写").length, 0);
  assert.deepEqual(linkify("https://").map((seg) => seg.type), ["text"]);
});

test("text without links stays one segment, and an empty body has none", () => {
  assert.deepEqual(linkify("没有链接的一句话"), [{ type: "text", text: "没有链接的一句话" }]);
  assert.deepEqual(linkify(""), []);
  assert.deepEqual(linkify(null), []);
});

test("several links in one body keep their order and the text between", () => {
  const segs = linkify("a https://one.example b http://two.example/c d");
  assert.deepEqual(
    segs.map((seg) => seg.type),
    ["text", "link", "text", "link", "text"],
  );
  assert.equal(segs[1].href, "https://one.example");
  assert.equal(segs[3].href, "http://two.example/c");
});

test("the join of all segments reproduces the original text", () => {
  const source = "先说 https://example.com/a?x=1&y=2，然后 http://b.example/z。";
  const joined = linkify(source)
    .map((seg) => seg.text)
    .join("");
  assert.equal(joined, source);
});

test("isOpenableUrl rejects anything that is not http or https", () => {
  assert.equal(isOpenableUrl("https://example.com"), true);
  assert.equal(isOpenableUrl("http://example.com/x"), true);
  assert.equal(isOpenableUrl("HTTPS://Example.com"), true);
  assert.equal(isOpenableUrl("javascript:alert(1)"), false);
  assert.equal(isOpenableUrl("ms-settings:privacy"), false);
  assert.equal(isOpenableUrl("file:///etc/passwd"), false);
  assert.equal(isOpenableUrl(""), false);
  assert.equal(isOpenableUrl(null), false);
});
