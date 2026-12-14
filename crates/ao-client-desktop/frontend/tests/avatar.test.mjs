import assert from "node:assert/strict";
import test from "node:test";

import {
  AVATAR_INPUT_LIMIT_BYTES,
  AVATAR_LIMIT_BYTES,
  avatarCacheKey,
  avatarMimeOf,
  avatarPlan,
  avatarRequestKey,
  avatarResultApplies,
} from "../src/avatar.js";

test("the avatar ceiling is the protocol's 256 KiB", () => {
  // ao-core's `profile::MAX_AVATAR_BYTES`; a mismatch would let the window
  // upload a picture every peer then rejects (§3.5).
  assert.equal(AVATAR_LIMIT_BYTES, 256 * 1024);
  assert.equal(AVATAR_INPUT_LIMIT_BYTES, 2 * 1024 * 1024);
});

test("a big picture is scaled down in ordered steps", () => {
  const plans = avatarPlan(1200, 800);
  assert.deepEqual(
    plans.map((plan) => plan.edge),
    [512, 384, 256, 192],
  );
  // Quality never rises as the edge shrinks, so every attempt is a new try.
  for (let index = 1; index < plans.length; index += 1) {
    assert.ok(plans[index].quality <= plans[index - 1].quality);
    assert.ok(plans[index].edge < plans[index - 1].edge);
  }
});

test("a small picture is never upscaled", () => {
  const plans = avatarPlan(200, 120);
  assert.equal(plans[0].edge, 200, "the first attempt keeps the original edge");
  assert.ok(
    plans.every((plan) => plan.edge <= 200),
    "an edge larger than the picture would only add bytes",
  );
  assert.ok(plans.length >= 1);
});

test("only png and jpeg are accepted, by type or by suffix", () => {
  assert.equal(avatarMimeOf({ type: "image/png" }), "image/png");
  assert.equal(avatarMimeOf({ type: "image/jpeg;charset=binary" }), "image/jpeg");
  assert.equal(avatarMimeOf({ type: "IMAGE/PNG" }), "image/png");
  assert.equal(avatarMimeOf({ type: "", name: "头像.JPG" }), "image/jpeg");
  assert.equal(avatarMimeOf({ type: "", name: "shot.png" }), "image/png");
  assert.equal(avatarMimeOf({ type: "image/gif" }), "");
  assert.equal(avatarMimeOf({ type: "", name: "notes.txt" }), "");
  assert.equal(avatarMimeOf(null), "");
});

test("one cache entry per owner and object", () => {
  assert.equal(avatarCacheKey("ao1a", "ff00"), "ao1a:ff00");
  assert.equal(avatarCacheKey("ao1a", "ff00"), avatarCacheKey("ao1a", "ff00"));
  assert.notEqual(avatarCacheKey("ao1a", "ff00"), avatarCacheKey("ao1b", "ff00"));
  assert.notEqual(
    avatarCacheKey("ao1a", "ff00"),
    avatarCacheKey("ao1a", "ff01"),
    "a replaced avatar must not reuse the old picture",
  );
  assert.equal(avatarCacheKey("", "ff00"), "");
  assert.equal(avatarCacheKey("ao1a", ""), "");
});

test("a picture is identified by its person, not by the instance showing it", () => {
  const erin = { owner: "ao1erin", objectHash: "aa" };
  const bob = { owner: "ao1bob", objectHash: "bb" };
  const bobWithoutPicture = { owner: "ao1bob", objectHash: "" };
  // A local room picture is its own identity and wins over a reference.
  const room = { photo: "asset://localhost/media/room-1.png" };

  assert.equal(avatarRequestKey(erin), "object:ao1erin:aa");
  assert.equal(avatarRequestKey(room), "photo:asset://localhost/media/room-1.png");
  assert.equal(avatarRequestKey({ photo: "x", owner: "ao1a", objectHash: "ff" }), "photo:x");
  assert.equal(avatarRequestKey({}), "");
  assert.notEqual(avatarRequestKey(erin), avatarRequestKey(bob));
  assert.notEqual(avatarRequestKey(erin), avatarRequestKey(bobWithoutPicture));
});

test("a late fetch is only applied to the person it was started for", () => {
  const erin = { owner: "ao1erin", objectHash: "aa" };
  const bob = { owner: "ao1bob", objectHash: "bb" };
  const bobWithoutPicture = { owner: "ao1bob", objectHash: "" };
  const requested = avatarRequestKey(erin);

  assert.equal(avatarResultApplies(requested, erin), true, "the same person keeps the picture");
  assert.equal(avatarResultApplies(requested, bob), false, "another person's picture must be dropped");
  assert.equal(
    avatarResultApplies(requested, bobWithoutPicture),
    false,
    "a session without a picture must keep its initial, not inherit the previous one",
  );
  assert.equal(avatarResultApplies("", erin), false);
  assert.equal(avatarResultApplies(requested, {}), false);
  assert.equal(
    avatarResultApplies(requested, { photo: "asset://localhost/media/room-1.png" }),
    false,
    "a profile picture must not overwrite a room's own picture",
  );

  // The header switches back to the same person before the fetch lands: the
  // result still belongs there.
  assert.equal(avatarResultApplies(requested, { ...erin }), true);
});
