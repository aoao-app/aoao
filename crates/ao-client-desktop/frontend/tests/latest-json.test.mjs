/*
 * The release workflow publishes `latest.json` from `.github/scripts/latest-json.mjs`.
 * A wrong field name or a signature that is a file path instead of file content
 * would announce an update no client can install, and nothing else in the tree
 * would notice. This file lives next to the other node suites because
 * `npm test` is the node runner this repository actually has.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { buildManifest } from "../../../../.github/scripts/latest-json.mjs";

const NSIS = "aoao_1.2.3_x64-setup.nsis.zip";
const MSI = "aoao_1.2.3_x64_en-US.msi.zip";

/// What a minisign `.sig` file looks like: a comment line, then the base64 line.
const signatureOf = (archive) => `untrusted comment: signature from minisign secret key\nRWQ${archive}`;

test("manifest points at this tag's assets and carries the signature contents", () => {
  const manifest = buildManifest({
    repo: "aoao-app/aoao",
    tag: "v1.2.3",
    archives: [NSIS, MSI],
    signatureOf,
    now: new Date("2026-01-02T03:04:05.678Z"),
  });

  assert.equal(manifest.version, "1.2.3");
  assert.equal(manifest.pub_date, "2026-01-02T03:04:05Z");
  assert.deepEqual(manifest.platforms["windows-x86_64-nsis"], {
    url: `https://github.com/aoao-app/aoao/releases/download/v1.2.3/${NSIS}`,
    // The updater hands this string to minisign; a path would never verify.
    signature: signatureOf(NSIS),
  });
  assert.deepEqual(manifest.platforms["windows-x86_64-msi"], {
    url: `https://github.com/aoao-app/aoao/releases/download/v1.2.3/${MSI}`,
    signature: signatureOf(MSI),
  });
});

test("the default platform key is the nsis wrapper the Windows updater installs", () => {
  const manifest = buildManifest({
    repo: "aoao-app/aoao",
    tag: "v2.0.0",
    archives: [MSI, NSIS],
    signatureOf,
  });
  // The updater looks up `{os}-{arch}-{installer}` first, then `{os}-{arch}`.
  assert.deepEqual(manifest.platforms["windows-x86_64"], manifest.platforms["windows-x86_64-nsis"]);
});

test("an unsigned release is refused instead of publishing an unverifiable manifest", () => {
  assert.throws(
    () => buildManifest({ repo: "aoao-app/aoao", tag: "v1.0.0", archives: [], signatureOf }),
    /no signed updater archive/,
  );
  assert.throws(
    () => buildManifest({ repo: "aoao-app/aoao", tag: "v1.0.0", archives: [NSIS], signatureOf: () => "  " }),
    /empty signature/,
  );
});

test("the version comes from the tag, and a v prefix is the only thing stripped", () => {
  const manifest = buildManifest({
    repo: "aoao-app/aoao",
    tag: "v0.1.0-preview.2",
    archives: [NSIS],
    signatureOf,
  });
  assert.equal(manifest.version, "0.1.0-preview.2");
});
