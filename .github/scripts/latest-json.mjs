#!/usr/bin/env node
/*
 * Writes the static update manifest Tauri's updater reads from
 * `releases/latest/download/latest.json`.
 *
 * The Tauri v2 CLI signs the updater archives (one `<archive>.sig` per
 * `*.nsis.zip` / `*.msi.zip`) but deliberately does not write this file, so it is
 * generated from what the bundler actually produced instead of from guessed file
 * names. An unsigned release is refused: a manifest without signatures would
 * advertise artifacts no client can verify.
 *
 * Shape the updater parses (`tauri-plugin-updater` `RemoteRelease`): `version`
 * (semver), optional `notes`, optional `pub_date` (RFC 3339), and `platforms` →
 * `{url, signature}`. Platform keys are tried as `{os}-{arch}-{installer}` then
 * `{os}-{arch}`, so both an NSIS and an MSI entry are published plus the default
 * key pointing at the NSIS wrapper the Windows updater installs.
 *
 * Usage: node latest-json.mjs <out dir>
 *   env: GITHUB_REPOSITORY (owner/repo), GITHUB_REF_NAME (the v* tag)
 */
import { readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * @param {object} input
 * @param {string} input.repo   `owner/repo`, used in the release asset URL.
 * @param {string} input.tag    the release tag (`v1.2.3`).
 * @param {string[]} input.archives updater archives that *have* a signature.
 * @param {(archive: string) => string} input.signatureOf
 *   contents of `<archive>.sig` — the two-line minisign text the updater passes
 *   to minisign, never a path.
 * @param {Date} [input.now]
 */
export function buildManifest({ repo, tag, archives, signatureOf, now = new Date() }) {
  const platforms = {};
  for (const archive of [...archives].sort()) {
    const signature = signatureOf(archive);
    if (typeof signature !== "string" || signature.trim() === "") {
      throw new Error(`empty signature for ${archive}`);
    }
    const platform = {
      url: `https://github.com/${repo}/releases/download/${tag}/${archive}`,
      signature: signature.trim(),
    };
    if (archive.endsWith(".nsis.zip")) platforms["windows-x86_64-nsis"] = platform;
    else if (archive.endsWith(".msi.zip")) platforms["windows-x86_64-msi"] = platform;
  }
  if (platforms["windows-x86_64-nsis"]) {
    platforms["windows-x86_64"] = platforms["windows-x86_64-nsis"];
  }
  if (!platforms["windows-x86_64"]) {
    throw new Error(`no signed updater archive in ${archives.length} candidate(s)`);
  }
  return {
    version: tag.replace(/^v/, ""),
    notes: "",
    pub_date: now.toISOString().replace(/\.\d{3}Z$/, "Z"),
    platforms,
  };
}

function invokedDirectly() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  const out = process.argv[2] || "out";
  const repo = process.env.GITHUB_REPOSITORY;
  const tag = process.env.GITHUB_REF_NAME;
  if (!repo || !tag) {
    console.error("latest-json: GITHUB_REPOSITORY and GITHUB_REF_NAME are required");
    process.exit(1);
  }
  const names = readdirSync(out);
  const archives = names.filter(
    (name) =>
      names.includes(`${name}.sig`) && (name.endsWith(".nsis.zip") || name.endsWith(".msi.zip")),
  );
  const manifest = buildManifest({
    repo,
    tag,
    archives,
    signatureOf: (archive) => readFileSync(join(out, `${archive}.sig`), "utf8"),
  });
  writeFileSync(join(out, "latest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(JSON.stringify(manifest, null, 2));
}
