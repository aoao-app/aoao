/*
 * Avatar helpers (§3.5).
 *
 * A profile carries a reference to a picture, not the picture itself: the
 * reference caps at 256 KiB (`MAX_AVATAR_BYTES` in `ao-core/src/profile.rs`),
 * while people pick photos of a few megabytes. So a picture that is already
 * small enough is uploaded untouched, and a bigger one is re-encoded down to
 * the ceiling here, in the window, before it reaches the shell. A person never
 * sees the protocol's size limit; they only see "this picture is too big" when
 * even the smallest attempt does not fit.
 *
 * Everything except `prepareAvatarFile` is pure, so the planning rules are
 * unit-tested in node without a canvas.
 */

/// The protocol ceiling for one avatar object (§3.5).
import { T } from "./terms.js";

export const AVATAR_LIMIT_BYTES = 256 * 1024;
/// What the file picker accepts before any re-encoding happens.
export const AVATAR_INPUT_LIMIT_BYTES = 2 * 1024 * 1024;
/// Formats the shell stores: a picture the WebView can decode everywhere.
export const AVATAR_MIMES = ["image/png", "image/jpeg"];

/// Longest edges tried in order, largest first: the first encoding that fits
/// wins, so a small picture keeps its detail and a big one is scaled down.
export const AVATAR_EDGES = [512, 384, 256, 192];
/// JPEG quality paired with each edge. Quality drops as the edge shrinks so the
/// pair keeps moving even when the picture is already smaller than the edge.
export const AVATAR_QUALITIES = [0.86, 0.72, 0.6, 0.5];

export function avatarMimeOf(file) {
  const type = String(file?.type || "").split(";")[0].trim().toLowerCase();
  if (AVATAR_MIMES.includes(type)) return type;
  // A file dropped from Explorer may carry no type at all; the suffix is the
  // only hint left, and a wrong guess is refused by the shell anyway.
  const name = String(file?.name || "").toLowerCase();
  if (name.endsWith(".png")) return "image/png";
  if (name.endsWith(".jpg") || name.endsWith(".jpeg")) return "image/jpeg";
  return "";
}

/// Encodings to try for one picture, in the order they should be attempted.
/// An edge larger than the picture itself is dropped: upscaling would only add
/// bytes. Two plans never share an edge, since the quality alone rarely brings
/// a shrinking picture under the ceiling.
export function avatarPlan(width, height, edges = AVATAR_EDGES, qualities = AVATAR_QUALITIES) {
  const longest = Math.max(Number(width) || 0, Number(height) || 0) || 1;
  const plans = [];
  edges.forEach((edge, index) => {
    const size = Math.min(edge, longest);
    if (plans.length && size >= plans[plans.length - 1].edge) return;
    plans.push({ edge: size, quality: qualities[index] ?? qualities[qualities.length - 1] });
  });
  return plans;
}

/// One cache entry per (owner, object): the same picture is never fetched twice
/// for the same person, and a replaced avatar is a different key.
export function avatarCacheKey(owner, objectHash) {
  const who = String(owner || "");
  const what = String(objectHash || "");
  if (!who || !what) return "";
  return `${who}:${what}`;
}

/// Identity of the picture an avatar shows: a local `photo` URL, or a profile
/// reference (`owner` + `objectHash`). Empty means "no picture, draw the
/// initial". Two different conversations never share a key, so a component
/// instance reused across a conversation switch can tell whose picture it is
/// holding.
export function avatarRequestKey(subject) {
  const photo = String(subject?.photo || "");
  if (photo) return `photo:${photo}`;
  const cached = avatarCacheKey(subject?.owner, subject?.objectHash);
  return cached ? `object:${cached}` : "";
}

/// Whether a picture fetched for `requestKey` still belongs to what the
/// component shows now. The chat header is one node reused for every session,
/// so a fetch started for the previous person can land after the switch; it
/// must be dropped instead of painted onto the new session's avatar (which
/// would then stay wrong until its props change again).
export function avatarResultApplies(requestKey, subject) {
  const key = String(requestKey || "");
  if (!key) return false;
  return key === avatarRequestKey(subject);
}

function toBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(index, index + chunk));
  }
  return btoa(binary);
}

function loadImage(file) {
  if (typeof createImageBitmap === "function") {
    return createImageBitmap(file);
  }
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const image = new Image();
    image.onload = () => {
      URL.revokeObjectURL(url);
      resolve(image);
    };
    image.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error(T.avatarDecodeFailed));
    };
    image.src = url;
  });
}

function encode(image, plan) {
  const width = image.width || image.naturalWidth;
  const height = image.height || image.naturalHeight;
  const scale = Math.min(1, plan.edge / Math.max(width, height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(width * scale));
  canvas.height = Math.max(1, Math.round(height * scale));
  const context = canvas.getContext("2d");
  // A JPEG has no alpha channel: without a background a transparent PNG turns
  // into black corners around a round avatar.
  context.fillStyle = "#fff";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.drawImage(image, 0, 0, canvas.width, canvas.height);
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => (blob ? resolve(blob) : reject(new Error(T.avatarEncodeFailed))),
      "image/jpeg",
      plan.quality,
    );
  });
}

/// Turn one picked file into what the shell uploads: base64 bytes, the mime to
/// record, and a preview URL the settings card shows before anything is saved.
export async function prepareAvatarFile(file) {
  if (!file) throw new Error(T.avatarNoFile);
  const mime = avatarMimeOf(file);
  if (!mime) throw new Error(T.avatarFormatOnly);
  if (Number(file.size) > AVATAR_INPUT_LIMIT_BYTES) {
    throw new Error(T.avatarTooLarge);
  }
  const raw = new Uint8Array(await file.arrayBuffer());
  if (raw.byteLength <= AVATAR_LIMIT_BYTES) {
    const data = toBase64(raw);
    return { data, mime, size: raw.byteLength, preview: `data:${mime};base64,${data}` };
  }
  const image = await loadImage(file);
  for (const plan of avatarPlan(image.width || image.naturalWidth, image.height || image.naturalHeight)) {
    const bytes = new Uint8Array(await (await encode(image, plan)).arrayBuffer());
    if (bytes.byteLength <= AVATAR_LIMIT_BYTES) {
      const data = toBase64(bytes);
      return { data, mime: "image/jpeg", size: bytes.byteLength, preview: `data:image/jpeg;base64,${data}` };
    }
  }
  throw new Error(T.avatarStillTooLarge);
}
