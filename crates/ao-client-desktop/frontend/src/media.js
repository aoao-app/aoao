/*
 * The media ceiling the composer enforces (§2.4 chunked transfer, §9.3).
 *
 * A media object travels as §2.4 chunks, so the 8 MiB frame cap no longer
 * bounds a file. What bounds it is the stored-object cap (64 MiB) minus the
 * sealing overhead a plaintext picks up on the way — the stored bytes are
 * `nonce || ciphertext`, so nonce plus tag more than the plaintext.
 *
 * These numbers must equal `ao_core::media::MAX_MEDIA_OBJECT_BYTES` and
 * `SEALED_SIZE_OVERHEAD`: the shell refuses a bigger file with the same limit,
 * so the UI must not promise more than the wire carries. `tests/media.test.mjs`
 * keeps the copy and the two dictionaries honest.
 */
export const MEDIA_OBJECT_LIMIT_BYTES = 64 * 1024 * 1024;
export const MEDIA_SEAL_OVERHEAD_BYTES = 12 + 16;
export const MEDIA_LIMIT_BYTES = MEDIA_OBJECT_LIMIT_BYTES - MEDIA_SEAL_OVERHEAD_BYTES;
export const MEDIA_LIMIT_MB = Math.round(MEDIA_LIMIT_BYTES / (1024 * 1024));
