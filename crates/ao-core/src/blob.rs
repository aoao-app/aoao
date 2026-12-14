//! Chunked transfer of media objects (§2.4 BLOB_PUT/GET/REPLY, §9.3).
//!
//! A §2.4 frame is capped at [`MAX_FRAME_BYTES`], while §9.3 allows objects up
//! to [`MAX_MEDIA_OBJECT_BYTES`], so one object travels as a sequence of chunks
//! at contiguous offsets. Everything here is the arithmetic and the state
//! machine both ends must agree on:
//!
//! - [`BlobPut::chunks`] splits one object into the frames a sender puts on the
//!   wire, sized so that each encoded frame fits the cap exactly.
//! - [`BlobUpload`] reassembles them on the access point: strictly sequential,
//!   repeats idempotent, holes and reorderings refused, and nothing is stored
//!   until the chunk flagged `last` arrives.
//!
//! The numbers are derived, not guessed. A `BlobPut` frame is encoded as
//! `{0: uint kind, 1: bstr body}` (the frame wrapper) around the body map
//! `{0: hash32, 1: bstr chunk, 2: uint offset, 3: uint total, 4: bool last}`
//! (§4.1: shortest-form CBOR, maps in ascending key order). At worst
//! (`offset`/`total` needing all 8 bytes of a u64, a chunk above 64 KiB so its
//! length header is 5 bytes) that is:
//!
//!   10  frame wrapper: map header 1, key 1, kind 32 as uint (2), key 1,
//!       bstr header for a body above 64 KiB (5)
//!   64  body map: header 1, key+bstr head+hash 1+2+32 = 35,
//!       key+bstr head 1+5 = 6, key+uint 1+9 = 10 (twice), key+bool 1+1 = 2
//!   --
//!   74  bytes of envelope, so a chunk of 8 MiB - 74 keeps the frame at the cap
//!
//! [`MAX_FRAME_BYTES`] and the `blob::tests` boundary test prove that rather
//! than trusting this comment.

use crate::media::MAX_MEDIA_OBJECT_BYTES;
use crate::wire::{BlobPut, MAX_FRAME_BYTES};

/// Worst-case CBOR envelope of one `BlobPut` frame, in bytes: the frame wrapper
/// plus the body map's fixed keys, computed in the module comment above.
pub const BLOB_CHUNK_OVERHEAD: usize = 74;

/// Bytes of ciphertext per `BLOB_PUT` chunk: an encoded frame carrying this
/// much stays within [`MAX_FRAME_BYTES`].
pub const BLOB_CHUNK_BYTES: usize = MAX_FRAME_BYTES - BLOB_CHUNK_OVERHEAD;

/// Iterator over the chunks of one object, in wire order.
///
/// One chunk is copied at a time, so a 64 MiB object never needs a second full
/// copy in memory.
pub struct BlobChunks<'a> {
    object_hash: [u8; 32],
    body: &'a [u8],
    offset: usize,
    done: bool,
}

impl BlobPut {
    /// Split one ciphertext object into §2.4 `BLOB_PUT` chunks.
    ///
    /// The last chunk carries `last = true`; an empty object still yields one
    /// empty chunk so the access point can store it.
    pub fn chunks<'a>(object_hash: &[u8; 32], body: &'a [u8]) -> BlobChunks<'a> {
        BlobChunks {
            object_hash: *object_hash,
            body,
            offset: 0,
            done: false,
        }
    }
}

impl Iterator for BlobChunks<'_> {
    type Item = BlobPut;

    fn next(&mut self) -> Option<BlobPut> {
        if self.done {
            return None;
        }
        let total = self.body.len() as u64;
        let end = (self.offset + BLOB_CHUNK_BYTES).min(self.body.len());
        let chunk = &self.body[self.offset.min(self.body.len())..end];
        let put = BlobPut {
            object_hash: self.object_hash,
            body: chunk.to_vec(),
            offset: self.offset as u64,
            total,
            last: end == self.body.len(),
        };
        self.offset = end;
        self.done = put.last;
        Some(put)
    }
}

/// Why the access point refused a chunk (§9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkError {
    /// The object or the chunk is above what §9.3 allows.
    TooLarge,
    /// The chunk skips bytes, runs past the declared total, disagrees with the
    /// total already in flight, or repeats an offset with different bytes.
    OutOfOrder,
}

/// Reassembly of one object on the access point.
///
/// The rules are strict on purpose: a sequence that could produce a wrong
/// object is refused instead of stored, because the access point cannot verify
/// the address afterwards (it is BLAKE3 over plaintext, the stored bytes are
/// ciphertext). Only the reader's hash check can catch a corrupt object, and
/// §9.3 requires that check to pass — so this side must never assemble garbage.
#[derive(Clone, Debug)]
pub struct BlobUpload {
    object_hash: [u8; 32],
    total: u64,
    bytes: Vec<u8>,
    /// Access point clock at the most recent chunk, so a stalled upload can be
    /// dropped while a slow but live one is not.
    touched_at: u64,
}

impl BlobUpload {
    pub fn new(object_hash: [u8; 32], now: u64) -> Self {
        Self {
            object_hash,
            total: 0,
            bytes: Vec::new(),
            touched_at: now,
        }
    }

    pub fn object_hash(&self) -> &[u8; 32] {
        &self.object_hash
    }

    /// Clock of the most recent chunk, for the access point's in-flight expiry.
    pub fn touched_at(&self) -> u64 {
        self.touched_at
    }

    /// Note a chunk at `now`. A live upload therefore never expires, however
    /// slow the link; only a stalled one does.
    pub fn touch(&mut self, now: u64) {
        self.touched_at = now;
    }

    /// Feed one chunk. `Ok(true)` means the object is complete and its bytes are
    /// [`Self::bytes`].
    ///
    /// A chunk at offset 0 starts the upload over: a client whose connection
    /// dropped retransmits from the head, and because the object is
    /// content-addressed the second pass produces the same bytes. A repeat of an
    /// offset that is already assembled is idempotent when the bytes agree
    /// (identical retransmission) and refused when they do not (two senders of
    /// the same address disagreeing is something no reader would survive).
    pub fn push(&mut self, chunk: &BlobPut) -> Result<bool, ChunkError> {
        if chunk.total > MAX_MEDIA_OBJECT_BYTES || chunk.body.len() > BLOB_CHUNK_BYTES {
            return Err(ChunkError::TooLarge);
        }
        // `offset <= total` and the chunk must not run past the declared end.
        if chunk.offset > chunk.total || chunk.body.len() as u64 > chunk.total - chunk.offset {
            return Err(ChunkError::OutOfOrder);
        }
        // `last` is exactly "this chunk reaches the declared end".
        if chunk.last != (chunk.offset + chunk.body.len() as u64 == chunk.total) {
            return Err(ChunkError::OutOfOrder);
        }
        let assembled = self.bytes.len() as u64;
        if chunk.offset == 0 {
            // Head chunk: (re)start. A different total on a restart is a
            // different upload and must not be mixed into this buffer.
            if assembled > 0 && chunk.total != self.total {
                return Err(ChunkError::OutOfOrder);
            }
            self.total = chunk.total;
            self.bytes.clear();
        } else {
            if chunk.total != self.total {
                return Err(ChunkError::OutOfOrder);
            }
            if chunk.offset > assembled {
                // A hole: the bytes before this offset were never received.
                return Err(ChunkError::OutOfOrder);
            }
            if chunk.offset < assembled {
                let start = chunk.offset as usize;
                let end = start + chunk.body.len();
                if end <= self.bytes.len() && self.bytes[start..end] == chunk.body[..] {
                    // Identical repeat: nothing to append, nothing to break.
                    return Ok(self.bytes.len() as u64 == self.total);
                }
                return Err(ChunkError::OutOfOrder);
            }
        }
        self.bytes.extend_from_slice(&chunk.body);
        Ok(chunk.last)
    }

    /// The bytes assembled so far; only meaningful once [`Self::push`] returned
    /// `Ok(true)`.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::BlobReply;

    const HASH: [u8; 32] = [0x5a; 32];

    /// Deterministic payload of any length; a literal of this size would bloat
    /// the test binary.
    pub fn payload(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = 0x2545_f491_4f6c_dd1du64;
        while out.len() < len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn assemble(bytes: &[u8]) -> Result<Vec<u8>, ChunkError> {
        let mut up = BlobUpload::new(HASH, 0);
        let mut complete = false;
        for chunk in BlobPut::chunks(&HASH, bytes) {
            complete = up.push(&chunk)?;
        }
        assert!(complete, "the chunk sequence must end with `last`");
        Ok(up.bytes().to_vec())
    }

    #[test]
    fn a_chunk_frame_fits_the_cap_and_one_more_byte_would_not() {
        // Worst case: maximal chunk body, maximal offsets, `last` set.
        let put = BlobPut {
            object_hash: HASH,
            body: vec![0u8; BLOB_CHUNK_BYTES],
            offset: u64::MAX - BLOB_CHUNK_BYTES as u64,
            total: u64::MAX,
            last: true,
        };
        let len = put.to_frame().unwrap().encode().unwrap().len();
        assert!(
            len <= MAX_FRAME_BYTES,
            "chunk frame is {len} bytes, over the {MAX_FRAME_BYTES} cap"
        );
        assert_eq!(
            len, MAX_FRAME_BYTES,
            "the constant must be the exact maximum, not a conservative guess"
        );

        let mut body = vec![0u8; BLOB_CHUNK_BYTES + 1];
        body[BLOB_CHUNK_BYTES] = 0;
        let over = BlobPut { body, ..put };
        assert!(
            over.to_frame().unwrap().encode().unwrap().len() > MAX_FRAME_BYTES,
            "one byte more than the chunk size must not fit"
        );
    }

    #[test]
    fn chunks_cover_exact_boundary_and_off_by_one_sizes() {
        for size in [
            BLOB_CHUNK_BYTES - 1,
            BLOB_CHUNK_BYTES,
            BLOB_CHUNK_BYTES + 1,
            BLOB_CHUNK_BYTES * 2,
            BLOB_CHUNK_BYTES * 2 + 1,
        ] {
            let bytes = payload(size);
            let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &bytes).collect();
            // Every chunk offsets the next one, and only the last says `last`.
            let mut expected = 0u64;
            for (index, chunk) in chunks.iter().enumerate() {
                assert_eq!(chunk.offset, expected);
                assert_eq!(chunk.total, size as u64);
                assert_eq!(chunk.last, index + 1 == chunks.len());
                assert!(chunk.body.len() <= BLOB_CHUNK_BYTES);
                expected += chunk.body.len() as u64;
            }
            assert_eq!(expected, size as u64);
            assert_eq!(assemble(&bytes).unwrap(), bytes);
        }
    }

    #[test]
    fn an_empty_object_is_one_empty_chunk() {
        let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &[]).collect();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].body, Vec::<u8>::new());
        assert_eq!(
            (chunks[0].offset, chunks[0].total, chunks[0].last),
            (0, 0, true)
        );
        assert_eq!(assemble(&[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn a_hole_is_refused_instead_of_producing_a_short_object() {
        let bytes = payload(BLOB_CHUNK_BYTES * 2 + 100);
        let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &bytes).collect();
        let mut up = BlobUpload::new(HASH, 0);
        assert_eq!(up.push(&chunks[0]), Ok(false));
        // Skip chunk 1 entirely: chunk 2 starts past the assembled bytes.
        assert_eq!(up.push(&chunks[2]), Err(ChunkError::OutOfOrder));
        // The refused chunk must not have left partial bytes behind.
        assert_eq!(up.bytes(), &bytes[..BLOB_CHUNK_BYTES]);
    }

    #[test]
    fn a_reordered_chunk_is_refused() {
        let bytes = payload(BLOB_CHUNK_BYTES + 4000);
        let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &bytes).collect();
        let mut up = BlobUpload::new(HASH, 0);
        assert_eq!(up.push(&chunks[1]), Err(ChunkError::OutOfOrder));
        assert!(up.bytes().is_empty());
    }

    #[test]
    fn a_repeated_chunk_is_idempotent_and_a_conflicting_repeat_is_not() {
        let bytes = payload(BLOB_CHUNK_BYTES * 2 + 4000);
        let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &bytes).collect();
        let mut up = BlobUpload::new(HASH, 0);
        assert_eq!(up.push(&chunks[0]), Ok(false));
        assert_eq!(up.push(&chunks[1]), Ok(false));
        // Same offset, same bytes: accepted, nothing appended.
        assert_eq!(up.push(&chunks[1]), Ok(false));
        assert_eq!(up.bytes(), &bytes[..BLOB_CHUNK_BYTES * 2]);
        assert_eq!(up.push(&chunks[2]), Ok(true));
        assert_eq!(up.bytes(), &bytes[..]);

        // Same offset, different bytes: refused, and the buffer is untouched.
        let mut up = BlobUpload::new(HASH, 0);
        up.push(&chunks[0]).unwrap();
        up.push(&chunks[1]).unwrap();
        let mut conflicting = chunks[1].clone();
        conflicting.body[0] ^= 0xff;
        assert_eq!(up.push(&conflicting), Err(ChunkError::OutOfOrder));
        assert_eq!(up.bytes(), &bytes[..BLOB_CHUNK_BYTES * 2]);
    }

    #[test]
    fn a_restart_from_offset_zero_replaces_the_partial_buffer() {
        let bytes = payload(BLOB_CHUNK_BYTES + 4000);
        let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &bytes).collect();
        let mut up = BlobUpload::new(HASH, 0);
        up.push(&chunks[0]).unwrap();
        // A dropped connection: the sender retransmits from the head.
        assert_eq!(up.push(&chunks[0]), Ok(false));
        assert_eq!(up.push(&chunks[1]), Ok(true));
        assert_eq!(up.bytes(), &bytes[..]);
    }

    #[test]
    fn an_inconsistent_last_flag_or_total_is_refused() {
        let bytes = payload(1000);
        let mut up = BlobUpload::new(HASH, 0);
        let mut chunk = BlobPut::chunks(&HASH, &bytes).next().unwrap();
        // `last` on a chunk that does not reach the declared total.
        let mut lying = chunk.clone();
        lying.total = 2000;
        assert_eq!(up.push(&lying), Err(ChunkError::OutOfOrder));
        // A chunk that runs past the declared total.
        lying = chunk.clone();
        lying.total = 500;
        assert_eq!(up.push(&lying), Err(ChunkError::OutOfOrder));
        // A chunk above the protocol's object cap.
        lying = chunk.clone();
        lying.total = MAX_MEDIA_OBJECT_BYTES + 1;
        assert_eq!(up.push(&lying), Err(ChunkError::TooLarge));
        // A chunk above the frame's chunk size.
        let oversized = BlobPut {
            body: vec![0u8; BLOB_CHUNK_BYTES + 1],
            offset: 0,
            total: (BLOB_CHUNK_BYTES + 1) as u64,
            last: true,
            ..chunk
        };
        assert_eq!(up.push(&oversized), Err(ChunkError::TooLarge));
        // The honest chunk still completes.
        chunk.offset = 0;
        chunk.total = 1000;
        chunk.last = true;
        assert_eq!(up.push(&chunk), Ok(true));
        assert_eq!(up.bytes(), &bytes[..]);
    }

    #[test]
    fn a_half_upload_never_completes() {
        let bytes = payload(BLOB_CHUNK_BYTES * 2);
        let chunks: Vec<BlobPut> = BlobPut::chunks(&HASH, &bytes).collect();
        let mut up = BlobUpload::new(HASH, 0);
        // Everything but the last chunk: an interrupted upload.
        for chunk in &chunks[..chunks.len() - 1] {
            assert_eq!(up.push(chunk), Ok(false));
        }
        assert!(up.bytes().len() < bytes.len());
        assert_eq!(up.push(&chunks[chunks.len() - 1]), Ok(true));
        assert_eq!(up.bytes(), &bytes[..]);
    }

    #[test]
    fn a_blob_reply_carries_where_it_sits() {
        let reply = BlobReply {
            object_hash: HASH,
            body: vec![1, 2, 3],
            offset: 8,
            total: 11,
            last: true,
        };
        let back = BlobReply::from_frame(&reply.to_frame().unwrap()).unwrap();
        assert_eq!(back, reply);
    }
}
