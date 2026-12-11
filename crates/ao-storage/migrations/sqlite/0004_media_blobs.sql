-- Media objects an access point stores for its members (§9.3).
--
-- The address is BLAKE3 over the plaintext while the column holds ciphertext,
-- so this table can neither verify nor read what it stores: a wrong object is
-- caught by the reader's own hash check, never here. First write wins — an
-- address is content-defined, so a second upload of the same address must not
-- replace bytes a member may already be reading.

CREATE TABLE media_blobs (
    object_hash BLOB    PRIMARY KEY,
    body        BLOB    NOT NULL,
    size        INTEGER NOT NULL,
    stored_at   INTEGER NOT NULL
) WITHOUT ROWID;
