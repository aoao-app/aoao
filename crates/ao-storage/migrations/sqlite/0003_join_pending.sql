-- Invite presentations an access point has registered (§10.2/§10.4).
--
-- The authority for a join is the room log: the owner's `join_approve` event
-- (kind 8) decides, and an approved token admits exactly one requester. This
-- table is only the access point's cache of what it has seen, so a repeated
-- JOIN frame and a restart both answer the same. `request_id` is derived
-- deterministically (§10.4), which is what lets an owner approve one request
-- even when the same applicant presented the token at several access points.
--
-- state: 0 = pending, 1 = approved, 2 = rejected.

CREATE TABLE join_pending (
    room_id     BLOB    NOT NULL,
    request_id  BLOB    NOT NULL,
    token_hash  BLOB    NOT NULL,
    requester   BLOB    NOT NULL,
    profile_raw BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    state       INTEGER NOT NULL,
    PRIMARY KEY (room_id, request_id)
) WITHOUT ROWID;

-- Answering "is this token already approved here?" needs token lookups.
CREATE INDEX join_pending_token ON join_pending (room_id, token_hash, state);
