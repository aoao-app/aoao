-- Initial aoao access point schema (SQLite).
--
-- Raw CBOR bytes are the source of truth for every protocol object; rows only
-- index them. `events` and `deliveries` stay separate because one event can be
-- addressed to several recipients.

CREATE TABLE events (
    id          INTEGER PRIMARY KEY,
    writer      BLOB    NOT NULL,
    seq         INTEGER NOT NULL,
    event_id    BLOB    NOT NULL,
    raw         BLOB    NOT NULL,
    received_at INTEGER NOT NULL,
    UNIQUE (writer, seq)
);

CREATE TABLE deliveries (
    recipient    BLOB    NOT NULL,
    event_id     INTEGER NOT NULL REFERENCES events (id),
    received_at  INTEGER NOT NULL,
    delivered_at INTEGER,
    PRIMARY KEY (recipient, event_id)
);

CREATE INDEX deliveries_age ON deliveries (received_at);
CREATE INDEX deliveries_ack ON deliveries (delivered_at);

-- Protocol history is append-only: no code path may rewrite a stored event.
-- Retention deletion is the single documented exception and runs only through
-- Storage::cleanup, which is not reachable from request handling.
CREATE TRIGGER events_no_update BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'events are append-only');
END;

CREATE TABLE writers (
    writer     BLOB PRIMARY KEY,
    next_seq   INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE treaties (
    room_id    BLOB PRIMARY KEY,
    version    INTEGER NOT NULL,
    epoch      INTEGER NOT NULL,
    archived   INTEGER,
    raw        BLOB    NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE room_events (
    room_id     BLOB    NOT NULL,
    writer      BLOB    NOT NULL,
    seq         INTEGER NOT NULL,
    kind        INTEGER NOT NULL,
    raw         BLOB    NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (room_id, writer, seq)
) WITHOUT ROWID;

CREATE INDEX room_events_archive ON room_events (room_id, kind, received_at);

CREATE TABLE room_checkpoints (
    room_id   BLOB PRIMARY KEY,
    tree_size INTEGER NOT NULL,
    root      BLOB    NOT NULL,
    epoch     INTEGER NOT NULL,
    saved_at  INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE attachments (
    member     BLOB PRIMARY KEY,
    ap_id      BLOB    NOT NULL,
    expires_at INTEGER NOT NULL,
    raw        BLOB    NOT NULL
) WITHOUT ROWID;

CREATE INDEX attachments_expiry ON attachments (expires_at);

CREATE TABLE redirects (
    member     BLOB PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    raw        BLOB    NOT NULL
) WITHOUT ROWID;

CREATE INDEX redirects_expiry ON redirects (expires_at);

CREATE TABLE peers (
    ap_id      BLOB PRIMARY KEY,
    hint       BLOB,
    since      INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX peers_activity ON peers (updated_at);

CREATE TABLE peer_invites (
    nonce      BLOB PRIMARY KEY,
    uses       INTEGER NOT NULL,
    max_uses   INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
