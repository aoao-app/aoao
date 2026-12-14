//! SQLite implementation of the client-side `Storage` contract.
//!
//! Raw CBOR in BLOB columns; verification never reads a column. `events` is
//! append-only and a trigger enforces it. Schema version lives in
//! `PRAGMA user_version`; migrations run in order inside one transaction.

use std::path::Path;
use std::sync::Mutex;

use ao_client_core::host::{
    snippet, Append, ContactRow, Error, EventRow, MediaRow, MessageHit, MessageIndexRow, OutboxRow,
    Result, RoomDeviceRow, RoomRow, SessionKind, Storage,
};
use rusqlite::{params, Connection, OptionalExtension};

pub type Key32 = [u8; 32];

const MIGRATIONS: &[&str] = &[
    // v1
    r#"
    CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);

    CREATE TABLE events(
        writer      BLOB    NOT NULL,
        seq         INTEGER NOT NULL,
        id          BLOB    NOT NULL,
        kind        INTEGER NOT NULL,
        scope       BLOB    NOT NULL, -- empty = direct log, else room_id
        raw         BLOB    NOT NULL,
        received_at INTEGER NOT NULL,
        PRIMARY KEY(writer, seq, scope)
    );
    CREATE TRIGGER events_no_update BEFORE UPDATE ON events
    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;

    CREATE TABLE contacts(
        member     BLOB PRIMARY KEY,
        card_raw   BLOB NOT NULL,
        updated_at INTEGER NOT NULL
    );

    CREATE TABLE sessions(
        peer   BLOB PRIMARY KEY,
        ap_set BLOB NOT NULL,
        epoch  INTEGER NOT NULL
    );

    CREATE TABLE rooms(
        room_id    BLOB PRIMARY KEY,
        treaty_raw BLOB NOT NULL,
        epoch      INTEGER NOT NULL,
        archived   INTEGER
    );

    CREATE TABLE outbox(
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        event_raw   BLOB    NOT NULL,
        recipient   BLOB    NOT NULL,
        targets     BLOB    NOT NULL,
        attempts    INTEGER NOT NULL,
        next_try_at INTEGER NOT NULL,
        scope       BLOB
    );
    CREATE INDEX outbox_due ON outbox(next_try_at);

    CREATE TABLE credentials(
        kind       TEXT NOT NULL,
        member     BLOB NOT NULL,
        ap_id      BLOB NOT NULL,
        raw        BLOB NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY(kind, member)
    );
    "#,
    // v2
    r#"
    CREATE TABLE room_devices(
        room        BLOB    NOT NULL,
        member      BLOB    NOT NULL,
        device      BLOB    NOT NULL,
        hint        BLOB,
        key_package BLOB,
        seq         INTEGER NOT NULL,
        PRIMARY KEY(room, device)
    );
    "#,
    // v3
    r#"
    CREATE TABLE media(
        object_hash BLOB PRIMARY KEY,
        size        INTEGER NOT NULL,
        mime        TEXT    NOT NULL,
        key_blob    BLOB    NOT NULL,
        manifest    BLOB    NOT NULL,
        key         BLOB,
        path        TEXT
    );
    "#,
    // v4: the sender's own clock, so a transcript can order two writers by
    // when they wrote, not by per-writer seq. Events are append-only, so the
    // backfill borrows the trigger: it is dropped, every existing row takes its
    // `received_at` as the best available stand-in, and the trigger is put back
    // so any later UPDATE still aborts.
    r#"
    ALTER TABLE events ADD COLUMN client_time INTEGER NOT NULL DEFAULT 0;
    DROP TRIGGER events_no_update;
    UPDATE events SET client_time = received_at;
    CREATE TRIGGER events_no_update BEFORE UPDATE ON events
    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
    "#,
];

pub struct SqliteClientStorage {
    conn: Mutex<Connection>,
    /// Whether the trigram FTS index exists. Search falls back to a plain
    /// substring scan when it does not (SQLite without FTS5, or an older build
    /// without the trigram tokenizer) — the same rows, only slower.
    fts: bool,
}

impl SqliteClientStorage {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).map_err(db)?;
        Self::init(conn)
    }

    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(db)?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(db)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(db)?;
        let mut conn = conn;
        let current: u32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db)?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
            let tx = conn.transaction().map_err(db)?;
            tx.execute_batch(sql).map_err(db)?;
            tx.pragma_update(None, "user_version", (i + 1) as u32)
                .map_err(db)?;
            tx.commit().map_err(db)?;
        }
        let fts = Self::enable_search_index(&mut conn);
        Ok(Self {
            conn: Mutex::new(conn),
            fts,
        })
    }

    /// Create the plain `message_index` table and the trigram FTS index over it
    /// and the triggers that keep it in step. Returns false when this SQLite
    /// build has no FTS5 or no trigram tokenizer; the plain table still answers
    /// every query.
    ///
    /// Why this is not a migration: the index is a local, rebuildable cache of
    /// text this device already holds, so it is installed idempotently on every
    /// open instead of advancing `user_version` (which tracks the protocol-side
    /// schema). A store written before search existed gains the table here, and
    /// the core's backfill marker decides whether the log is replayed into it.
    ///
    /// Why trigram: `unicode61` tokenizes a Chinese run as one token, so only
    /// prefix matches would work ("你好" would miss "世界" inside "你好世界").
    /// Trigram indexes every 3-character sequence, which makes an arbitrary
    /// substring a phrase match. Queries shorter than three characters cannot
    /// use the index and are answered by a LIKE scan instead.
    fn enable_search_index(conn: &mut Connection) -> bool {
        if conn
            .execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS message_index(
                    kind       TEXT    NOT NULL, -- "room" | "contact"
                    session_id BLOB    NOT NULL, -- room id or peer identity
                    event_id   BLOB    NOT NULL UNIQUE,
                    text       TEXT    NOT NULL,
                    sent_at    INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS message_index_sent
                    ON message_index(sent_at DESC);
            "#,
            )
            .is_err()
        {
            return false;
        }
        let existing: Option<String> = match conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'message_index_fts'",
                [],
                |r| r.get(0),
            )
            .optional()
        {
            Ok(row) => row,
            Err(_) => return false,
        };
        let ddl = r#"
            BEGIN;
            CREATE VIRTUAL TABLE IF NOT EXISTS message_index_fts USING fts5(
                text, kind UNINDEXED, session_id UNINDEXED, event_id UNINDEXED, sent_at UNINDEXED,
                content = 'message_index', content_rowid = 'rowid', tokenize = 'trigram');
            CREATE TRIGGER IF NOT EXISTS message_index_ai AFTER INSERT ON message_index BEGIN
              INSERT INTO message_index_fts(rowid, text, kind, session_id, event_id, sent_at)
              VALUES (new.rowid, new.text, new.kind, new.session_id, new.event_id, new.sent_at);
            END;
            CREATE TRIGGER IF NOT EXISTS message_index_ad AFTER DELETE ON message_index BEGIN
              INSERT INTO message_index_fts(message_index_fts, rowid, text, kind, session_id, event_id, sent_at)
              VALUES ('delete', old.rowid, old.text, old.kind, old.session_id, old.event_id, old.sent_at);
            END;
            COMMIT;
        "#;
        if conn.execute_batch(ddl).is_err() {
            let _ = conn.execute_batch("ROLLBACK;");
            return false;
        }
        if existing.is_none() {
            // Fresh index over rows the table already holds (a store written
            // before search existed, or a first run).
            if conn
                .execute_batch("INSERT INTO message_index_fts(message_index_fts) VALUES('rebuild')")
                .is_err()
            {
                return false;
            }
        }
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Longest query a search will run. A pasted document is not a search term, and
/// a phrase that long only costs parse time.
const SEARCH_QUERY_MAX_CHARS: usize = 128;

/// Columns every search answer returns, before the snippet window is cut.
type RawHit = (SessionKind, Key32, Key32, String, u64);

/// Substring search through the trigram index: a quoted phrase of three or more
/// characters is an exact substring under that tokenizer, case-insensitively.
///
/// The phrase is quoted so `%`, `_`, `*`, `-`, `AND` and `OR` stay literal, and
/// an embedded double quote is doubled — the same semantics as the LIKE scan.
fn search_indexed(conn: &Connection, query: &str, limit: usize) -> Result<Vec<RawHit>> {
    let mut stmt = conn
        .prepare(
            "SELECT m.kind, m.session_id, m.event_id, m.text, m.sent_at
             FROM message_index_fts JOIN message_index m ON m.rowid = message_index_fts.rowid
             WHERE message_index_fts MATCH ?1
             ORDER BY m.sent_at DESC, m.rowid DESC LIMIT ?2",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map(params![fts_phrase(query), limit as i64], hit_row)
        .map_err(db)?;
    collect(rows)
}

/// Substring search with a LIKE scan over `message_index`. Used when the query
/// is shorter than one trigram, or when this SQLite build has no trigram index.
/// `%` and `_` are escaped, so typing them finds a message that contains them.
fn search_scanned(conn: &Connection, query: &str, limit: usize) -> Result<Vec<RawHit>> {
    let mut stmt = conn
        .prepare(
            "SELECT kind, session_id, event_id, text, sent_at FROM message_index
             WHERE text LIKE ?1 ESCAPE '\\'
             ORDER BY sent_at DESC, rowid DESC LIMIT ?2",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map(params![like_pattern(query), limit as i64], hit_row)
        .map_err(db)?;
    collect(rows)
}

fn hit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawHit> {
    let kind: String = r.get(0)?;
    let session: Vec<u8> = r.get(1)?;
    let event: Vec<u8> = r.get(2)?;
    Ok((
        // An unknown kind cannot come from this store; keeping the row visible
        // as a direct hit beats dropping it.
        SessionKind::from_wire(&kind).unwrap_or(SessionKind::Contact),
        fixed32(&session)?,
        fixed32(&event)?,
        r.get(3)?,
        r.get::<_, i64>(4)? as u64,
    ))
}

/// `%query%` with the LIKE metacharacters escaped for `ESCAPE '\'`.
fn like_pattern(query: &str) -> String {
    let mut out = String::with_capacity(query.len() + 2);
    out.push('%');
    for ch in query.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

/// A quoted FTS5 phrase: embedded quotes are doubled, everything else is text.
fn fts_phrase(query: &str) -> String {
    format!("\"{}\"", query.replace('"', "\"\""))
}

fn db(e: rusqlite::Error) -> Error {
    Error::Backend(e.to_string())
}

fn scope(room: Option<&Key32>) -> Vec<u8> {
    room.map(|r| r.to_vec()).unwrap_or_default()
}

impl Storage for SqliteClientStorage {
    fn schema_version(&self) -> Result<u32> {
        self.lock()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db)
    }

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db)
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO meta(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(db)?;
        Ok(())
    }

    fn head(&self, writer: &Key32) -> Result<u64> {
        let next: Option<i64> = self
            .lock()
            .query_row(
                "SELECT MAX(seq) FROM events WHERE writer = ?1",
                params![writer.as_slice()],
                |r| r.get(0),
            )
            .map_err(db)?;
        Ok(next.map(|n| n as u64 + 1).unwrap_or(0))
    }

    fn put_event(&self, row: &EventRow) -> Result<Append> {
        let conn = self.lock();
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT id FROM events WHERE writer = ?1 AND seq = ?2",
                params![row.writer.as_slice(), row.seq as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        if let Some(id) = existing {
            return Ok(if id == row.id {
                Append::Duplicate
            } else {
                Append::Fork
            });
        }
        // seq is device-wide and shared by direct messages and room events, so
        // a hole here means a seq consumed on another channel, not corruption.
        // Accept out-of-order delivery; duplicates are caught above by
        // (writer, seq) + id, and the hole is filled by a later pull.
        conn.execute(
            "INSERT INTO events(writer, seq, id, kind, scope, raw, received_at, client_time)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                row.writer.as_slice(),
                row.seq as i64,
                row.id.as_slice(),
                row.kind as i64,
                scope(row.room.as_ref()),
                row.raw,
                row.received_at as i64,
                row.client_time,
            ],
        )
        .map_err(db)?;
        Ok(Append::Applied)
    }

    fn events(&self, writer: &Key32, from_seq: u64, limit: usize) -> Result<Vec<EventRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT writer, seq, id, kind, scope, raw, received_at, client_time
                 FROM events WHERE writer = ?1 AND seq >= ?2
                 ORDER BY seq LIMIT ?3",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(
                params![writer.as_slice(), from_seq as i64, limit as i64],
                event_from_row,
            )
            .map_err(db)?;
        collect(rows)
    }

    fn writers(&self) -> Result<Vec<(Key32, u64)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT writer, MAX(seq) FROM events GROUP BY writer")
            .map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                let w: Vec<u8> = r.get(0)?;
                let max: i64 = r.get(1)?;
                Ok((fixed32(&w)?, max as u64 + 1))
            })
            .map_err(db)?;
        collect(rows)
    }

    fn recent_events(&self, limit: usize) -> Result<Vec<EventRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                // The id tie-break is what makes the first screen continuous
                // with `direct_events_before`: one `pull` stamps a whole batch
                // with the same `received_at`, so without it the boundary row
                // sits inside the tie group and the next page repeats rows.
                "SELECT writer, seq, id, kind, scope, raw, received_at, client_time
                 FROM events WHERE scope = X''
                 ORDER BY received_at DESC, id DESC LIMIT ?1",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(params![limit as i64], event_from_row)
            .map_err(db)?;
        collect(rows)
    }

    fn direct_events_before(
        &self,
        limit: usize,
        before_received_at: u64,
        before_id: &Key32,
    ) -> Result<Vec<EventRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT writer, seq, id, kind, scope, raw, received_at, client_time
                 FROM events
                 WHERE scope = X''
                   AND (received_at < ?1 OR (received_at = ?1 AND id < ?2))
                 ORDER BY received_at DESC, id DESC LIMIT ?3",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(
                params![
                    // The initial cursor is u64::MAX; clamp it to the largest
                    // INTEGER SQLite can compare instead of wrapping negative.
                    before_received_at.min(i64::MAX as u64) as i64,
                    before_id.as_slice(),
                    limit as i64
                ],
                event_from_row,
            )
            .map_err(db)?;
        collect(rows)
    }

    fn put_contact(&self, row: &ContactRow) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO contacts(member, card_raw, updated_at) VALUES(?1, ?2, ?3)
                 ON CONFLICT(member) DO UPDATE SET
                   card_raw = excluded.card_raw, updated_at = excluded.updated_at",
                params![row.member.as_slice(), row.card_raw, row.updated_at as i64],
            )
            .map_err(db)?;
        Ok(())
    }

    fn contact(&self, member: &Key32) -> Result<Option<ContactRow>> {
        self.lock()
            .query_row(
                "SELECT member, card_raw, updated_at FROM contacts WHERE member = ?1",
                params![member.as_slice()],
                |r| {
                    Ok(ContactRow {
                        member: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
                        card_raw: r.get(1)?,
                        updated_at: r.get::<_, i64>(2)? as u64,
                    })
                },
            )
            .optional()
            .map_err(db)
    }

    fn contacts(&self) -> Result<Vec<ContactRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT member, card_raw, updated_at FROM contacts ORDER BY updated_at DESC")
            .map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ContactRow {
                    member: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
                    card_raw: r.get(1)?,
                    updated_at: r.get::<_, i64>(2)? as u64,
                })
            })
            .map_err(db)?;
        collect(rows)
    }

    fn put_session(&self, peer: &Key32, ap_set: &[Vec<u8>], epoch: u64) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO sessions(peer, ap_set, epoch) VALUES(?1, ?2, ?3)
                 ON CONFLICT(peer) DO UPDATE SET ap_set = excluded.ap_set, epoch = excluded.epoch",
                params![
                    peer.as_slice(),
                    ao_client_core::host::encode_list(ap_set),
                    epoch as i64
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    fn session(&self, peer: &Key32) -> Result<Option<(Vec<Vec<u8>>, u64)>> {
        self.lock()
            .query_row(
                "SELECT ap_set, epoch FROM sessions WHERE peer = ?1",
                params![peer.as_slice()],
                |r| {
                    let set: Vec<u8> = r.get(0)?;
                    Ok((
                        ao_client_core::host::decode_list(&set),
                        r.get::<_, i64>(1)? as u64,
                    ))
                },
            )
            .optional()
            .map_err(db)
    }

    fn put_room(&self, row: &RoomRow) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO rooms(room_id, treaty_raw, epoch, archived) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(room_id) DO UPDATE SET
                   treaty_raw = excluded.treaty_raw,
                   epoch = excluded.epoch,
                   archived = excluded.archived",
                params![
                    row.room_id.as_slice(),
                    row.treaty_raw,
                    row.epoch as i64,
                    row.archived.map(|a| a as i64)
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    fn room(&self, room_id: &Key32) -> Result<Option<RoomRow>> {
        self.lock()
            .query_row(
                "SELECT room_id, treaty_raw, epoch, archived FROM rooms WHERE room_id = ?1",
                params![room_id.as_slice()],
                |r| {
                    Ok(RoomRow {
                        room_id: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
                        treaty_raw: r.get(1)?,
                        epoch: r.get::<_, i64>(2)? as u64,
                        archived: r.get::<_, Option<i64>>(3)?.map(|a| a as u64),
                    })
                },
            )
            .optional()
            .map_err(db)
    }

    fn rooms(&self) -> Result<Vec<RoomRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT room_id, treaty_raw, epoch, archived FROM rooms")
            .map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(RoomRow {
                    room_id: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
                    treaty_raw: r.get(1)?,
                    epoch: r.get::<_, i64>(2)? as u64,
                    archived: r.get::<_, Option<i64>>(3)?.map(|a| a as u64),
                })
            })
            .map_err(db)?;
        collect(rows)
    }

    fn room_events(&self, room_id: &Key32, limit: usize) -> Result<Vec<EventRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT writer, seq, id, kind, scope, raw, received_at, client_time
                 FROM events WHERE scope = ?1 ORDER BY writer, seq LIMIT ?2",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(params![room_id.as_slice(), limit as i64], event_from_row)
            .map_err(db)?;
        collect(rows)
    }

    fn room_events_before(
        &self,
        room_id: &Key32,
        limit: usize,
        before_writer: &Key32,
        before_seq: u64,
    ) -> Result<Vec<EventRow>> {
        let conn = self.lock();
        // Walk backwards from the cursor so the page is the window that ends
        // right before it, then hand it back in log order (ascending).
        let mut stmt = conn
            .prepare(
                "SELECT writer, seq, id, kind, scope, raw, received_at, client_time
                 FROM events
                 WHERE scope = ?1
                   AND (writer < ?2 OR (writer = ?2 AND seq < ?3))
                 ORDER BY writer DESC, seq DESC LIMIT ?4",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(
                params![
                    room_id.as_slice(),
                    before_writer.as_slice(),
                    before_seq.min(i64::MAX as u64) as i64,
                    limit as i64
                ],
                event_from_row,
            )
            .map_err(db)?;
        let mut page = collect(rows)?;
        page.reverse();
        Ok(page)
    }

    fn room_log(&self, room_id: &Key32) -> Result<Vec<EventRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT writer, seq, id, kind, scope, raw, received_at, client_time
                 FROM events WHERE scope = ?1 ORDER BY writer, seq",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(params![room_id.as_slice()], event_from_row)
            .map_err(db)?;
        collect(rows)
    }

    fn room_writers(&self, room_id: &Key32) -> Result<Vec<(Key32, u64)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT writer, MAX(seq) FROM events WHERE scope = ?1 GROUP BY writer")
            .map_err(db)?;
        let rows = stmt
            .query_map(params![room_id.as_slice()], |r| {
                let w: Vec<u8> = r.get(0)?;
                let max: i64 = r.get(1)?;
                Ok((fixed32(&w)?, max as u64 + 1))
            })
            .map_err(db)?;
        collect(rows)
    }

    fn put_room_device(&self, row: &RoomDeviceRow) -> Result<()> {
        // A re-delivered or older announcement must not roll the row back: the
        // KeyPackage a device published last is the one an owner can add.
        self.lock()
            .execute(
                "INSERT INTO room_devices(room, member, device, hint, key_package, seq)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(room, device) DO UPDATE SET
                   member = excluded.member,
                   hint = excluded.hint,
                   key_package = excluded.key_package,
                   seq = excluded.seq
                 WHERE excluded.seq >= room_devices.seq",
                params![
                    row.room.as_slice(),
                    row.member.as_slice(),
                    row.device.as_slice(),
                    row.hint,
                    row.key_package,
                    row.seq as i64
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    fn room_device_rows(&self, room_id: &Key32) -> Result<Vec<RoomDeviceRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT room, member, device, hint, key_package, seq
                 FROM room_devices WHERE room = ?1 ORDER BY member, device",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(params![room_id.as_slice()], |r| {
                Ok(RoomDeviceRow {
                    room: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
                    member: fixed32(&r.get::<_, Vec<u8>>(1)?)?,
                    device: fixed32(&r.get::<_, Vec<u8>>(2)?)?,
                    hint: r.get(3)?,
                    key_package: r.get(4)?,
                    seq: r.get::<_, i64>(5)? as u64,
                })
            })
            .map_err(db)?;
        collect(rows)
    }

    fn enqueue(
        &self,
        event_raw: &[u8],
        recipient: &Key32,
        targets: &[Vec<u8>],
        now: u64,
        room: Option<&Key32>,
    ) -> Result<u64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO outbox(event_raw, recipient, targets, attempts, next_try_at, scope)
             VALUES(?1, ?2, ?3, 0, ?4, ?5)",
            params![
                event_raw,
                recipient.as_slice(),
                ao_client_core::host::encode_list(targets),
                now as i64,
                room.map(|r| r.to_vec())
            ],
        )
        .map_err(db)?;
        Ok(conn.last_insert_rowid() as u64)
    }

    fn due(&self, now: u64, limit: usize) -> Result<Vec<OutboxRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, event_raw, recipient, targets, attempts, next_try_at, scope
                 FROM outbox WHERE next_try_at <= ?1 ORDER BY id LIMIT ?2",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(params![now as i64, limit as i64], |r| {
                let targets: Vec<u8> = r.get(3)?;
                let scope: Option<Vec<u8>> = r.get(6)?;
                Ok(OutboxRow {
                    id: r.get::<_, i64>(0)? as u64,
                    event_raw: r.get(1)?,
                    recipient: fixed32(&r.get::<_, Vec<u8>>(2)?)?,
                    targets: ao_client_core::host::decode_list(&targets),
                    attempts: r.get::<_, i64>(4)? as u32,
                    next_try_at: r.get::<_, i64>(5)? as u64,
                    room: scope.and_then(|s| fixed32(&s).ok()),
                })
            })
            .map_err(db)?;
        collect(rows)
    }

    fn reschedule(&self, id: u64, attempts: u32, next_try_at: u64) -> Result<()> {
        self.lock()
            .execute(
                "UPDATE outbox SET attempts = ?2, next_try_at = ?3 WHERE id = ?1",
                params![id as i64, attempts as i64, next_try_at as i64],
            )
            .map_err(db)?;
        Ok(())
    }

    fn remove(&self, id: u64) -> Result<()> {
        self.lock()
            .execute("DELETE FROM outbox WHERE id = ?1", params![id as i64])
            .map_err(db)?;
        Ok(())
    }

    fn outbox_len(&self) -> Result<u64> {
        let n: i64 = self
            .lock()
            .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))
            .map_err(db)?;
        Ok(n as u64)
    }

    fn outbox_rows(&self, limit: usize) -> Result<Vec<OutboxRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, event_raw, recipient, targets, attempts, next_try_at, scope
                 FROM outbox ORDER BY id LIMIT ?1",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                let targets: Vec<u8> = r.get(3)?;
                let scope: Option<Vec<u8>> = r.get(6)?;
                Ok(OutboxRow {
                    id: r.get::<_, i64>(0)? as u64,
                    event_raw: r.get(1)?,
                    recipient: fixed32(&r.get::<_, Vec<u8>>(2)?)?,
                    targets: ao_client_core::host::decode_list(&targets),
                    attempts: r.get::<_, i64>(4)? as u32,
                    next_try_at: r.get::<_, i64>(5)? as u64,
                    room: scope.and_then(|s| fixed32(&s).ok()),
                })
            })
            .map_err(db)?;
        collect(rows)
    }

    fn put_credential(
        &self,
        kind: &str,
        member: &Key32,
        ap_id: &Key32,
        raw: &[u8],
        expires_at: u64,
    ) -> Result<()> {
        self.lock()
            .execute(
                "INSERT INTO credentials(kind, member, ap_id, raw, expires_at)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(kind, member) DO UPDATE SET
                   ap_id = excluded.ap_id, raw = excluded.raw, expires_at = excluded.expires_at",
                params![
                    kind,
                    member.as_slice(),
                    ap_id.as_slice(),
                    raw,
                    expires_at as i64
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    fn credential(&self, kind: &str, member: &Key32) -> Result<Option<(Vec<u8>, u64)>> {
        self.lock()
            .query_row(
                "SELECT raw, expires_at FROM credentials WHERE kind = ?1 AND member = ?2",
                params![kind, member.as_slice()],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
            .map_err(db)
    }

    fn put_media(&self, row: &MediaRow) -> Result<()> {
        // A re-read of the same message must not drop a key or a fetched
        // plaintext: those columns only ever get filled in, never cleared.
        self.lock()
            .execute(
                "INSERT INTO media(object_hash, size, mime, key_blob, manifest, key, path)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(object_hash) DO UPDATE SET
                   size = excluded.size,
                   mime = excluded.mime,
                   key_blob = excluded.key_blob,
                   manifest = excluded.manifest,
                   key = COALESCE(excluded.key, media.key),
                   path = media.path",
                params![
                    row.object_hash.as_slice(),
                    row.size as i64,
                    row.mime,
                    row.key_blob,
                    row.manifest,
                    row.key,
                    row.path,
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    fn media(&self, object_hash: &Key32) -> Result<Option<MediaRow>> {
        self.lock()
            .query_row(
                "SELECT object_hash, size, mime, key_blob, manifest, key, path
                 FROM media WHERE object_hash = ?1",
                params![object_hash.as_slice()],
                |r| {
                    Ok(MediaRow {
                        object_hash: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
                        size: r.get::<_, i64>(1)? as u64,
                        mime: r.get(2)?,
                        key_blob: r.get(3)?,
                        manifest: r.get(4)?,
                        key: r.get(5)?,
                        path: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(db)
    }

    fn set_media_path(&self, object_hash: &Key32, path: &str) -> Result<()> {
        self.lock()
            .execute(
                "UPDATE media SET path = ?2 WHERE object_hash = ?1",
                params![object_hash.as_slice(), path],
            )
            .map_err(db)?;
        Ok(())
    }

    fn put_message_index(&self, row: &MessageIndexRow) -> Result<()> {
        // INSERT OR REPLACE fires the delete trigger (dropping the stale FTS
        // entry) before the insert trigger adds the new text, so re-indexing an
        // event never leaves a duplicate hit.
        self.lock()
            .execute(
                "INSERT OR REPLACE INTO message_index(kind, session_id, event_id, text, sent_at)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    row.kind.as_str(),
                    row.session_id.as_slice(),
                    row.event_id.as_slice(),
                    row.text.as_str(),
                    row.sent_at as i64
                ],
            )
            .map_err(db)?;
        Ok(())
    }

    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<MessageHit>> {
        if limit == 0 || query.trim().is_empty() {
            return Ok(Vec::new());
        }
        // A query longer than any real message only costs parse time; keep the
        // request bounded so a pasted document cannot turn into a giant phrase.
        let query: String = query.chars().take(SEARCH_QUERY_MAX_CHARS).collect();
        let conn = self.lock();
        let rows = if self.fts && query.chars().count() >= 3 {
            match search_indexed(&conn, &query, limit) {
                Ok(rows) => rows,
                // The trigram phrase could not be parsed (all punctuation, or
                // a tokenizer limit): answer with the scan instead of failing.
                Err(_) => search_scanned(&conn, &query, limit)?,
            }
        } else {
            // Under three characters a trigram index cannot match; SQLite
            // answers a LIKE pattern that short by scanning anyway.
            search_scanned(&conn, &query, limit)?
        };
        Ok(rows
            .into_iter()
            .map(|(kind, session_id, event_id, text, sent_at)| MessageHit {
                kind,
                session_id,
                event_id,
                snippet: snippet(&text, &query),
                sent_at,
            })
            .collect())
    }
}

fn event_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EventRow> {
    let scope: Vec<u8> = r.get(4)?;
    Ok(EventRow {
        writer: fixed32(&r.get::<_, Vec<u8>>(0)?)?,
        seq: r.get::<_, i64>(1)? as u64,
        id: fixed32(&r.get::<_, Vec<u8>>(2)?)?,
        kind: r.get::<_, i64>(3)? as u64,
        room: if scope.is_empty() {
            None
        } else {
            Some(fixed32(&scope)?)
        },
        raw: r.get(5)?,
        received_at: r.get::<_, i64>(6)? as u64,
        client_time: r.get::<_, i64>(7)?,
    })
}

fn fixed32(bytes: &[u8]) -> rusqlite::Result<Key32> {
    bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected 32 bytes",
            )),
        )
    })
}

fn collect<T>(
    rows: rusqlite::MappedRows<'_, impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>>,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(db)?);
    }
    Ok(out)
}
