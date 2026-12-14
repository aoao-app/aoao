//! SQLite backend: WAL, one serialised write connection, one read connection.
//!
//! Raw protocol bytes live in BLOB columns. The only SQLite-specific choices
//! (WITHOUT ROWID, PRAGMA tuning, triggers) stay in this module and in
//! `schema/sqlite.sql`; the trait above has no dialect.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OpenFlags, OptionalExtension};

use crate::{
    cutoff, AppendEvent, ArchivedRoom, CleanupStats, Error, Key32, PeerRecord, Result, Retention,
    Storage,
};

/// SQLite schema history, oldest first. A database records the version it is
/// at in `PRAGMA user_version`; startup applies every entry above that version,
/// each in its own transaction, so an existing access point is upgraded in
/// place. Never edit an applied file: add the next number instead.
const MIGRATIONS: &[(u32, &str)] = &[
    (1, include_str!("../migrations/sqlite/0001_init.sql")),
    (
        2,
        include_str!("../migrations/sqlite/0002_event_retired.sql"),
    ),
    (
        3,
        include_str!("../migrations/sqlite/0003_join_pending.sql"),
    ),
    (4, include_str!("../migrations/sqlite/0004_media_blobs.sql")),
];

pub struct SqliteStorage {
    write: Mutex<Connection>,
    read: Mutex<Connection>,
}

impl SqliteStorage {
    /// Open (creating if needed) the access point database at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut write = Connection::open(path)?;
        configure(&write)?;
        apply_schema(&mut write)?;
        let read = Connection::open(path)?;
        configure(&read)?;
        Ok(Self {
            write: Mutex::new(write),
            read: Mutex::new(read),
        })
    }

    /// Ephemeral database for a socket harness that was opened without a data
    /// directory. Both connections share one in-memory database by URI.
    pub fn open_memory() -> Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let uri = format!(
            "file:aoao-mem-{}-{n}?mode=memory&cache=shared",
            std::process::id()
        );
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI;
        let mut write = Connection::open_with_flags(&uri, flags)?;
        configure(&write)?;
        apply_schema(&mut write)?;
        let read = Connection::open_with_flags(&uri, flags)?;
        configure(&read)?;
        Ok(Self {
            write: Mutex::new(write),
            read: Mutex::new(read),
        })
    }

    fn write(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.write.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.read.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn configure(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout=5000;
         PRAGMA cache_size=-131072;
         PRAGMA mmap_size=268435456;
         PRAGMA temp_store=MEMORY;
         PRAGMA foreign_keys=ON;",
    )?;
    Ok(())
}

fn apply_schema(conn: &mut Connection) -> Result<()> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let latest = MIGRATIONS.last().map(|(v, _)| *v).unwrap_or(0);
    if version > latest {
        return Err(Error::Corrupt(format!(
            "database schema version {version} is newer than this build ({latest})"
        )));
    }
    for (target, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > version) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", *target)?;
        tx.commit()?;
    }
    Ok(())
}

fn key32(blob: &[u8], what: &'static str) -> Result<Key32> {
    blob.try_into()
        .map_err(|_| Error::Corrupt(format!("{what} is not 32 bytes")))
}

fn seq(v: i64) -> Result<u64> {
    u64::try_from(v).map_err(|_| Error::Corrupt(format!("negative seq {v}")))
}

/// Map one `join_pending` row; a malformed blob surfaces as a conversion error
/// rather than a silent zero, like every other 32-byte column here.
fn join_pending_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<crate::JoinPending> {
    let room_id: Vec<u8> = r.get(0)?;
    let request_id: Vec<u8> = r.get(1)?;
    let token_hash: Vec<u8> = r.get(2)?;
    let requester: Vec<u8> = r.get(3)?;
    let state: i64 = r.get(6)?;
    let created_at: i64 = r.get(5)?;
    let convert = |e: Error, column: usize| {
        rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Blob, Box::new(e))
    };
    Ok(crate::JoinPending {
        room_id: key32(&room_id, "join room_id").map_err(|e| convert(e, 0))?,
        request_id: key32(&request_id, "join request_id").map_err(|e| convert(e, 1))?,
        token_hash: key32(&token_hash, "join token_hash").map_err(|e| convert(e, 2))?,
        requester: key32(&requester, "join requester").map_err(|e| convert(e, 3))?,
        profile_raw: r.get(4)?,
        created_at: seq(created_at).map_err(|e| convert(e, 5))?,
        state: seq(state).map_err(|e| convert(e, 6))?,
    })
}

fn count(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn batch(stmt: &str, conn: &Connection, args: &[Value], limit: usize) -> Result<u64> {
    // The caller supplies `limit` as the last placeholder.
    let mut values = args.to_vec();
    values.push(Value::Integer(limit as i64));
    let mut total = 0u64;
    loop {
        let n = conn.execute(stmt, params_from_iter(values.iter()))?;
        total += n as u64;
        if n < limit {
            return Ok(total);
        }
    }
}

impl Storage for SqliteStorage {
    fn schema_version(&self) -> Result<u32> {
        Ok(self
            .read()
            .query_row("PRAGMA user_version", [], |r| r.get(0))?)
    }

    fn writer_next(&self, writer: &Key32) -> Result<Option<u64>> {
        let next: Option<i64> = self
            .read()
            .query_row(
                "SELECT next_seq FROM writers WHERE writer = ?1",
                params![writer.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        next.map(seq).transpose()
    }

    fn append_event(
        &self,
        recipient: &Key32,
        writer: &Key32,
        seq_no: u64,
        event_id: &Key32,
        raw: &[u8],
        received_at: u64,
    ) -> Result<AppendEvent> {
        let mut conn = self.write();
        let tx = conn.transaction()?;
        let next: Option<i64> = tx
            .query_row(
                "SELECT next_seq FROM writers WHERE writer = ?1",
                params![writer.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let outcome = match next {
            None => {
                insert_event(&tx, recipient, writer, seq_no, event_id, raw, received_at)?;
                AppendEvent::Accepted
            }
            Some(next) => {
                let next = seq(next)?;
                if seq_no < next {
                    let existing: Option<Vec<u8>> = tx
                        .query_row(
                            "SELECT event_id FROM events WHERE writer = ?1 AND seq = ?2",
                            params![writer.as_slice(), seq_no as i64],
                            |r| r.get(0),
                        )
                        .optional()?;
                    match existing {
                        Some(id) if id.as_slice() == event_id => {
                            // The same event addressed to another recipient of
                            // this access point: queue a delivery for them too.
                            let event_row: i64 = tx.query_row(
                                "SELECT id FROM events WHERE writer = ?1 AND seq = ?2",
                                params![writer.as_slice(), seq_no as i64],
                                |r| r.get(0),
                            )?;
                            tx.execute(
                                "INSERT OR IGNORE INTO deliveries \
                                 (recipient, event_id, received_at) VALUES (?1, ?2, ?3)",
                                params![recipient.as_slice(), event_row, received_at as i64],
                            )?;
                            AppendEvent::Duplicate
                        }
                        Some(_) => AppendEvent::Fork,
                        None => {
                            // A late arrival filling a hole: it is new, not a fork.
                            insert_event(
                                &tx,
                                recipient,
                                writer,
                                seq_no,
                                event_id,
                                raw,
                                received_at,
                            )?;
                            AppendEvent::Accepted
                        }
                    }
                } else {
                    insert_event(&tx, recipient, writer, seq_no, event_id, raw, received_at)?;
                    AppendEvent::Accepted
                }
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    fn pull_events(
        &self,
        recipient: &Key32,
        cursors: &[(Key32, u64)],
        limit: usize,
    ) -> Result<Vec<Vec<u8>>> {
        // A cursor applies only to its writer; an event from a writer the
        // caller did not mention is always new (its implicit cursor is 0).
        // The CTE expresses that directly and keeps the LIMIT in SQL.
        let mut sql = String::new();
        if cursors.is_empty() {
            sql.push_str(
                "SELECT e.raw FROM deliveries d JOIN events e ON e.id = d.event_id \
                 WHERE d.recipient = ?1",
            );
        } else {
            sql.push_str("WITH cur(w, s) AS (VALUES ");
            for (i, _) in cursors.iter().enumerate() {
                if i > 0 {
                    sql.push(',');
                }
                let w = 2 + i * 2;
                sql.push_str(&format!("(?{w}, ?{})", w + 1));
            }
            sql.push_str(
                ") SELECT e.raw FROM deliveries d JOIN events e ON e.id = d.event_id \
                 WHERE d.recipient = ?1 AND NOT EXISTS \
                 (SELECT 1 FROM cur c WHERE c.w = e.writer AND e.seq < c.s)",
            );
        }
        let limit_at = 2 + cursors.len() * 2;
        sql.push_str(&format!(" ORDER BY e.writer, e.seq LIMIT ?{limit_at}"));

        let mut values: Vec<Value> = vec![Value::Blob(recipient.to_vec())];
        for (writer, next) in cursors {
            values.push(Value::Blob(writer.to_vec()));
            values.push(Value::Integer(*next as i64));
        }
        values.push(Value::Integer(limit as i64));

        let conn = self.read();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn ack_deliveries(&self, recipient: &Key32, cursors: &[(Key32, u64)], at: u64) -> Result<u64> {
        let mut conn = self.write();
        let tx = conn.transaction()?;
        let mut changed = 0u64;
        for (writer, next) in cursors {
            changed += tx.execute(
                "UPDATE deliveries SET delivered_at = ?1 \
                 WHERE recipient = ?2 AND delivered_at IS NULL AND event_id IN \
                 (SELECT id FROM events WHERE writer = ?3 AND seq < ?4)",
                params![
                    at as i64,
                    recipient.as_slice(),
                    writer.as_slice(),
                    *next as i64
                ],
            )? as u64;
        }
        tx.commit()?;
        Ok(changed)
    }

    fn inbox_len(&self, recipient: &Key32) -> Result<u64> {
        let n: i64 = self.read().query_row(
            "SELECT COUNT(*) FROM deliveries WHERE recipient = ?1",
            params![recipient.as_slice()],
            |r| r.get(0),
        )?;
        Ok(count(n))
    }

    fn put_treaty(
        &self,
        room_id: &Key32,
        version: u64,
        epoch: u64,
        archived: Option<u64>,
        raw: &[u8],
        updated_at: u64,
    ) -> Result<()> {
        self.write().execute(
            "INSERT INTO treaties (room_id, version, epoch, archived, raw, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (room_id) DO UPDATE SET version = excluded.version, \
             epoch = excluded.epoch, archived = excluded.archived, \
             raw = excluded.raw, updated_at = excluded.updated_at",
            params![
                room_id.as_slice(),
                version as i64,
                epoch as i64,
                archived.map(|a| a as i64),
                raw,
                updated_at as i64
            ],
        )?;
        Ok(())
    }

    fn load_treaties(&self) -> Result<Vec<crate::TreatyRow>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT room_id, archived, raw FROM treaties")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (room_id, archived, raw) = row?;
            out.push((
                key32(&room_id, "room_id")?,
                archived.map(seq).transpose()?,
                raw,
            ));
        }
        Ok(out)
    }

    fn append_room_event(
        &self,
        room_id: &Key32,
        writer: &Key32,
        seq_no: u64,
        kind: u64,
        raw: &[u8],
        received_at: u64,
    ) -> Result<bool> {
        let mut conn = self.write();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "INSERT OR IGNORE INTO room_events \
             (room_id, writer, seq, kind, raw, received_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                room_id.as_slice(),
                writer.as_slice(),
                seq_no as i64,
                kind as i64,
                raw,
                received_at as i64
            ],
        )?;
        if n == 1 {
            // The writer's seq space is device-wide: a room event advances the
            // same watermark that direct-message appends consult, otherwise a
            // later direct message would look like a gap to this AP.
            tx.execute(
                "INSERT INTO writers (writer, next_seq, updated_at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (writer) DO UPDATE SET \
                 next_seq = MAX(writers.next_seq, excluded.next_seq), \
                 updated_at = excluded.updated_at",
                params![writer.as_slice(), (seq_no + 1) as i64, received_at as i64],
            )?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    fn load_room_events(&self, room_id: &Key32) -> Result<Vec<Vec<u8>>> {
        let conn = self.read();
        let mut stmt =
            conn.prepare("SELECT raw FROM room_events WHERE room_id = ?1 ORDER BY writer, seq")?;
        let rows = stmt.query_map(params![room_id.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn writer_next_room(&self, room_id: &Key32, writer: &Key32) -> Result<Option<u64>> {
        let next: Option<i64> = self.read().query_row(
            "SELECT MAX(seq) + 1 FROM room_events WHERE room_id = ?1 AND writer = ?2",
            params![room_id.as_slice(), writer.as_slice()],
            |r| r.get(0),
        )?;
        match next {
            None => Ok(None),
            Some(v) => Ok(Some(seq(v)?)),
        }
    }

    fn expired_archived_rooms(&self, now: u64, retention: &Retention) -> Result<Vec<ArchivedRoom>> {
        let Some(cutoff) = cutoff(now, retention.room_archived_days) else {
            return Ok(Vec::new());
        };
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT e.room_id, COUNT(*) FROM room_events e \
             JOIN treaties t ON t.room_id = e.room_id \
             WHERE t.archived IS NOT NULL AND e.room_id IN \
               (SELECT room_id FROM room_events WHERE kind = 14 \
                GROUP BY room_id HAVING MAX(received_at) < ?1) \
             GROUP BY e.room_id",
        )?;
        let rows = stmt.query_map(params![cutoff as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (room_id, events) = row?;
            out.push(ArchivedRoom {
                room_id: key32(&room_id, "room_id")?,
                events: count(events),
            });
        }
        Ok(out)
    }

    fn put_room_checkpoint(
        &self,
        room_id: &Key32,
        tree_size: u64,
        root: &Key32,
        epoch: u64,
        saved_at: u64,
    ) -> Result<()> {
        self.write().execute(
            "INSERT INTO room_checkpoints (room_id, tree_size, root, epoch, saved_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (room_id) DO UPDATE SET tree_size = excluded.tree_size, \
             root = excluded.root, epoch = excluded.epoch, saved_at = excluded.saved_at",
            params![
                room_id.as_slice(),
                tree_size as i64,
                root.as_slice(),
                epoch as i64,
                saved_at as i64
            ],
        )?;
        Ok(())
    }

    fn room_checkpoint(&self, room_id: &Key32) -> Result<Option<(u64, Key32)>> {
        let row: Option<(i64, Vec<u8>)> = self
            .read()
            .query_row(
                "SELECT tree_size, root FROM room_checkpoints WHERE room_id = ?1",
                params![room_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((size, root)) => Ok(Some((seq(size)?, key32(&root, "checkpoint root")?))),
        }
    }

    fn drop_room_events(&self, room_id: &Key32) -> Result<u64> {
        let n = self.write().execute(
            "DELETE FROM room_events WHERE room_id = ?1",
            params![room_id.as_slice()],
        )?;
        Ok(n as u64)
    }

    fn put_join_pending(&self, row: &crate::JoinPending) -> Result<()> {
        // Insert-only: a repeated presentation must not move a row that has
        // already been approved or rejected back to pending.
        self.write().execute(
            "INSERT OR IGNORE INTO join_pending \
             (room_id, request_id, token_hash, requester, profile_raw, created_at, state) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.room_id.as_slice(),
                row.request_id.as_slice(),
                row.token_hash.as_slice(),
                row.requester.as_slice(),
                row.profile_raw,
                row.created_at as i64,
                row.state as i64
            ],
        )?;
        Ok(())
    }

    fn join_pending(
        &self,
        room_id: &Key32,
        request_id: &Key32,
    ) -> Result<Option<crate::JoinPending>> {
        let conn = self.read();
        let row = conn
            .query_row(
                "SELECT room_id, request_id, token_hash, requester, profile_raw, created_at, state \
                 FROM join_pending WHERE room_id = ?1 AND request_id = ?2",
                params![room_id.as_slice(), request_id.as_slice()],
                join_pending_row,
            )
            .optional()?;
        Ok(row)
    }

    fn join_pending_for_token(
        &self,
        room_id: &Key32,
        token_hash: &Key32,
    ) -> Result<Vec<crate::JoinPending>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT room_id, request_id, token_hash, requester, profile_raw, created_at, state \
             FROM join_pending WHERE room_id = ?1 AND token_hash = ?2 ORDER BY created_at",
        )?;
        let rows = stmt.query_map(
            params![room_id.as_slice(), token_hash.as_slice()],
            join_pending_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn join_pending_room(&self, room_id: &Key32) -> Result<Vec<crate::JoinPending>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT room_id, request_id, token_hash, requester, profile_raw, created_at, state \
             FROM join_pending WHERE room_id = ?1 ORDER BY created_at, request_id",
        )?;
        let rows = stmt.query_map(params![room_id.as_slice()], join_pending_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn set_join_pending_state(
        &self,
        room_id: &Key32,
        request_id: &Key32,
        state: u64,
    ) -> Result<()> {
        self.write().execute(
            "UPDATE join_pending SET state = ?3 WHERE room_id = ?1 AND request_id = ?2",
            params![room_id.as_slice(), request_id.as_slice(), state as i64],
        )?;
        Ok(())
    }

    fn prune_join_pending(&self, decided_before: u64) -> Result<u64> {
        // Only decided rows age out: a pending presentation still waits on the
        // room log, so deleting it would lose the owner's chance to approve it.
        let n = self.write().execute(
            "DELETE FROM join_pending WHERE state != 0 AND created_at < ?1",
            params![decided_before as i64],
        )?;
        Ok(n as u64)
    }

    fn load_join_pending(&self) -> Result<Vec<crate::JoinPending>> {
        let conn = self.read();
        let mut stmt = conn.prepare(
            "SELECT room_id, request_id, token_hash, requester, profile_raw, created_at, state \
             FROM join_pending ORDER BY room_id, created_at",
        )?;
        let rows = stmt.query_map([], join_pending_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn put_attachment(
        &self,
        member: &Key32,
        ap_id: &Key32,
        expires_at: u64,
        raw: &[u8],
    ) -> Result<()> {
        self.write().execute(
            "INSERT INTO attachments (member, ap_id, expires_at, raw) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (member) DO UPDATE SET ap_id = excluded.ap_id, \
             expires_at = excluded.expires_at, raw = excluded.raw",
            params![member.as_slice(), ap_id.as_slice(), expires_at as i64, raw],
        )?;
        Ok(())
    }

    fn load_attachments(&self) -> Result<Vec<Vec<u8>>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT raw FROM attachments")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn delete_attachment(&self, member: &Key32) -> Result<()> {
        self.write().execute(
            "DELETE FROM attachments WHERE member = ?1",
            params![member.as_slice()],
        )?;
        Ok(())
    }

    fn put_redirect(&self, member: &Key32, expires_at: u64, raw: &[u8]) -> Result<()> {
        self.write().execute(
            "INSERT INTO redirects (member, expires_at, raw) VALUES (?1, ?2, ?3) \
             ON CONFLICT (member) DO UPDATE SET expires_at = excluded.expires_at, \
             raw = excluded.raw",
            params![member.as_slice(), expires_at as i64, raw],
        )?;
        Ok(())
    }

    fn load_redirects(&self) -> Result<Vec<Vec<u8>>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT raw FROM redirects")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn put_peer(
        &self,
        ap_id: &Key32,
        hint: Option<&[u8]>,
        since: u64,
        updated_at: u64,
    ) -> Result<()> {
        self.write().execute(
            "INSERT INTO peers (ap_id, hint, since, updated_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (ap_id) DO UPDATE SET hint = excluded.hint, \
             updated_at = excluded.updated_at",
            params![
                ap_id.as_slice(),
                hint.map(|h| h.to_vec()),
                since as i64,
                updated_at as i64
            ],
        )?;
        Ok(())
    }

    fn delete_peer(&self, ap_id: &Key32) -> Result<()> {
        self.write().execute(
            "DELETE FROM peers WHERE ap_id = ?1",
            params![ap_id.as_slice()],
        )?;
        Ok(())
    }

    fn load_peers(&self) -> Result<Vec<PeerRecord>> {
        let conn = self.read();
        let mut stmt = conn.prepare("SELECT ap_id, hint FROM peers")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (ap_id, hint) = row?;
            out.push(PeerRecord {
                ap_id: key32(&ap_id, "peer ap_id")?,
                hint,
            });
        }
        Ok(out)
    }

    fn touch_peer(&self, ap_id: &Key32, at: u64) -> Result<()> {
        self.write().execute(
            "UPDATE peers SET updated_at = ?1 WHERE ap_id = ?2",
            params![at as i64, ap_id.as_slice()],
        )?;
        Ok(())
    }

    fn consume_invite(
        &self,
        nonce: &Key32,
        max_uses: u64,
        expires_at: u64,
        now: u64,
    ) -> Result<u64> {
        if now > expires_at {
            return Err(Error::Quota);
        }
        let mut conn = self.write();
        let tx = conn.transaction()?;
        let used: Option<i64> = tx
            .query_row(
                "SELECT uses FROM peer_invites WHERE nonce = ?1",
                params![nonce.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let used = used.map(seq).transpose()?.unwrap_or(0);
        if max_uses != 0 && used >= max_uses {
            return Err(Error::Quota);
        }
        let next = used + 1;
        tx.execute(
            "INSERT INTO peer_invites (nonce, uses, max_uses, expires_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (nonce) DO UPDATE SET uses = excluded.uses, \
             max_uses = excluded.max_uses, expires_at = excluded.expires_at",
            params![
                nonce.as_slice(),
                next as i64,
                max_uses as i64,
                expires_at as i64
            ],
        )?;
        tx.commit()?;
        Ok(next)
    }

    fn put_blob(&self, object_hash: &Key32, body: &[u8], stored_at: u64) -> Result<()> {
        self.write().execute(
            "INSERT INTO media_blobs (object_hash, body, size, stored_at) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT (object_hash) DO NOTHING",
            params![
                object_hash.as_slice(),
                body,
                body.len() as i64,
                stored_at as i64
            ],
        )?;
        Ok(())
    }

    fn blob(&self, object_hash: &Key32) -> Result<Option<Vec<u8>>> {
        Ok(self
            .read()
            .query_row(
                "SELECT body FROM media_blobs WHERE object_hash = ?1",
                params![object_hash.as_slice()],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn blob_size(&self, object_hash: &Key32) -> Result<Option<u64>> {
        Ok(self
            .read()
            .query_row(
                "SELECT size FROM media_blobs WHERE object_hash = ?1",
                params![object_hash.as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|size| size as u64))
    }

    fn blob_range(&self, object_hash: &Key32, offset: u64, len: usize) -> Result<Option<Vec<u8>>> {
        // SQLite's substr() is 1-based and clamps at the end of the blob, so an
        // offset past the end answers an empty slice — the "no more bytes"
        // answer a chunk fetch needs, not an error.
        Ok(self
            .read()
            .query_row(
                "SELECT substr(body, ?2 + 1, ?3) FROM media_blobs WHERE object_hash = ?1",
                params![object_hash.as_slice(), offset as i64, len as i64],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?)
    }

    fn meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .read()
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        self.write().execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn cleanup(&self, now: u64, retention: &Retention) -> Result<CleanupStats> {
        let mut stats = CleanupStats::default();
        let limit = retention.batch.max(1);
        let conn = self.write();

        if let Some(cut) = cutoff(now, retention.deliveries_days) {
            stats.deliveries = batch(
                "DELETE FROM deliveries WHERE rowid IN \
                 (SELECT rowid FROM deliveries WHERE COALESCE(delivered_at, received_at) < ?1 \
                  LIMIT ?2)",
                &conn,
                &[Value::Integer(cut as i64)],
                limit,
            )?;
        }
        if let Some(cut) = cutoff(now, retention.events_grace_days) {
            // Mark everything that lost its last delivery, once.
            let mark = format!(
                "INSERT OR IGNORE INTO event_retired (event_id, orphaned_at) \
                 SELECT id, ?1 FROM (SELECT e.id AS id FROM events e \
                 WHERE NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.event_id = e.id) \
                 AND NOT EXISTS (SELECT 1 FROM event_retired r WHERE r.event_id = e.id) \
                 LIMIT {limit})"
            );
            loop {
                let n = conn.execute(&mark, params![now as i64])?;
                if n < limit {
                    break;
                }
            }
            // After the grace window, remove the event; the marker cascades.
            let mut removed = 0u64;
            loop {
                let n = conn.execute(
                    "DELETE FROM events WHERE id IN \
                     (SELECT r.event_id FROM event_retired r \
                      JOIN events e ON e.id = r.event_id \
                      WHERE r.orphaned_at < ?1 \
                      AND NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.event_id = e.id) \
                      LIMIT ?2)",
                    params![cut as i64, limit as i64],
                )? as u64;
                removed += n;
                if n == 0 {
                    break;
                }
            }
            stats.events = removed;
        }
        if let Some(cut) = cutoff(now, retention.credential_grace_days) {
            stats.attachments = batch(
                "DELETE FROM attachments WHERE member IN \
                 (SELECT member FROM attachments WHERE expires_at < ?1 LIMIT ?2)",
                &conn,
                &[Value::Integer(cut as i64)],
                limit,
            )?;
            stats.redirects = batch(
                "DELETE FROM redirects WHERE member IN \
                 (SELECT member FROM redirects WHERE expires_at < ?1 LIMIT ?2)",
                &conn,
                &[Value::Integer(cut as i64)],
                limit,
            )?;
        }
        stats.peer_invites = batch(
            "DELETE FROM peer_invites WHERE nonce IN \
             (SELECT nonce FROM peer_invites WHERE expires_at < ?1 LIMIT ?2)",
            &conn,
            &[Value::Integer(now as i64)],
            limit,
        )?;
        if let Some(cut) = cutoff(now, retention.peers_idle_days) {
            stats.peers = batch(
                "DELETE FROM peers WHERE ap_id IN \
                 (SELECT ap_id FROM peers WHERE updated_at < ?1 LIMIT ?2)",
                &conn,
                &[Value::Integer(cut as i64)],
                limit,
            )?;
        }
        Ok(stats)
    }

    fn checkpoint_wal(&self) -> Result<()> {
        self.write()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    fn maybe_vacuum(&self, now: u64, retention: &Retention) -> Result<bool> {
        if retention.vacuum_days == 0 {
            return Ok(false);
        }
        let last: Option<String> = self
            .read()
            .query_row(
                "SELECT value FROM meta WHERE key = 'last_vacuum'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let due = match last.as_deref().and_then(|s| s.parse::<u64>().ok()) {
            Some(at) => now.saturating_sub(at) >= retention.vacuum_days * 86_400,
            None => true,
        };
        if !due {
            return Ok(false);
        }
        // VACUUM rewrites the file and needs both connections idle.
        let write = self.write();
        let read = self.read();
        write.execute_batch("VACUUM;")?;
        drop(read);
        write.execute(
            "INSERT INTO meta (key, value) VALUES ('last_vacuum', ?1) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![now.to_string()],
        )?;
        Ok(true)
    }
}

fn insert_event(
    tx: &rusqlite::Transaction<'_>,
    recipient: &Key32,
    writer: &Key32,
    seq_no: u64,
    event_id: &Key32,
    raw: &[u8],
    received_at: u64,
) -> Result<()> {
    tx.execute(
        "INSERT INTO events (writer, seq, event_id, raw, received_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            writer.as_slice(),
            seq_no as i64,
            event_id.as_slice(),
            raw,
            received_at as i64
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO deliveries (recipient, event_id, received_at) VALUES (?1, ?2, ?3)",
        params![recipient.as_slice(), id, received_at as i64],
    )?;
    tx.execute(
        "INSERT INTO writers (writer, next_seq, updated_at) VALUES (?1, ?2, ?3) \
         ON CONFLICT (writer) DO UPDATE SET \
         next_seq = MAX(writers.next_seq, excluded.next_seq), \
         updated_at = excluded.updated_at",
        params![writer.as_slice(), (seq_no + 1) as i64, received_at as i64],
    )?;
    Ok(())
}
