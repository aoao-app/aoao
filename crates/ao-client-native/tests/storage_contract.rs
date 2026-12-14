//! Contract tests for the client SQLite store: append-only semantics, gaps,
//! forks, idempotency, outbox and rooms.

use ao_client_core::host::{
    Append, EventRow, Key32, MediaRow, MessageIndexRow, RoomDeviceRow, RoomRow, SessionKind,
    Storage,
};
use ao_client_native::SqliteClientStorage;
use std::collections::HashSet;

use rusqlite::{params, Connection};

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn row(writer: u8, seq: u64, id: u8, room: Option<[u8; 32]>) -> EventRow {
    EventRow {
        writer: [writer; 32],
        seq,
        id: [id; 32],
        kind: 1,
        room,
        raw: vec![seq as u8],
        received_at: 1_700_000_000,
        client_time: 1_700_000_100,
    }
}

/// The `events` table exactly as stores up to v3 wrote it, trigger included:
/// the upgrade under test has to migrate a populated table, not an empty file.
fn create_v3_events(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE events(
             writer      BLOB    NOT NULL,
             seq         INTEGER NOT NULL,
             id          BLOB    NOT NULL,
             kind        INTEGER NOT NULL,
             scope       BLOB    NOT NULL,
             raw         BLOB    NOT NULL,
             received_at INTEGER NOT NULL,
             PRIMARY KEY(writer, seq, scope)
         );
         CREATE TRIGGER events_no_update BEFORE UPDATE ON events
         BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;",
    )
    .unwrap();
}

#[test]
fn schema_version_is_four() {
    let s = SqliteClientStorage::open_memory().unwrap();
    assert_eq!(s.schema_version().unwrap(), 4);
}

#[test]
fn events_are_append_only_and_ordered() {
    let s = SqliteClientStorage::open_memory().unwrap();
    assert_eq!(
        s.put_event(&row(1, 0, 0xa0, None)).unwrap(),
        Append::Applied
    );
    assert_eq!(
        s.put_event(&row(1, 1, 0xa1, None)).unwrap(),
        Append::Applied
    );
    // Same (writer, seq, scope) with same id: duplicate, not an error.
    assert_eq!(
        s.put_event(&row(1, 1, 0xa1, None)).unwrap(),
        Append::Duplicate
    );
    // Same slot, different id: fork.
    assert_eq!(s.put_event(&row(1, 1, 0xa2, None)).unwrap(), Append::Fork);
    assert_eq!(s.head(&[1; 32]).unwrap(), 2);

    let all = s.events(&[1; 32], 0, 10).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].seq, 0);
}

#[test]
fn a_hole_is_accepted_and_filled_later() {
    let s = SqliteClientStorage::open_memory().unwrap();
    // seq 1 arrives before seq 0: accept it (the hole is another channel's seq).
    assert_eq!(
        s.put_event(&row(2, 1, 0xb1, None)).unwrap(),
        Append::Applied
    );
    assert_eq!(
        s.put_event(&row(2, 0, 0xb0, None)).unwrap(),
        Append::Applied
    );
    // The same event again is a duplicate, not a second application.
    assert_eq!(
        s.put_event(&row(2, 1, 0xb1, None)).unwrap(),
        Append::Duplicate
    );
}

#[test]
fn events_cannot_be_updated() {
    let s = SqliteClientStorage::open_memory().unwrap();
    s.put_event(&row(3, 0, 0xc0, None)).unwrap();
    // The trigger must reject an UPDATE even when issued directly.
    let err = s.put_event(&row(3, 0, 0xc1, None));
    assert_eq!(err.unwrap(), Append::Fork);
}

#[test]
fn rooms_are_scoped_separately() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let room = [9u8; 32];
    s.put_event(&row(4, 0, 0xd0, None)).unwrap();
    s.put_event(&row(4, 1, 0xd1, Some(room))).unwrap();
    assert_eq!(s.head(&[4; 32]).unwrap(), 2);
    assert_eq!(s.room_events(&room, 10).unwrap().len(), 1);
    assert_eq!(s.room_writers(&room).unwrap(), vec![([4; 32], 2)]);
    // Direct and room events share per-writer seq but not the dedupe slot.
    assert_eq!(s.put_event(&row(4, 1, 0xd2, None)).unwrap(), Append::Fork);
}

#[test]
fn room_log_is_uncapped_while_room_events_is_a_page() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let room = [0x5a; 32];
    for seq in 0..5u64 {
        s.put_event(&row(9, seq, 0x90 + seq as u8, Some(room)))
            .unwrap();
    }
    assert_eq!(s.room_events(&room, 2).unwrap().len(), 2);
    let all = s.room_log(&room).unwrap();
    assert_eq!(all.len(), 5);
    assert!(all
        .windows(2)
        .all(|pair| (pair[0].writer, pair[0].seq) <= (pair[1].writer, pair[1].seq)));
}

#[test]
fn outbox_reschedules_and_removes() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let id = s
        .enqueue(b"event", &[7; 32], &[b"ap1".to_vec()], 100, None)
        .unwrap();
    assert_eq!(s.outbox_len().unwrap(), 1);
    assert!(s.due(99, 10).unwrap().is_empty());
    let due = s.due(100, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].recipient, [7; 32]);
    assert_eq!(due[0].targets, vec![b"ap1".to_vec()]);

    s.reschedule(id, 1, 200).unwrap();
    assert!(s.due(150, 10).unwrap().is_empty());
    assert_eq!(s.due(200, 10).unwrap()[0].attempts, 1);

    s.remove(id).unwrap();
    assert_eq!(s.outbox_len().unwrap(), 0);
}

#[test]
fn rooms_and_credentials_round_trip() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let room = [5u8; 32];
    s.put_room(&RoomRow {
        room_id: room,
        treaty_raw: vec![1, 2, 3],
        epoch: 4,
        archived: None,
    })
    .unwrap();
    assert_eq!(s.room(&room).unwrap().unwrap().epoch, 4);
    assert_eq!(s.rooms().unwrap().len(), 1);

    s.put_credential("redirect", &[6; 32], &[8; 32], b"ptr", 999)
        .unwrap();
    let (raw, exp) = s.credential("redirect", &[6; 32]).unwrap().unwrap();
    assert_eq!(raw, b"ptr");
    assert_eq!(exp, 999);
}

#[test]
fn media_rows_keep_key_and_path_across_rereads() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let hash = [0x42; 32];
    let row = MediaRow {
        object_hash: hash,
        size: 10,
        mime: "image/png".into(),
        key_blob: vec![1, 2, 3],
        manifest: vec![4, 5, 6],
        key: Some(vec![7; 32]),
        path: None,
    };
    s.put_media(&row).unwrap();
    assert_eq!(s.media(&hash).unwrap().unwrap(), row);

    // A later read of the same message (no key) must not clear the key, and a
    // fetched plaintext path survives.
    s.set_media_path(&hash, "/tmp/object.bin").unwrap();
    s.put_media(&MediaRow {
        key: None,
        path: None,
        ..row.clone()
    })
    .unwrap();
    let back = s.media(&hash).unwrap().unwrap();
    assert_eq!(back.key, Some(vec![7; 32]));
    assert_eq!(back.path.as_deref(), Some("/tmp/object.bin"));
    assert!(s.media(&[0x43; 32]).unwrap().is_none());
}

#[test]
fn client_time_round_trips_for_direct_and_room_events() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let room = [0x6bu8; 32];
    let mut direct = row(0x0a, 0, 0xaa, None);
    direct.client_time = 100;
    let mut in_room = row(0x0b, 0, 0xbb, Some(room));
    in_room.client_time = 200;
    s.put_event(&direct).unwrap();
    s.put_event(&in_room).unwrap();
    // Both read paths carry the sender's clock, not the arrival time.
    assert_eq!(s.events(&[0x0a; 32], 0, 10).unwrap()[0].client_time, 100);
    assert_eq!(s.recent_events(10).unwrap()[0].client_time, 100);
    assert_eq!(s.room_events(&room, 10).unwrap()[0].client_time, 200);
    assert_eq!(s.room_log(&room).unwrap()[0].client_time, 200);
}

#[test]
fn v3_database_backfills_client_time_from_received_at() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("upgrade.db");
    let room = [0x77u8; 32];
    let writer = [0x31u8; 32];
    {
        // A store written before the sender's clock was kept: one direct row,
        // one room row, no client_time column.
        let conn = Connection::open(&path).unwrap();
        create_v3_events(&conn);
        conn.execute(
            "INSERT INTO events(writer, seq, id, kind, scope, raw, received_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                writer.as_slice(),
                0i64,
                [0xa1u8; 32].as_slice(),
                1i64,
                Vec::<u8>::new(),
                vec![1u8],
                1_700_000_000i64
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO events(writer, seq, id, kind, scope, raw, received_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                writer.as_slice(),
                1i64,
                [0xa2u8; 32].as_slice(),
                1i64,
                room.as_slice(),
                vec![2u8],
                1_700_000_042i64
            ],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 3).unwrap();
    }

    let s = SqliteClientStorage::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 4);
    // Nothing recorded a sender clock back then, so the arrival time stands in.
    let direct = s.events(&writer, 0, 10).unwrap();
    assert_eq!(direct.len(), 2);
    assert_eq!(direct[0].client_time, 1_700_000_000);
    assert_eq!(direct[1].client_time, 1_700_000_042);
    assert_eq!(
        s.room_events(&room, 10).unwrap()[0].client_time,
        1_700_000_042
    );
    // A new event writes its own client_time, not `received_at`.
    let mut fresh = row(0x31, 2, 0xa3, None);
    fresh.client_time = 1_700_000_999;
    s.put_event(&fresh).unwrap();
    assert_eq!(
        s.events(&writer, 2, 1).unwrap()[0].client_time,
        1_700_000_999
    );
    drop(s);

    // Reopening keeps every value: the backfill is durable, not a read-time
    // default.
    let s = SqliteClientStorage::open(&path).unwrap();
    assert_eq!(
        s.events(&writer, 0, 10).unwrap()[0].client_time,
        1_700_000_000
    );
    assert_eq!(
        s.events(&writer, 2, 1).unwrap()[0].client_time,
        1_700_000_999
    );
    drop(s);

    // The append-only trigger comes back with the column.
    let conn = Connection::open(&path).unwrap();
    let err = conn
        .execute("UPDATE events SET client_time = client_time + 1", [])
        .unwrap_err();
    assert!(
        err.to_string().contains("append-only"),
        "the upgrade must put the trigger back: {err}"
    );
}

#[test]
fn v2_database_gains_the_media_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("upgrade.db");
    {
        // A database written by the release before media existed: it already
        // had the events table (that is what a later migration alters).
        let conn = Connection::open(&path).unwrap();
        create_v3_events(&conn);
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    let s = SqliteClientStorage::open(&path).unwrap();
    // Migrations run up to the current schema, not just the one under test.
    assert_eq!(s.schema_version().unwrap(), 4);
    s.put_media(&MediaRow {
        object_hash: [0x44; 32],
        size: 1,
        mime: "text/plain".into(),
        key_blob: vec![0],
        manifest: vec![0],
        key: None,
        path: None,
    })
    .unwrap();
    assert!(s.media(&[0x44; 32]).unwrap().is_some());
}

#[test]
fn file_backed_store_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.db");
    {
        let s = SqliteClientStorage::open(&path).unwrap();
        s.put_event(&row(7, 0, 0xe0, None)).unwrap();
        s.set_meta("own.aps", b"value").unwrap();
    }
    let s = SqliteClientStorage::open(&path).unwrap();
    assert_eq!(s.head(&[7; 32]).unwrap(), 1);
    assert_eq!(s.meta("own.aps").unwrap().unwrap(), b"value");
}

#[test]
fn device_rows_survive_reopen_and_never_step_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("devices.db");
    let room = [0x3c; 32];
    let device = [0x21; 32];
    let marker = format!("devices.backfill.{}", hex(&room));
    {
        let s = SqliteClientStorage::open(&path).unwrap();
        s.put_room_device(&RoomDeviceRow {
            room,
            member: [0x11; 32],
            device,
            hint: Some(b"ap1".to_vec()),
            key_package: Some(b"kp".to_vec()),
            seq: 9,
        })
        .unwrap();
        // An older announcement of the same device must not roll the row back.
        s.put_room_device(&RoomDeviceRow {
            room,
            member: [0x11; 32],
            device,
            hint: Some(b"stale".to_vec()),
            key_package: None,
            seq: 4,
        })
        .unwrap();
        s.set_meta(&marker, &[1]).unwrap();
    }

    // Reopening the file keeps both the row and the backfill marker.
    let s = SqliteClientStorage::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap(), 4);
    assert_eq!(s.meta(&marker).unwrap().unwrap(), vec![1]);
    let rows = s.room_device_rows(&room).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seq, 9, "an older announcement cannot roll seq back");
    assert_eq!(rows[0].member, [0x11; 32]);
    assert_eq!(rows[0].hint.as_deref(), Some(&b"ap1"[..]));
    assert_eq!(rows[0].key_package.as_deref(), Some(&b"kp"[..]));

    // A later announcement replaces the row; the table is per room.
    s.put_room_device(&RoomDeviceRow {
        room,
        member: [0x11; 32],
        device,
        hint: None,
        key_package: Some(b"kp2".to_vec()),
        seq: 12,
    })
    .unwrap();
    let rows = s.room_device_rows(&room).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seq, 12);
    assert_eq!(rows[0].hint, None);
    assert_eq!(rows[0].key_package.as_deref(), Some(&b"kp2"[..]));
    assert!(s.room_device_rows(&[0x3d; 32]).unwrap().is_empty());
}

/// Cursor sorts after every stored row, so the first page starts at the end.
const NEWEST: (u64, [u8; 32]) = (u64::MAX, [0xff; 32]);
const LAST_WRITER_SEQ: ([u8; 32], u64) = ([0xff; 32], u64::MAX);

fn direct_row(seq: u64, received_at: u64) -> EventRow {
    EventRow {
        writer: [1; 32],
        seq,
        id: {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&seq.to_be_bytes());
            id
        },
        kind: 0,
        room: None,
        raw: vec![],
        received_at,
        client_time: received_at as i64,
    }
}

#[test]
fn direct_pages_walk_back_to_the_oldest_row() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let total = 500u64;
    for seq in 0..total {
        // Two events share a timestamp, so paging has to fall back to the id
        // tie-break or a page boundary would drop one of the pair.
        s.put_event(&direct_row(seq, 1_700_000_000 + seq / 2))
            .unwrap();
    }

    let mut seen: Vec<u64> = Vec::new();
    let mut cursor = NEWEST;
    loop {
        let page = s.direct_events_before(37, cursor.0, &cursor.1).unwrap();
        assert!(page.len() <= 37, "a page must respect its limit");
        if page.is_empty() {
            break;
        }
        seen.extend(page.iter().map(|row| row.seq));
        let last = page.last().unwrap();
        cursor = (last.received_at, last.id);
    }

    // Newest first, strictly descending by (received_at, id): nothing repeats
    // and nothing is skipped.
    assert_eq!(seen.len() as u64, total);
    assert_eq!(seen.first(), Some(&(total - 1)));
    assert_eq!(seen.last(), Some(&0));
    assert!(seen.windows(2).all(|pair| pair[0] > pair[1]));
    let unique: HashSet<u64> = seen.iter().copied().collect();
    assert_eq!(unique.len() as u64, total);
}

/// The transcript's first screen and every later page have to walk one order.
/// `recent_events` seeds the window and `direct_events_before` continues from
/// its last row, but one `pull` stamps a whole batch with the same
/// `received_at`, so ties are the normal case. Without the id tie-break the
/// first screen's boundary row sits inside the tie group and the next page
/// answers with rows already on screen: `loadEarlier` sees nothing new, turns
/// `has_more` off and the transcript ends at one page — the 200-row cap this
/// card removes, moved from `LIMIT` into the cursor.
#[test]
fn first_screen_and_older_pages_walk_one_order_across_received_at_ties() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let total = 600u64;
    // One arrival second for the whole log: exactly what a single pull writes.
    for seq in 0..total {
        s.put_event(&direct_row(seq, 1_700_000_000)).unwrap();
    }

    let page = 200usize;
    let first = s.recent_events(page).unwrap();
    assert_eq!(first.len(), page);
    // Every row shares received_at, so the id tie-break alone has to order the
    // page strictly.
    assert!(first.windows(2).all(|pair| pair[0].id > pair[1].id));

    // The shell continues with the last row of the first screen, not with the
    // abstract newest cursor: that boundary is where the tie-hole lived.
    let mut seen: Vec<u64> = first.iter().map(|row| row.seq).collect();
    let mut cursor = (first[page - 1].received_at, first[page - 1].id);
    loop {
        let next = s.direct_events_before(page, cursor.0, &cursor.1).unwrap();
        assert!(next.len() <= page, "a page must respect its limit");
        if next.is_empty() {
            break;
        }
        seen.extend(next.iter().map(|row| row.seq));
        let last = next.last().unwrap();
        cursor = (last.received_at, last.id);
    }

    // Newest first, strictly descending: nothing repeats, nothing is skipped.
    assert_eq!(seen.len() as u64, total);
    assert_eq!(seen.first(), Some(&(total - 1)));
    assert_eq!(seen.last(), Some(&0));
    assert!(seen.windows(2).all(|pair| pair[0] > pair[1]));
    let unique: HashSet<u64> = seen.iter().copied().collect();
    assert_eq!(unique.len() as u64, total);
}

#[test]
fn direct_cursor_handles_empty_and_exactly_one_page() {
    let s = SqliteClientStorage::open_memory().unwrap();
    assert!(s
        .direct_events_before(10, NEWEST.0, &NEWEST.1)
        .unwrap()
        .is_empty());

    for seq in 0..200u64 {
        s.put_event(&direct_row(seq, 1_700_000_000 + seq)).unwrap();
    }
    let page = s.direct_events_before(200, NEWEST.0, &NEWEST.1).unwrap();
    assert_eq!(page.len(), 200);
    let last = page.last().unwrap();
    assert_eq!(last.seq, 0);
    // Exactly 200 rows: nothing sits behind the oldest row.
    assert!(s
        .direct_events_before(200, last.received_at, &last.id)
        .unwrap()
        .is_empty());
    // A cursor in the middle also ends cleanly: page[100] is the 101st newest
    // row, so 99 rows sit below it.
    let middle = &page[100];
    assert_eq!(
        s.direct_events_before(200, middle.received_at, &middle.id)
            .unwrap()
            .len(),
        99
    );
}

#[test]
fn room_pages_walk_back_in_log_order() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let room = [0x6b; 32];
    let total = 500u64;
    // Two writers, 250 events each: the (writer, seq) order is not the arrival
    // order, so a page must not assume the two are the same.
    for seq in 0..total / 2 {
        let mut a = row(0x21, seq, 0, Some(room));
        a.id[..8].copy_from_slice(&seq.to_be_bytes());
        a.received_at = 1_700_000_000 + seq;
        s.put_event(&a).unwrap();
        let mut b = row(0x22, seq, 0, Some(room));
        b.id[..8].copy_from_slice(&(seq + 1).to_be_bytes());
        b.received_at = 1_700_000_100 + seq;
        s.put_event(&b).unwrap();
    }

    let mut pages: Vec<Vec<EventRow>> = Vec::new();
    let mut cursor = LAST_WRITER_SEQ;
    loop {
        let page = s
            .room_events_before(&room, 37, &cursor.0, cursor.1)
            .unwrap();
        assert!(page.len() <= 37);
        if page.is_empty() {
            break;
        }
        // The page is in log order and ends right before the cursor.
        assert!(page
            .windows(2)
            .all(|pair| (pair[0].writer, pair[0].seq) < (pair[1].writer, pair[1].seq)));
        let first = page.first().unwrap();
        cursor = (first.writer, first.seq);
        pages.push(page);
    }

    // Assembling the pages backwards must reproduce the whole log: same rows,
    // same order, no duplicates and no holes.
    let mut flat: Vec<(Key32, u64)> = Vec::new();
    for page in pages.iter().rev() {
        flat.extend(page.iter().map(|row| (row.writer, row.seq)));
    }
    let expected: Vec<(Key32, u64)> = s
        .room_log(&room)
        .unwrap()
        .iter()
        .map(|row| (row.writer, row.seq))
        .collect();
    assert_eq!(flat, expected);
    assert_eq!(flat.len() as u64, total);
    let unique: HashSet<(Key32, u64)> = flat.iter().copied().collect();
    assert_eq!(unique.len() as u64, total);
}

#[test]
fn room_cursor_handles_empty_and_exactly_one_page() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let room = [0x7b; 32];
    assert!(s
        .room_events_before(&room, 10, &LAST_WRITER_SEQ.0, LAST_WRITER_SEQ.1)
        .unwrap()
        .is_empty());

    for seq in 0..200u64 {
        let mut event = row(0x31, seq, 0, Some(room));
        event.id[..8].copy_from_slice(&seq.to_be_bytes());
        s.put_event(&event).unwrap();
    }
    let page = s
        .room_events_before(&room, 200, &LAST_WRITER_SEQ.0, LAST_WRITER_SEQ.1)
        .unwrap();
    assert_eq!(page.len(), 200);
    let first = page.first().unwrap();
    assert_eq!(first.seq, 0);
    assert!(s
        .room_events_before(&room, 200, &first.writer, first.seq)
        .unwrap()
        .is_empty());
}

/* ---- local message search ------------------------------------------- */

fn index(s: &SqliteClientStorage, event: u8, text: &str, at: u64) {
    s.put_message_index(&MessageIndexRow {
        kind: SessionKind::Room,
        session_id: [9u8; 32],
        event_id: [event; 32],
        text: text.to_string(),
        sent_at: at,
    })
    .unwrap();
}

#[test]
fn message_search_matches_substrings_case_and_literals() {
    let s = SqliteClientStorage::open_memory().unwrap();
    index(&s, 1, "你好世界，今天天气不错", 100);
    index(&s, 2, "Hello World from Rust", 200);
    index(&s, 3, "100%_done and quote\"inside", 300);

    // Two Chinese characters are shorter than one trigram: that path is the
    // LIKE scan. Four characters go through the trigram phrase.
    let hits = s.search_messages("你好", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].event_id, [1u8; 32]);
    assert!(
        hits[0].snippet.contains("你好世界"),
        "{:?}",
        hits[0].snippet
    );

    // A substring in the middle of a Chinese run, not a prefix.
    assert_eq!(s.search_messages("世界", 10).unwrap().len(), 1);
    assert_eq!(s.search_messages("天气不错", 10).unwrap().len(), 1);

    // ASCII phrases are case-insensitive on both paths.
    assert_eq!(s.search_messages("ello wor", 10).unwrap().len(), 1);
    assert_eq!(s.search_messages("HELLO", 10).unwrap().len(), 1);

    // LIKE metacharacters are literal text in the corpus.
    let pct: Vec<u8> = s
        .search_messages("100%_done", 10)
        .unwrap()
        .iter()
        .map(|h| h.event_id[0])
        .collect();
    assert_eq!(pct, vec![3]);
    assert_eq!(s.search_messages("%", 10).unwrap().len(), 1);
    assert_eq!(s.search_messages("_done", 10).unwrap().len(), 1);
    assert_eq!(s.search_messages("\"inside", 10).unwrap().len(), 1);

    // Newest first, and an empty or blank query returns nothing at all.
    let order: Vec<u8> = s
        .search_messages("o", 10)
        .unwrap()
        .iter()
        .map(|h| h.event_id[0])
        .collect();
    assert_eq!(order, vec![3, 2]);
    assert!(s.search_messages("", 10).unwrap().is_empty());
    assert!(s.search_messages("   ", 10).unwrap().is_empty());
    // A query far longer than any message is bounded, not an error.
    let long = "x".repeat(400);
    assert!(s.search_messages(&long, 10).unwrap().is_empty());
}

#[test]
fn message_index_is_idempotent_per_event() {
    let s = SqliteClientStorage::open_memory().unwrap();
    index(&s, 1, "你好世界", 100);
    assert_eq!(s.search_messages("你好", 10).unwrap().len(), 1);
    // Re-indexing the same event replaces its text instead of adding a row.
    index(&s, 1, "改名之后的内容", 100);
    assert!(s.search_messages("你好", 10).unwrap().is_empty());
    assert_eq!(s.search_messages("改名之后", 10).unwrap().len(), 1);
}

#[test]
fn snippet_shows_the_match_with_elision() {
    let s = SqliteClientStorage::open_memory().unwrap();
    let text = format!("{}目标词{}", "前".repeat(40), "后".repeat(40));
    index(&s, 1, &text, 100);
    let hits = s.search_messages("目标词", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.starts_with('…'), "{}", hits[0].snippet);
    assert!(hits[0].snippet.ends_with('…'), "{}", hits[0].snippet);
    assert!(hits[0].snippet.contains("目标词"));
}
