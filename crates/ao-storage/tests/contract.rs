//! Contract tests for the `Storage` trait. Every backend must pass the same
//! assertions; SQLite runs them today, PostgreSQL will run this file unchanged.

use ao_storage::{
    AppendEvent, ArchivedRoom, JoinPending, Key32, PeerRecord, Retention, SqliteStorage, Storage,
};
use tempfile::TempDir;

const DAY: u64 = 86_400;

fn db() -> (TempDir, SqliteStorage) {
    let dir = TempDir::new().unwrap();
    let store = SqliteStorage::open(&dir.path().join("ap.db")).unwrap();
    (dir, store)
}

fn key(seed: u8) -> Key32 {
    [seed; 32]
}

#[test]
fn schema_is_versioned_and_reopen_is_a_no_op() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ap.db");
    {
        let store = SqliteStorage::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 4);
    }
    let store = SqliteStorage::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
}

#[test]
fn v1_database_is_upgraded_in_place() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ap.db");
    {
        // A database created by the first release: v1 schema only.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/sqlite/0001_init.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
    }
    let store = SqliteStorage::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    let conn = rusqlite::Connection::open(&path).unwrap();
    for table in ["event_retired", "join_pending"] {
        let has: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has, 1, "startup applied the pending migration for {table}");
    }
    // The upgraded database is usable, not just version-stamped.
    store
        .append_event(&key(1), &key(2), 0, &key(3), b"x", 1)
        .unwrap();
}

#[test]
fn v2_database_gains_the_join_pending_table() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ap.db");
    {
        // A database from the release before invite presentation landed.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/sqlite/0001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../migrations/sqlite/0002_event_retired.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    let store = SqliteStorage::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    // The new table is on a runnable code path after the upgrade.
    store
        .put_join_pending(&JoinPending {
            room_id: key(4),
            request_id: key(5),
            token_hash: key(6),
            requester: key(7),
            profile_raw: b"profile".to_vec(),
            created_at: 10,
            state: 0,
        })
        .unwrap();
    assert_eq!(
        store.join_pending(&key(4), &key(5)).unwrap().unwrap().state,
        0
    );
}

#[test]
fn v3_database_gains_the_media_blob_table() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ap.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../migrations/sqlite/0001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../migrations/sqlite/0002_event_retired.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../migrations/sqlite/0003_join_pending.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 3).unwrap();
    }
    let store = SqliteStorage::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), 4);
    store.put_blob(&key(9), b"opaque", 1).unwrap();
    assert_eq!(store.blob(&key(9)).unwrap().unwrap(), b"opaque");
}

#[test]
fn media_blobs_are_content_addressed_and_first_write_wins() {
    let (_dir, store) = db();
    let hash = key(3);
    assert!(store.blob(&hash).unwrap().is_none());
    store.put_blob(&hash, b"first", 10).unwrap();
    // A second upload of the same address must not replace what readers hold.
    store.put_blob(&hash, b"second", 11).unwrap();
    assert_eq!(store.blob(&hash).unwrap().unwrap(), b"first");
    // Different addresses are independent.
    store.put_blob(&key(4), b"other", 12).unwrap();
    assert_eq!(store.blob(&key(4)).unwrap().unwrap(), b"other");
}

#[test]
fn a_stored_object_is_readable_by_range_without_loading_all_of_it() {
    let (_dir, store) = db();
    let hash = key(7);
    let body: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    store.put_blob(&hash, &body, 1).unwrap();
    assert_eq!(store.blob_size(&hash).unwrap(), Some(1000));
    assert_eq!(
        store.blob_range(&hash, 0, 400).unwrap().unwrap(),
        body[..400]
    );
    assert_eq!(
        store.blob_range(&hash, 400, 400).unwrap().unwrap(),
        body[400..800]
    );
    // A short tail: the slice stops at the end of the object.
    assert_eq!(
        store.blob_range(&hash, 800, 400).unwrap().unwrap(),
        body[800..]
    );
    // An offset exactly at the end is an empty slice, not an error.
    assert_eq!(
        store.blob_range(&hash, 1000, 400).unwrap().unwrap(),
        Vec::<u8>::new()
    );
    // An unknown address has no size and no bytes.
    assert!(store.blob_size(&key(8)).unwrap().is_none());
    assert!(store.blob_range(&key(8), 0, 10).unwrap().is_none());
}

#[test]
fn events_are_append_only_and_deduplicated() {
    let (_dir, store) = db();
    let recipient = key(1);
    let writer = key(2);

    assert_eq!(
        store
            .append_event(&recipient, &writer, 7, &key(9), b"first", 100)
            .unwrap(),
        AppendEvent::Accepted
    );
    assert_eq!(store.writer_next(&writer).unwrap(), Some(8));
    // Exact retransmission: same seq and same event id.
    assert_eq!(
        store
            .append_event(&recipient, &writer, 7, &key(9), b"first", 101)
            .unwrap(),
        AppendEvent::Duplicate
    );
    // Another event at a used seq is a fork, not a silent overwrite.
    assert_eq!(
        store
            .append_event(&recipient, &writer, 7, &key(10), b"other", 102)
            .unwrap(),
        AppendEvent::Fork
    );
    // A jump is accepted: seq is device-wide, so the hole belongs to another
    // channel (room events share the number space). The hole fills on pull.
    assert_eq!(
        store
            .append_event(&recipient, &writer, 9, &key(11), b"later", 103)
            .unwrap(),
        AppendEvent::Accepted
    );
    assert_eq!(
        store
            .append_event(&recipient, &writer, 8, &key(12), b"next", 104)
            .unwrap(),
        AppendEvent::Accepted
    );
}

#[test]
fn pull_respects_cursors_and_ack_is_idempotent() {
    let (_dir, store) = db();
    let recipient = key(1);
    let writer = key(2);
    for seq in 0..3 {
        assert_eq!(
            store
                .append_event(
                    &recipient,
                    &writer,
                    seq,
                    &key(seq as u8),
                    &[seq as u8],
                    100 + seq
                )
                .unwrap(),
            AppendEvent::Accepted
        );
    }

    let all = store.pull_events(&recipient, &[], 10).unwrap();
    assert_eq!(all, vec![vec![0], vec![1], vec![2]]);
    let tail = store.pull_events(&recipient, &[(writer, 2)], 10).unwrap();
    assert_eq!(tail, vec![vec![2]]);
    // A writer absent from the cursors starts at 0, not at the cursor of some
    // other writer.
    let other = key(3);
    store
        .append_event(&recipient, &other, 0, &key(20), b"other", 200)
        .unwrap();
    let mixed = store.pull_events(&recipient, &[(writer, 2)], 10).unwrap();
    assert_eq!(mixed, vec![vec![2], b"other".to_vec()]);
    assert_eq!(
        store
            .pull_events(&recipient, &[(other, 1)], 10)
            .unwrap()
            .len(),
        3,
        "a writer outside the cursor list is still at 0"
    );
    let only_other = store.pull_events(&recipient, &[(writer, 3)], 10).unwrap();
    assert_eq!(only_other, vec![b"other".to_vec()]);

    // Ack up to (but not including) seq 2: the first two deliveries.
    assert_eq!(
        store
            .ack_deliveries(&recipient, &[(writer, 2)], 200)
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .ack_deliveries(&recipient, &[(writer, 2)], 201)
            .unwrap(),
        0,
        "already-acked rows are not counted twice"
    );
    // Acking does not remove anything; retention does.
    assert_eq!(store.inbox_len(&recipient).unwrap(), 4);
    assert_eq!(
        store
            .ack_deliveries(&recipient, &[(writer, 3)], 202)
            .unwrap(),
        1
    );
}

#[test]
fn one_event_can_be_delivered_to_several_recipients() {
    let (_dir, store) = db();
    let writer = key(2);
    let a = key(10);
    let b = key(11);
    assert_eq!(
        store
            .append_event(&a, &writer, 0, &key(1), b"shared", 100)
            .unwrap(),
        AppendEvent::Accepted
    );
    // The same event stored once, queued for a second recipient.
    assert_eq!(
        store
            .append_event(&b, &writer, 0, &key(1), b"shared", 101)
            .unwrap(),
        AppendEvent::Duplicate
    );
    assert_eq!(
        store.pull_events(&a, &[], 10).unwrap(),
        vec![b"shared".to_vec()]
    );
    assert_eq!(
        store.pull_events(&b, &[], 10).unwrap(),
        vec![b"shared".to_vec()]
    );
    assert_eq!(store.inbox_len(&a).unwrap(), 1);
    assert_eq!(store.inbox_len(&b).unwrap(), 1);
}

#[test]
fn retention_deletes_deliveries_then_orphaned_events() {
    let (_dir, store) = db();
    let recipient = key(1);
    let writer = key(2);
    store
        .append_event(&recipient, &writer, 0, &key(0), b"old", 1_000)
        .unwrap();
    let retention = Retention {
        deliveries_days: 30,
        events_grace_days: 7,
        ..Retention::default()
    };

    // Day 31: deliveries expire, the event survives the extra grace window.
    let stats = store.cleanup(1_000 + 31 * DAY, &retention).unwrap();
    assert_eq!(stats.deliveries, 1);
    assert_eq!(stats.events, 0);
    assert_eq!(store.pull_events(&recipient, &[], 10).unwrap().len(), 0);

    // Day 39: the orphaned event is gone, the writer watermark stays.
    let stats = store.cleanup(1_000 + 39 * DAY, &retention).unwrap();
    assert_eq!(stats.events, 1);
    assert_eq!(store.writer_next(&writer).unwrap(), Some(1));
}

#[test]
fn zero_retention_windows_disable_cleanup() {
    let (_dir, store) = db();
    let recipient = key(1);
    let writer = key(2);
    store
        .append_event(&recipient, &writer, 0, &key(0), b"keep", 1)
        .unwrap();
    let retention = Retention {
        deliveries_days: 0,
        events_grace_days: 0,
        credential_grace_days: 0,
        peers_idle_days: 0,
        room_archived_days: 0,
        vacuum_days: 0,
        batch: 10,
    };
    let stats = store.cleanup(10 * DAY, &retention).unwrap();
    assert_eq!(stats.total(), 0);
    assert_eq!(store.inbox_len(&recipient).unwrap(), 1);
}

#[test]
fn treaties_room_events_and_checkpoints_round_trip() {
    let (_dir, store) = db();
    let room = key(3);
    let writer = key(4);
    store
        .put_treaty(&room, 2, 5, None, b"treaty-1", 10)
        .unwrap();
    store
        .put_treaty(&room, 3, 6, Some(1), b"treaty-2", 20)
        .unwrap();
    let treaties = store.load_treaties().unwrap();
    assert_eq!(treaties, vec![(room, Some(1), b"treaty-2".to_vec())]);

    assert!(store
        .append_room_event(&room, &writer, 0, 0, b"a", 30)
        .unwrap());
    assert!(!store
        .append_room_event(&room, &writer, 0, 0, b"a", 31)
        .unwrap());
    assert!(store
        .append_room_event(&room, &writer, 1, 14, b"archive", 32)
        .unwrap());
    assert_eq!(
        store.load_room_events(&room).unwrap(),
        vec![b"a".to_vec(), b"archive".to_vec()]
    );
    assert_eq!(store.writer_next_room(&room, &writer).unwrap(), Some(2));

    store.put_room_checkpoint(&room, 2, &key(8), 6, 40).unwrap();
    assert_eq!(store.room_checkpoint(&room).unwrap(), Some((2, key(8))));

    // An archived room older than the window is reported, then purgeable
    // without touching the treaty or the checkpoint.
    let retention = Retention::default();
    let expired = store
        .expired_archived_rooms(32 + 91 * DAY, &retention)
        .unwrap();
    assert_eq!(
        expired,
        vec![ArchivedRoom {
            room_id: room,
            events: 2
        }]
    );
    assert_eq!(store.drop_room_events(&room).unwrap(), 2);
    assert_eq!(store.load_treaties().unwrap().len(), 1);
    assert_eq!(store.room_checkpoint(&room).unwrap(), Some((2, key(8))));
    assert!(store
        .expired_archived_rooms(32 + 91 * DAY, &retention)
        .unwrap()
        .is_empty());
}

#[test]
fn join_presentations_round_trip_and_keep_their_state() {
    let (_dir, store) = db();
    let room = key(20);
    let token = key(21);
    let row = |request: u8, requester: u8| JoinPending {
        room_id: room,
        request_id: key(request),
        token_hash: token,
        requester: key(requester),
        profile_raw: b"self-signed".to_vec(),
        created_at: 100 + request as u64,
        state: 0,
    };

    store.put_join_pending(&row(1, 30)).unwrap();
    store.put_join_pending(&row(2, 31)).unwrap();
    // A repeated presentation is insert-only: it cannot reopen a decided row.
    store.set_join_pending_state(&room, &key(1), 1).unwrap();
    store.put_join_pending(&row(1, 30)).unwrap();
    assert_eq!(
        store.join_pending(&room, &key(1)).unwrap().unwrap().state,
        1
    );

    let rows = store.join_pending_for_token(&room, &token).unwrap();
    assert_eq!(rows.len(), 2, "both presentations of one token are kept");
    assert_eq!(rows[0].requester, key(30));
    assert_eq!(rows[1].state, 0);

    // The table is per room: the same request id in another room is separate.
    assert!(store.join_pending(&key(22), &key(1)).unwrap().is_none());
    assert_eq!(store.load_join_pending().unwrap().len(), 2);
}

#[test]
fn join_pending_room_returns_only_that_rooms_rows() {
    let (_dir, store) = db();
    let room = key(25);
    let other = key(26);
    let row = |id: u8, room_id: [u8; 32], created_at: u64, state: u64| JoinPending {
        room_id,
        request_id: key(id),
        token_hash: key(27),
        requester: key(50 + id),
        profile_raw: b"self-signed".to_vec(),
        created_at,
        state,
    };

    store.put_join_pending(&row(1, room, 300, 0)).unwrap();
    store.put_join_pending(&row(2, room, 100, 1)).unwrap();
    store.put_join_pending(&row(3, other, 200, 0)).unwrap();

    let rows = store.join_pending_room(&room).unwrap();
    assert_eq!(rows.len(), 2, "other rooms are not leaked");
    assert_eq!(
        rows.iter().map(|r| r.request_id).collect::<Vec<_>>(),
        vec![key(2), key(1)],
        "oldest first, decided rows included"
    );
    assert_eq!(rows[0].state, 1);
    assert_eq!(rows[1].profile_raw, b"self-signed");

    assert!(store.join_pending_room(&key(28)).unwrap().is_empty());
    assert_eq!(store.join_pending_room(&other).unwrap().len(), 1);
}

#[test]
fn prune_join_pending_removes_only_decided_rows_before_cutoff() {
    let (_dir, store) = db();
    let room = key(23);
    let row = |request: u8, created_at: u64, state: u64| JoinPending {
        room_id: room,
        request_id: key(request),
        token_hash: key(24),
        requester: key(40 + request),
        profile_raw: b"self-signed".to_vec(),
        created_at,
        state,
    };

    // One undecided row and three decided rows, two of them old.
    store.put_join_pending(&row(1, 100, 0)).unwrap();
    store.put_join_pending(&row(2, 100, 1)).unwrap();
    store.put_join_pending(&row(3, 200, 2)).unwrap();
    store.put_join_pending(&row(4, 2_000, 1)).unwrap();

    assert_eq!(store.prune_join_pending(1_000).unwrap(), 2);
    // Pending rows survive regardless of age: they still await the log.
    assert!(store.join_pending(&room, &key(1)).unwrap().is_some());
    assert!(store.join_pending(&room, &key(2)).unwrap().is_none());
    assert!(store.join_pending(&room, &key(3)).unwrap().is_none());
    assert!(
        store.join_pending(&room, &key(4)).unwrap().is_some(),
        "decided but newer than the cutoff"
    );
    assert_eq!(store.load_join_pending().unwrap().len(), 2);

    // A second pass is a no-op.
    assert_eq!(store.prune_join_pending(1_000).unwrap(), 0);
}

#[test]
fn credentials_expire_with_grace() {
    let (_dir, store) = db();
    let member = key(1);
    store
        .put_attachment(&member, &key(2), 1_000, b"att")
        .unwrap();
    store.put_redirect(&key(3), 1_000, b"redir").unwrap();
    assert_eq!(store.load_attachments().unwrap(), vec![b"att".to_vec()]);
    assert_eq!(store.load_redirects().unwrap(), vec![b"redir".to_vec()]);

    // Within the 7-day grace nothing is deleted.
    let retention = Retention::default();
    store.cleanup(1_000 + 5 * DAY, &retention).unwrap();
    assert_eq!(store.load_attachments().unwrap().len(), 1);

    let stats = store.cleanup(1_000 + 8 * DAY, &retention).unwrap();
    assert_eq!(stats.attachments, 1);
    assert_eq!(stats.redirects, 1);
}

#[test]
fn peers_keep_their_first_seen_time_and_expire_idle() {
    let (_dir, store) = db();
    let ap = key(5);
    store.put_peer(&ap, Some(b"hint-1"), 100, 100).unwrap();
    store.put_peer(&ap, Some(b"hint-2"), 999, 200).unwrap();
    assert_eq!(
        store.load_peers().unwrap(),
        vec![PeerRecord {
            ap_id: ap,
            hint: Some(b"hint-2".to_vec())
        }]
    );
    // A later hint update refreshes `updated_at`; retention reads that, not the
    // first-seen time we keep for display.
    store.touch_peer(&ap, 300).unwrap();

    let retention = Retention {
        peers_idle_days: 180,
        ..Retention::default()
    };
    let stats = store.cleanup(300 + 181 * DAY, &retention).unwrap();
    assert_eq!(stats.peers, 1);
    assert!(store.load_peers().unwrap().is_empty());

    store.put_peer(&key(6), None, 1, 1).unwrap();
    store.delete_peer(&key(6)).unwrap();
    assert!(store.load_peers().unwrap().is_empty());
}

#[test]
fn open_invites_count_uses_and_expire() {
    let (_dir, store) = db();
    let nonce = key(7);
    assert_eq!(store.consume_invite(&nonce, 2, 1_000, 500).unwrap(), 1);
    assert_eq!(store.consume_invite(&nonce, 2, 1_000, 501).unwrap(), 2);
    assert!(matches!(
        store.consume_invite(&nonce, 2, 1_000, 502),
        Err(ao_storage::Error::Quota)
    ));
    assert!(matches!(
        store.consume_invite(&key(8), 0, 1_000, 1_001),
        Err(ao_storage::Error::Quota)
    ));

    // Expired invite rows are pruned; the counter is not reused.
    store.cleanup(1_001, &Retention::default()).unwrap();
    assert_eq!(store.consume_invite(&nonce, 2, 2_000, 1_002).unwrap(), 1);
}

#[test]
fn meta_round_trips_bytes() {
    let (_dir, store) = db();
    assert_eq!(store.meta("own_hint").unwrap(), None);
    store.set_meta("own_hint", b"\x01\x02").unwrap();
    store.set_meta("own_hint", b"\x03").unwrap();
    assert_eq!(store.meta("own_hint").unwrap(), Some(vec![3]));
}

#[test]
fn vacuum_runs_at_most_once_per_window() {
    let (_dir, store) = db();
    let retention = Retention::default();
    assert!(store.maybe_vacuum(1_000, &retention).unwrap());
    assert!(!store.maybe_vacuum(1_000 + 10 * DAY, &retention).unwrap());
    assert!(store.maybe_vacuum(1_000 + 31 * DAY, &retention).unwrap());
}

#[test]
fn sqlite_rejects_updating_a_stored_event() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ap.db");
    let store = SqliteStorage::open(&path).unwrap();
    store
        .append_event(&key(1), &key(2), 0, &key(3), b"x", 1)
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    let err = conn
        .execute("UPDATE events SET raw = ?1", ["y"])
        .unwrap_err();
    assert!(err.to_string().contains("append-only"));
}
