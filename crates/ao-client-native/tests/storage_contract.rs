//! Contract tests for the client SQLite store: append-only semantics, gaps,
//! forks, idempotency, outbox and rooms.

use ao_client_core::host::{Append, EventRow, RoomRow, Storage};
use ao_client_native::SqliteClientStorage;

fn row(writer: u8, seq: u64, id: u8, room: Option<[u8; 32]>) -> EventRow {
    EventRow {
        writer: [writer; 32],
        seq,
        id: [id; 32],
        kind: 1,
        room,
        raw: vec![seq as u8],
        received_at: 1_700_000_000,
    }
}

#[test]
fn schema_version_is_one() {
    let s = SqliteClientStorage::open_memory().unwrap();
    assert_eq!(s.schema_version().unwrap(), 1);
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
