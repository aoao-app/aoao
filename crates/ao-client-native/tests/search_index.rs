//! Message search across an upgrade and across sealed room bodies (§6 local
//! index): a store written before the index existed must be backfilled once,
//! and a room body must only be indexed once this client could open it.

use std::path::Path;
use std::sync::Arc;

use ao_client_core::client::KIND_MESSAGE;
use ao_client_core::host::{SessionKind, Storage};
use ao_client_core::{Client, Deps};
use ao_client_memory::{CounterRandom, FixedClock, MemKeystore, MemObjects, MemTransport};
use ao_client_native::SqliteClientStorage;
use ao_core::media::ContentPayload;
use ao_core::treaty::{
    ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
};

const NOW: u64 = 1_700_000_000;
const AP1: &[u8] = b"ap1";

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::new(NOW))
}

fn intro(a: &mut Client, b: &mut Client, now: u64) {
    let card_a = a.my_contact_card(now).unwrap();
    let card_b = b.my_contact_card(now).unwrap();
    a.add_contact(&card_b, now).unwrap();
    b.add_contact(&card_a, now).unwrap();
}

fn treaty_for(owner: [u8; 32], member: [u8; 32]) -> Treaty {
    Treaty {
        version: 0,
        room_id: [0; 32],
        owner,
        epoch: 0,
        members: vec![
            Member {
                identity: owner,
                role: ROLE_OWNER,
                joined_at: NOW,
                invited_by: owner,
            },
            Member {
                identity: member,
                role: ROLE_MEMBER,
                joined_at: NOW,
                invited_by: owner,
            },
        ],
        access_points: vec![ApDecl {
            ap_id: [0xa1; 32],
            announcement_id: [0; 32],
        }],
        join_policy: JoinPolicy {
            mode: JOIN_OPEN,
            approvers: vec![],
            link_ttl: 86_400,
            max_pending: 100,
            apply_ttl: 7 * 86_400,
            on_close: 0,
        },
        orgs: vec![],
        misc: Misc {
            media_threshold_bytes: 65_536,
            report_recipients: vec![],
            name: String::new(),
        },
        sig: [0; 64],
    }
}

/// A client whose host is the real SQLite store; `tag` seeds its identity the
/// way the scenario helpers do.
fn sqlite_client(
    path: &Path,
    tag: u8,
    transport: Arc<MemTransport>,
    clock: Arc<FixedClock>,
) -> (Client, Arc<SqliteClientStorage>) {
    let ks = MemKeystore::new();
    ks.preload("identity", &[tag; 32]);
    ks.preload("device", &[tag.wrapping_add(0x80); 32]);
    let store = Arc::new(SqliteClientStorage::open(path).unwrap());
    let client = Client::open(Deps {
        storage: store.clone(),
        keystore: Arc::new(ks),
        transport,
        clock,
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .unwrap();
    (client, store)
}

/// Downgrade a store to the schema just before search (v4) and drop the index,
/// as a database written by a build that predates search looks after an upgrade.
fn downgrade_before_search(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "DROP TRIGGER IF EXISTS message_index_ai;
         DROP TRIGGER IF EXISTS message_index_ad;
         DROP TABLE IF EXISTS message_index_fts;
         DROP TABLE IF EXISTS message_index;
         DROP INDEX IF EXISTS message_index_sent;
         DELETE FROM meta WHERE key = 'search.backfill';
         PRAGMA user_version = 4;",
    )
    .unwrap();
}

#[test]
fn upgraded_store_backfills_300_messages_and_mentions_search_after_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("client.db");
    let transport = Arc::new(MemTransport::new());
    let clock = clock();

    let (mut a, store) = sqlite_client(&db, 1, transport.clone(), clock.clone());
    // A peer to address direct messages to; its own store is irrelevant here.
    let (mut b, _bstore) = sqlite_client(&dir.path().join("peer.db"), 2, transport, clock.clone());
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    intro(&mut a, &mut b, NOW);
    assert_eq!(store.schema_version().unwrap(), 4);

    for i in 0..300u64 {
        a.send_text(b.member(), &format!("历史标记 {i} 你好世界"), NOW + 1 + i)
            .unwrap();
    }
    // The live index already holds them (ingest writes it), so a downgraded
    // database is what needs the replay.
    drop(a);
    drop(store);
    downgrade_before_search(&db);

    let (mut a2, store2) = sqlite_client(&db, 1, Arc::new(MemTransport::new()), clock);
    // Upgrading reinstalls the index over a fresh, empty table.
    assert_eq!(store2.schema_version().unwrap(), 4);
    let hits = a2.search_messages("标记 42", 10).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].kind, SessionKind::Contact);
    assert_eq!(hits[0].session_id, b.member());
    // Two Chinese characters: the LIKE path, and the message is older than the
    // window but still indexed from history.
    assert!(!a2.search_messages("你好", 200).unwrap().is_empty());
    // The newest-first order starts with the last message sent.
    let first = &a2.search_messages("历史标记", 200).unwrap()[0];
    assert!(first.snippet.contains("299"), "{:?}", first.snippet);
}

#[test]
fn backfill_runs_when_the_index_is_not_empty() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("client.db");
    let transport = Arc::new(MemTransport::new());
    let clock = clock();

    let (mut a, _store) = sqlite_client(&db, 1, transport.clone(), clock.clone());
    let (mut b, _bstore) = sqlite_client(&dir.path().join("peer.db"), 2, transport, clock.clone());
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    intro(&mut a, &mut b, NOW);
    for i in 0..300u64 {
        a.send_text(b.member(), &format!("历史标记 {i}"), NOW + 1 + i)
            .unwrap();
    }
    drop(a);
    drop(_store);

    // The old defect this guards against: a backfill trigger that tests "table
    // empty" would skip a store that already holds a freshly indexed row.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "DELETE FROM message_index;
         DELETE FROM meta WHERE key = 'search.backfill';
         INSERT INTO message_index(kind, session_id, event_id, text, sent_at)
         VALUES('contact', zeroblob(32), zeroblob(32), '别处的消息', 1);",
    )
    .unwrap();
    drop(conn);

    let (mut a2, _store2) = sqlite_client(&db, 1, Arc::new(MemTransport::new()), clock.clone());
    let hits = a2.search_messages("标记 42", 10).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(a2.search_messages("别处的消息", 10).unwrap().len(), 1);
}

#[test]
fn sealed_room_messages_are_indexed_only_when_opened() {
    let dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(MemTransport::new());
    let clock = clock();

    let (mut a, _sa) = sqlite_client(
        &dir.path().join("a.db"),
        7,
        transport.clone(),
        clock.clone(),
    );
    let (mut b, _sb) = sqlite_client(
        &dir.path().join("b.db"),
        8,
        transport.clone(),
        clock.clone(),
    );
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP1.to_vec()]).unwrap();
    intro(&mut a, &mut b, NOW);

    let room_id = a
        .create_room(treaty_for(a.member(), b.member()), &[AP1.to_vec()], NOW)
        .unwrap()
        .room_id;
    // b learns the room and the MLS group from the welcome.
    b.pull(a.member(), NOW).unwrap();
    assert!(b.has_group(&room_id));

    let body = ContentPayload::text("房间里的你好世界").to_bytes().unwrap();
    let sent = a.room_send(room_id, KIND_MESSAGE, body, NOW + 1).unwrap();
    let pulled = b.room_pull(room_id, NOW + 2).unwrap();
    assert_eq!(pulled.decrypted, 1);

    // The sender's own message never comes back through a pull; it is indexed
    // where it is sent.
    let own = a.search_messages("房间里的", 10).unwrap();
    assert_eq!(own.len(), 1, "{own:?}");
    assert_eq!(own[0].kind, SessionKind::Room);
    assert_eq!(own[0].session_id, room_id);
    assert_eq!(own[0].event_id, sent.event_id);

    // The receiver indexed the decrypted body under the same event id.
    let hits = b.search_messages("你好", 10).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].session_id, room_id);
    assert_eq!(hits[0].event_id, sent.event_id);

    // A client that holds the room but no group can store the ciphertext; it
    // must not index it and must not fail the search.
    let (mut c, _sc) = sqlite_client(&dir.path().join("c.db"), 9, transport, clock);
    c.set_home_aps(&[AP1.to_vec()]).unwrap();
    let raw = a
        .rooms()
        .unwrap()
        .into_iter()
        .find(|r| r.room_id == room_id)
        .unwrap()
        .treaty_raw;
    let treaty = Treaty::from_bytes(&raw).unwrap();
    c.register_room(&treaty, &[AP1.to_vec()]).unwrap();
    let pulled = c.room_pull(room_id, NOW + 3).unwrap();
    assert_eq!(pulled.decrypted, 0);
    assert!(c.search_messages("你好", 10).unwrap().is_empty());
    assert!(c.search_messages("房间里的", 10).unwrap().is_empty());
}
