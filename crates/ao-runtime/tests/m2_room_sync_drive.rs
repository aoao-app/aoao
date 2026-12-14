//! AP-driven room reconciliation (§16 G8, §16 G11).
//!
//! Two access points hold the same room but different logs. One pass of the
//! scheduler compares the whole-range fingerprint over TCP, sees it differ and
//! catches up through ROOM_SYNC by cursor. Once the logs match, the next pass
//! compares fingerprints and pulls nothing.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ao_core::event::{Event, EVENT_VERSION};
use ao_core::hint::EndpointHint;
use ao_core::identity::DeviceCert;
use ao_core::treaty::{ApDecl, JoinPolicy, Member, Misc, Treaty};
use ao_runtime::ap_core::{HelloAuth, SyncState};
use ao_runtime::transport::{PullPage, PushOutcome, RoomAck, TcpWire, Wire};
use ao_runtime::wire::{
    Credential, CredentialReply, PeerQuery, PendingJoins, PendingJoinsReply, Pull, PullAck, Push,
    Reconcile, ReconcileReply, RoomHead, RoomHeadReply, RoomPull, RoomPush, RoomSync,
    RoomSyncReply, TypingNotice,
};
use ao_runtime::{start_ap_with, sync_pass, ApCore, ApHandle};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn genesis(owner: &SigningKey, aps: &[[u8; 32]]) -> Treaty {
    let owner_id = id(owner);
    let mut treaty = Treaty {
        version: 0,
        room_id: [0; 32],
        owner: owner_id,
        epoch: 0,
        members: vec![Member {
            identity: owner_id,
            role: 0,
            joined_at: NOW,
            invited_by: owner_id,
        }],
        access_points: aps
            .iter()
            .map(|ap| ApDecl {
                ap_id: *ap,
                announcement_id: [0; 32],
            })
            .collect(),
        join_policy: JoinPolicy {
            mode: 2,
            approvers: Vec::new(),
            link_ttl: 86_400,
            max_pending: 8,
            apply_ttl: 86_400,
            on_close: 0,
        },
        orgs: Vec::new(),
        misc: Misc {
            media_threshold_bytes: 64 * 1024 * 1024,
            report_recipients: Vec::new(),
            name: String::new(),
        },
        sig: [0; 64],
    };
    treaty.seal_genesis().unwrap();
    treaty.sign(owner).unwrap();
    treaty
}

fn message(identity: &SigningKey, device: &SigningKey, room_id: [u8; 32], seq: u64) -> Vec<u8> {
    let mut cert = DeviceCert {
        identity_pub: id(identity),
        device_pub: id(device),
        scope: 0,
        not_before: 0,
        not_after: u64::MAX,
        sig: [0; 64],
    };
    cert.sign(identity).unwrap();
    let mut event = Event {
        version: EVENT_VERSION,
        writer: id(device),
        seq,
        parents: Vec::new(),
        kind: 0,
        payload: vec![seq as u8; 4],
        client_time: NOW,
        scope: room_id,
        device_cert: cert.to_bytes().unwrap(),
        sig: [0; 64],
    };
    event.sign(device).unwrap();
    event.to_bytes().unwrap()
}

fn start(seed: u8) -> ApHandle {
    let handle = start_ap_with(key(seed), None, None, Some(NOW)).expect("access point");
    // The TCP harness starts a bare core; the access point still needs its own
    // signing identity to stamp events and to reconcile with a certificate.
    handle
        .core()
        .lock()
        .unwrap()
        .set_identity(key(seed))
        .expect("identity");
    handle
}

fn push(core: &Arc<Mutex<ApCore>>, treaty: &Treaty, events: Vec<Vec<u8>>) {
    let auth = HelloAuth {
        writer: id(&key(90)),
        identity: id(&key(9)),
    };
    core.lock()
        .unwrap()
        .room_push(
            &auth,
            &RoomPush {
                room_id: treaty.room_id,
                treaty: Some(treaty.to_bytes().unwrap()),
                events,
            },
        )
        .expect("owner may push the room");
}

fn hint(ap_id: [u8; 32], addr: SocketAddr) -> EndpointHint {
    EndpointHint {
        version: 0,
        id: ap_id,
        addrs: vec![addr.to_string()],
        http: Vec::new(),
        issued_at: NOW,
        expires_at: NOW + 86_400,
        retention: None,
        sig: [0; 64],
    }
}

fn fingerprint(core: &Arc<Mutex<ApCore>>, room_id: &[u8; 32]) -> [u8; 16] {
    core.lock()
        .unwrap()
        .room_fingerprint(room_id)
        .expect("room known")
}

fn log_len(core: &Arc<Mutex<ApCore>>, room_id: &[u8; 32]) -> usize {
    core.lock()
        .unwrap()
        .rooms()
        .get(room_id)
        .expect("room known")
        .sync_since(&[])
        .len()
}

fn room_entries(core: &Arc<Mutex<ApCore>>, room_id: &[u8; 32]) -> Vec<ao_core::rbsr::Key> {
    core.lock()
        .unwrap()
        .rooms()
        .get(room_id)
        .expect("room known")
        .index()
        .entries()
        .iter()
        .map(|e| e.key)
        .collect()
}

/// Delegating wire that counts ROOM_SYNC round trips, so a test can tell an
/// equal-fingerprint pass from one that actually pulled events.
struct CountingWire {
    inner: TcpWire,
    probes: AtomicUsize,
    syncs: AtomicUsize,
}

impl CountingWire {
    fn new() -> Self {
        Self {
            inner: TcpWire::new(),
            probes: AtomicUsize::new(0),
            syncs: AtomicUsize::new(0),
        }
    }
}

impl Wire for CountingWire {
    fn push(&self, endpoint: &[u8], cert: &DeviceCert, push: &Push) -> io::Result<PushOutcome> {
        self.inner.push(endpoint, cert, push)
    }

    fn pull(&self, endpoint: &[u8], cert: &DeviceCert, pull: &Pull) -> io::Result<PullPage> {
        self.inner.pull(endpoint, cert, pull)
    }

    fn pull_ack(&self, endpoint: &[u8], cert: &DeviceCert, ack: &PullAck) -> io::Result<u64> {
        self.inner.pull_ack(endpoint, cert, ack)
    }

    fn typing(&self, endpoint: &[u8], cert: &DeviceCert, notice: &TypingNotice) -> io::Result<()> {
        self.inner.typing(endpoint, cert, notice)
    }

    fn room_push(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> io::Result<RoomAck> {
        self.inner.room_push(endpoint, cert, push)
    }

    fn room_pull(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> io::Result<PullPage> {
        self.inner.room_pull(endpoint, cert, pull)
    }

    fn room_head(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> io::Result<RoomHeadReply> {
        self.inner.room_head(endpoint, cert, head)
    }

    fn reconcile(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &Reconcile,
    ) -> io::Result<ReconcileReply> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.inner.reconcile(endpoint, cert, req)
    }

    fn room_sync(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        req: &RoomSync,
    ) -> io::Result<RoomSyncReply> {
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.inner.room_sync(endpoint, cert, req)
    }

    fn credential(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        cred: &Credential,
    ) -> io::Result<CredentialReply> {
        self.inner.credential(endpoint, cert, cred)
    }

    fn peer_query(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        query: &PeerQuery,
    ) -> io::Result<bool> {
        self.inner.peer_query(endpoint, cert, query)
    }

    fn pending_joins(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> io::Result<PendingJoinsReply> {
        self.inner.pending_joins(endpoint, cert, request)
    }

    fn join(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        join: &ao_core::wire::Join,
    ) -> io::Result<ao_core::wire::JoinReply> {
        self.inner.join(endpoint, cert, join)
    }

    fn blob_put(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        put: &ao_core::wire::BlobPut,
    ) -> io::Result<()> {
        self.inner.blob_put(endpoint, cert, put)
    }

    fn blob_get(
        &self,
        endpoint: &[u8],
        cert: &DeviceCert,
        get: &ao_core::wire::BlobGet,
    ) -> io::Result<ao_core::wire::BlobReply> {
        self.inner.blob_get(endpoint, cert, get)
    }
}

#[test]
fn one_pass_fills_a_lagging_access_point() {
    let a = start(1);
    let b = start(2);
    let treaty = genesis(&key(9), &[a.ap_id, b.ap_id]);
    let room_id = treaty.room_id;
    let a_core = a.core();
    let b_core = b.core();

    // A holds a page plus its own stamp; B knows the room and nothing else.
    push(
        &a_core,
        &treaty,
        (0..3)
            .map(|seq| message(&key(9), &key(90), room_id, seq))
            .collect(),
    );
    push(&b_core, &treaty, Vec::new());
    b_core.lock().unwrap().add_peer_hint(hint(a.ap_id, a.addr));

    assert_eq!(log_len(&a_core, &room_id), 4, "three events plus a stamp");
    assert_eq!(log_len(&b_core, &room_id), 0);
    assert_ne!(
        fingerprint(&a_core, &room_id),
        fingerprint(&b_core, &room_id)
    );

    let mut state = SyncState::new();
    sync_pass(&b_core, &TcpWire::new(), &mut state);

    // Every record A holds is now in B's log; the room had no events when B
    // published its own checkpoint (§7.3 skips an empty claim), so the two
    // logs are the same set and the whole-range fingerprints agree.
    for entry in room_entries(&a_core, &room_id) {
        assert!(
            b_core
                .lock()
                .unwrap()
                .rooms()
                .get(&room_id)
                .unwrap()
                .index()
                .get(&entry)
                .is_some(),
            "B lacks {entry:?}"
        );
    }
    assert_eq!(
        fingerprint(&b_core, &room_id),
        fingerprint(&a_core, &room_id),
        "the whole-range fingerprint converges in one pass"
    );
    assert_eq!(log_len(&b_core, &room_id), 4, "everything was pulled");
    let entry = state
        .get(&(room_id, a.ap_id))
        .expect("the target is tracked");
    assert_eq!(entry.delay, 0, "a success clears the backoff");
    assert_eq!(entry.due, NOW, "and is due on the next pass");
}

#[test]
fn equal_fingerprints_pull_nothing() {
    let a = start(1);
    let b = start(2);
    let treaty = genesis(&key(9), &[a.ap_id, b.ap_id]);
    let room_id = treaty.room_id;
    let a_core = a.core();
    let b_core = b.core();
    push(
        &a_core,
        &treaty,
        (0..2)
            .map(|seq| message(&key(9), &key(90), room_id, seq))
            .collect(),
    );
    push(&b_core, &treaty, Vec::new());
    b_core.lock().unwrap().add_peer_hint(hint(a.ap_id, a.addr));

    // First pass brings B level.
    let wire = CountingWire::new();
    let mut state = SyncState::new();
    sync_pass(&b_core, &wire, &mut state);
    assert_eq!(wire.syncs.load(Ordering::Relaxed), 1, "one catch-up pull");
    assert_eq!(log_len(&b_core, &room_id), 3, "two events plus a stamp");

    // Second pass: nothing is missing. B does record its own checkpoint claim
    // here (the log moved since the last publish, §7.3), so its log grows by
    // one local record — but no event is pulled from A.
    sync_pass(&b_core, &wire, &mut state);
    assert!(
        wire.probes.load(Ordering::Relaxed) >= 2,
        "fingerprints are still compared"
    );
    assert_eq!(
        wire.syncs.load(Ordering::Relaxed),
        1,
        "an equal fingerprint sends no events"
    );
    assert_eq!(
        log_len(&b_core, &room_id),
        4,
        "three records plus B's claim"
    );
}

#[test]
fn an_unreachable_target_backs_off() {
    let b = start(2);
    let treaty = genesis(&key(9), &[id(&key(1)), b.ap_id]);
    let room_id = treaty.room_id;
    let b_core = b.core();
    push(&b_core, &treaty, Vec::new());
    // Nothing listens on port 1, so both hint forms fail.
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    b_core
        .lock()
        .unwrap()
        .add_peer_hint(hint(id(&key(1)), dead));

    let mut state = SyncState::new();
    sync_pass(&b_core, &TcpWire::new(), &mut state);
    let entry = state
        .get(&(room_id, id(&key(1))))
        .expect("the target is tracked");
    assert_eq!(entry.delay, 60, "the first failure backs off to 60s");
    assert_eq!(entry.due, NOW + 60);

    // Nothing is due yet, so the next pass at the same clock touches no socket.
    let wire = CountingWire::new();
    sync_pass(&b_core, &wire, &mut state);
    assert_eq!(
        wire.probes.load(Ordering::Relaxed),
        0,
        "backoff skips the target"
    );
}

/// Multi-round drill-down (§8.2, §16 G11): a large divergent range is split at
/// the local median until the peer answers with id lists, so only the missing
/// records are pulled — not the whole log again.
#[test]
fn a_large_divergence_is_narrowed_by_drill_down() {
    let a = start(1);
    let b = start(2);
    let treaty = genesis(&key(9), &[a.ap_id, b.ap_id]);
    let room_id = treaty.room_id;
    let a_core = a.core();
    let b_core = b.core();

    // A holds 80 messages; B holds the first 40. Both stamped their own page,
    // so neither log is a prefix of the other.
    push(
        &a_core,
        &treaty,
        (0..80)
            .map(|seq| message(&key(9), &key(90), room_id, seq))
            .collect(),
    );
    push(
        &b_core,
        &treaty,
        (0..40)
            .map(|seq| message(&key(9), &key(90), room_id, seq))
            .collect(),
    );
    b_core.lock().unwrap().add_peer_hint(hint(a.ap_id, a.addr));

    let a_keys = room_entries(&a_core, &room_id);
    let b_keys = room_entries(&b_core, &room_id);
    let missing = a_keys.iter().filter(|key| !b_keys.contains(key)).count();
    assert!(missing > 0, "the test starts from a real divergence");

    b_core.lock().unwrap().publish_checkpoints(true);
    let before = log_len(&b_core, &room_id);
    let wire = CountingWire::new();
    let mut state = SyncState::new();
    sync_pass(&b_core, &wire, &mut state);
    assert!(
        wire.probes.load(Ordering::Relaxed) < 32,
        "drill-down must stay near O(log n) probes, not bisect empty key space"
    );

    // The drill-down names exactly the records B lacks, and the cursor pull
    // brings exactly those: local records plus the symmetric difference, no
    // full re-send of the shared prefix.
    assert_eq!(
        log_len(&b_core, &room_id),
        before + missing,
        "only the missing records were pulled"
    );
    for entry in &a_keys {
        assert!(
            b_core
                .lock()
                .unwrap()
                .rooms()
                .get(&room_id)
                .unwrap()
                .index()
                .get(entry)
                .is_some(),
            "B lacks {entry:?} after the drill-down"
        );
    }
}
