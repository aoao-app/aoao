//! Diagnostic repro for "network jitter freezes the desktop UI".
//!
//! These tests do not change the client's public API. They inject a
//! `Transport` whose `pull` sleeps — a black-holed packet: neither success nor
//! error, exactly what a half-open connection looks like while the OS TCP
//! stack is still retrying — and then drive `Client` the same way
//! `crates/ao-client-desktop/src/main.rs` does:
//!
//! * one `Arc<Mutex<Client>>` shared by everything,
//! * a background thread that locks it and runs `tick` + `pull` (main.rs:925),
//! * "UI" threads that lock it to read (`list_contacts`, `outbox_len`, …).
//!
//! Run with:
//!   cargo test -p ao-client-memory --test jitter_freeze -- --test-threads=1 --nocapture
//!
//! What it establishes, in the client-core layer alone:
//!   1. a UI read cannot proceed while one `pull` is in flight: its wait time
//!      equals the remaining stall, because `pull` performs network I/O while
//!      the caller holds the lock;
//!   2. staggered pollers (5 s UI refresh) do not shorten the wait — they all
//!      release at once when the pull finishes, i.e. they queue, they do not
//!      drop;
//!   3. a second ticker cannot overlap the first pull: it blocks on the same
//!      lock, so the tick period silently becomes `stall + sleep`, and the
//!      client issues no parallel pulls (the failure mode is latency, not
//!      duplicated load).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ao_client_core::host::{Endpoint, PullPage, PushReply, RoomAck, Transport, TransportResult};
use ao_client_core::{Client, Deps};
use ao_client_memory::{
    CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
use ao_core::identity::DeviceCert;
use ao_core::wire::{
    BlobGet, BlobReply, Credential, CredentialReply, PeerQuery, PendingJoins, PendingJoinsReply,
    Pull, PullAck, Push, RoomHead, RoomHeadReply, RoomPull, RoomPush, TypingNotice,
};

const NOW: u64 = 1_700_000_000;

/// `MemTransport` plus a stall inside `pull`: the call consumes wall-clock time
/// and returns nothing until the stall elapses. Every other method is a plain
/// delegate, so the client sees an ordinary, healthy access point.
struct StallingTransport {
    inner: MemTransport,
    stall: Duration,
    /// Times `pull` was entered at the transport layer.
    entered: AtomicUsize,
    /// Times `pull_ack` was entered at the transport layer.
    acks: AtomicUsize,
    /// Pulls currently inside the transport.
    in_flight: AtomicUsize,
    /// High-water mark of concurrent pulls seen by the transport.
    max_in_flight: AtomicUsize,
}

impl StallingTransport {
    fn new(stall: Duration) -> Self {
        Self {
            inner: MemTransport::new(),
            stall,
            entered: AtomicUsize::new(0),
            acks: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        }
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    fn acks(&self) -> usize {
        self.acks.load(Ordering::SeqCst)
    }

    fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }
}

impl Transport for StallingTransport {
    fn push(&self, ep: &Endpoint, cert: &DeviceCert, push: &Push) -> TransportResult<PushReply> {
        self.inner.push(ep, cert, push)
    }

    fn pull(&self, ep: &Endpoint, cert: &DeviceCert, pull: &Pull) -> TransportResult<PullPage> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        thread::sleep(self.stall);
        let out = self.inner.pull(ep, cert, pull);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        out
    }

    fn pull_ack(&self, ep: &Endpoint, cert: &DeviceCert, ack: &PullAck) -> TransportResult<u64> {
        self.acks.fetch_add(1, Ordering::SeqCst);
        self.inner.pull_ack(ep, cert, ack)
    }

    fn typing(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        notice: &TypingNotice,
    ) -> TransportResult<()> {
        self.inner.typing(ep, cert, notice)
    }

    fn room_push(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        push: &RoomPush,
    ) -> TransportResult<RoomAck> {
        self.inner.room_push(ep, cert, push)
    }

    fn room_pull(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        pull: &RoomPull,
    ) -> TransportResult<PullPage> {
        self.inner.room_pull(ep, cert, pull)
    }

    fn peer_query(&self, ep: &Endpoint, cert: &DeviceCert, q: &PeerQuery) -> TransportResult<bool> {
        self.inner.peer_query(ep, cert, q)
    }

    fn room_head(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        head: &RoomHead,
    ) -> TransportResult<RoomHeadReply> {
        self.inner.room_head(ep, cert, head)
    }

    fn credential(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        cred: &Credential,
    ) -> TransportResult<CredentialReply> {
        self.inner.credential(ep, cert, cred)
    }

    // Required by the `Transport` trait as of the pending-join work (§10.4).
    // Delegate only: this diagnostic never exercises the owner approval inbox.
    fn pending_joins(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        request: &PendingJoins,
    ) -> TransportResult<PendingJoinsReply> {
        self.inner.pending_joins(ep, cert, request)
    }

    fn join(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        join: &ao_core::wire::Join,
    ) -> TransportResult<ao_core::wire::JoinReply> {
        self.inner.join(ep, cert, join)
    }

    // Media paths (§9) are delegate-only here too: this diagnostic is about
    // lock contention on the pull path.
    fn blob_put(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        put: &ao_core::wire::BlobPut,
    ) -> TransportResult<()> {
        self.inner.blob_put(ep, cert, put)
    }

    fn blob_get(
        &self,
        ep: &Endpoint,
        cert: &DeviceCert,
        get: &BlobGet,
    ) -> TransportResult<BlobReply> {
        self.inner.blob_get(ep, cert, get)
    }

    fn fetch_url(&self, url: &str) -> TransportResult<Vec<u8>> {
        self.inner.fetch_url(url)
    }
}

/// A client with `ap_count` home access points and a stalling transport, plus
/// the single `Mutex<Client>` the desktop shell would own (`AppState`).
fn rig(stall: Duration, ap_count: usize) -> (Arc<Mutex<Client>>, Arc<StallingTransport>) {
    let transport = Arc::new(StallingTransport::new(stall));
    let storage = Arc::new(MemStorage::new());
    let ks = MemKeystore::new();
    ks.preload("identity", &[7u8; 32]);
    ks.preload("device", &[0x87u8; 32]);
    let mut client = Client::open(Deps {
        storage,
        keystore: Arc::new(ks),
        transport: transport.clone(),
        clock: Arc::new(FixedClock::new(NOW)),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .expect("client opens against the stalling transport");

    let aps: Vec<Vec<u8>> = (0..ap_count)
        .map(|i| format!("ap{i}").into_bytes())
        .collect();
    client.set_home_aps(&aps).expect("home aps");
    (Arc::new(Mutex::new(client)), transport)
}

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

/// Stall used by every test. `AO_STALL_MS=30000` reproduces the real
/// magnitude (a black-holed read that the transport never returns from); the
/// default keeps `cargo test` quick.
fn stall() -> Duration {
    let ms = std::env::var("AO_STALL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1200);
    Duration::from_millis(ms)
}

/// 1. UI read vs one in-flight pull: the read waits for the whole stall.
#[test]
fn ui_read_blocks_for_the_whole_in_flight_pull() {
    let stall = stall();
    let (lock, transport) = rig(stall, 1);

    let barrier = Arc::new(Barrier::new(2));
    let puller = {
        let lock = lock.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            let mut c = lock.lock().expect("client lock");
            let member = c.member();
            let started = Instant::now();
            let out = c.pull(member, NOW).expect("pull");
            (started.elapsed(), out.sources)
        })
    };
    barrier.wait();
    // Let the puller take the lock and enter the stalled transport read.
    thread::sleep(Duration::from_millis(150));

    let t0 = Instant::now();
    let (wait, contacts) = {
        let c = lock.lock().expect("client lock");
        let acquired = t0.elapsed();
        (acquired, c.contacts().expect("contacts").len())
    };
    let read_work = t0.elapsed() - wait;

    let (pull_took, sources) = puller.join().expect("puller");
    println!(
        "[1] one home AP, pull stall {} ms: pull took {} ms (sources={}); \
         UI read waited {} ms to take the lock, then read {} rows in {} ms; \
         pull entries at transport = {}",
        ms(stall),
        ms(pull_took),
        sources,
        ms(wait),
        contacts,
        ms(read_work),
        transport.entered()
    );

    assert_eq!(sources, 1, "pull reached exactly one access point");
    assert!(
        pull_took >= stall,
        "pull cannot be faster than the transport stall"
    );
    assert!(
        wait >= stall - Duration::from_millis(200),
        "UI read must wait for the remaining stall, waited {} ms",
        ms(wait)
    );
    assert!(
        read_work < Duration::from_millis(100),
        "the read itself is cheap; the cost is the lock, took {} ms",
        ms(read_work)
    );
}

/// 2. The 5 s UI poll queues behind the lock instead of being dropped.
#[test]
fn staggered_ui_polls_all_release_only_after_the_pull() {
    let stall = stall();
    let stagger = (stall / 10).max(Duration::from_millis(40));
    let (lock, _transport) = rig(stall, 1);

    let barrier = Arc::new(Barrier::new(2));
    let puller = {
        let lock = lock.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            let mut c = lock.lock().expect("client lock");
            let member = c.member();
            let started = Instant::now();
            c.pull(member, NOW).expect("pull");
            started.elapsed()
        })
    };
    barrier.wait();

    // Four "UI refreshes", one stagger apart — the shape of store.js's 5 s
    // timer, compressed so the test is quick. Each one only reads, and each one
    // is started while the pull still holds the lock.
    let mut pollers = Vec::new();
    for i in 0..4u64 {
        thread::sleep(stagger);
        let lock = lock.clone();
        pollers.push(thread::spawn(move || {
            let t0 = Instant::now();
            let c = lock.lock().expect("client lock");
            let waited = t0.elapsed();
            let read_work = Instant::now();
            let rows = c.contacts().expect("contacts").len();
            (i, waited, read_work.elapsed(), rows)
        }));
    }

    let pull_took = puller.join().expect("puller");
    let rows: Vec<(u64, Duration, Duration, usize)> = pollers
        .into_iter()
        .map(|p| p.join().expect("poller"))
        .collect();
    for (i, waited, read_work, rows) in &rows {
        println!(
            "[2] poll #{} waited {} ms for the lock, then read {} rows in {} ms",
            i,
            ms(*waited),
            rows,
            ms(*read_work)
        );
    }
    println!("[2] the pull holding the lock took {} ms", ms(pull_took));

    for (i, waited, read_work, _) in &rows {
        // The last poller starts `4 * stagger` after the pull began, so it can
        // only wait `stall - 4 * stagger`; anything shorter means it was not
        // queued behind the pull at all.
        let floor = stall
            .saturating_sub(stagger * 4)
            .saturating_sub(Duration::from_millis(150));
        assert!(
            *waited >= floor,
            "poll #{} should be queued behind the pull, waited only {} ms (floor {} ms)",
            i,
            ms(*waited),
            ms(floor)
        );
        assert!(
            *read_work < Duration::from_millis(100),
            "poll #{} read is cheap once it holds the lock ({} ms)",
            i,
            ms(*read_work)
        );
    }
}

/// 3. Two tickers cannot overlap: the second one blocks, so the effective tick
///    period becomes `stall + sleep` and the client never pulls in parallel.
#[test]
fn second_ticker_serializes_behind_the_first_pull() {
    let stall = stall();
    let (lock, transport) = rig(stall, 1);

    let barrier = Arc::new(Barrier::new(2));
    let first = {
        let lock = lock.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            let mut c = lock.lock().expect("client lock");
            let member = c.member();
            let started = Instant::now();
            c.pull(member, NOW).expect("pull");
            started.elapsed()
        })
    };
    barrier.wait();
    thread::sleep(Duration::from_millis(100));

    // Second ticker iteration: same shape as main.rs:930-934.
    let started = Instant::now();
    let wait = {
        let mut c = lock.lock().expect("client lock");
        let acquired = started.elapsed();
        let member = c.member();
        c.pull(member, NOW).expect("pull");
        acquired
    };
    let total = started.elapsed();
    let first_took = first.join().expect("first puller");

    println!(
        "[3] first pull {} ms; second ticker waited {} ms for the lock, \
         whole iteration {} ms; concurrent pulls seen by transport = {}",
        ms(first_took),
        ms(wait),
        ms(total),
        transport.max_in_flight()
    );

    assert_eq!(
        transport.max_in_flight(),
        1,
        "the mutex means pulls never overlap — they queue instead"
    );
    assert!(
        wait >= stall - Duration::from_millis(200),
        "second ticker must wait for the first pull, waited {} ms",
        ms(wait)
    );
    assert!(
        total >= stall + stall - Duration::from_millis(200),
        "effective tick iteration = stall + own pull"
    );
}

/// 4. Round trips per pull scale with home APs, and they are sequential:
///    `pull` then `pull_ack` per access point, all inside the same lock hold.
#[test]
fn pull_round_trips_are_sequential_per_home_ap() {
    let stall = Duration::from_millis(100);
    let (lock, transport) = rig(stall, 3);

    let mut c = lock.lock().expect("client lock");
    let member = c.member();
    let out = c.pull(member, NOW).expect("pull");
    drop(c);

    println!(
        "[4] 3 home APs, 100 ms per stalled call: pull applied={} sources={}; \
         transport saw {} pulls and {} pull-acks; \
         the hold was ≥ 6 × 100 ms = 600 ms",
        out.applied,
        out.sources,
        transport.entered(),
        transport.acks()
    );

    assert_eq!(out.sources, 3, "one pull round trip per home AP");
    assert_eq!(transport.entered(), 3, "3 PULL calls, one per home AP");
    assert_eq!(
        transport.acks(),
        3,
        "3 PULL_ACK calls, one per home AP — the second half of every hold"
    );
}
