//! The worker's ownership rule, without Tauri.
//!
//! These tests stand in for the desktop shell: they show that a snapshot read
//! is independent of a long network-bound command, that commands serialise, and
//! that a failure does not take the worker down. The shell's own scheduling
//! (2 s tick, exponential backoff) is exercised separately by `Backoff` tests.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ao_client_core::{Client, Deps};
use ao_client_memory::{
    CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
use ao_client_native::worker::Worker;

const NOW: u64 = 1_700_000_000;

fn client() -> Client {
    let storage = Arc::new(MemStorage::new());
    let ks = MemKeystore::new();
    ks.preload("identity", &[7u8; 32]);
    ks.preload("device", &[0x87u8; 32]);
    Client::open(Deps {
        storage,
        keystore: Arc::new(ks),
        transport: Arc::new(MemTransport::new()),
        clock: Arc::new(FixedClock::new(NOW)),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .expect("client opens")
}

#[test]
fn snapshot_reads_never_wait_for_a_network_bound_command() {
    let worker = Arc::new(Worker::spawn(client()));
    let address = worker.snapshot().identity.address;
    assert!(!address.is_empty(), "snapshot is published before any job");

    // A command that behaves like a pull against a black-holed access point:
    // it sleeps inside the client for far longer than a UI frame.
    let slow = {
        let worker = Arc::clone(&worker);
        thread::spawn(move || {
            worker.submit(|_c| {
                thread::sleep(Duration::from_millis(500));
                Ok::<_, String>("slow done")
            })
        })
    };

    // Let the slow job start before measuring.
    thread::sleep(Duration::from_millis(50));

    let mut worst = Duration::ZERO;
    for _ in 0..50 {
        let t0 = Instant::now();
        let snap = worker.snapshot();
        worst = worst.max(t0.elapsed());
        assert_eq!(snap.identity.address, address);
    }
    assert!(
        worst < Duration::from_millis(50),
        "a snapshot read must not queue behind the job, worst {worst:?}"
    );

    // A write submitted now waits for the slow job, in order, then runs.
    let started = Instant::now();
    let second = worker
        .submit(|c| Ok::<_, String>(c.address()))
        .expect("second command");
    assert_eq!(second, address);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "commands serialise: the second waited for the first, took {:?}",
        started.elapsed()
    );

    assert_eq!(slow.join().expect("slow thread").unwrap(), "slow done");
}

#[test]
fn snapshot_reflects_a_completed_profile_change() {
    let worker = Worker::spawn(client());
    assert_eq!(worker.snapshot().identity.display_name, "");

    worker
        .submit(|c| c.set_profile("新名字", None).map_err(|e| e.to_string()))
        .expect("set_profile");
    let snap = worker.snapshot();
    assert_eq!(snap.identity.display_name, "新名字");
    assert!(snap.identity.avatar.is_none());

    // A failed command changes nothing and leaves the worker usable.
    let err = worker
        .submit(|_c| Err::<(), String>("boom".into()))
        .unwrap_err();
    assert_eq!(err, "boom");
    assert_eq!(worker.snapshot().identity.display_name, "新名字");
}

/// `Client::pull` is `Ok` even when every home access point is unreachable; the
/// only signal is `PullOutcome::sources == 0`. The desktop maintenance loop
/// counts a pass as failed on exactly that value, so the semantics are pinned
/// here: `Ok` alone is not "online".
#[test]
fn pull_with_every_access_point_down_reports_zero_sources() {
    let transport = Arc::new(MemTransport::new());
    let keystore = MemKeystore::new();
    keystore.preload("identity", &[7u8; 32]);
    keystore.preload("device", &[0x87u8; 32]);
    let mut client = Client::open(Deps {
        storage: Arc::new(MemStorage::new()),
        keystore: Arc::new(keystore),
        transport: transport.clone(),
        clock: Arc::new(FixedClock::new(NOW)),
        random: Arc::new(CounterRandom::new()),
        objects: Arc::new(MemObjects::new()),
    })
    .expect("client opens");

    let locator = b"black-holed-access-point".to_vec();
    client
        .set_home_aps(std::slice::from_ref(&locator))
        .expect("home APs");
    transport.down(&locator);

    let member = client.member();
    let out = client
        .pull(member, NOW)
        .expect("an unreachable access point is not a pull error");
    assert_eq!(out.sources, 0, "no access point answered this pass");
    assert_eq!(out.applied, 0);

    // Control: once the same access point answers, the pass counts it. The
    // difference between the two calls is exactly the flag the shell reads.
    transport.up(&locator);
    let out = client.pull(member, NOW).expect("pull");
    assert_eq!(out.sources, 1, "a reachable access point is counted");
}
