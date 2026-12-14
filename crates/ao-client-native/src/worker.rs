//! Single-owner command worker and the read-only snapshot it publishes.
//!
//! `Client` is synchronous and owns a network transport, so calling it from a
//! UI thread — or from several threads behind one mutex — makes every read wait
//! for whatever network call happens to be in flight. This module fixes that
//! shape: exactly one thread owns the `Client` and runs every command that
//! mutates state or touches the network; readers never touch the client at all,
//! they read a snapshot published after each job.
//!
//! * one `Sender<Job>` per worker, jobs run in submission order;
//! * `submit` blocks the caller (the Tauri shell calls it from a blocking pool
//!   thread) and returns the job's typed result;
//! * a job that returns is followed by one snapshot rebuild, so a reader sees
//!   the effect of the last completed command and never a half-applied one
//!   (jobs are serialised, but a reader could still interleave mid-job without
//!   the rebuild hook);
//! * if the worker thread dies, `submit` fails cleanly and reads keep serving
//!   the last snapshot.
//!
//! No Tauri, no threads-per-command, no hidden timers: the desktop shell owns
//! the scheduling, this module owns the ownership rule.

use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use ao_client_core::host::Key32;
use ao_client_core::Client;

/// A typed reply boxed so jobs of different result types can share one channel.
type Reply = Result<Box<dyn Any + Send>, String>;

/// One queued command plus the channel its result goes back on. The result is
/// sent *after* the snapshot rebuild, so a caller that waits for `submit` sees
/// its own effect in the next `snapshot()` call.
struct Job {
    run: Box<dyn FnOnce(&mut Client) -> Reply + Send>,
    reply: Sender<Reply>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvatarSnapshot {
    pub object_hash: [u8; 32],
    pub mime: String,
    pub size: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentitySnapshot {
    pub address: String,
    pub member: [u8; 32],
    pub device: [u8; 32],
    pub display_name: String,
    pub avatar: Option<AvatarSnapshot>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContactSnapshot {
    pub member: Key32,
    pub display_name: String,
    pub avatar: Option<AvatarSnapshot>,
    pub endpoints: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomSnapshot {
    pub room_id: Key32,
    /// The room's shared name (§6.1 misc key 2). Empty when unnamed; the UI is
    /// free to fall back, but the toast title needs it without a worker round-trip.
    pub name: String,
    pub epoch: u64,
    pub archived: bool,
    pub owner: Key32,
    pub owner_is_me: bool,
    pub members: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HomeApSnapshot {
    pub hint: Vec<u8>,
    pub ap_id: Option<Key32>,
}

/// Everything the read side of the IPC surface needs, in one immutable value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub identity: IdentitySnapshot,
    pub contacts: Vec<ContactSnapshot>,
    pub rooms: Vec<RoomSnapshot>,
    pub outbox_len: u64,
    pub home_aps: Vec<HomeApSnapshot>,
}

/// Build a snapshot from a client. Best effort per section: a failing section
/// keeps whatever the caller already had instead of blanking the whole view.
fn fill(client: &mut Client, out: &mut Snapshot) {
    let own_profile = client.profile().ok().flatten();
    out.identity = IdentitySnapshot {
        address: client.address(),
        member: client.member(),
        device: client.device_id(),
        display_name: own_profile
            .as_ref()
            .map(|p| p.display_name.clone())
            .unwrap_or_else(|| client.display_name().to_owned()),
        avatar: own_profile
            .as_ref()
            .and_then(|p| p.avatar.as_ref())
            .map(|a| AvatarSnapshot {
                object_hash: a.object_hash,
                mime: a.mime.clone(),
                size: a.size,
            }),
    };

    if let Ok(list) = client.contacts() {
        out.contacts = list
            .into_iter()
            .map(|c| ContactSnapshot {
                member: c.member,
                display_name: c.display_name().to_owned(),
                avatar: c.avatar().map(|a| AvatarSnapshot {
                    object_hash: a.object_hash,
                    mime: a.mime.clone(),
                    size: a.size,
                }),
                endpoints: c.card.home_ap_endpoints.len(),
            })
            .collect();
    }

    if let Ok(rows) = client.rooms() {
        let me = client.member();
        out.rooms = rows
            .into_iter()
            .filter_map(|row| {
                let treaty = ao_core::treaty::Treaty::from_bytes(&row.treaty_raw).ok()?;
                Some(RoomSnapshot {
                    room_id: row.room_id,
                    name: treaty.room_name().to_owned(),
                    epoch: row.epoch,
                    archived: row.archived.is_some(),
                    owner: treaty.owner,
                    owner_is_me: treaty.owner == me,
                    members: treaty.members.len(),
                })
            })
            .collect();
    }

    out.outbox_len = client.outbox_len().unwrap_or(out.outbox_len);

    if let Ok(hints) = client.home_aps() {
        out.home_aps = hints
            .into_iter()
            .map(|hint| HomeApSnapshot {
                ap_id: ao_core::hint::EndpointHint::from_bytes(&hint)
                    .ok()
                    .map(|h| h.id),
                hint,
            })
            .collect();
    }
}

/// Owner of one [`Client`]. Cheap to clone through `Arc`; `submit` is the only
/// way to touch the client.
pub struct Worker {
    // `mpsc::Sender` is `Send` but not `Sync`; the shell shares the worker
    // behind an `Arc`, so the sender sits behind a short-lived mutex. The lock
    // is only held to enqueue, never while a job runs.
    tx: Mutex<Sender<Job>>,
    snapshot: Arc<RwLock<Snapshot>>,
}

impl Worker {
    /// Start the worker thread. It runs until the process exits or the owning
    /// `Worker` (and every clone) is dropped and the channel closes.
    pub fn spawn(mut client: Client) -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        // First snapshot synchronously: the very first UI poll must not race
        // the worker thread's start-up.
        let mut first = Snapshot::default();
        fill(&mut client, &mut first);
        let snapshot = Arc::new(RwLock::new(first));
        let publish = snapshot.clone();
        thread::Builder::new()
            .name("ao-client-worker".into())
            .spawn(move || run(client, rx, publish))
            .expect("spawn client worker");
        Self {
            tx: Mutex::new(tx),
            snapshot,
        }
    }

    /// The current published state. Never blocks on the client, so it is safe
    /// from any UI thread while a pull is in flight.
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Run one command on the owner thread and wait for its result.
    ///
    /// Callers are the Tauri commands, executed from a blocking pool: a command
    /// therefore waits for earlier commands (that is the serialisation the
    /// client needs) but never blocks a snapshot read.
    pub fn submit<T, F>(&self, job: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&mut Client) -> Result<T, String> + Send + 'static,
    {
        let (reply_tx, reply_rx) = mpsc::channel::<Reply>();
        let job = Job {
            run: Box::new(move |client| {
                job(client).map(|value| Box::new(value) as Box<dyn Any + Send>)
            }),
            reply: reply_tx,
        };
        self.tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(job)
            .map_err(|_| "client worker is not running".to_string())?;
        match reply_rx.recv() {
            Ok(Ok(value)) => value
                .downcast::<T>()
                .map(|v| *v)
                .map_err(|_| "client worker returned a different type".to_string()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("client worker dropped the command".to_string()),
        }
    }
}

fn run(mut client: Client, rx: Receiver<Job>, snapshot: Arc<RwLock<Snapshot>>) {
    while let Ok(job) = rx.recv() {
        let out = (job.run)(&mut client);
        // Rebuild before replying: the command's caller resumes knowing the
        // snapshot already reflects it.
        let mut next = Snapshot::default();
        fill(&mut client, &mut next);
        *snapshot.write().unwrap_or_else(|e| e.into_inner()) = next;
        let _ = job.reply.send(out);
    }
}

/// Exponential retry delay for the background tick/pull loop.
///
/// `min` on success, doubling on failure up to `max`. The desktop loop sleeps
/// this long between maintenance passes; on a network outage the passes get
/// rarer instead of piling up, and the first success returns to the min.
#[derive(Clone, Debug)]
pub struct Backoff {
    min: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    pub fn new(min: Duration, max: Duration) -> Self {
        Self {
            min,
            max,
            next: min,
        }
    }

    /// The delay to sleep before the next attempt, then advance.
    pub fn advance(&mut self) -> Duration {
        let delay = self.next;
        self.next = (self.next * 2).min(self.max);
        delay
    }

    /// Record an attempt's outcome; `true` resets to the minimum.
    pub fn settle(&mut self, ok: bool) -> Duration {
        self.next = if ok {
            self.min
        } else {
            (self.next * 2).min(self.max)
        };
        self.next
    }

    pub fn current(&self) -> Duration {
        self.next
    }
}

/// Guard that keeps background maintenance from overlapping itself.
///
/// The worker serialises jobs anyway, but a second scheduler pass queued behind
/// a slow pull would make the client pull twice for one tick. `run_once` claims
/// the flag before submitting and releases it afterwards; a pass that finds the
/// flag taken returns `Ok(false)` and does nothing.
#[derive(Clone, Debug, Default)]
pub struct Maintenance {
    in_flight: Arc<AtomicBool>,
}

impl Maintenance {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when a maintenance pass is currently queued or running.
    pub fn in_flight(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Run `job` on the worker unless another pass is in flight.
    ///
    /// `Ok(None)` means a pass was already running and this call did nothing;
    /// `Ok(Some(value))` carries the job's result (a maintenance pass returns
    /// the events the host should surface plus whether the pull succeeded).
    pub fn run_once<R, F>(&self, worker: &Worker, job: F) -> Result<Option<R>, String>
    where
        R: Send + 'static,
        F: FnOnce(&mut Client) -> Result<R, String> + Send + 'static,
    {
        if self.in_flight.swap(true, Ordering::SeqCst) {
            return Ok(None);
        }
        let result = worker.submit(job);
        self.in_flight.store(false, Ordering::SeqCst);
        result.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_client() -> Client {
        use ao_client_memory::{
            CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
        };
        let ks = MemKeystore::new();
        ks.preload("identity", &[7u8; 32]);
        ks.preload("device", &[0x87u8; 32]);
        Client::open(ao_client_core::Deps {
            storage: Arc::new(MemStorage::new()),
            keystore: Arc::new(ks),
            transport: Arc::new(MemTransport::new()),
            clock: Arc::new(FixedClock::new(1_700_000_000)),
            random: Arc::new(CounterRandom::new()),
            objects: Arc::new(MemObjects::new()),
        })
        .expect("client")
    }

    #[test]
    fn backoff_doubles_to_the_cap_and_resets_on_success() {
        let mut b = Backoff::new(Duration::from_secs(2), Duration::from_secs(30));
        assert_eq!(b.current(), Duration::from_secs(2));
        assert_eq!(b.settle(false), Duration::from_secs(4));
        assert_eq!(b.settle(false), Duration::from_secs(8));
        assert_eq!(b.settle(false), Duration::from_secs(16));
        assert_eq!(b.settle(false), Duration::from_secs(30), "capped");
        assert_eq!(b.settle(false), Duration::from_secs(30), "stays capped");
        assert_eq!(b.settle(true), Duration::from_secs(2), "success resets");
    }

    #[test]
    fn maintenance_passes_do_not_overlap() {
        use std::sync::Barrier;
        let worker = Arc::new(Worker::spawn(test_client()));
        let maintenance = Maintenance::new();
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let worker = worker.clone();
            let maintenance = maintenance.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                maintenance.run_once(&worker, |_c| {
                    thread::sleep(Duration::from_millis(200));
                    Ok(())
                })
            }));
        }
        let ran: Vec<bool> = handles
            .into_iter()
            .map(|h| h.join().expect("thread").expect("run_once").is_some())
            .collect();
        assert_eq!(
            ran.iter().filter(|r| **r).count(),
            1,
            "exactly one pass runs while the other is skipped: {ran:?}"
        );
        assert!(!maintenance.in_flight(), "flag released afterwards");
    }

    #[test]
    fn advance_walks_the_same_sequence() {
        let mut b = Backoff::new(Duration::from_secs(2), Duration::from_secs(30));
        let seq: Vec<u64> = (0..7).map(|_| b.advance().as_secs()).collect();
        assert_eq!(seq, vec![2, 4, 8, 16, 30, 30, 30]);
        b.settle(true);
        assert_eq!(b.advance(), Duration::from_secs(2));
    }
}
