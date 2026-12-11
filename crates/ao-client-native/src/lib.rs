//! Native host wiring: open a client backed by SQLite, iroh/HTTP and files.

pub mod keystore;
pub mod objects;
pub mod storage;
pub mod transport;
pub mod worker;

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ao_client_core::host::{Clock, Error as HostError, Keystore, Random};
use ao_client_core::{Client, Deps};
use ed25519_dalek::SigningKey;

pub use keystore::FileKeystore;
pub use objects::FileObjects;
pub use storage::SqliteClientStorage;
pub use transport::NativeTransport;
pub use worker::{Backoff, Snapshot, Worker};

/// Wall clock in unix seconds.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// OS random.
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&self, buf: &mut [u8]) {
        // Failure here means the OS entropy source is broken; the process
        // cannot produce safe keys, so panicking beats continuing.
        getrandom::fill(buf).expect("os randomness unavailable");
    }
}

#[derive(Debug)]
pub enum NativeError {
    Host(HostError),
    Client(ao_client_core::ClientError),
    Io(std::io::Error),
}

impl std::fmt::Display for NativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NativeError::Host(e) => write!(f, "{e}"),
            NativeError::Client(e) => write!(f, "{e}"),
            NativeError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for NativeError {}

impl From<HostError> for NativeError {
    fn from(e: HostError) -> Self {
        NativeError::Host(e)
    }
}

impl From<ao_client_core::ClientError> for NativeError {
    fn from(e: ao_client_core::ClientError) -> Self {
        NativeError::Client(e)
    }
}

impl From<std::io::Error> for NativeError {
    fn from(e: std::io::Error) -> Self {
        NativeError::Io(e)
    }
}

/// Open the client at `db_path` with keys under `keys_dir`. Seeds are created
/// on first run; the transport reuses the device key so §3.2 holds. Plaintext
/// media objects live in a `media/` directory beside the database.
pub fn open_native(db_path: &Path, keys_dir: &Path) -> Result<Client, NativeError> {
    let keystore = Arc::new(FileKeystore::open(keys_dir)?);
    let device_seed = ensure_seed(keystore.as_ref(), "device")?;
    let device = SigningKey::from_bytes(&device_seed);
    let transport = Arc::new(NativeTransport::new(&device)?);
    let storage = Arc::new(SqliteClientStorage::open(db_path)?);
    let media_dir = db_path.parent().unwrap_or(Path::new(".")).join("media");
    let objects = Arc::new(FileObjects::open(media_dir)?);
    Ok(Client::open(Deps {
        storage,
        keystore,
        transport,
        clock: Arc::new(SystemClock),
        random: Arc::new(OsRandom),
        objects,
    })?)
}

fn ensure_seed(keystore: &dyn Keystore, name: &str) -> Result<[u8; 32], NativeError> {
    if let Some(secret) = keystore.load(name)? {
        let bytes: [u8; 32] = secret
            .try_into()
            .map_err(|_| HostError::Corrupt(format!("{name} seed length")))?;
        return Ok(bytes);
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("os randomness unavailable");
    keystore.store(name, &seed)?;
    Ok(seed)
}
