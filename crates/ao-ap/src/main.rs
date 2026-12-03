//! ao-ap: one access point process.
//!
//! Configuration lives in a file, not in build args or environment knobs:
//!
//!   listen    = "0.0.0.0:7000"
//!   data_dir  = "/var/lib/ao"
//!   key_file  = "/var/lib/ao/ap.key"
//!
//! The key file is 32 bytes of hex; created with mode 0600 on first start.
//! Losing it means losing this access point's identity; rooms that delegated it
//! must rotate it out.
//!
//! Transport today is TCP with the §2.4 framing. iroh/QUIC replaces the socket
//! layer later without touching message shapes.

use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ao_core::identity::address;
use ao_runtime::{start_ap_with, ApHandle};
use ed25519_dalek::SigningKey;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

struct Config {
    listen: SocketAddr,
    data_dir: PathBuf,
    key_file: PathBuf,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--probe" {
        let ok = args[2]
            .parse::<SocketAddr>()
            .ok()
            .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(1)).ok())
            .is_some();
        std::process::exit(if ok { 0 } else { 1 });
    }

    let config_path = args
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(|| PathBuf::from("/etc/ao/ap.toml"));

    let config = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ao-ap: config {}: {e}", config_path.display());
            std::process::exit(2);
        }
    };

    let identity = match load_or_create_key(&config.key_file) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("ao-ap: key {}: {e}", config.key_file.display());
            std::process::exit(2);
        }
    };

    install_signal_handlers();

    let handle = match start_ap_with(
        identity,
        Some(config.listen),
        Some(config.data_dir.clone()),
        None,
    ) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("ao-ap: listen {}: {e}", config.listen);
            std::process::exit(1);
        }
    };

    println!("ao-ap listening on {}", handle.addr);
    println!("ao-ap address {}", address(&handle.ap_id));
    println!("ao-ap data {}", config.data_dir.display());

    wait_for_shutdown(handle);
}

fn wait_for_shutdown(handle: ApHandle) {
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("ao-ap stopping");
    handle.stop();
}

fn install_signal_handlers() {
    extern "C" fn on_signal(_: libc::c_int) {
        SHUTDOWN.store(true, Ordering::SeqCst);
    }
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
}

fn load_config(path: &Path) -> Result<Config, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut listen: Option<SocketAddr> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;

    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("expected key = value, got {line:?}"))?;
        let v = v.trim().trim_matches('"');
        match k.trim() {
            "listen" => listen = Some(v.parse().map_err(|_| format!("bad listen address {v:?}"))?),
            "data_dir" => data_dir = Some(PathBuf::from(v)),
            "key_file" => key_file = Some(PathBuf::from(v)),
            other => return Err(format!("unknown key {other:?}")),
        }
    }

    let data_dir = data_dir.ok_or("missing data_dir")?;
    Ok(Config {
        listen: listen.ok_or("missing listen")?,
        key_file: key_file.unwrap_or_else(|| data_dir.join("ap.key")),
        data_dir,
    })
}

fn load_or_create_key(path: &Path) -> Result<SigningKey, String> {
    if let Ok(text) = fs::read_to_string(path) {
        let hex = text.trim();
        if hex.len() != 64 {
            return Err(format!("expected 64 hex chars, got {}", hex.len()));
        }
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| "key is not hex".to_string())?;
        }
        return Ok(SigningKey::from_bytes(&bytes));
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("randomness: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, hex.as_bytes()))
        .map_err(|e| format!("write key: {e}"))?;
    // Belt and braces: mode is set at creation, re-assert in case of umask.
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(key)
}
