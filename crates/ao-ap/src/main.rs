//! ao-ap: one access point process.
//!
//! Configuration lives in a file, not in build args or environment knobs:
//!
//!   transport = "iroh"            # "tcp" (harness) or "iroh" (QUIC)
//!   listen    = "0.0.0.0:7000"    # TCP, used when transport = "tcp"
//!   iroh_listen = "0.0.0.0:7000"  # UDP, used when transport = "iroh"
//!   health    = "127.0.0.1:7100"  # loopback TCP health port
//!   relay     = ["https://relay.example"]   # optional iroh relays
//!   data_dir  = "/var/lib/ao"
//!   key_file  = "/var/lib/ao/ap.key"
//!
//! The key file is 32 bytes of hex; created with mode 0600 on first start.
//! It is both the access point identity (ap_id) and the iroh endpoint secret,
//! so the transport address and the protocol identity are the same key.
//!
//! A relay is a transport facility (§1.4): it neither signs nor sees the
//! protocol. An operator may run a relay on the same host, or even in this
//! process, but the endpoint id stays the access point's own key and members
//! must never depend on a single relay for reachability.

use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ao_core::identity::address;
use ao_runtime::{start_ap_with, ApHandle, IrohAp};
use ed25519_dalek::SigningKey;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

struct Config {
    transport: String,
    listen: SocketAddr,
    iroh_listen: SocketAddr,
    health: SocketAddr,
    data_dir: PathBuf,
    key_file: PathBuf,
    relays: Vec<String>,
    attachments_file: Option<PathBuf>,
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
    spawn_health(config.health);

    match config.transport.as_str() {
        "tcp" => {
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
            println!("ao-ap transport tcp listening on {}", handle.addr);
            println!("ao-ap address {}", address(&handle.ap_id));
            if let Some(path) = &config.attachments_file {
                match handle.attach_file(path) {
                    Ok(n) => println!("ao-ap imported {n} attachments"),
                    Err(e) => eprintln!("ao-ap: attachments {}: {e}", path.display()),
                }
            }
            println!("ao-ap data {}", config.data_dir.display());
            wait_for_tcp(handle);
        }
        "iroh" => {
            let handle = match IrohAp::start(
                identity,
                Some(config.iroh_listen),
                &config.relays,
                Some(config.data_dir.clone()),
                None,
            ) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("ao-ap: iroh listen {}: {e}", config.iroh_listen);
                    std::process::exit(1);
                }
            };
            println!("ao-ap transport iroh listening on {}", config.iroh_listen);
            println!("ao-ap endpoint_id {}", handle.endpoint_id_hex());
            println!("ao-ap address {}", address(&handle.ap_id));
            for a in handle.direct_addrs() {
                println!("ao-ap direct {a}");
            }
            if !config.relays.is_empty() {
                println!("ao-ap relays {}", config.relays.join(","));
            }
            if let Some(path) = &config.attachments_file {
                match handle.attach_file(path) {
                    Ok(n) => println!("ao-ap imported {n} attachments"),
                    Err(e) => eprintln!("ao-ap: attachments {}: {e}", path.display()),
                }
            }
            println!("ao-ap data {}", config.data_dir.display());
            wait_for_iroh(handle);
        }
        other => {
            eprintln!("ao-ap: unknown transport {other:?}");
            std::process::exit(2);
        }
    }
}

fn wait_for_tcp(handle: ApHandle) {
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("ao-ap stopping");
    handle.stop();
}

fn wait_for_iroh(handle: IrohAp) {
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("ao-ap stopping");
    handle.stop();
}

/// Loopback TCP port that answers liveness probes for both transports.
fn spawn_health(addr: SocketAddr) {
    std::thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(addr) else {
            eprintln!("ao-ap: health bind {addr} failed");
            return;
        };
        for stream in listener.incoming() {
            drop(stream);
        }
    });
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
    let mut transport: Option<String> = None;
    let mut listen: Option<SocketAddr> = None;
    let mut iroh_listen: Option<SocketAddr> = None;
    let mut health: Option<SocketAddr> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut relays: Vec<String> = Vec::new();
    let mut attachments_file: Option<PathBuf> = None;

    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("expected key = value, got {line:?}"))?;
        let raw = v.trim();
        let v = raw.trim_matches('"');
        match k.trim() {
            "transport" => transport = Some(v.to_string()),
            "listen" => listen = Some(v.parse().map_err(|_| format!("bad listen address {v:?}"))?),
            "iroh_listen" => {
                iroh_listen = Some(
                    v.parse()
                        .map_err(|_| format!("bad iroh_listen address {v:?}"))?,
                )
            }
            "health" => health = Some(v.parse().map_err(|_| format!("bad health address {v:?}"))?),
            "data_dir" => data_dir = Some(PathBuf::from(v)),
            "key_file" => key_file = Some(PathBuf::from(v)),
            "relay" => relays = parse_array(raw)?,
            "attachments_file" => attachments_file = Some(PathBuf::from(v)),
            other => return Err(format!("unknown key {other:?}")),
        }
    }

    let data_dir = data_dir.ok_or("missing data_dir")?;
    Ok(Config {
        transport: transport.unwrap_or_else(|| "tcp".to_string()),
        listen: listen.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 7000))),
        iroh_listen: iroh_listen.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 7000))),
        health: health.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 7100))),
        key_file: key_file.unwrap_or_else(|| data_dir.join("ap.key")),
        data_dir,
        relays,
        attachments_file,
    })
}

/// Minimal single-line array: `[]` or `["a", "b"]`.
fn parse_array(raw: &str) -> Result<Vec<String>, String> {
    let raw = raw.trim();
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("relay must be an array, got {raw:?}"))?;
    let mut out = Vec::new();
    for part in inner.split(',') {
        let item = part.trim().trim_matches('"');
        if !item.is_empty() {
            out.push(item.to_string());
        }
    }
    Ok(out)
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
