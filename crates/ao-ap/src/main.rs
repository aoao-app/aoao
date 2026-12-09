//! ao-ap: one access point process.
//!
//! Configuration lives in a file, not in build args or environment knobs:
//!
//!   transport = "iroh"            # "tcp" (harness) or "iroh" (QUIC)
//!   listen    = "0.0.0.0:7000"    # TCP, used when transport = "tcp"
//!   iroh_listen = "0.0.0.0:7000"  # UDP, used when transport = "iroh"
//!   health    = "127.0.0.1:7100"  # loopback TCP health port
//!   external_addr = ["203.0.113.10:7000"]                      # 公网直连地址
//!   http      = "0.0.0.0:8080"    # 明文 HTTP 入口（TLS 由前置 HTTPS 反向代理终止）
//!   http_advertise = ["https://ap.example.com"]  # 写进端点提示的 HTTP 入口
//!   data_dir  = "/var/lib/ao"
//!   key_file  = "/var/lib/ao/ap.key"
//!
//! The UDP entry (`iroh_listen`, published through `external_addr`) is also the
//! address-observation point: peers learn their reflexive UDP mapping from it
//! before attempting a direct path.
//!
//! The key file is 32 bytes of hex; created with mode 0600 on first start.
//! It is both the access point identity (ap_id) and the iroh endpoint secret,
//! so the transport address and the protocol identity are the same key.
//!
//! Reachability is direct, not relayed: a peer dials the published UDP address
//! or uses the HTTP entry (§2.2). There is no relay role in the architecture.

use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ao_core::identity::address;
use ao_runtime::{spawn_http, spawn_room_sync, start_ap_with, ApHandle, IrohAp, IrohWire};
use ed25519_dalek::SigningKey;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Config {
    transport: String,
    listen: SocketAddr,
    iroh_listen: SocketAddr,
    health: SocketAddr,
    data_dir: PathBuf,
    key_file: PathBuf,
    external_addrs: Vec<SocketAddr>,
    /// Published HTTP entry URLs handed out in the endpoint hint.
    http_advertise: Vec<String>,
    /// Plaintext HTTP entry; TLS is terminated by the HTTPS reverse proxy in
    /// front of it (Ingress controller, nginx, Caddy, …).
    http: Option<SocketAddr>,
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

    if !config.external_addrs.is_empty() && config.transport != "iroh" {
        eprintln!("ao-ap: external_addr needs transport = \"iroh\"");
        std::process::exit(2);
    }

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
                &config.external_addrs,
                &config.http_advertise,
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
            if let Some(hint) = handle.own_hint_bytes() {
                println!("ao-ap hint {}", hex(&hint));
            }
            for a in handle.direct_addrs() {
                println!("ao-ap direct {a}");
            }
            if !config.external_addrs.is_empty() {
                let list: Vec<String> = config
                    .external_addrs
                    .iter()
                    .map(|a| a.to_string())
                    .collect();
                println!("ao-ap external addrs {}", list.join(","));
            }
            if let Some(path) = &config.attachments_file {
                match handle.attach_file(path) {
                    Ok(n) => println!("ao-ap imported {n} attachments"),
                    Err(e) => eprintln!("ao-ap: attachments {}: {e}", path.display()),
                }
            }
            println!("ao-ap data {}", config.data_dir.display());
            // AP-to-AP room catch-up (§16 G8): the scheduler speaks the protocol
            // as this access point, so its client connection signs with the
            // certificate's device key. It only locks the core to read targets
            // and to merge a reply.
            match handle.device_key() {
                Some(device) => match IrohWire::new(&device) {
                    Ok(wire) => spawn_room_sync(&handle.core(), Arc::new(wire)),
                    Err(e) => eprintln!("ao-ap: room sync wire: {e}"),
                },
                None => eprintln!("ao-ap: room sync disabled: no device key"),
            }
            let handle = Arc::new(handle);
            if let Some(addr) = config.http {
                match spawn_http(addr, handle.clone()) {
                    Ok(bound) => println!("ao-ap http listening on {bound}"),
                    Err(e) => eprintln!("ao-ap: http {addr}: {e}"),
                }
            }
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

fn wait_for_iroh(handle: Arc<IrohAp>) {
    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("ao-ap stopping");
    if let Ok(mut h) = Arc::try_unwrap(handle) {
        h.stop();
    }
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
    let mut external_addrs: Vec<SocketAddr> = Vec::new();
    let mut http_advertise: Vec<String> = Vec::new();
    let mut http: Option<SocketAddr> = None;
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
            "external_addr" => external_addrs = parse_addrs(raw)?,
            "http_advertise" => http_advertise = parse_array(raw)?,
            "http" => http = Some(v.parse().map_err(|_| format!("bad http address {v:?}"))?),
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
        external_addrs,
        http_advertise,
        http,
        attachments_file,
    })
}

/// Minimal single-line array: `[]` or `["a", "b"]`.
fn parse_array(raw: &str) -> Result<Vec<String>, String> {
    let raw = raw.trim();
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("expected an array, got {raw:?}"))?;
    let mut out = Vec::new();
    for part in inner.split(',') {
        let item = part.trim().trim_matches('"');
        if !item.is_empty() {
            out.push(item.to_string());
        }
    }
    Ok(out)
}

/// Same array syntax, values parsed as `ip:port`.
fn parse_addrs(raw: &str) -> Result<Vec<SocketAddr>, String> {
    parse_array(raw)?
        .into_iter()
        .map(|s| s.parse().map_err(|_| format!("bad external address {s:?}")))
        .collect()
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
