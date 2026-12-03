//! ao-check: M1 delivery against real access points, from inside the cluster.
//!
//!   AO_APS=id@host:port,id@host:port,id@host:port \
//!     ao-check --phase full|degraded [--count 3]
//!
//! `full` expects every access point to accept; `degraded` expects exactly one
//! to be unreachable and the remaining ones to carry the traffic (2-of-3).
//!
//! Identities are fixed seeds on purpose: the pods are provisioned with the
//! matching ownership credentials by the deployment, so the check is
//! reproducible. This is a test harness, not a client product.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ao_core::credentials::Attachment;
use ao_runtime::{Client, IrohWire};
use ao_transport::encode_addr;
use ed25519_dalek::SigningKey;
use iroh::{EndpointAddr, EndpointId};

const MEMBER_B: u8 = 2;
const DEVICE_B: u8 = 22;
const MEMBER_A: u8 = 1;
const DEVICE_A: u8 = 11;

struct ApSpec {
    id: [u8; 32],
    /// Direct address, when the caller knows one.
    addr: Option<SocketAddr>,
    /// Relay to use when there is no direct path (`id@relay=https://…`).
    relay: Option<String>,
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("fixtures") {
        let dir = args.get(2).ok_or("usage: ao-check fixtures <dir>")?;
        return fixtures(dir);
    }
    let phase = flag(&args, "--phase").unwrap_or_else(|| "full".to_string());
    let count: u8 = flag(&args, "--count")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let list = std::env::var("AO_APS").map_err(|_| "AO_APS is required".to_string())?;
    let aps = parse_aps(&list)?;
    if aps.is_empty() {
        return Err("AO_APS is empty".into());
    }
    let expected = match phase.as_str() {
        "full" => aps.len(),
        "degraded" => aps.len().saturating_sub(1),
        other => return Err(format!("unknown phase {other:?}")),
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let relays = relays();
    let mut b = client(MEMBER_B, DEVICE_B, &relays);
    let mut a = client(MEMBER_A, DEVICE_A, &relays);
    let endpoints: Vec<Vec<u8>> = aps
        .iter()
        .map(|s| {
            let id = EndpointId::from_bytes(&s.id).expect("endpoint id");
            let mut addr = EndpointAddr::from(id);
            if let Some(direct) = s.addr {
                addr = addr.with_ip_addr(direct);
            }
            if let Some(relay) = &s.relay {
                let url: iroh::RelayUrl = relay.parse().expect("relay url");
                addr = addr.with_relay_url(url);
            }
            encode_addr(&addr)
        })
        .collect();

    let card = b.contact_card(endpoints.clone(), now).map_err(debug)?;
    let to = card.member;

    for n in 0..count {
        let report = a
            .send(&endpoints, to, 0, vec![n, 0xaa], now, now)
            .map_err(debug)?;
        println!(
            "push n={n} delivered={} accepted={} per_endpoint={:?} errors={:?}",
            report.delivered, report.accepted, report.per_endpoint, report.errors
        );
        if !report.delivered || report.accepted != expected {
            return Err(format!(
                "push {n}: expected {expected} accepted, got {}",
                report.accepted
            ));
        }
    }

    let pull = b.pull(&endpoints, to, now).map_err(debug)?;
    println!("pull applied={} sources={}", pull.applied, pull.sources);
    if pull.applied != count as usize {
        return Err(format!(
            "pull: expected {count} applied, got {}",
            pull.applied
        ));
    }
    let again = b.pull(&endpoints, to, now).map_err(debug)?;
    println!("pull-again applied={}", again.applied);
    if again.applied != 0 {
        return Err(format!("re-pull duplicated {} events", again.applied));
    }
    println!(
        "ok phase={phase} aps={} expected_accepted={expected}",
        aps.len()
    );
    Ok(())
}

fn client(identity_seed: u8, device_seed: u8, relays: &[String]) -> Client {
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let wire = IrohWire::new(&device, relays).expect("client endpoint");
    Client::with_wire(identity_seed, device_seed, 0, Arc::new(wire))
}

/// Relays come from `AO_RELAY` (comma-separated URLs); empty means direct only.
fn relays() -> Vec<String> {
    std::env::var("AO_RELAY")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Deployment fixtures: three access point keys plus B's ownership credentials.
/// Prints `ap_id` for each key in order.
fn fixtures(dir: &str) -> Result<(), String> {
    let dir = std::path::Path::new(dir);
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let b = SigningKey::from_bytes(&[MEMBER_B; 32]);

    let mut ids = Vec::new();
    for i in 0..3u8 {
        let key = SigningKey::from_bytes(&[0xa0 + i; 32]);
        let hex: String = key.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(dir.join(format!("ap-{i}.key")), hex).map_err(|e| e.to_string())?;
        ids.push(key.verifying_key().to_bytes());
    }

    let mut encoded = Vec::new();
    for id in &ids {
        let mut att = Attachment {
            version: 0,
            member: [0; 32],
            ap_id: *id,
            issued_at: now.saturating_sub(3600),
            expires_at: now + 5 * 365 * 86_400,
            contact_digest: None,
            sig: [0; 64],
        };
        att.sign(&b).map_err(debug)?;
        encoded.push(ao_core::cbor::Value::Bytes(att.to_bytes().map_err(debug)?));
    }
    let value = ao_core::cbor::Value::Array(encoded);
    let bytes = ao_core::cbor::to_bytes(&value).map_err(debug)?;
    std::fs::write(dir.join("attachments.cbor"), bytes).map_err(|e| e.to_string())?;

    for (i, id) in ids.iter().enumerate() {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        println!("ap-{i} {hex}");
    }
    Ok(())
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn parse_aps(list: &str) -> Result<Vec<ApSpec>, String> {
    let mut out = Vec::new();
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (id_hex, rest) = match item.split_once('@') {
            Some((id, rest)) => (id, Some(rest)),
            None => (item, None),
        };
        let id = hex32(id_hex)?;
        let (addr, relay) = match rest {
            None => (None, None),
            Some(rest) if rest.starts_with("relay=") => (None, Some(rest[6..].to_string())),
            Some(host) => (
                Some(
                    host.to_socket_addrs()
                        .map_err(|e| format!("resolve {host}: {e}"))?
                        .next()
                        .ok_or_else(|| format!("resolve {host}: no address"))?,
                ),
                None,
            ),
        };
        out.push(ApSpec { id, addr, relay });
    }
    Ok(out)
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("bad hex at {s:?}"))?;
    }
    Ok(out)
}

fn debug<E: std::fmt::Debug>(e: E) -> String {
    format!("{e:?}")
}
