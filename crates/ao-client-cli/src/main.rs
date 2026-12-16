//! Minimal CLI driver for ao-client-core. No argument-parsing dependency: the
//! command surface is small and stable, and this also serves as the acceptance
//! driver for real access points.

use std::path::PathBuf;

use ao_client_core::{Client, SendState};
use ao_core::identity;
use ao_core::treaty::{
    ApDecl, JoinPolicy, Member, Misc, Treaty, JOIN_OPEN, ROLE_MEMBER, ROLE_OWNER,
};

const DEFAULT_DB: &str = "ao-client.db";
const DEFAULT_KEYS: &str = "keys";

struct Ctx {
    db: PathBuf,
    keys: PathBuf,
    rest: Vec<String>,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let ctx = parse_args()?;
    let client = ao_client_native::open_native(&ctx.db, &ctx.keys).map_err(|e| e.to_string())?;
    let mut client = client;
    let cmd = ctx.rest.first().cloned().unwrap_or_default();
    match cmd.as_str() {
        "address" => cmd_address(&client),
        "identity" => cmd_identity(&mut client, &ctx.rest[1..]),
        "profile" => cmd_profile(&mut client, &ctx.rest[1..]),
        "card" => cmd_card(&mut client),
        "card-send" => cmd_card_send(&mut client, &ctx.rest[1..]),
        "ap" => cmd_ap(&mut client, &ctx.rest[1..]),
        "contact" => cmd_contact(&mut client, &ctx.rest[1..]),
        "attachment-file" => cmd_attachment_file(&mut client, &ctx.rest[1..]),
        "send" => cmd_send(&mut client, &ctx.rest[1..]),
        "pull" => cmd_pull(&mut client),
        "tick" => cmd_tick(&mut client),
        "outbox" => cmd_outbox(&client),
        "room" => cmd_room(&mut client, &ctx.rest[1..]),
        "invite" => cmd_invite(&mut client, &ctx.rest[1..]),
        "home" => cmd_home(&mut client, &ctx.rest[1..]),
        "session" => cmd_session(&mut client, &ctx.rest[1..]),
        other => Err(usage(other)),
    }
}

fn parse_args() -> Result<Ctx, String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut db = PathBuf::from(DEFAULT_DB);
    let mut keys = PathBuf::from(DEFAULT_KEYS);
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                i += 1;
                db = PathBuf::from(args.get(i).ok_or("--db needs a value")?);
            }
            "--keys" => {
                i += 1;
                keys = PathBuf::from(args.get(i).ok_or("--keys needs a value")?);
            }
            other => rest.push(other.to_owned()),
        }
        i += 1;
    }
    args.clear();
    Ok(Ctx { db, keys, rest })
}

fn usage(cmd: &str) -> String {
    format!(
        "unknown command '{cmd}'\n\
         usage: ao-client [--db PATH] [--keys DIR] COMMAND\n\
         commands: address | identity import --recovery HEX | profile set NAME|show | card | ap add|list [HEX..] | contact add HEX|list |
                   attachment-file PATH AP_HEX |\n\
                   send ADDRESS TEXT [--ap HEX] | pull | tick | outbox |\n\
                   room create NAME ADDRESS.. [--ap HEX] | room ls |
                   room show ROOM | room import TREATY --ap HEX.. |\n\
                   room send ROOM TID | room pull ROOM | room pending [ROOM] |\n\
                   room approve|reject ROOM REQUEST |\n\
         invite contact|room|one-time [ROOM] [--ap HEX..] | invite accept LINK |\n\
         home ls | home attach HINT | home rotate HINT | home finish HINT |\n\
         session propose ADDRESS [--neutral HINT] | session show ADDRESS"
    )
}

/// Set the display name this client presents in profiles and join requests
/// (§3.5). Joining a room needs a self-signed profile; without one the access
/// point would refuse the presentation.
fn cmd_profile(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("set") => {
            let name = args.get(1).ok_or("profile set needs NAME")?;
            client.set_profile(name, None).map_err(err)?;
            let card = client.my_contact_card(client.now()).map_err(err)?;
            println!(
                "profile set: {} card {} bytes",
                name,
                card.to_bytes().map_err(err)?.len()
            );
            Ok(())
        }
        Some("show") | None => match client.profile().map_err(err)? {
            Some(p) => {
                println!(
                    "name {} member {}",
                    p.display_name,
                    ao_core::identity::address(&p.member)
                );
                Ok(())
            }
            None => {
                println!("no profile");
                Ok(())
            }
        },
        Some(other) => Err(format!("profile {other}: expected set|show")),
    }
}

fn cmd_address(client: &Client) -> Result<(), String> {
    println!("address  {}", client.address());
    println!("member   {}", hex(&client.member()));
    println!("device   {}", hex(&client.device_id()));
    Ok(())
}

/// `identity import --recovery HEX`: put an imported identity seed on this
/// device. Only an empty store may import; the device seed stays local, so the
/// identity ends up with a device of its own rather than a copy of another.
fn cmd_identity(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("import") => {
            let mut recovery = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--recovery" => {
                        i += 1;
                        recovery = Some(args.get(i).ok_or("--recovery needs a value")?.to_owned());
                    }
                    other => return Err(format!("identity import: unknown argument '{other}'")),
                }
                i += 1;
            }
            let code = recovery.ok_or("identity import needs --recovery HEX")?;
            client
                .import_identity_seed(recovery_seed(&code)?)
                .map_err(err)?;
            let now = client.now();
            for (room, out) in client.announce_all_rooms(now).map_err(err)? {
                println!("announced in room {}", hex(&room));
                report_send(&out);
            }
            println!("identity imported");
            cmd_address(client)
        }
        other => Err(format!(
            "identity {}: expected import --recovery HEX",
            other.unwrap_or("")
        )),
    }
}

/// A recovery code is the identity seed as hex. Whitespace (line wraps, spaces)
/// and case are ignored, and the UI's `aoao:` prefix is optional on input.
fn recovery_seed(code: &str) -> Result<[u8; 32], String> {
    let cleaned: String = code
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("")
        .to_ascii_lowercase();
    let body = cleaned.strip_prefix("aoao:").unwrap_or(cleaned.as_str());
    if body.len() != 64 {
        return Err("恢复码应为 64 位十六进制".into());
    }
    let raw = unhex(body).map_err(|_| "恢复码应为 64 位十六进制".to_string())?;
    raw.try_into()
        .map_err(|_| "恢复码应为 64 位十六进制".to_string())
}

fn cmd_card(client: &mut Client) -> Result<(), String> {
    let card = client.my_contact_card(client.now()).map_err(err)?;
    println!("{}", hex(&card.to_bytes().map_err(err)?));
    Ok(())
}

/// Send this device's contact card to a peer (kind 20).
fn cmd_card_send(client: &mut Client, args: &[String]) -> Result<(), String> {
    let to =
        identity::parse_address(args.first().ok_or("card-send needs ADDRESS")?).map_err(err)?;
    let out = client.send_contact_card(to, client.now()).map_err(err)?;
    report_send(&out);
    Ok(())
}

fn cmd_ap(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("add") => {
            let mut aps = client.home_aps().map_err(err)?;
            for h in &args[1..] {
                let bytes = unhex(h)?;
                if !aps.contains(&bytes) {
                    aps.push(bytes);
                }
            }
            client.set_home_aps(&aps).map_err(err)?;
            println!("{} home access points", aps.len());
            Ok(())
        }
        Some("list") | None => {
            for ap in client.home_aps().map_err(err)? {
                println!("{}", hex(&ap));
            }
            Ok(())
        }
        Some(other) => Err(format!("ap {other}: expected add|list")),
    }
}

/// Append this client's signed attachment for one access point to a CBOR
/// array file that `ao-ap` imports as its attachment list.
fn cmd_attachment_file(client: &mut Client, args: &[String]) -> Result<(), String> {
    let path = args.first().ok_or("attachment-file needs PATH")?;
    let hint = unhex(args.get(1).ok_or("attachment-file needs AP hint hex")?)?;
    let ap_id = ap_id_of(&hint);
    let att = client
        .attachment(ap_id, client.now(), 30 * 86_400)
        .map_err(err)?;
    let raw = att.to_bytes().map_err(err)?;
    let mut list: Vec<ao_core::cbor::Value> = match std::fs::read(path) {
        Ok(bytes) if bytes.is_empty() => Vec::new(),
        Ok(bytes) => ao_core::cbor::decode(&bytes)
            .map_err(err)?
            .as_array()
            .map(|a| a.to_vec())
            .unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.to_string()),
    };
    list.push(ao_core::cbor::Value::Bytes(raw));
    let bytes = ao_core::cbor::to_bytes(&ao_core::cbor::Value::Array(list)).map_err(err)?;
    std::fs::write(path, bytes).map_err(|e| e.to_string())?;
    println!("attached {} to {path}", hex(&att.ap_id));
    Ok(())
}

fn cmd_contact(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("add") => {
            let raw = unhex(args.get(1).ok_or("contact add needs card hex")?)?;
            let card = ao_core::session::ContactCard::from_bytes(&raw).map_err(err)?;
            client.add_contact(&card, client.now()).map_err(err)?;
            println!("{}", identity::address(&card.member));
            Ok(())
        }
        Some("list") | None => {
            for c in client.contacts().map_err(err)? {
                println!(
                    "{}  aps={}  name={}",
                    identity::address(&c.member),
                    c.card.home_ap_endpoints.len(),
                    c.card
                        .member
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .take(2)
                        .collect::<String>()
                );
            }
            Ok(())
        }
        Some(other) => Err(format!("contact {other}: expected add|list")),
    }
}

fn cmd_send(client: &mut Client, args: &[String]) -> Result<(), String> {
    let mut positional = Vec::new();
    let mut ap_override: Vec<Vec<u8>> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--ap" {
            i += 1;
            ap_override.push(unhex(args.get(i).ok_or("--ap needs hex")?)?);
        } else {
            positional.push(args[i].clone());
        }
        i += 1;
    }
    let to =
        identity::parse_address(positional.first().ok_or("send needs ADDRESS")?).map_err(err)?;
    let text = positional.get(1).ok_or("send needs TEXT")?;
    if !ap_override.is_empty() {
        // Temporary session override so `send` works before a contact exists.
        client.set_session(to, &ap_override).map_err(err)?;
    }
    let out = client.send_text(to, text, client.now()).map_err(err)?;
    report_send(&out);
    Ok(())
}

fn cmd_pull(client: &mut Client) -> Result<(), String> {
    let member = client.member();
    let out = client.pull(member, client.now()).map_err(err)?;
    // §5.6: acknowledging what arrived is part of pulling, not a separate verb.
    let receipts = client.send_delivered_receipts(client.now()).map_err(err)?;
    println!(
        "applied={} sources={} acked={} receipts={}",
        out.applied, out.sources, out.acked, receipts
    );
    Ok(())
}

fn cmd_tick(client: &mut Client) -> Result<(), String> {
    let events = client.tick(client.now()).map_err(err)?;
    if events.is_empty() {
        println!("nothing due");
    }
    for e in events {
        println!("{e:?}");
    }
    Ok(())
}

fn cmd_outbox(client: &Client) -> Result<(), String> {
    println!("{} queued", client.outbox_len().map_err(err)?);
    for row in client.outbox().map_err(err)? {
        println!(
            "id={} targets={} attempts={} next_try_at={}",
            row.id,
            row.targets.len(),
            row.attempts,
            row.next_try_at
        );
    }
    Ok(())
}

fn cmd_room(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("create") => {
            let mut positional = Vec::new();
            let mut hint_bytes: Vec<Vec<u8>> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--ap" {
                    i += 1;
                    hint_bytes.push(unhex(args.get(i).ok_or("--ap needs hex")?)?);
                } else {
                    positional.push(args[i].clone());
                }
                i += 1;
            }
            let _name = positional.first().ok_or("room create needs NAME")?;
            let mut members = vec![Member {
                identity: client.member(),
                role: ROLE_OWNER,
                joined_at: client.now(),
                invited_by: client.member(),
            }];
            for addr in &positional[1..] {
                members.push(Member {
                    identity: identity::parse_address(addr).map_err(err)?,
                    role: ROLE_MEMBER,
                    joined_at: client.now(),
                    invited_by: client.member(),
                });
            }
            let aps: Vec<ApDecl> = hint_bytes
                .iter()
                .map(|h| ApDecl {
                    ap_id: ap_id_of(h),
                    announcement_id: [0; 32],
                })
                .collect();
            if aps.is_empty() {
                return Err("room create needs at least one --ap".into());
            }
            let treaty = Treaty {
                version: 0,
                room_id: [0; 32],
                owner: client.member(),
                epoch: 0,
                members,
                access_points: aps,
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
            };
            let created = client
                .create_room(treaty, &hint_bytes, client.now())
                .map_err(err)?;
            println!(
                "room {} accepted={}/{}",
                hex(&created.room_id),
                created.accepted,
                created.attempted
            );
            for e in &created.errors {
                println!("error {e}");
            }
            Ok(())
        }
        Some("show") => {
            let room = unhex(args.get(1).ok_or("room show needs ROOM")?)?;
            let room: [u8; 32] = room.try_into().map_err(|_| "room id must be 32 bytes")?;
            let row = client
                .rooms()
                .map_err(err)?
                .into_iter()
                .find(|r| r.room_id == room)
                .ok_or("unknown room")?;
            println!("{}", hex(&row.treaty_raw));
            Ok(())
        }
        Some("import") => {
            let raw = unhex(args.get(1).ok_or("room import needs TREATY hex")?)?;
            let mut aps: Vec<Vec<u8>> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--ap" {
                    i += 1;
                    aps.push(unhex(args.get(i).ok_or("--ap needs hex")?)?);
                }
                i += 1;
            }
            let treaty = Treaty::from_bytes(&raw).map_err(err)?;
            client.register_room(&treaty, &aps).map_err(err)?;
            println!("room {}", hex(&treaty.room_id));
            Ok(())
        }
        Some("ls") | None => {
            for room in client.rooms().map_err(err)? {
                println!(
                    "{} epoch={} archived={:?}",
                    hex(&room.room_id),
                    room.epoch,
                    room.archived
                );
            }
            Ok(())
        }
        Some("send") => {
            let room = unhex(args.get(1).ok_or("room send needs ROOM")?)?;
            let room: [u8; 32] = room.try_into().map_err(|_| "room id must be 32 bytes")?;
            let text = args.get(2).ok_or("room send needs TEXT")?;
            let out = client
                .room_send(
                    room,
                    ao_client_core::client::KIND_MESSAGE,
                    ao_core::media::ContentPayload::text(text)
                        .to_bytes()
                        .map_err(|e| e.to_string())?,
                    client.now(),
                )
                .map_err(err)?;
            report_send(&out);
            Ok(())
        }
        Some("messages") => {
            let room = unhex(args.get(1).ok_or("room messages needs ROOM")?)?;
            let room: [u8; 32] = room.try_into().map_err(|_| "room id must be 32 bytes")?;
            let limit = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(50);
            for m in client.room_messages(room, limit).map_err(err)? {
                println!("{}", room_message_line(&m));
            }
            Ok(())
        }
        Some("add-member") => {
            let room = unhex(args.get(1).ok_or("room add-member needs ROOM")?)?;
            let room: [u8; 32] = room.try_into().map_err(|_| "room id must be 32 bytes")?;
            let addr = args.get(2).ok_or("room add-member needs ADDRESS")?;
            let member = identity::parse_address(addr).map_err(err)?;
            let out = client.add_member(room, member, client.now()).map_err(err)?;
            report_send(&out);
            Ok(())
        }
        Some("remove-member") => {
            let room = unhex(args.get(1).ok_or("room remove-member needs ROOM")?)?;
            let room: [u8; 32] = room.try_into().map_err(|_| "room id must be 32 bytes")?;
            let addr = args.get(2).ok_or("room remove-member needs ADDRESS")?;
            let member = identity::parse_address(addr).map_err(err)?;
            let out = client
                .remove_member(room, member, client.now())
                .map_err(err)?;
            report_send(&out);
            Ok(())
        }
        Some("pending") => {
            // Owner view of the access points' pending join presentations
            // (§10.4); one room when given, every room otherwise.
            match args.get(1) {
                Some(raw) => {
                    let room: [u8; 32] = unhex(raw)?
                        .try_into()
                        .map_err(|_| "room id must be 32 bytes")?;
                    for row in client.pending_joins(room, client.now()).map_err(err)? {
                        print_pending(&row);
                    }
                }
                None => {
                    for row in client.pending_joins_all(client.now()).map_err(err)? {
                        print_pending(&row);
                    }
                }
            }
            Ok(())
        }
        Some("approve") | Some("reject") => {
            let approve = args.first().map(String::as_str) == Some("approve");
            let room: [u8; 32] = unhex(args.get(1).ok_or("room approve|reject needs ROOM")?)?
                .try_into()
                .map_err(|_| "room id must be 32 bytes")?;
            let request: [u8; 32] = unhex(args.get(2).ok_or("room approve|reject needs REQUEST")?)?
                .try_into()
                .map_err(|_| "request id must be 32 bytes")?;
            let out = if approve {
                client.approve_join(room, request, client.now())
            } else {
                client.reject_join(room, request, client.now())
            }
            .map_err(err)?;
            println!(
                "state {} accepted={}/{} rejected={:?}",
                out.state, out.accepted, out.attempted, out.rejected
            );
            Ok(())
        }
        Some("pull") => {
            let room = unhex(args.get(1).ok_or("room pull needs ROOM")?)?;
            let room: [u8; 32] = room.try_into().map_err(|_| "room id must be 32 bytes")?;
            let out = client.room_pull(room, client.now()).map_err(err)?;
            let receipts = client
                .send_delivered_receipts(client.now())
                .map_err(err)?;
            println!(
                "applied={} sources={} decrypted={} treaty_updates={} receipts={}",
                out.applied, out.sources, out.decrypted, out.treaty_updates, receipts
            );
            for ev in client.room_events(room, 50).map_err(err)? {
                print_event(&ev);
            }
            Ok(())
        }
        Some(other) => Err(format!(
            "room {other}: expected create|ls|show|import|send|pull|messages|add-member|remove-member"
        )),
    }
}

fn report_send(out: &ao_client_core::SendOutcome) {
    println!(
        "event {} state={:?} accepted={}/{}",
        hex(&out.event_id),
        out.state,
        out.accepted,
        out.attempted
    );
    if out.state == SendState::Queued {
        println!("queued as outbox id {}", out.local_id.unwrap_or(0));
    }
    if !out.rejected.is_empty() {
        println!("rejected codes: {:?}", out.rejected);
    }
    for e in &out.errors {
        println!("error: {e}");
    }
}

fn print_event(ev: &ao_client_core::host::EventRow) {
    println!("{}", event_line(ev));
}

/// One line of `room pull`: the number of bytes the event really has.
///
/// `ev.raw` is the framed event (CBOR), not text. Measuring it by decoding it
/// as text replaced every invalid byte with U+FFFD — three bytes each — so the
/// line printed the length of a string the event never contained.
fn event_line(ev: &ao_client_core::host::EventRow) -> String {
    format!(
        "{} seq={} kind={} room={} bytes={}",
        identity::address(&ev.writer),
        ev.seq,
        ev.kind,
        ev.room.map(|r| hex(&r)).unwrap_or_else(|| "-".into()),
        ev.raw.len()
    )
}

/// One line of `room messages`.
///
/// Only a kind=0 body is a message payload that can be decoded as text. Every
/// other kind carries CBOR or ciphertext (policy, commit, receipt, a body this
/// device could not open), and printing those bytes as text is mojibake by
/// construction: they print as a size summary instead.
fn room_message_line(m: &ao_client_core::client::RoomMessage) -> String {
    let text = if m.kind == ao_client_core::client::KIND_MESSAGE {
        let content = ao_core::media::ContentPayload::from_bytes(&m.body);
        if content.manifest.is_some() {
            "[media]".to_string()
        } else {
            content.text
        }
    } else {
        format!("[kind={} {} bytes]", m.kind, m.body.len())
    };
    format!(
        "{} seq={} kind={} opened={} body={}",
        hex(&m.writer),
        m.seq,
        m.kind,
        m.opened,
        text
    )
}

fn ap_id_of(hint: &[u8]) -> [u8; 32] {
    ao_core::hint::EndpointHint::from_bytes(hint)
        .map(|h| h.id)
        .unwrap_or([0; 32])
}

/// Build an invite link (kind 1 = one-time, 2 = room, 3 = contact).
/// Entry APs default to this client's home APs; `http_hint` is filled from
/// their published HTTP URL.
fn cmd_invite(client: &mut Client, args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("accept") {
        let link = args.get(1).ok_or("invite accept needs LINK")?;
        let out = client.accept_invite(link, client.now()).map_err(err)?;
        println!(
            "room {} entry_aps={} inviter={} card_sent={}",
            hex(&out.room_id),
            out.entry_aps.len(),
            out.inviter
                .map(|m| identity::address(&m))
                .unwrap_or_else(|| "-".into()),
            out.card_sent
        );
        // Presenting the token is a separate act (§10.4): without a profile or
        // an entry address it cannot be done, and the card still went out.
        match client.request_join(link, &[], client.now()) {
            Ok(join) => print_join(&join),
            Err(e) => println!("join not presented: {e}"),
        }
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("join") {
        let link = args.get(1).ok_or("invite join needs LINK")?;
        let mut extra: Vec<Vec<u8>> = Vec::new();
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--entry" {
                i += 1;
                extra.push(unhex(args.get(i).ok_or("--entry needs HEX")?)?);
            }
            i += 1;
        }
        let out = client
            .request_join(link, &extra, client.now())
            .map_err(err)?;
        print_join(&out);
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("grant") {
        let link = args.get(1).ok_or("invite grant needs LINK")?;
        let uses = match args.iter().position(|a| a == "--uses") {
            Some(i) => args
                .get(i + 1)
                .ok_or("--uses needs N")?
                .parse::<u64>()
                .map_err(|_| "--uses must be a number")?,
            None => 1,
        };
        let out = client
            .grant_invite_link(link, 2, uses, client.now())
            .map_err(err)?;
        println!(
            "granted room {} token {} accepted={}/{} rejected={:?}",
            hex(&out.room_id),
            hex(&out.token_hash),
            out.accepted,
            out.attempted,
            out.rejected
        );
        for e in &out.errors {
            println!("error {e}");
        }
        return Ok(());
    }
    let kind = match args.first().map(String::as_str) {
        Some("contact") => 3,
        Some("room") => 2,
        Some("one-time") | Some("once") => 1,
        _ => return Err("invite needs contact|room|one-time [ROOM] [--ap HEX..]".into()),
    };
    let mut i = 1;
    let room = if kind == 2 {
        let raw = unhex(args.get(i).ok_or("invite room needs ROOM")?)?;
        let id: [u8; 32] = raw.try_into().map_err(|_| "room id must be 32 bytes")?;
        i += 1;
        Some(id)
    } else {
        None
    };
    let mut aps: Vec<Vec<u8>> = Vec::new();
    while i < args.len() {
        if args[i] == "--ap" {
            i += 1;
            aps.push(unhex(args.get(i).ok_or("--ap needs hex")?)?);
        }
        i += 1;
    }
    if aps.is_empty() {
        aps = client.home_aps().map_err(err)?;
    }
    if aps.is_empty() {
        return Err("no entry access points: set home APs or pass --ap".into());
    }
    let link = client
        .invite_link(kind, room, &aps, 86_400, client.now())
        .map_err(err)?;
    println!("{link}");
    Ok(())
}

fn cmd_home(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("ls") => {
            for hint in client.home_aps().map_err(err)? {
                println!("{}", hex(&hint));
            }
            Ok(())
        }
        Some("attach") => {
            let hint = unhex(args.get(1).ok_or("home attach needs HINT")?)?;
            let expires = client.attach_home_ap(&hint, client.now()).map_err(err)?;
            println!("attached until {expires}");
            Ok(())
        }
        Some("rotate") => {
            let hint = unhex(args.get(1).ok_or("home rotate needs HINT")?)?;
            let out = client.rotate_home_ap(&hint, client.now()).map_err(err)?;
            print_rotation(&out);
            Ok(())
        }
        Some("finish") => {
            let hint = unhex(args.get(1).ok_or("home finish needs HINT")?)?;
            let out = client.finish_rotation(&hint, client.now()).map_err(err)?;
            print_rotation(&out);
            Ok(())
        }
        Some("detach") => {
            let hint = unhex(args.get(1).ok_or("home detach needs HINT")?)?;
            let remaining = client.detach_home_ap(&hint, client.now()).map_err(err)?;
            println!("remaining {}", remaining.len());
            Ok(())
        }
        _ => Err("home needs ls|attach|rotate|finish|detach".into()),
    }
}

fn print_pending(row: &ao_client_core::client::PendingJoin) {
    println!(
        "request {} state {} requester {} name {:?} seen {}",
        hex(&row.request_id),
        row.state,
        ao_core::identity::address(&row.requester),
        row.display_name,
        row.created_at
    );
}

fn print_rotation(r: &ao_client_core::Rotation) {
    println!(
        "expires={} aps={} announced={} redirect_sent={}",
        r.expires_at,
        r.home_aps.len(),
        r.announced,
        r.redirect_sent
    );
    for hint in &r.home_aps {
        println!("ap {}", hex(hint));
    }
}

fn print_join(j: &ao_client_core::JoinRequest) {
    println!(
        "join room {} request {} state {:?} chain_verified={}",
        hex(&j.room_id),
        hex(&j.request_id),
        j.state,
        j.chain_verified
    );
    for a in &j.attempts {
        println!(
            "entry {} state {:?} chain={} error={}",
            hex(&a.entry),
            a.state,
            a.chain_len,
            a.error.as_deref().unwrap_or("-")
        );
    }
}

fn cmd_session(client: &mut Client, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("propose") => {
            let peer = identity::parse_address(args.get(1).ok_or("session propose needs ADDRESS")?)
                .map_err(err)?;
            let neutral = match args.iter().position(|a| a == "--neutral") {
                Some(i) => Some(unhex(args.get(i + 1).ok_or("--neutral needs HINT")?)?),
                None => None,
            };
            let out = client
                .propose_session(peer, neutral.as_deref(), client.now())
                .map_err(err)?;
            println!(
                "session {} state={:?} aps={}",
                hex(&out.session_id),
                out.state,
                out.ap_set.len()
            );
            Ok(())
        }
        Some("show") => {
            let peer = identity::parse_address(args.get(1).ok_or("session show needs ADDRESS")?)
                .map_err(err)?;
            match client.session_ap_set(peer).map_err(err)? {
                Some(aps) => {
                    println!("aps={}", aps.len());
                    for hint in aps {
                        println!("ap {}", hex(&hint));
                    }
                }
                None => println!("no session"),
            }
            Ok(())
        }
        _ => Err("session needs propose|show".into()),
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("hex string has odd length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ao_client_core::client::RoomMessage;
    use ao_client_core::host::EventRow;

    fn event(raw: Vec<u8>) -> EventRow {
        EventRow {
            writer: [0x11; 32],
            seq: 3,
            id: [0x22; 32],
            kind: 0,
            room: None,
            raw,
            received_at: 0,
            client_time: 0,
        }
    }

    fn room_message(kind: u64, body: Vec<u8>) -> RoomMessage {
        RoomMessage {
            writer: [0x33; 32],
            author: [0x33; 32],
            seq: 7,
            event_id: [0x44; 32],
            client_time: 0,
            received_at: 0,
            kind,
            body,
            opened: true,
        }
    }

    /// `bytes=` is the event's own length. The old line measured the length of
    /// a lossy decode of the event instead, in which every invalid byte became
    /// a three-byte U+FFFD and the printed count was of a string the event
    /// never contained.
    #[test]
    fn event_bytes_are_the_events_own_length() {
        let raw = vec![0xff, 0xfe, 0xfd, 0xfc];
        assert!(std::str::from_utf8(&raw).is_err());
        // What the old line counted: four replacement characters, three bytes each.
        assert_eq!(String::from_utf8_lossy(&raw).len(), 12);

        let line = event_line(&event(raw));
        assert!(line.contains("bytes=4"), "{line}");
        assert!(!line.contains(char::REPLACEMENT_CHARACTER), "{line}");
    }

    /// A non-message kind prints a size summary, never its bytes as text: room
    /// events are CBOR or ciphertext, so a lossy decode is mojibake by
    /// construction.
    #[test]
    fn non_message_kinds_print_a_size_summary() {
        // A room commit: CBOR of an MLS commit, not a message line.
        let line = room_message_line(&room_message(31, vec![0xa3, 0x00, 0xff, 0xfe, 0x80]));
        assert_eq!(
            line,
            format!(
                "{} seq=7 kind=31 opened=true body=[kind=31 5 bytes]",
                hex(&[0x33; 32])
            )
        );
        assert!(!line.contains(char::REPLACEMENT_CHARACTER), "{line}");

        // A sealed body this device could not open: the outer kind is all the
        // CLI knows, so the summary is all it may print.
        let sealed = room_message_line(&room_message(30, vec![0x00, 0x80, 0xff]));
        assert!(sealed.ends_with("body=[kind=30 3 bytes]"), "{sealed}");
    }

    /// A kind=0 body that is not text contributes no text either.
    #[test]
    fn a_binary_message_body_prints_no_text() {
        let line = room_message_line(&room_message(0, vec![0xff, 0xfe, 0xfd]));
        assert!(line.contains("kind=0"), "{line}");
        assert!(line.ends_with("body="), "{line}");
        assert!(!line.contains(char::REPLACEMENT_CHARACTER), "{line}");
    }

    /// A real message line is still printed as itself.
    #[test]
    fn a_text_message_body_still_prints_its_text() {
        let body = ao_core::media::ContentPayload::text("房间里的你好世界")
            .to_bytes()
            .unwrap();
        let line = room_message_line(&room_message(0, body));
        assert!(line.ends_with("body=房间里的你好世界"), "{line}");
    }
}
