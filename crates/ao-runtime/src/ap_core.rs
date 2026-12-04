//! Transport-independent access point core: attachment gate, inbox rules,
//! push/pull frame handling, journal. Both the TCP harness and the iroh server
//! call into this; no socket types here.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use ao_core::{
    credentials::{Attachment, Redirect},
    event,
    hint::EndpointHint,
    home::{AttachmentError, AttachmentTable, RedirectBook},
    identity::DeviceCert,
    peer::{ApInvite, ApPeer, ApUnpeer},
    treaty::Treaty,
    ErrorCode,
};

use crate::persistence::{self, Journal};
use crate::room_store::RoomStore;
use crate::wire::{
    self, ErrorReply, Frame, Hello, PeerEnvelope, PeerQuery, PeerReply, Pull, PullReply, Push,
    PushAck, RoomPull, RoomPush,
};

#[derive(Default)]
struct Inbox {
    next: HashMap<[u8; 32], u64>,
    ids: HashSet<[u8; 32]>,
    events: Vec<([u8; 32], u64, Vec<u8>)>,
}

impl Inbox {
    fn add(&mut self, writer: [u8; 32], seq: u64, id: [u8; 32], raw: Vec<u8>) -> Result<(), u8> {
        // A fresh access point has no baseline for this writer: whatever seq
        // arrives first defines it. Gap checking is relative to local state.
        let Some(next) = self.next.get(&writer).copied() else {
            self.ids.insert(id);
            self.next.insert(writer, seq + 1);
            self.events.push((writer, seq, raw));
            return Ok(());
        };
        if seq > next {
            return Err(ao_core::ErrorCode::SeqGap.as_u8());
        }
        if seq < next {
            if self.ids.contains(&id) {
                return Ok(());
            }
            return Err(ao_core::ErrorCode::SeqFork.as_u8());
        }
        self.ids.insert(id);
        self.next.insert(writer, seq + 1);
        self.events.push((writer, seq, raw));
        Ok(())
    }

    fn since(&self, cursors: &[([u8; 32], u64)]) -> Vec<Vec<u8>> {
        let map: HashMap<[u8; 32], u64> = cursors.iter().copied().collect();
        let mut picked: Vec<([u8; 32], u64, Vec<u8>)> = self
            .events
            .iter()
            .filter(|(w, s, _)| *s >= map.get(w).copied().unwrap_or(0))
            .cloned()
            .collect();
        picked.sort_by_key(|(w, s, _)| (*w, *s));
        picked.into_iter().map(|(_, _, raw)| raw).collect()
    }
}

pub struct ApCore {
    now_override: Option<u64>,
    attachments: AttachmentTable,
    redirects: RedirectBook,
    inboxes: HashMap<[u8; 32], Inbox>,
    rooms: HashMap<[u8; 32], crate::room_store::RoomStore>,
    /// Access points this one has an `ap_peer` relationship with (§10.5),
    /// plus the endpoint hint they handed out (None when only the id is known).
    peers: HashMap<[u8; 32], Option<EndpointHint>>,
    /// Peer-query rate window (§10.7): second and count within it.
    peer_window: u64,
    peer_count: u32,
    ap_identity: Option<ed25519_dalek::SigningKey>,
    ap_device: Option<ed25519_dalek::SigningKey>,
    ap_cert: Option<DeviceCert>,
    /// The hint this access point hands out in `ap_peer` (§10.5).
    own_hint: Option<EndpointHint>,
    /// Open-invite use counts by nonce (in memory; resets on restart).
    invite_uses: HashMap<[u8; 32], u64>,
    journal: Option<Journal>,
}

impl ApCore {
    pub fn open(now_override: Option<u64>, data_dir: Option<PathBuf>) -> std::io::Result<Self> {
        let mut core = Self {
            now_override,
            attachments: AttachmentTable::new(),
            redirects: RedirectBook::new(),
            inboxes: HashMap::new(),
            rooms: HashMap::new(),
            peers: HashMap::new(),
            peer_window: 0,
            peer_count: 0,
            ap_identity: None,
            ap_device: None,
            ap_cert: None,
            own_hint: None,
            invite_uses: HashMap::new(),
            journal: None,
        };
        if let Some(dir) = &data_dir {
            let r = persistence::replay(dir)?;
            for (recipient, raw) in r.events {
                if let Ok(d) = event::decode_and_verify(&raw) {
                    let inbox = core.inboxes.entry(recipient).or_default();
                    let _ = inbox.add(d.event.writer, d.event.seq, d.id, raw);
                }
            }
            for a in &r.attachments {
                core.attachments.insert_unchecked(a);
            }
            for red in &r.redirects {
                core.redirects.insert_unchecked(red);
            }
            for (room_id, bytes) in &r.treaties {
                if let Ok(treaty) = Treaty::from_bytes(bytes) {
                    core.rooms.insert(*room_id, RoomStore::new(treaty));
                }
            }
            for (room_id, raw) in &r.room_events {
                if let Some(room) = core.rooms.get_mut(room_id) {
                    room.replay_event(raw);
                }
            }
            core.journal = Some(Journal::open(dir)?);
        }
        Ok(core)
    }

    pub fn now(&self) -> u64 {
        self.now_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        })
    }

    /// Give this access point its signing keys: `identity` is `ap.key` (also
    /// the ap_id), the device key signs finalize events (§7.1), both bound by
    /// the certificate (§3.2).
    pub fn set_identity(&mut self, identity: ed25519_dalek::SigningKey) -> Result<(), String> {
        let seed =
            ao_core::object_hash(&[identity.to_bytes().as_slice(), b"ao-ap-device"].concat());
        let device = ed25519_dalek::SigningKey::from_bytes(&seed);
        let now = self.now();
        let mut cert = DeviceCert {
            identity_pub: identity.verifying_key().to_bytes(),
            device_pub: device.verifying_key().to_bytes(),
            scope: 0,
            not_before: now.saturating_sub(300),
            not_after: now + 365 * 86_400,
            sig: [0; 64],
        };
        cert.sign(&identity).map_err(|e| format!("{e:?}"))?;
        self.ap_identity = Some(identity);
        self.ap_device = Some(device);
        self.ap_cert = Some(cert);
        Ok(())
    }

    pub fn add_peer(&mut self, ap_id: [u8; 32]) {
        self.peers.insert(ap_id, None);
    }

    /// Record a peer together with the address hint it handed out.
    pub fn add_peer_hint(&mut self, hint: EndpointHint) {
        self.peers.insert(hint.id, Some(hint));
    }

    /// The address hint for a peer, if one was handed out (§10.5).
    pub fn peer_hint(&self, ap_id: &[u8; 32]) -> Option<&EndpointHint> {
        self.peers.get(ap_id).and_then(Option::as_ref)
    }

    pub fn remove_peer(&mut self, ap_id: &[u8; 32]) {
        self.peers.remove(ap_id);
    }

    pub fn is_peer(&self, ap_id: &[u8; 32]) -> bool {
        self.peers.contains_key(ap_id)
    }

    /// Install the hint this access point hands out in `ap_peer` (§10.5).
    pub fn set_own_hint(&mut self, hint: EndpointHint) {
        self.own_hint = Some(hint);
    }

    pub fn own_hint(&self) -> Option<&EndpointHint> {
        self.own_hint.as_ref()
    }

    /// The device certificate used in the hello frame (ap_id as identity).
    pub fn ap_cert(&self) -> Option<&DeviceCert> {
        self.ap_cert.as_ref()
    }

    /// This access point's `ap_peer` record: self-signed and carrying its hint.
    pub fn own_ap_peer(&self) -> Result<Vec<u8>, u8> {
        let identity = self
            .ap_identity
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let hint = self
            .own_hint
            .clone()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        ApPeer::new(identity, hint, self.now())
            .and_then(|p| p.to_bytes())
            .map_err(|_| ErrorCode::BadSignature.as_u8())
    }

    /// Present an `ap_invite` (§10.5): verify it, record the caller as a peer
    /// and answer with our own `ap_peer`. Open invites are use-counted.
    pub fn peer_join(&mut self, auth: &HelloAuth, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let now = self.now();
        let invite = ApInvite::from_bytes(payload).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        invite
            .verify(now)
            .map_err(|_| ErrorCode::BadSignature.as_u8())?;
        // The invite must have been issued by this access point.
        let self_id = self.ap_id().ok_or(ErrorCode::NotAttached.as_u8())?;
        if invite.inviter_ap != self_id {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        // Named invites only admit the access point they name.
        if !invite.is_open() && invite.invitee_ap != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        let used = self.invite_uses.entry(invite.nonce).or_insert(0);
        if invite.max_uses != 0 && *used >= invite.max_uses {
            return Err(ErrorCode::QuotaExceeded.as_u8());
        }
        *used += 1;
        self.peers.insert(auth.identity, None);
        self.own_ap_peer()
    }

    /// Receive the peer's `ap_peer`, verify it, record its hint and answer with
    /// ours (idempotent: an already-paired peer just records the newer hint).
    pub fn peer_confirm(&mut self, auth: &HelloAuth, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let now = self.now();
        let record = ApPeer::from_bytes(payload).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        record
            .verify(now)
            .map_err(|_| ErrorCode::BadSignature.as_u8())?;
        if record.ap_id != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        self.add_peer_hint(record.hint);
        self.own_ap_peer()
    }

    /// `ap_unpeer` (§10.5): either side ends the relationship immediately.
    pub fn peer_unpeer(&mut self, auth: &HelloAuth, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let record = ApUnpeer::from_bytes(payload).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        record
            .verify()
            .map_err(|_| ErrorCode::BadSignature.as_u8())?;
        if record.ap_id != auth.identity {
            return Err(ErrorCode::BadSignature.as_u8());
        }
        self.remove_peer(&auth.identity);
        self.own_ap_unpeer()
    }

    /// This access point's `ap_unpeer` record, to be sent to the other side.
    pub fn own_ap_unpeer(&self) -> Result<Vec<u8>, u8> {
        let identity = self
            .ap_identity
            .as_ref()
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        ApUnpeer::new(identity, self.now())
            .to_bytes()
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    pub fn rooms(&self) -> &HashMap<[u8; 32], RoomStore> {
        &self.rooms
    }

    /// This access point's id (`ap.key` public half), once `set_identity` ran.
    pub fn ap_id(&self) -> Option<[u8; 32]> {
        self.ap_identity
            .as_ref()
            .map(|k| k.verifying_key().to_bytes())
    }

    /// A room push (§5 kind 0..19 events, dense per-writer log). The first push
    /// of a room carries the treaty so the access point can join it.
    pub fn room_push(&mut self, auth: &HelloAuth, push: &RoomPush) -> Result<Vec<u8>, u8> {
        if let Some(bytes) = &push.treaty {
            let treaty = Treaty::from_bytes(bytes).map_err(|_| ErrorCode::BadEncoding.as_u8())?;
            if treaty.room_id != push.room_id {
                return Err(ErrorCode::BadEncoding.as_u8());
            }
            match self.rooms.get(&push.room_id) {
                None => {
                    treaty
                        .verify_genesis()
                        .or_else(|_| treaty.verify())
                        .map_err(|_| ErrorCode::OwnerRequired.as_u8())?;
                    self.rooms.insert(push.room_id, RoomStore::new(treaty));
                }
                Some(existing) => {
                    if treaty.version > existing.treaty().version {
                        treaty
                            .verify()
                            .map_err(|_| ErrorCode::OwnerRequired.as_u8())?;
                        self.rooms
                            .get_mut(&push.room_id)
                            .expect("checked above")
                            .update_treaty(treaty);
                    }
                }
            }
            if let Some(j) = self.journal.as_mut() {
                let _ = j.append_treaty(&push.room_id, bytes);
            }
        }

        let now = self.now();
        let room = self
            .rooms
            .get_mut(&push.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let outcome = room.push(&auth.identity, &auth.writer, &push.events)?;

        // Stamp every newly stored event as this access point (§7.1). The
        // stamps are ordinary kind=11 events in the room log, so members pick
        // them up through the same pull they use for everything else.
        let mut stamped: Vec<Vec<u8>> = Vec::new();
        if let (Some(identity), Some(device), Some(cert)) = (
            self.ap_identity.as_ref(),
            self.ap_device.as_ref(),
            self.ap_cert.as_ref(),
        ) {
            for (event_id, _, _) in &outcome.stored {
                let writer = device.verifying_key().to_bytes();
                let seq = room.writer_next_seq(&writer);
                stamped.push(
                    room.finalize(identity, device, cert, *event_id, seq, now)
                        .map_err(|_| ErrorCode::BadSignature.as_u8())?,
                );
            }
        }
        if let Some(j) = self.journal.as_mut() {
            for (_, raw, _) in &outcome.stored {
                let _ = j.append_room_event(&push.room_id, raw);
            }
            for raw in &stamped {
                let _ = j.append_room_event(&push.room_id, raw);
            }
        }

        PushAck {
            accepted: outcome.accepted,
            rejected: outcome.rejected,
            redirect: None,
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    pub fn room_pull(&mut self, auth: &HelloAuth, pull: &RoomPull) -> Result<Vec<u8>, u8> {
        let room = self
            .rooms
            .get(&pull.room_id)
            .ok_or(ErrorCode::NotAttached.as_u8())?;
        let events = room.since(&auth.identity, &pull.cursors)?;
        PullReply { events }
            .to_frame()
            .and_then(|f| f.encode())
            .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Peer query (§10.7): any authenticated device may ask, only a bool is
    /// returned, and the answer rate is capped. The build graph leaks topology,
    /// not membership; refusing strangers would make creation-time checks
    /// impossible for owners who have no attachment on that access point.
    pub fn peer_query(&self, _auth: &HelloAuth, query: &PeerQuery) -> Result<Vec<u8>, u8> {
        PeerReply {
            peer: self.peers.contains_key(&query.ap_id),
        }
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| ErrorCode::BadEncoding.as_u8())
    }

    /// Rate-limited variant used by the request path: at most 8 answers per
    /// second, then 0x11 QUOTA_EXCEEDED.
    pub fn peer_query_limited(
        &mut self,
        auth: &HelloAuth,
        query: &PeerQuery,
    ) -> Result<Vec<u8>, u8> {
        let now = self.now();
        if now != self.peer_window {
            self.peer_window = now;
            self.peer_count = 0;
        }
        self.peer_count += 1;
        if self.peer_count > 8 {
            return Err(ErrorCode::QuotaExceeded.as_u8());
        }
        self.peer_query(auth, query)
    }

    pub fn attach(
        &mut self,
        att: &Attachment,
        self_ap_id: &[u8; 32],
    ) -> Result<(), AttachmentError> {
        let now = self.now();
        self.attachments.register(att, self_ap_id, now)?;
        if let Some(j) = self.journal.as_mut() {
            let _ = j.append_attachment(att);
        }
        Ok(())
    }

    pub fn leave_redirect(&mut self, r: &Redirect) -> Result<(), AttachmentError> {
        let now = self.now();
        self.redirects.put(r, now)?;
        if let Some(j) = self.journal.as_mut() {
            let _ = j.append_redirect(r);
        }
        Ok(())
    }

    pub fn drop_attachment(&mut self, member: &[u8; 32]) {
        self.attachments.remove(member);
    }

    pub fn inbox_len(&self, member: &[u8; 32]) -> usize {
        self.inboxes
            .get(member)
            .map(|i| i.events.len())
            .unwrap_or(0)
    }

    /// Handle a PUSH frame body and return the encoded reply frame.
    pub fn push(
        &mut self,
        writer: &[u8; 32],
        push: &Push,
    ) -> Result<Vec<u8>, ao_core::cbor::Error> {
        let now = self.now();

        if !self.attachments.answers(&push.recipient, now) {
            let redirect = self
                .redirects
                .lookup(&push.recipient, now)
                .and_then(|r| r.to_bytes().ok());
            return error_frame(ao_core::ErrorCode::NotAttached.as_u8(), redirect);
        }

        let mut accepted = Vec::new();
        let mut rejected: Vec<u64> = Vec::new();
        let mut stored: Vec<Vec<u8>> = Vec::new();

        {
            let inbox = self.inboxes.entry(push.recipient).or_default();
            for raw in &push.events {
                let decoded = match event::decode_and_verify(raw) {
                    Ok(d) => d,
                    Err(e) => {
                        rejected.push(match e {
                            event::Error::BadSignature => {
                                ao_core::ErrorCode::BadSignature.as_u8() as u64
                            }
                            _ => ao_core::ErrorCode::BadEncoding.as_u8() as u64,
                        });
                        continue;
                    }
                };
                if &decoded.event.writer != writer {
                    rejected.push(ao_core::ErrorCode::UnknownWriter.as_u8() as u64);
                    continue;
                }
                match inbox.add(
                    decoded.event.writer,
                    decoded.event.seq,
                    decoded.id,
                    raw.clone(),
                ) {
                    Ok(()) => {
                        stored.push(raw.clone());
                        accepted.push((decoded.event.writer, decoded.event.seq));
                    }
                    Err(code) => rejected.push(code as u64),
                }
            }
        }

        if let Some(j) = self.journal.as_mut() {
            for raw in &stored {
                let _ = j.append_event(&push.recipient, raw);
            }
        }

        PushAck {
            accepted,
            rejected,
            redirect: None,
        }
        .to_frame()?
        .encode()
    }

    /// Handle a PULL frame body and return the encoded reply frame.
    pub fn pull(&self, pull: &Pull) -> Result<Vec<u8>, ao_core::cbor::Error> {
        let events = self
            .inboxes
            .get(&pull.recipient)
            .map(|i| i.since(&pull.cursors))
            .unwrap_or_default();
        PullReply { events }.to_frame()?.encode()
    }
}

pub fn error_frame(code: u8, redirect: Option<Vec<u8>>) -> Result<Vec<u8>, ao_core::cbor::Error> {
    ErrorReply {
        code: code as u64,
        redirect,
    }
    .to_frame()?
    .encode()
}

fn peer_envelope(kind: u64, payload: Vec<u8>) -> Result<Vec<u8>, ao_core::cbor::Error> {
    PeerEnvelope { payload }.to_frame(kind)?.encode()
}

/// Result of one request after the handshake.
pub enum RequestReply {
    /// Encoded reply frame bytes.
    Frame(Vec<u8>),
    /// Error code (§13); the caller sends an error frame and closes.
    Error(u8),
}

/// Who is on this connection: the device that signs frames and the identity it
/// belongs to (§3.2 device certificate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloAuth {
    pub writer: [u8; 32],
    pub identity: [u8; 32],
}

/// Verify a hello frame against the access point clock (§3.2) and return the
/// device key (the writer for everything on this connection) and its identity.
pub fn verify_hello(now: u64, bytes: &[u8]) -> Result<HelloAuth, u8> {
    let frame = Frame::decode(bytes).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    if frame.kind != wire::HELLO {
        return Err(ao_core::ErrorCode::BadEncoding.as_u8());
    }
    let hello = Hello::from_frame(&frame).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    let cert = DeviceCert::from_bytes(&hello.device_cert)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    cert.verify(&cert.device_pub, now)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    Ok(HelloAuth {
        writer: cert.device_pub,
        identity: cert.identity_pub,
    })
}

impl ApCore {
    /// Handle one post-handshake request. Transport-independent: both the TCP
    /// harness and the iroh server call this.
    pub fn handle_request(&mut self, auth: &HelloAuth, bytes: &[u8]) -> RequestReply {
        let frame = match Frame::decode(bytes) {
            Ok(f) => f,
            Err(_) => return RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
        };
        match frame.kind {
            wire::PUSH => match Push::from_frame(&frame) {
                Ok(p) => match self.push(&auth.writer, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::PULL => match Pull::from_frame(&frame) {
                Ok(p) => match self.pull(&p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::ROOM_PUSH => match RoomPush::from_frame(&frame) {
                Ok(p) => match self.room_push(auth, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::ROOM_PULL => match RoomPull::from_frame(&frame) {
                Ok(p) => match self.room_pull(auth, &p) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::PEER_QUERY => match PeerQuery::from_frame(&frame) {
                Ok(q) => match self.peer_query_limited(auth, &q) {
                    Ok(reply) => RequestReply::Frame(reply),
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::AP_INVITE => match PeerEnvelope::from_frame(&frame) {
                Ok(e) => match self.peer_join(auth, &e.payload) {
                    Ok(payload) => match peer_envelope(wire::AP_PEER, payload) {
                        Ok(reply) => RequestReply::Frame(reply),
                        Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                    },
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::AP_PEER => match PeerEnvelope::from_frame(&frame) {
                Ok(e) => match self.peer_confirm(auth, &e.payload) {
                    Ok(payload) => match peer_envelope(wire::AP_PEER, payload) {
                        Ok(reply) => RequestReply::Frame(reply),
                        Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                    },
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            wire::AP_UNPEER => match PeerEnvelope::from_frame(&frame) {
                Ok(e) => match self.peer_unpeer(auth, &e.payload) {
                    Ok(payload) => match peer_envelope(wire::AP_UNPEER, payload) {
                        Ok(reply) => RequestReply::Frame(reply),
                        Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
                    },
                    Err(code) => RequestReply::Error(code),
                },
                Err(_) => RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
            },
            _ => RequestReply::Error(ao_core::ErrorCode::UnsupportedKind.as_u8()),
        }
    }
}

/// Decode a frame's kind, for dispatch.
pub fn kind_of(frame: &Frame) -> u64 {
    frame.kind
}
