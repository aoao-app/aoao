//! Transport-independent access point core: attachment gate, inbox rules,
//! push/pull frame handling, journal. Both the TCP harness and the iroh server
//! call into this; no socket types here.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use ao_core::{
    credentials::{Attachment, Redirect},
    event,
    home::{AttachmentError, AttachmentTable, RedirectBook},
    identity::DeviceCert,
};

use crate::persistence::{self, Journal};
use crate::wire::{self, ErrorReply, Frame, Hello, Pull, PullReply, Push, PushAck};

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
    journal: Option<Journal>,
}

impl ApCore {
    pub fn open(now_override: Option<u64>, data_dir: Option<PathBuf>) -> std::io::Result<Self> {
        let mut core = Self {
            now_override,
            attachments: AttachmentTable::new(),
            redirects: RedirectBook::new(),
            inboxes: HashMap::new(),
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

/// Result of one request after the handshake.
pub enum RequestReply {
    /// Encoded reply frame bytes.
    Frame(Vec<u8>),
    /// Error code (§13); the caller sends an error frame and closes.
    Error(u8),
}

/// Verify a hello frame against the access point clock (§3.2) and return the
/// device public key, which is the writer for everything on this connection.
pub fn verify_hello(now: u64, bytes: &[u8]) -> Result<[u8; 32], u8> {
    let frame = Frame::decode(bytes).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    if frame.kind != wire::HELLO {
        return Err(ao_core::ErrorCode::BadEncoding.as_u8());
    }
    let hello = Hello::from_frame(&frame).map_err(|_| ao_core::ErrorCode::BadEncoding.as_u8())?;
    let cert = DeviceCert::from_bytes(&hello.device_cert)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    cert.verify(&cert.device_pub, now)
        .map_err(|_| ao_core::ErrorCode::BadCert.as_u8())?;
    Ok(cert.device_pub)
}

impl ApCore {
    /// Handle one post-handshake request. Transport-independent: both the TCP
    /// harness and the iroh server call this.
    pub fn handle_request(&mut self, writer: &[u8; 32], bytes: &[u8]) -> RequestReply {
        let frame = match Frame::decode(bytes) {
            Ok(f) => f,
            Err(_) => return RequestReply::Error(ao_core::ErrorCode::BadEncoding.as_u8()),
        };
        match frame.kind {
            wire::PUSH => match Push::from_frame(&frame) {
                Ok(p) => match self.push(writer, &p) {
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
            _ => RequestReply::Error(ao_core::ErrorCode::UnsupportedKind.as_u8()),
        }
    }
}

/// Decode a frame's kind, for dispatch.
pub fn kind_of(frame: &Frame) -> u64 {
    frame.kind
}
