//! Client runtime for the M1 single-chat path.
//!
//! What the client does is exactly §11.3: send to every home AP of the peer
//! concurrently, count success on the first ACK, follow a redirect when the
//! peer moved, and pull from every home AP with cursors, merging what arrives.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use ao_core::credentials::{Attachment, Redirect};
use ao_core::event::{self, Event};
use ao_core::identity::DeviceCert;
use ao_core::log::Store;
use ao_core::session::ContactCard;
use ed25519_dalek::SigningKey;

use crate::net::{read_frame, write_frame};
use crate::wire::{self, Frame, Hello, Pull, PullReply, Push, PushAck};

pub fn endpoint_bytes(addr: SocketAddr) -> Vec<u8> {
    addr.to_string().into_bytes()
}

fn parse_endpoint(bytes: &[u8]) -> Option<SocketAddr> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

#[derive(Clone, Debug, Default)]
pub struct SendReport {
    pub delivered: bool,
    pub accepted: usize,
    pub attempted: usize,
    /// Endpoints the peer's old access points pointed at.
    pub redirects: Vec<Vec<u8>>,
    /// Per-endpoint outcome, for tests and client logs.
    pub per_endpoint: Vec<(String, bool)>,
    /// The encoded event, for retrying after an outage.
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct PullReport {
    pub applied: usize,
    pub sources: usize,
}

/// Failures before an event reaches the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Cert(ao_core::identity::Error),
    Credential(ao_core::credentials::Error),
    Session(ao_core::session::Error),
    Event(event::Error),
    LocalReject,
}

pub struct Client {
    identity: SigningKey,
    device: SigningKey,
    pub member: [u8; 32],
    pub store: Store,
}

impl Client {
    pub fn new(identity_seed: u8, device_seed: u8, _now: u64) -> Self {
        let identity = SigningKey::from_bytes(&[identity_seed; 32]);
        let device = SigningKey::from_bytes(&[device_seed; 32]);
        Self {
            member: identity.verifying_key().to_bytes(),
            identity,
            device,
            store: Store::new(),
        }
    }

    pub fn writer(&self) -> [u8; 32] {
        self.device.verifying_key().to_bytes()
    }

    pub fn device_cert(&self, now: u64) -> Result<DeviceCert, Error> {
        let mut cert = DeviceCert {
            identity_pub: [0; 32],
            device_pub: self.device.verifying_key().to_bytes(),
            scope: 0,
            not_before: now.saturating_sub(300),
            not_after: now + 365 * 86_400,
            sig: [0; 64],
        };
        cert.sign(&self.identity).map_err(Error::Cert)?;
        Ok(cert)
    }

    pub fn attachment(
        &self,
        ap_id: [u8; 32],
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Attachment, Error> {
        let mut a = Attachment {
            version: 0,
            member: [0; 32],
            ap_id,
            issued_at,
            expires_at,
            contact_digest: None,
            sig: [0; 64],
        };
        a.sign(&self.identity).map_err(Error::Credential)?;
        Ok(a)
    }

    pub fn contact_card(
        &self,
        endpoints: Vec<Vec<u8>>,
        updated_at: u64,
    ) -> Result<ContactCard, Error> {
        let mut c = ContactCard {
            member: [0; 32],
            home_ap_endpoints: endpoints,
            push_endpoint: None,
            version: 1,
            updated_at,
            sig: [0; 64],
        };
        c.sign(&self.identity).map_err(Error::Session)?;
        Ok(c)
    }

    /// Build and sign one event at the next seq of this device's log.
    pub fn make_event(
        &self,
        kind: u64,
        payload: Vec<u8>,
        client_time: u64,
    ) -> Result<Event, Error> {
        let mut e = Event {
            version: 0,
            writer: [0; 32],
            seq: self.store.head(&self.writer()),
            parents: vec![],
            kind,
            payload,
            client_time,
            sig: [0; 64],
        };
        e.sign(&self.device).map_err(Error::Event)?;
        Ok(e)
    }

    /// Push one event to every home AP of `to`; success on the first ACK.
    pub fn send(
        &mut self,
        endpoints: &[Vec<u8>],
        to: [u8; 32],
        kind: u64,
        payload: Vec<u8>,
        now: u64,
        client_time: u64,
    ) -> Result<SendReport, Error> {
        let event = self.make_event(kind, payload, client_time)?;
        let raw = event.to_bytes().map_err(Error::Event)?;
        // Keep our own copy: the sender's log is the last-resort copy (§11.3).
        let decoded = event::decode_and_verify(&raw).map_err(Error::Event)?;
        self.store
            .accept(&decoded)
            .map_err(|_| Error::LocalReject)?;
        let cert = self.device_cert(now)?;

        let mut report = SendReport {
            attempted: endpoints.len(),
            raw: raw.clone(),
            ..Default::default()
        };
        let mut retry: Vec<Vec<u8>> = Vec::new();

        for ep in endpoints {
            let label = String::from_utf8_lossy(ep).into_owned();
            match push_once(ep, &to, &raw, &cert) {
                Ok((accepted, redirect)) => {
                    report.per_endpoint.push((label, accepted));
                    if accepted {
                        report.accepted += 1;
                        report.delivered = true;
                    }
                    if let Some(r) = redirect {
                        report.redirects.push(r);
                    }
                }
                Err(_) => report.per_endpoint.push((label, false)),
            }
        }

        // Stale contact card: follow the migration pointer once.
        if !report.delivered {
            let mut followed = HashMap::new();
            for r in report.redirects.clone() {
                for ep in Redirect::from_bytes(&r)
                    .map(|red| red.new_ap_endpoint)
                    .unwrap_or_default()
                {
                    followed.insert(ep, true);
                }
            }
            for ep in followed.keys() {
                if let Ok((accepted, _)) = push_once(ep, &to, &raw, &cert) {
                    if accepted {
                        report.accepted += 1;
                        report.delivered = true;
                        retry.push(ep.clone());
                    }
                }
            }
            report.attempted += followed.len();
        }
        Ok(report)
    }

    /// Re-push an already-built event after an outage. Safe to call with the
    /// same bytes repeatedly: access points dedupe by (writer, seq) and id.
    pub fn retry(
        &mut self,
        endpoints: &[Vec<u8>],
        to: [u8; 32],
        raw: &[u8],
        now: u64,
    ) -> Result<SendReport, Error> {
        let mut report = SendReport {
            attempted: endpoints.len(),
            raw: raw.to_vec(),
            ..Default::default()
        };
        let cert = self.device_cert(now)?;
        for ep in endpoints {
            let label = String::from_utf8_lossy(ep).into_owned();
            match push_once(ep, &to, raw, &cert) {
                Ok((accepted, redirect)) => {
                    report.per_endpoint.push((label, accepted));
                    if accepted {
                        report.accepted += 1;
                        report.delivered = true;
                    }
                    if let Some(r) = redirect {
                        report.redirects.push(r);
                    }
                }
                Err(_) => report.per_endpoint.push((label, false)),
            }
        }
        Ok(report)
    }

    /// Pull from every home AP, merging by (writer, seq) through the local
    /// store so re-delivery is a no-op.
    pub fn pull(
        &mut self,
        endpoints: &[Vec<u8>],
        to: [u8; 32],
        now: u64,
    ) -> Result<PullReport, Error> {
        let cert = self.device_cert(now)?;
        let cursors: Vec<([u8; 32], u64)> = self
            .store
            .writers()
            .map(|w| (*w, self.store.head(w)))
            .collect();
        let mut report = PullReport::default();
        for ep in endpoints {
            if let Ok(frames) = pull_once(ep, &to, &cursors, &cert) {
                report.sources += 1;
                for raw in frames {
                    if let Ok(d) = event::decode_and_verify(&raw) {
                        match self.store.accept(&d) {
                            Ok(ao_core::log::Outcome::Applied) => report.applied += 1,
                            Ok(_) => {}
                            Err(_) => {}
                        }
                    }
                }
            }
        }
        Ok(report)
    }
}

fn connect(ep: &[u8], cert: &DeviceCert) -> io::Result<TcpStream> {
    let addr = parse_endpoint(ep)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad endpoint"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let hello = Hello {
        device_cert: cert
            .to_bytes()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cert"))?,
    };
    let bytes = hello
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "hello"))?;
    write_frame(&mut stream, &bytes)?;
    Ok(stream)
}

fn push_once(
    ep: &[u8],
    to: &[u8; 32],
    raw: &[u8],
    cert: &DeviceCert,
) -> io::Result<(bool, Option<Vec<u8>>)> {
    let mut stream = connect(ep, cert)?;
    let push = Push {
        recipient: *to,
        events: vec![raw.to_vec()],
    };
    let bytes = push
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "push"))?;
    write_frame(&mut stream, &bytes)?;

    let reply = Frame::decode(&read_frame(&mut stream)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
    match reply.kind {
        wire::PUSH_ACK => {
            let ack = PushAck::from_frame(&reply)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ack"))?;
            // An ACK with nothing accepted and nothing rejected means the
            // access point already had this exact event: idempotent success.
            Ok((
                !ack.accepted.is_empty() || ack.rejected.is_empty(),
                ack.redirect,
            ))
        }
        wire::ERROR => {
            let err = crate::wire::ErrorReply::from_frame(&reply)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "error reply"))?;
            if err.code == ao_core::ErrorCode::NotAttached.as_u8() as u64 {
                Ok((false, err.redirect))
            } else {
                Err(io::Error::other("rejected"))
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        )),
    }
}

fn pull_once(
    ep: &[u8],
    to: &[u8; 32],
    cursors: &[([u8; 32], u64)],
    cert: &DeviceCert,
) -> io::Result<Vec<Vec<u8>>> {
    let mut stream = connect(ep, cert)?;
    let pull = Pull {
        recipient: *to,
        cursors: cursors.to_vec(),
    };
    let bytes = pull
        .to_frame()
        .and_then(|f| f.encode())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull"))?;
    write_frame(&mut stream, &bytes)?;
    let reply = Frame::decode(&read_frame(&mut stream)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply"))?;
    if reply.kind != wire::PULL_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected reply",
        ));
    }
    let r = PullReply::from_frame(&reply)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pull reply"))?;
    Ok(r.events)
}
