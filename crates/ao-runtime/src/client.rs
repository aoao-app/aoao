//! Client runtime for the M1 single-chat path.
//!
//! What the client does is exactly §11.3: send to every home AP of the peer
//! concurrently, count success on the first ACK, follow a redirect when the
//! peer moved, and pull from every home AP with cursors, merging what arrives.
//!
//! The socket layer is behind [`Wire`]; `Client::new` uses the TCP harness,
//! `Client::with_wire` swaps in iroh/QUIC without touching this logic.

use std::collections::HashMap;
use std::sync::Arc;

use ao_core::credentials::{Attachment, Redirect};
use ao_core::event::{self, Event};
use ao_core::identity::DeviceCert;
use ao_core::log::Store;
use ao_core::session::ContactCard;
use ed25519_dalek::SigningKey;

use crate::transport::Wire;
use crate::wire::{
    Credential, PeerQuery, Pull, PullAck, Push, RoomHead, RoomHeadReply, RoomPull, RoomPush,
};

pub use crate::transport::endpoint_bytes;

#[derive(Clone, Debug, Default)]
pub struct SendReport {
    pub delivered: bool,
    pub accepted: usize,
    pub attempted: usize,
    /// Endpoints the peer's old access points pointed at.
    pub redirects: Vec<Vec<u8>>,
    /// Per-endpoint outcome, for tests and client logs.
    pub per_endpoint: Vec<(String, bool)>,
    /// Transport errors, in the same order as `per_endpoint` failures.
    pub errors: Vec<String>,
    /// The encoded event, for retrying after an outage.
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct PullReport {
    pub applied: usize,
    pub sources: usize,
}

/// One source's checkpoint answer, or `None` when it refused (down, not a
/// member, or no such room).
pub type RoomHeads = Vec<(Vec<u8>, Option<RoomHeadReply>)>;

/// Outcome of pushing one room event to the ap_set.
#[derive(Clone, Debug, Default)]
pub struct RoomReport {
    pub delivered: bool,
    pub accepted: usize,
    pub attempted: usize,
    pub per_endpoint: Vec<(String, bool)>,
    /// Error codes returned by access points that refused the event.
    pub rejected: Vec<u64>,
    /// Id and raw bytes of the event this call produced (empty on create).
    pub id: Option<[u8; 32]>,
    pub raw: Vec<u8>,
}

/// Outcome of pulling a room: how many events were applied locally and the
/// finalize stamps collected per event id, keyed by event.
#[derive(Clone, Debug, Default)]
pub struct RoomPullReport {
    pub applied: usize,
    pub sources: usize,
    pub finalized: Vec<([u8; 32], Vec<[u8; 32]>)>,
}

/// Outcome of submitting a credential (§10.6).
#[derive(Clone, Debug, Default)]
pub struct CredentialReport {
    pub attempted: usize,
    pub accepted: usize,
    /// Expiry reported by the first accepting access point.
    pub expires_at: Option<u64>,
    pub errors: Vec<String>,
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
    wire: Arc<dyn Wire>,
}

impl Client {
    pub fn new(identity_seed: u8, device_seed: u8, _now: u64) -> Self {
        Self::with_wire(
            identity_seed,
            device_seed,
            _now,
            Arc::new(crate::transport::TcpWire::new()),
        )
    }

    pub fn with_wire(identity_seed: u8, device_seed: u8, _now: u64, wire: Arc<dyn Wire>) -> Self {
        let identity = SigningKey::from_bytes(&[identity_seed; 32]);
        let device = SigningKey::from_bytes(&[device_seed; 32]);
        Self {
            member: identity.verifying_key().to_bytes(),
            identity,
            device,
            store: Store::new(),
            wire,
        }
    }

    /// The device secret, so a transport endpoint can reuse it (§3.2).
    pub fn device_key(&self) -> &SigningKey {
        &self.device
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

    /// Migration pointer for an old access point (§10.6): signed by us, kept
    /// only by that AP for the given window.
    pub fn redirect(
        &self,
        new_ap_endpoint: Vec<Vec<u8>>,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Redirect, Error> {
        let mut r = Redirect {
            version: 0,
            member: [0; 32],
            new_ap_endpoint,
            issued_at,
            expires_at,
            sig: [0; 64],
        };
        r.sign(&self.identity).map_err(Error::Credential)?;
        Ok(r)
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
            key_package: None,
            profile_raw: None,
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
        scope: [u8; 32],
        client_time: u64,
    ) -> Result<Event, Error> {
        let cert = self.device_cert(client_time)?;
        let mut e = Event {
            version: event::EVENT_VERSION,
            writer: [0; 32],
            seq: self.store.head(&self.writer()),
            parents: vec![],
            kind,
            payload,
            client_time,
            scope,
            device_cert: cert.to_bytes().map_err(Error::Cert)?,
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
        let event = self.make_event(
            kind,
            payload,
            ao_core::session::session_id(&self.identity.verifying_key().to_bytes(), &to),
            client_time,
        )?;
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
            let push = Push {
                recipient: to,
                events: vec![raw.clone()],
            };
            match self.wire.push(ep, &cert, &push) {
                Ok(out) => {
                    report.per_endpoint.push((label, out.delivered));
                    if out.delivered {
                        report.accepted += 1;
                        report.delivered = true;
                    }
                    if let Some(r) = out.redirect {
                        report.redirects.push(r);
                    }
                }
                Err(e) => {
                    report.per_endpoint.push((label, false));
                    report.errors.push(e.to_string());
                }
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
                let push = Push {
                    recipient: to,
                    events: vec![raw.clone()],
                };
                if let Ok(out) = self.wire.push(ep, &cert, &push) {
                    if out.delivered {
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
            let push = Push {
                recipient: to,
                events: vec![raw.to_vec()],
            };
            match self.wire.push(ep, &cert, &push) {
                Ok(out) => {
                    report.per_endpoint.push((label, out.delivered));
                    if out.delivered {
                        report.accepted += 1;
                        report.delivered = true;
                    }
                    if let Some(r) = out.redirect {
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
            let pull = Pull {
                recipient: to,
                cursors: cursors.clone(),
            };
            if let Ok(page) = self.wire.pull(ep, &cert, &pull) {
                report.sources += 1;
                // Typing is a client-UI concern; this harness keeps the event
                // path only (§5.6 signals never become events).
                for raw in page.events {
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

    /// Confirm what `pull` applied. The cursors are the local heads, so an
    /// access point marks exactly the deliveries the client already holds.
    pub fn pull_ack(
        &mut self,
        endpoints: &[Vec<u8>],
        to: [u8; 32],
        now: u64,
    ) -> Result<u64, Error> {
        let cert = self.device_cert(now)?;
        let cursors: Vec<([u8; 32], u64)> = self
            .store
            .writers()
            .map(|w| (*w, self.store.head(w)))
            .collect();
        let ack = PullAck {
            recipient: to,
            cursors,
        };
        let mut acked = 0u64;
        for ep in endpoints {
            if let Ok(n) = self.wire.pull_ack(ep, &cert, &ack) {
                acked += n;
            }
        }
        Ok(acked)
    }

    /// Register a room on every access point of its ap_set by pushing the
    /// treaty (empty event list). Fails per endpoint, not globally.
    pub fn create_room(
        &mut self,
        endpoints: &[Vec<u8>],
        room_id: [u8; 32],
        treaty: &[u8],
        now: u64,
    ) -> Result<RoomReport, Error> {
        let cert = self.device_cert(now)?;
        let mut report = RoomReport {
            attempted: endpoints.len(),
            ..Default::default()
        };
        for ep in endpoints {
            let label = String::from_utf8_lossy(ep).into_owned();
            let push = RoomPush {
                room_id,
                treaty: Some(treaty.to_vec()),
                events: Vec::new(),
            };
            match self.wire.room_push(ep, &cert, &push) {
                Ok((_, rejected)) if rejected.is_empty() => {
                    report.per_endpoint.push((label, true));
                    report.accepted += 1;
                    report.delivered = true;
                }
                Ok((_, rejected)) => {
                    report.per_endpoint.push((label, false));
                    report.rejected.extend(rejected);
                }
                Err(_) => report.per_endpoint.push((label, false)),
            }
        }
        Ok(report)
    }

    /// Send one room event to every access point of the ap_set (§11.3 for
    /// rooms). The local store records it first, so the sender's own seq keeps
    /// moving even when no access point accepts.
    pub fn room_send(
        &mut self,
        endpoints: &[Vec<u8>],
        room_id: [u8; 32],
        kind: u64,
        payload: Vec<u8>,
        now: u64,
        client_time: u64,
    ) -> Result<RoomReport, Error> {
        let event = self.make_event(kind, payload, room_id, client_time)?;
        let raw = event.to_bytes().map_err(Error::Event)?;
        let decoded = event::decode_and_verify(&raw).map_err(Error::Event)?;
        let _ = self.store.accept(&decoded);
        let cert = self.device_cert(now)?;
        let mut report = RoomReport {
            attempted: endpoints.len(),
            id: Some(decoded.id),
            raw: raw.clone(),
            ..Default::default()
        };
        for ep in endpoints {
            let label = String::from_utf8_lossy(ep).into_owned();
            let push = RoomPush {
                room_id,
                treaty: None,
                events: vec![raw.clone()],
            };
            match self.wire.room_push(ep, &cert, &push) {
                Ok((_, rejected)) if rejected.is_empty() => {
                    report.per_endpoint.push((label, true));
                    report.accepted += 1;
                    report.delivered = true;
                }
                Ok((_, rejected)) => {
                    report.per_endpoint.push((label, false));
                    report.rejected.extend(rejected);
                }
                Err(_) => report.per_endpoint.push((label, false)),
            }
        }
        Ok(report)
    }

    /// Submit an attachment or migration pointer to each endpoint until one
    /// accepts (§10.6).
    pub fn credential(
        &mut self,
        endpoints: &[Vec<u8>],
        cred: &Credential,
        now: u64,
    ) -> Result<CredentialReport, Error> {
        let cert = self.device_cert(now)?;
        let mut report = CredentialReport::default();
        for ep in endpoints {
            report.attempted += 1;
            match self.wire.credential(ep, &cert, cred) {
                Ok(reply) => {
                    report.accepted += 1;
                    report.expires_at = Some(reply.expires_at);
                    return Ok(report);
                }
                Err(e) => report
                    .errors
                    .push(format!("{}: {e}", String::from_utf8_lossy(ep))),
            }
        }
        Ok(report)
    }

    /// Ask every source for its room checkpoint (§11.3), in the given order.
    /// A source that refuses (down, not a member, no such room) yields None so
    /// callers can still rank the ones that answered.
    pub fn room_heads(
        &self,
        endpoints: &[Vec<u8>],
        room_id: [u8; 32],
        now: u64,
    ) -> Result<RoomHeads, Error> {
        let cert = self.device_cert(now)?;
        Ok(endpoints
            .iter()
            .map(|ep| {
                let head = self.wire.room_head(ep, &cert, &RoomHead { room_id }).ok();
                (ep.clone(), head)
            })
            .collect())
    }

    /// Pull room events from every access point, merge by (writer, seq), and
    /// collect the finalize stamps per event id.
    pub fn room_pull(
        &mut self,
        endpoints: &[Vec<u8>],
        room_id: [u8; 32],
        now: u64,
    ) -> Result<RoomPullReport, Error> {
        let cert = self.device_cert(now)?;
        let cursors: Vec<([u8; 32], u64)> = self
            .store
            .writers()
            .map(|w| (*w, self.store.head(w)))
            .collect();
        let mut report = RoomPullReport::default();
        let mut stamps: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
        for ep in endpoints {
            let pull = RoomPull {
                room_id,
                cursors: cursors.clone(),
            };
            if let Ok(page) = self.wire.room_pull(ep, &cert, &pull) {
                report.sources += 1;
                for raw in page.events {
                    if let Ok(d) = event::decode_and_verify(&raw) {
                        if d.event.kind == 11 {
                            if let Ok(p) =
                                ao_core::finalize::FinalizePayload::from_bytes(&d.event.payload)
                            {
                                // A batch stamp votes for every event it
                                // covers (§7.1); field 0 is just the first.
                                for event_id in p.stamped_events() {
                                    let list = stamps.entry(event_id).or_default();
                                    if !list.contains(&p.ap_id) {
                                        list.push(p.ap_id);
                                    }
                                }
                            }
                            continue;
                        }
                        match self.store.accept(&d) {
                            Ok(ao_core::log::Outcome::Applied) => report.applied += 1,
                            Ok(_) => {}
                            Err(_) => {}
                        }
                    }
                }
            }
        }
        report.finalized = stamps.into_iter().collect();
        Ok(report)
    }

    /// Ask one access point whether it is a peer of `ap_id` (§10.7).
    pub fn is_peer(&self, endpoint: &[u8], ap_id: [u8; 32], now: u64) -> Result<bool, Error> {
        let cert = self.device_cert(now)?;
        self.wire
            .peer_query(endpoint, &cert, &PeerQuery { ap_id })
            .map_err(|_| Error::LocalReject)
    }
}
