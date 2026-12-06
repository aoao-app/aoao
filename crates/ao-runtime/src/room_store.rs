//! One room as an access point sees it: the treaty, every writer's log, the
//! Merkle root over everything stored, and the finalize stamps it has issued or
//! received.
//!
//! Access points never decrypt room payloads (§10.5); they check signatures,
//! membership, seq continuity and archive gates, and they stamp events so the
//! room can reach quorum (§7.2).

use std::collections::{HashMap, HashSet};

use ao_core::event;
use ao_core::finalize::{self, FinalizePayload};
use ao_core::identity::DeviceCert;
use ao_core::merkle;
use ao_core::policy::{self, CommitPayload, PolicyPayload};
use ao_core::treaty::Treaty;
use ao_core::ErrorCode;
use ed25519_dalek::SigningKey;

#[derive(Default)]
struct WriterLog {
    next: u64,
    ids: HashSet<[u8; 32]>,
    entries: Vec<RoomEntry>,
}

/// One stored event: (writer, seq, id, raw).
type RoomEntry = ([u8; 32], u64, [u8; 32], Vec<u8>);

impl WriterLog {
    fn add(&mut self, writer: [u8; 32], seq: u64, id: [u8; 32], raw: Vec<u8>) -> Result<bool, u8> {
        // A fresh log has no baseline: whatever seq arrives first defines it.
        if self.entries.is_empty() {
            self.ids.insert(id);
            self.entries.push((writer, seq, id, raw));
            self.next = seq + 1;
            return Ok(true);
        }
        if seq > self.next {
            return Err(ErrorCode::SeqGap.as_u8());
        }
        if seq < self.next {
            return Ok(self.ids.contains(&id));
        }
        self.ids.insert(id);
        self.entries.push((writer, seq, id, raw));
        self.next = seq + 1;
        Ok(true)
    }

    fn since(&self, cursor: u64) -> Vec<Vec<u8>> {
        self.entries
            .iter()
            .filter(|(_, seq, _, _)| *seq >= cursor)
            .map(|(_, _, _, raw)| raw.clone())
            .collect()
    }
}

pub struct RoomStore {
    treaty: Treaty,
    logs: HashMap<[u8; 32], WriterLog>,
    tree: merkle::Tree,
    /// event id → access point ids that stamped it (§7.2, deduplicated).
    finals: HashMap<[u8; 32], HashSet<[u8; 32]>>,
    /// device key → identity, learned from each push's hello certificate.
    devices: HashMap<[u8; 32], [u8; 32]>,
    /// policy event id → payload, so commits can prove their binding (§6.4).
    policies: HashMap<[u8; 32], ao_core::policy::PolicyPayload>,
    archived: Option<u64>,
    /// Merkle checkpoint kept after a room's events are purged by retention.
    checkpoint: Option<(u64, [u8; 32])>,
}

pub struct PushOutcome {
    pub accepted: Vec<([u8; 32], u64)>,
    pub rejected: Vec<u64>,
    /// Events accepted in this call, in order: (id, raw, epoch).
    pub stored: Vec<([u8; 32], Vec<u8>, u64)>,
}

impl RoomStore {
    pub fn new(treaty: Treaty) -> Self {
        Self {
            treaty,
            logs: HashMap::new(),
            tree: merkle::Tree::new(),
            finals: HashMap::new(),
            devices: HashMap::new(),
            policies: HashMap::new(),
            archived: None,
            checkpoint: None,
        }
    }

    pub fn treaty(&self) -> &Treaty {
        &self.treaty
    }

    pub fn room_id(&self) -> [u8; 32] {
        self.treaty.room_id
    }

    pub fn epoch(&self) -> u64 {
        self.treaty.epoch
    }

    pub fn is_member(&self, identity: &[u8; 32]) -> bool {
        self.treaty.is_member(identity)
    }

    pub fn push(
        &mut self,
        identity: &[u8; 32],
        writer: &[u8; 32],
        events: &[Vec<u8>],
    ) -> Result<PushOutcome, u8> {
        if !self.treaty.is_member(identity) {
            return Err(ErrorCode::NotMember.as_u8());
        }
        let mut out = PushOutcome {
            accepted: Vec::new(),
            rejected: Vec::new(),
            stored: Vec::new(),
        };
        for raw in events {
            let decoded = match event::decode_and_verify(raw) {
                Ok(d) => d,
                Err(e) => {
                    out.rejected.push(match e {
                        event::Error::BadSignature => ErrorCode::BadSignature.as_u8() as u64,
                        _ => ErrorCode::BadEncoding.as_u8() as u64,
                    });
                    continue;
                }
            };
            if &decoded.event.writer != writer {
                out.rejected.push(ErrorCode::UnknownWriter.as_u8() as u64);
                continue;
            }
            if let Some(mode) = self.archived {
                if mode == 1 {
                    out.rejected.push(ErrorCode::Archived.as_u8() as u64);
                    continue;
                }
            }
            let kind = decoded.event.kind;
            if !self.kind_allowed(kind) {
                out.rejected.push(ErrorCode::UnsupportedKind.as_u8() as u64);
                continue;
            }
            self.devices.insert(decoded.event.writer, *identity);
            if kind == 3 {
                if let Err(code) = self.apply_policy(&decoded, identity) {
                    out.rejected.push(code as u64);
                    continue;
                }
            }
            if kind == 2 {
                if let Err(code) = self.check_commit(&decoded) {
                    out.rejected.push(code as u64);
                    continue;
                }
            }
            let log = self.logs.entry(decoded.event.writer).or_default();
            match log.add(
                decoded.event.writer,
                decoded.event.seq,
                decoded.id,
                raw.clone(),
            ) {
                Ok(true) => {
                    self.tree.append(raw);
                    out.accepted.push((decoded.event.writer, decoded.event.seq));
                    out.stored
                        .push((decoded.id, raw.clone(), self.treaty.epoch));
                    if kind == 11 {
                        self.note_finalize(&decoded);
                    }
                    if kind == 14 {
                        self.note_archive(&decoded);
                    }
                }
                Ok(false) => {}
                Err(code) => out.rejected.push(code as u64),
            }
        }
        Ok(out)
    }

    /// Pull everything at or after each writer's cursor.
    pub fn since(
        &self,
        identity: &[u8; 32],
        cursors: &[([u8; 32], u64)],
    ) -> Result<Vec<Vec<u8>>, u8> {
        if !self.treaty.is_member(identity) {
            return Err(ErrorCode::NotMember.as_u8());
        }
        let map: HashMap<[u8; 32], u64> = cursors.iter().copied().collect();
        let mut out = Vec::new();
        let mut writers: Vec<&[u8; 32]> = self.logs.keys().collect();
        writers.sort();
        for writer in writers {
            let cursor = map.get(writer).copied().unwrap_or(0);
            out.extend(self.logs[writer].since(cursor));
        }
        Ok(out)
    }

    /// Number of distinct access points that stamped `event_id`.
    pub fn finalize_count(&self, event_id: &[u8; 32]) -> usize {
        self.finals.get(event_id).map(HashSet::len).unwrap_or(0)
    }

    pub fn seen_root(&self) -> [u8; 32] {
        match self.checkpoint {
            Some((_, root)) if self.tree.is_empty() => root,
            _ => self.tree.root(),
        }
    }

    pub fn tree_size(&self) -> usize {
        match self.checkpoint {
            Some((size, _)) if self.tree.is_empty() => size as usize,
            _ => self.tree.len(),
        }
    }

    /// Archive mode, as last adopted from a kind=14 event.
    pub fn archived_mode(&self) -> Option<u64> {
        self.archived
    }

    pub fn set_archived(&mut self, mode: u64) {
        self.archived = Some(mode);
    }

    /// Seed the Merkle checkpoint left behind when retention purged the events.
    pub fn set_checkpoint(&mut self, tree_size: u64, root: [u8; 32]) {
        self.checkpoint = Some((tree_size, root));
    }

    /// Next seq for a writer's log (used when this access point stamps events).
    pub fn writer_next_seq(&self, writer: &[u8; 32]) -> u64 {
        self.logs.get(writer).map(|l| l.next).unwrap_or(0)
    }

    /// Adopt a newer revision of the treaty (already verified by the caller).
    pub fn update_treaty(&mut self, treaty: Treaty) {
        self.treaty = treaty;
    }

    /// Stamp one event as this access point (§7.1). The caller supplies the
    /// access point identity (also the ap_id in the payload), its device key
    /// and that device's certificate.
    pub fn finalize(
        &mut self,
        identity: &SigningKey,
        device: &SigningKey,
        cert: &DeviceCert,
        event_id: [u8; 32],
        seq: u64,
        client_time: u64,
    ) -> Result<Vec<u8>, String> {
        let payload = FinalizePayload {
            event_id,
            epoch: self.treaty.epoch,
            seen_root: self.tree.root(),
            ap_id: identity.verifying_key().to_bytes(),
        };
        let bytes = payload.to_bytes().map_err(|e| e.to_string())?;
        let mut ev = event::Event {
            version: 0,
            writer: device.verifying_key().to_bytes(),
            seq,
            parents: Vec::new(),
            kind: 11,
            payload: bytes,
            client_time,
            sig: [0; 64],
        };
        ev.sign(device).map_err(|e| e.to_string())?;
        let raw = ev.to_bytes().map_err(|e| e.to_string())?;
        // The stamp must satisfy §3.2/§7.2 binding before it is stored.
        finalize::verify_stamp(&payload, &cert.device_pub, cert, client_time, &self.treaty)
            .map_err(|e| format!("{e:?}"))?;
        let decoded = event::decode_and_verify(&raw).map_err(|e| format!("{e:?}"))?;
        self.note_finalize_payload(&payload);
        self.tree.append(&raw);
        let writer = device.verifying_key().to_bytes();
        let log = self.logs.entry(writer).or_default();
        if log.entries.is_empty() {
            log.next = seq;
        }
        log.ids.insert(decoded.id);
        log.entries.push((writer, seq, decoded.id, raw.clone()));
        log.next = seq + 1;
        Ok(raw)
    }

    fn kind_allowed(&self, kind: u64) -> bool {
        match self.archived {
            // readonly: content, receipts, retention hints and infrastructure.
            Some(0) => !matches!(kind, 1 | 2 | 3 | 6 | 7 | 8 | 9 | 10 | 13 | 15 | 17),
            Some(_) => false,
            None => true,
        }
    }

    fn note_finalize(&mut self, decoded: &event::Decoded) {
        if let Ok(payload) = FinalizePayload::from_bytes(&decoded.event.payload) {
            self.note_finalize_payload(&payload);
        }
    }

    fn note_finalize_payload(&mut self, payload: &FinalizePayload) {
        self.finals
            .entry(payload.event_id)
            .or_default()
            .insert(payload.ap_id);
    }

    fn note_archive(&mut self, decoded: &event::Decoded) {
        if let Ok(archive) = ao_core::room::Archive::from_bytes(&decoded.event.payload) {
            self.archived = Some(archive.mode);
        }
    }

    /// Rebuild state from storage: events were verified when accepted, so
    /// replay only restores logs, the Merkle tree and the stamp archive.
    pub fn replay_event(&mut self, raw: &[u8]) -> bool {
        let Ok(decoded) = event::decode_and_verify(raw) else {
            return false;
        };
        let log = self.logs.entry(decoded.event.writer).or_default();
        if log
            .add(
                decoded.event.writer,
                decoded.event.seq,
                decoded.id,
                raw.to_vec(),
            )
            .is_err()
        {
            return false;
        }
        self.tree.append(raw);
        if decoded.event.kind == 11 {
            self.note_finalize(&decoded);
        }
        if decoded.event.kind == 14 {
            self.note_archive(&decoded);
        }
        true
    }

    /// A policy event carries the full revised treaty and must come from the
    /// current owner. The access point adopts the new treaty, which is what
    /// makes a removed member's pull fail afterwards.
    fn apply_policy(&mut self, decoded: &event::Decoded, identity: &[u8; 32]) -> Result<(), u8> {
        let payload = PolicyPayload::from_bytes(&decoded.event.payload)
            .map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        let revised = payload
            .treaty()
            .map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        if revised.room_id != self.treaty.room_id {
            return Err(ErrorCode::BadEncoding.as_u8());
        }
        if &revised.owner != identity {
            return Err(ErrorCode::OwnerRequired.as_u8());
        }
        revised
            .verify()
            .map_err(|_| ErrorCode::OwnerRequired.as_u8())?;
        // A revision may reach the access point twice: once as the room push's
        // `treaty` field (so the removed member is locked out immediately) and
        // again as the logged policy event the remaining members adopt. The
        // second copy is idempotent when it is byte-identical; anything else at
        // the same version is a fork.
        if revised.version < self.treaty.version || revised.epoch < self.treaty.epoch {
            return Err(ErrorCode::EpochMismatch.as_u8());
        }
        if revised.version == self.treaty.version {
            let same = revised.epoch == self.treaty.epoch
                && match (revised.to_bytes(), self.treaty.to_bytes()) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                };
            if !same {
                return Err(ErrorCode::EpochMismatch.as_u8());
            }
            self.policies.insert(decoded.id, payload);
            return Ok(());
        }
        self.treaty = revised;
        self.policies.insert(decoded.id, payload);
        Ok(())
    }

    /// A commit must reference a policy event this access point already saw,
    /// and the binding must hold (§6.4).
    fn check_commit(&self, decoded: &event::Decoded) -> Result<(), u8> {
        let commit = CommitPayload::from_bytes(&decoded.event.payload)
            .map_err(|_| ErrorCode::BadEncoding.as_u8())?;
        let policy = self
            .policies
            .get(&commit.treaty_ref)
            .ok_or(ErrorCode::BadEncoding.as_u8())?;
        let owner = self.treaty.owner;
        policy::check_binding(&commit, &commit.treaty_ref, policy, &owner)
            .map(|_| ())
            .map_err(|e| e.code().as_u8())
    }
}
