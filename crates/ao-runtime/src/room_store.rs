//! One room as an access point sees it: the treaty, every writer's log, the
//! Merkle root over everything stored, and the finalize stamps it has issued or
//! received.
//!
//! Access points never decrypt room payloads (§10.5); they check signatures,
//! membership, seq continuity and archive gates, and they stamp events so the
//! room can reach quorum (§7.2).

use std::collections::{BTreeMap, HashMap, HashSet};

use ao_core::checkpoint::Checkpoint;
use ao_core::event;
use ao_core::finalize::{self, FinalizePayload};
use ao_core::identity::DeviceCert;
use ao_core::join::{InviteGrant, JoinApprove};
use ao_core::merkle;
use ao_core::policy::{self, CommitPayload, PolicyPayload};
use ao_core::rotation::{Phase, Rotation, RotationEvent};
use ao_core::treaty::{Treaty, ROLE_ADMIN, ROLE_OWNER};
use ao_core::ErrorCode;
use ed25519_dalek::SigningKey;

#[derive(Default)]
struct WriterLog {
    next: u64,
    /// seq → (event id, raw). Sparse: holes are seq used on another channel
    /// (direct message or another room), not corruption (§5.3).
    entries: BTreeMap<u64, ([u8; 32], Vec<u8>)>,
}

impl WriterLog {
    fn add(&mut self, seq: u64, id: [u8; 32], raw: Vec<u8>) -> Result<bool, u8> {
        if let Some((existing, _)) = self.entries.get(&seq) {
            return if *existing == id {
                Ok(false)
            } else {
                Err(ErrorCode::SeqFork.as_u8())
            };
        }
        self.entries.insert(seq, (id, raw));
        self.next = self.next.max(seq + 1);
        Ok(true)
    }

    fn since(&self, cursor: u64) -> Vec<Vec<u8>> {
        self.entries
            .range(cursor..)
            .map(|(_, (_, raw))| raw.clone())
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
    /// Canonical bytes of the genesis treaty, kept only for the version chain
    /// (§8.3, §16 G9): storage retains the newest revision, so without this a
    /// restart would lose version 0.
    genesis: Option<Vec<u8>>,
    archived: Option<u64>,
    /// Merkle checkpoint kept after a room's events are purged by retention.
    checkpoint: Option<(u64, [u8; 32])>,
    /// token_hash → grant, from kind=6 events signed by an owner or admin.
    grants: HashMap<[u8; 32], InviteGrant>,
    /// token hashes withdrawn by kind=10 (§10.2).
    revoked: HashSet<[u8; 32]>,
    /// Request ids an approver approved (kind 8) or rejected (kind 9).
    approved: HashSet<[u8; 32]>,
    rejected: HashSet<[u8; 32]>,
    /// Current rotation round, rebuilt from kind=17 log events (§6.7).
    rotation: Option<Rotation>,
    /// Latched joint-timeout warning from [`Rotation::tick`]; never a phase.
    rotation_alert: bool,
    /// Kind=17 readiness/acks seen before their proposal during a replay. They
    /// are applied once the round exists, so log order cannot lose a phase.
    pending_rotation: Vec<Vec<u8>>,
}

pub struct PushOutcome {
    pub accepted: Vec<([u8; 32], u64)>,
    pub rejected: Vec<u64>,
    /// Events accepted in this call, in order: (id, raw, epoch).
    pub stored: Vec<([u8; 32], Vec<u8>, u64)>,
}

/// What ingesting a peer's ROOM_SYNC reply brought in. `stored` carries enough
/// to write the same rows a local push would have written.
#[derive(Default)]
pub struct IngestOutcome {
    pub accepted: Vec<([u8; 32], u64)>,
    pub rejected: Vec<u64>,
    /// Newly stored events in order: (writer, seq, kind, raw).
    pub stored: Vec<([u8; 32], u64, u64, Vec<u8>)>,
}

impl RoomStore {
    pub fn new(treaty: Treaty) -> Self {
        let genesis = if treaty.version == 0 {
            treaty.to_bytes().ok()
        } else {
            None
        };
        Self {
            treaty,
            logs: HashMap::new(),
            tree: merkle::Tree::new(),
            finals: HashMap::new(),
            devices: HashMap::new(),
            policies: HashMap::new(),
            genesis,
            archived: None,
            checkpoint: None,
            grants: HashMap::new(),
            revoked: HashSet::new(),
            approved: HashSet::new(),
            rejected: HashSet::new(),
            rotation: None,
            rotation_alert: false,
            pending_rotation: Vec::new(),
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

    /// Record the genesis treaty bytes this room started from. Startup reloads
    /// them from meta because storage keeps only the newest revision.
    pub fn set_genesis(&mut self, raw: Vec<u8>) {
        if Treaty::from_bytes(&raw).map(|t| t.version == 0) == Ok(true) {
            self.genesis = Some(raw);
        }
    }

    /// Canonical signed treaty bytes from genesis to the newest revision, in
    /// version order (§8.3, §16 G9). A chain with a hole proves nothing, so a
    /// missing genesis or an unrecoverable revision answers empty: the joiner
    /// then behaves as it did before G9 instead of trusting a partial history.
    pub fn policy_chain(&self) -> Vec<Vec<u8>> {
        let mut by_version: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        for payload in self.policies.values() {
            if let Ok(t) = payload.treaty() {
                by_version.insert(t.version, payload.treaty.clone());
            }
        }
        // Genesis is authoritative at version 0: a policy event never is one.
        if let Some(raw) = &self.genesis {
            by_version.insert(0, raw.clone());
        }
        let mut out = Vec::with_capacity(by_version.len());
        for (index, (version, raw)) in by_version.into_iter().enumerate() {
            if version != index as u64 {
                return Vec::new();
            }
            out.push(raw);
        }
        out
    }

    pub fn is_member(&self, identity: &[u8; 32]) -> bool {
        self.treaty.is_member(identity)
    }

    /// Role the current treaty gives `identity`, if it is a member.
    pub fn role_of(&self, identity: &[u8; 32]) -> Option<u64> {
        self.treaty.role_of(identity)
    }

    /// Is `ap_id` delegated for this room (§6.1 `access_points`)? Only these
    /// access points may sync the room log between themselves (§16 G8).
    pub fn ap_delegated(&self, ap_id: &[u8; 32]) -> bool {
        self.treaty.access_points.iter().any(|a| &a.ap_id == ap_id)
    }

    /// The grant registered for `token_hash`, if an owner or admin signed one.
    pub fn invite_grant(&self, token_hash: &[u8; 32]) -> Option<&InviteGrant> {
        self.grants.get(token_hash)
    }

    /// Was the token withdrawn by an `invite_revoke` (kind 10)?
    pub fn invite_revoked(&self, token_hash: &[u8; 32]) -> bool {
        self.revoked.contains(token_hash)
    }

    /// Did an approver approve this request id?
    pub fn join_approved(&self, request_id: &[u8; 32]) -> bool {
        self.approved.contains(request_id)
    }

    /// Did an approver reject this request id?
    pub fn join_rejected(&self, request_id: &[u8; 32]) -> bool {
        self.rejected.contains(request_id)
    }

    pub fn push(
        &mut self,
        identity: &[u8; 32],
        writer: &[u8; 32],
        events: &[Vec<u8>],
    ) -> Result<PushOutcome, u8> {
        // A member may push; a delegated access point may only write the two
        // roles the log gives it (finalize stamps and rotation readiness), and
        // those are gated per event in `accept_event`.
        if !self.treaty.is_member(identity) && !self.ap_event_writer(identity) {
            return Err(ErrorCode::NotMember.as_u8());
        }
        let mut out = PushOutcome {
            accepted: Vec::new(),
            rejected: Vec::new(),
            stored: Vec::new(),
        };
        let mut changed = false;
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
            match self.accept_event(&decoded, raw, identity, Some(writer)) {
                Ok(true) => {
                    changed = true;
                    out.accepted.push((decoded.event.writer, decoded.event.seq));
                    out.stored
                        .push((decoded.id, raw.clone(), self.treaty.epoch));
                }
                Ok(false) => {}
                Err(code) => out.rejected.push(code as u64),
            }
        }
        if changed {
            self.rebuild_tree();
        }
        Ok(out)
    }

    /// True when `identity` may write log events as an access point: either it
    /// is delegated for this room, or the open rotation round names it.
    fn ap_event_writer(&self, identity: &[u8; 32]) -> bool {
        self.ap_delegated(identity)
            || self.rotation.as_ref().is_some_and(|r| {
                r.proposal().old_set.contains(identity) || r.proposal().new_set.contains(identity)
            })
    }

    /// Persist one verified event after the gates. `identity` is the party the
    /// access point authenticated (a member connection, or the author of a
    /// synced event); `require_writer` pins the writer on a direct push.
    ///
    /// Returns true when the event was newly stored, false for an exact
    /// retransmission.
    fn accept_event(
        &mut self,
        decoded: &event::Decoded,
        raw: &[u8],
        identity: &[u8; 32],
        require_writer: Option<&[u8; 32]>,
    ) -> Result<bool, u8> {
        if let Some(writer) = require_writer {
            if &decoded.event.writer != writer {
                return Err(ErrorCode::UnknownWriter.as_u8());
            }
        }
        // §5.1 v1: an event is bound to exactly one scope. Accepting an event
        // under a different scope would make cross-room replay work.
        if decoded.event.scope != self.treaty.room_id {
            return Err(ErrorCode::BadEncoding.as_u8());
        }
        if let Some(mode) = self.archived {
            if mode == 1 {
                return Err(ErrorCode::Archived.as_u8());
            }
        }
        let kind = decoded.event.kind;
        if !self.kind_allowed(kind) {
            return Err(ErrorCode::UnsupportedKind.as_u8());
        }
        if !self.authorized(identity, kind) {
            return Err(ErrorCode::NotMember.as_u8());
        }
        self.devices.insert(decoded.event.writer, decoded.author);
        if kind == 3 {
            self.apply_policy(decoded, identity)?;
        }
        if kind == 2 {
            self.check_commit(decoded)?;
        }
        let log = self.logs.entry(decoded.event.writer).or_default();
        match log.add(decoded.event.seq, decoded.id, raw.to_vec()) {
            Ok(true) => {
                if kind == 11 {
                    self.note_finalize(decoded);
                }
                if kind == 14 {
                    self.note_archive(decoded);
                }
                // Invite control events (6/8/9/10) only count when an owner
                // or admin signed them, so this runs after the signature gate
                // above and never for a rejected event.
                if matches!(kind, 6 | 8 | 9 | 10) {
                    self.note_control(decoded);
                }
                if kind == 17 {
                    self.note_rotation(decoded, raw);
                }
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(code) => Err(code),
        }
    }

    /// Which identities may write which kinds. Members write everything a
    /// normal log carries. A delegated access point may stamp (kind 11) and
    /// publish checkpoints (kind 12, §7.3); a rotation round's old/new sets may
    /// write readiness/ack (kind 17); any other kind from a non-member is
    /// refused.
    fn authorized(&self, identity: &[u8; 32], kind: u64) -> bool {
        if self.treaty.is_member(identity) {
            return true;
        }
        match kind {
            11 | 12 => self.ap_delegated(identity),
            17 => self.rotation.as_ref().is_some_and(|r| {
                r.proposal().old_set.contains(identity) || r.proposal().new_set.contains(identity)
            }),
            _ => false,
        }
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
        Ok(self.collect_since(cursors))
    }

    fn collect_since(&self, cursors: &[([u8; 32], u64)]) -> Vec<Vec<u8>> {
        let map: HashMap<[u8; 32], u64> = cursors.iter().copied().collect();
        let mut out = Vec::new();
        let mut writers: Vec<&[u8; 32]> = self.logs.keys().collect();
        writers.sort();
        for writer in writers {
            let cursor = map.get(writer).copied().unwrap_or(0);
            out.extend(self.logs[writer].since(cursor));
        }
        out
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
    /// A revision that advances the epoch is a rotation commit (§6.7).
    pub fn update_treaty(&mut self, treaty: Treaty) {
        let advanced = treaty.epoch > self.treaty.epoch;
        let epoch = treaty.epoch;
        self.treaty = treaty;
        if advanced {
            self.observe_commit(epoch);
        }
    }

    /// Stamp events as this access point (§7.1). One stamp may cover a batch
    /// (§16 G13): `stamped[0]` is field 0 and the rest become field 4.
    /// The caller supplies the access point identity (also the ap_id in the
    /// payload), its device key and that device's certificate.
    pub fn finalize(
        &mut self,
        identity: &SigningKey,
        device: &SigningKey,
        cert: &DeviceCert,
        stamped: &[[u8; 32]],
        seq: u64,
        client_time: u64,
    ) -> Result<Vec<u8>, String> {
        let Some((&event_id, batch)) = stamped.split_first() else {
            return Err("a stamp must cover at least one event".into());
        };
        let payload = FinalizePayload {
            event_id,
            epoch: self.treaty.epoch,
            seen_root: self.tree.root(),
            ap_id: identity.verifying_key().to_bytes(),
            batch: batch.to_vec(),
        };
        let bytes = payload.to_bytes().map_err(|e| e.to_string())?;
        let mut ev = event::Event {
            version: event::EVENT_VERSION,
            writer: device.verifying_key().to_bytes(),
            seq,
            parents: Vec::new(),
            kind: 11,
            payload: bytes,
            client_time,
            scope: self.treaty.room_id,
            device_cert: cert.to_bytes().map_err(|e| e.to_string())?,
            sig: [0; 64],
        };
        ev.sign(device).map_err(|e| e.to_string())?;
        let raw = ev.to_bytes().map_err(|e| e.to_string())?;
        // The stamp must satisfy §3.2/§7.2 binding before it is stored.
        finalize::verify_stamp(&payload, &cert.device_pub, cert, client_time, &self.treaty)
            .map_err(|e| format!("{e:?}"))?;
        let decoded = event::decode_and_verify(&raw).map_err(|e| format!("{e:?}"))?;
        self.note_finalize_payload(&payload);
        let writer = device.verifying_key().to_bytes();
        let log = self.logs.entry(writer).or_default();
        log.add(seq, decoded.id, raw.clone())
            .map_err(|e| e.to_string())?;
        self.rebuild_tree();
        Ok(raw)
    }

    /// Author this access point's kind=12 checkpoint (§7.3): the Merkle root
    /// over the room log as it stands right now, with the room id as scope.
    ///
    /// The declared `tree_size` and `root` cover the log *before* this event is
    /// inserted, so a peer can rebuild the same tree from the same events and
    /// compare. Signing with the AP's device key and its identity-bound
    /// certificate is what makes the claim attributable (§5.1).
    pub fn checkpoint_event(
        &mut self,
        identity: &SigningKey,
        device: &SigningKey,
        cert: &DeviceCert,
        seq: u64,
        client_time: u64,
    ) -> Result<Vec<u8>, String> {
        let checkpoint = Checkpoint {
            tree_size: self.tree.len() as u64,
            root: self.tree.root(),
            epoch: self.treaty.epoch,
            scope: self.treaty.room_id,
        };
        let payload = checkpoint.to_bytes().map_err(|e| e.to_string())?;
        let mut ev = event::Event {
            version: event::EVENT_VERSION,
            writer: device.verifying_key().to_bytes(),
            seq,
            parents: Vec::new(),
            kind: 12,
            payload,
            client_time,
            scope: self.treaty.room_id,
            device_cert: cert.to_bytes().map_err(|e| e.to_string())?,
            sig: [0; 64],
        };
        ev.sign(device).map_err(|e| e.to_string())?;
        let raw = ev.to_bytes().map_err(|e| e.to_string())?;
        let decoded = event::decode_and_verify(&raw).map_err(|e| format!("{e:?}"))?;
        if decoded.author != identity.verifying_key().to_bytes() {
            return Err("checkpoint certificate names another identity".into());
        }
        let writer = device.verifying_key().to_bytes();
        let log = self.logs.entry(writer).or_default();
        log.add(seq, decoded.id, raw.clone())
            .map_err(|e| e.to_string())?;
        self.rebuild_tree();
        Ok(raw)
    }

    /// RFC 9162 consistency proof from the first `first` entries to the tree as
    /// it stands now (§7.3 step 3). `None` when the tree has no such prefix.
    pub fn consistency_proof(&self, first: usize) -> Option<Vec<[u8; 32]>> {
        if first == 0 || first >= self.tree.len() {
            return None;
        }
        self.tree.consistency_proof(first)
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
        // A batch stamp casts one vote per covered event (§7.2), so expand it
        // exactly as `Quorum::record` does.
        for id in payload.stamped_events() {
            self.finals.entry(id).or_default().insert(payload.ap_id);
        }
    }

    fn note_archive(&mut self, decoded: &event::Decoded) {
        if let Ok(archive) = ao_core::room::Archive::from_bytes(&decoded.event.payload) {
            self.archived = Some(archive.mode);
        }
    }

    /// Track the four invite control events (§10.2–§10.4). Each one only takes
    /// effect when the signer carries the power it needs: a grant or a revoke
    /// from a plain member is ignored, and so is an approval from somebody the
    /// treaty does not name as an approver.
    fn note_control(&mut self, decoded: &event::Decoded) {
        let role = self.treaty.role_of(&decoded.author);
        let owner_or_admin = matches!(role, Some(ROLE_OWNER) | Some(ROLE_ADMIN));
        match decoded.event.kind {
            6 => {
                if !owner_or_admin {
                    return;
                }
                if let Ok(grant) = InviteGrant::from_bytes(&decoded.event.payload) {
                    // The payload names its issuer; it has to be the signer.
                    if grant.issuer == decoded.author {
                        self.grants.insert(grant.token_hash, grant);
                    }
                }
            }
            8 => {
                let approver =
                    owner_or_admin || self.treaty.join_policy.approvers.contains(&decoded.author);
                if !approver {
                    return;
                }
                if let Ok(a) = JoinApprove::from_bytes(&decoded.event.payload) {
                    self.approved.insert(a.request_id);
                }
            }
            9 => {
                let approver =
                    owner_or_admin || self.treaty.join_policy.approvers.contains(&decoded.author);
                if !approver {
                    return;
                }
                if let Some(id) = crate::join::reject_request_id(&decoded.event.payload) {
                    self.rejected.insert(id);
                }
            }
            10 => {
                if !owner_or_admin {
                    return;
                }
                if let Some(hash) = crate::join::revoked_token_hash(&decoded.event.payload) {
                    self.revoked.insert(hash);
                }
            }
            _ => {}
        }
    }

    /// Room catch-up for a delegated access point (§16 G8, decision 73). Same
    /// cursors as `since`, but the caller is an access point rather than a
    /// member, so membership is checked by the caller against `access_points`.
    pub fn sync_since(&self, cursors: &[([u8; 32], u64)]) -> Vec<Vec<u8>> {
        self.collect_since(cursors)
    }

    /// `(writer, next_seq)` for every writer this room holds, for a ROOM_SYNC.
    pub fn cursors(&self) -> Vec<([u8; 32], u64)> {
        self.logs.iter().map(|(w, l)| (*w, l.next)).collect()
    }

    /// Read-only RBSR index over this room's log: `(writer, seq) -> event id`
    /// (§8.2, §16 G11). Built on demand; the scheduler compares one whole-range
    /// fingerprint per room and pass.
    pub fn index(&self) -> ao_core::rbsr::Index {
        let mut entries = Vec::new();
        for (writer, log) in &self.logs {
            for (seq, (id, _)) in &log.entries {
                entries.push(ao_core::rbsr::Entry {
                    key: ao_core::rbsr::Key {
                        writer: *writer,
                        seq: *seq,
                    },
                    id: *id,
                });
            }
        }
        ao_core::rbsr::Index::new(entries)
    }

    /// Ingest a ROOM_SYNC reply from a delegated access point (§16 G8).
    ///
    /// Each event is checked for its own room scope and authority: members may
    /// have written it, or a delegated access point may have written a finalize
    /// stamp. Events that already exist are harmless retransmissions. The
    /// caller has already verified that the peer itself is delegated.
    pub fn ingest_sync(&mut self, events: &[Vec<u8>]) -> IngestOutcome {
        let mut out = IngestOutcome::default();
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
            match self.accept_event(&decoded, raw, &decoded.author, None) {
                Ok(true) => {
                    out.accepted.push((decoded.event.writer, decoded.event.seq));
                    out.stored.push((
                        decoded.event.writer,
                        decoded.event.seq,
                        decoded.event.kind,
                        raw.clone(),
                    ));
                }
                Ok(false) => {}
                Err(code) => out.rejected.push(code as u64),
            }
        }
        if !out.stored.is_empty() {
            self.rebuild_tree();
        }
        out
    }

    /// Current rotation phase, rebuilt from kind=17 log events; `None` until a
    /// proposal round is observable.
    pub fn rotation_phase(&self) -> Option<&Phase> {
        self.rotation.as_ref().map(Rotation::phase)
    }

    pub fn rotation_proposal_id(&self) -> Option<[u8; 32]> {
        self.rotation.as_ref().map(Rotation::proposal_id)
    }

    pub fn rotation_proposal(&self) -> Option<&ao_core::rotation::RotationProposal> {
        self.rotation.as_ref().map(Rotation::proposal)
    }

    /// True once joint has stayed open past the alert threshold. Only a
    /// warning: the phase does not move on a local clock (§6.7).
    pub fn rotation_expired_alert(&self) -> bool {
        self.rotation_alert
    }

    /// Periodic rotation check; it must never roll a phase back.
    pub fn rotation_tick(&mut self, now: u64) {
        if let Some(rotation) = &mut self.rotation {
            rotation.tick(now);
            self.rotation_alert = rotation.expired_alert();
        }
    }

    /// A treaty commit at `new_epoch` reached the log or a room push: advance
    /// the round to its switched phase (§6.7, decision 74). Replays and commits
    /// that do not advance this round are ignored.
    pub fn observe_commit(&mut self, new_epoch: u64) {
        if let Some(rotation) = &mut self.rotation {
            if rotation.switch_by_commit(new_epoch).is_ok() {
                self.rotation_alert = false;
            }
        }
    }

    /// Apply a kind=17 rotation body from the log. The payload carries no
    /// signature of its own: the event signature is what binds it to
    /// `decoded.author`, so every field is re-checked against that author. A
    /// relayed copy cannot speak for somebody else: readiness names its AP, an
    /// ack names its sender, and a proposal or abort must come from a member.
    ///
    /// The log is ordered by (writer, seq), not by time, so readiness can be
    /// replayed before its proposal. Those events wait here until the round
    /// exists and are then applied; otherwise a restart would lose the phase.
    fn note_rotation(&mut self, decoded: &event::Decoded, raw: &[u8]) {
        self.apply_rotation(decoded, raw, true);
    }

    fn apply_rotation(&mut self, decoded: &event::Decoded, raw: &[u8], buffer: bool) {
        let Ok(rotation_event) = RotationEvent::from_bytes(&decoded.event.payload) else {
            return;
        };
        let has_round = self.rotation.is_some();
        match rotation_event {
            RotationEvent::Proposal(proposal) => {
                if proposal.room_id != self.treaty.room_id {
                    return;
                }
                if !self.is_member(&decoded.author) {
                    return;
                }
                let k = self.treaty.access_points.len();
                let base_epoch = self.treaty.epoch;
                if let Ok(rotation) =
                    Rotation::new(proposal, k, base_epoch, decoded.event.client_time)
                {
                    self.rotation = Some(rotation);
                    self.rotation_alert = false;
                    // Apply the readiness/acks that arrived before this
                    // proposal in log order.
                    self.drain_pending_rotation();
                }
            }
            RotationEvent::Ready {
                proposal_id,
                ap_id,
                info,
            } => {
                if ap_id != decoded.author {
                    return;
                }
                if !has_round {
                    self.buffer_rotation(buffer, raw);
                    return;
                }
                // §6.7: readiness names its round; a late report for another
                // proposal must not leak into this one.
                let applied = match &mut self.rotation {
                    Some(rotation) if rotation.proposal_id() == proposal_id => {
                        rotation.ready(&ap_id, info).is_ok()
                    }
                    _ => false,
                };
                if applied {
                    // An ack may have arrived before this readiness in log
                    // order; now it can be applied.
                    self.drain_pending_rotation();
                }
            }
            RotationEvent::Ack {
                proposal_id,
                by,
                ready_ap,
                root,
            } => {
                if by != decoded.author {
                    return;
                }
                if !has_round {
                    self.buffer_rotation(buffer, raw);
                    return;
                }
                let ready_not_seen = match &mut self.rotation {
                    Some(rotation) if rotation.proposal_id() == proposal_id => {
                        let ack = rotation.ack(&by, &ready_ap, root);
                        if ack.is_ok()
                            && rotation.can_enter_joint()
                            && matches!(rotation.phase(), Phase::Proposed | Phase::Learner)
                        {
                            let _ = rotation.enter_joint(decoded.event.client_time);
                        }
                        matches!(ack, Err(ao_core::rotation::Error::ReadyNotSeen))
                    }
                    _ => false,
                };
                if ready_not_seen {
                    // The readiness report is later in this log order; hold the
                    // ack until it arrives.
                    self.buffer_rotation(buffer, raw);
                }
            }
            RotationEvent::Switch { proposal_id, .. } => {
                if !has_round {
                    self.buffer_rotation(buffer, raw);
                    return;
                }
                let current = self
                    .rotation
                    .as_ref()
                    .is_some_and(|rotation| rotation.proposal_id() == proposal_id);
                if !current {
                    return;
                }
                // `joint_enter` confirms in the log that both sets are stamping;
                // if the ack is still later in log order, wait for it.
                let waiting = self.rotation.as_ref().is_some_and(|rotation| {
                    matches!(rotation.phase(), Phase::Proposed | Phase::Learner)
                        && !rotation.can_enter_joint()
                });
                if waiting {
                    self.buffer_rotation(buffer, raw);
                    return;
                }
                if let Some(rotation) = &mut self.rotation {
                    if matches!(rotation.phase(), Phase::Proposed | Phase::Learner)
                        && rotation.can_enter_joint()
                    {
                        let _ = rotation.enter_joint(decoded.event.client_time);
                    }
                }
            }
            RotationEvent::Abort(abort) => {
                if !self.is_member(&decoded.author) {
                    return;
                }
                if !has_round {
                    self.buffer_rotation(buffer, raw);
                    return;
                }
                if let Some(rotation) = &mut self.rotation {
                    if rotation.observe_abort(&abort.proposal_id) {
                        self.rotation_alert = false;
                    }
                }
            }
        }
    }

    /// Hold a non-proposal rotation event seen before its round. Capped so a
    /// hostile log cannot grow it without limit.
    fn buffer_rotation(&mut self, buffer: bool, raw: &[u8]) {
        if buffer && self.pending_rotation.len() < 64 {
            self.pending_rotation.push(raw.to_vec());
        }
    }

    /// Retry the buffered kind=17 events now that the round (or the readiness
    /// they need) exists. Readiness must be applied before the ack that refers
    /// to it, and (writer, seq) order does not guarantee that, so the batch is
    /// ordered by event type first.
    fn drain_pending_rotation(&mut self) {
        if self.pending_rotation.is_empty() {
            return;
        }
        let mut pending = std::mem::take(&mut self.pending_rotation);
        pending.sort_by_key(|buffered| {
            event::decode_and_verify(buffered)
                .ok()
                .and_then(|d| RotationEvent::from_bytes(&d.event.payload).ok())
                .map(|e| e.kind())
                .unwrap_or(u64::MAX)
        });
        for buffered in pending {
            if let Ok(replayed) = event::decode_and_verify(&buffered) {
                self.apply_rotation(&replayed, &buffered, false);
            }
        }
    }

    /// Rebuild state from storage: events were verified when accepted, so
    /// replay only restores logs, the Merkle tree and the stamp archive.
    pub fn replay_event(&mut self, raw: &[u8]) -> bool {
        let Ok(decoded) = event::decode_and_verify(raw) else {
            return false;
        };
        let log = self.logs.entry(decoded.event.writer).or_default();
        match log.add(decoded.event.seq, decoded.id, raw.to_vec()) {
            Ok(true) => {}
            _ => return false,
        }
        if decoded.event.kind == 11 {
            self.note_finalize(&decoded);
        }
        if decoded.event.kind == 14 {
            self.note_archive(&decoded);
        }
        if matches!(decoded.event.kind, 6 | 8 | 9 | 10) {
            self.note_control(&decoded);
        }
        if decoded.event.kind == 17 {
            self.note_rotation(&decoded, raw);
        }
        // A policy event carries the epoch the treaty committed at. On replay
        // the stored treaty already reflects it, but the rotation round still
        // needs the commit to reach its switched phase.
        if decoded.event.kind == 3 {
            if let Ok(payload) = PolicyPayload::from_bytes(&decoded.event.payload) {
                self.observe_commit(payload.epoch);
                // Every revision is kept, not just the newest treaty: commit
                // binding (§6.4) and the version chain (§16 G9) both read the
                // policy events back after a restart.
                if payload.treaty().is_ok() {
                    self.policies.insert(decoded.id, payload);
                }
            }
        }
        // The certificate travels inside the event, so the writer→identity
        // binding survives restarts without extra storage.
        self.devices.insert(decoded.event.writer, decoded.author);
        true
    }

    /// Recompute the Merkle tree over (writer, seq) order. Events may arrive
    /// out of order (§5.3), so the tree is never built in insertion order.
    pub fn rebuild_tree(&mut self) {
        let mut items: Vec<([u8; 32], u64, Vec<u8>)> = Vec::new();
        for (writer, log) in &self.logs {
            for (seq, (_, raw)) in &log.entries {
                items.push((*writer, *seq, raw.clone()));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let data: Vec<Vec<u8>> = items.into_iter().map(|(_, _, raw)| raw).collect();
        self.tree = merkle::Tree::from_data(&data);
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
        self.observe_commit(self.treaty.epoch);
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
