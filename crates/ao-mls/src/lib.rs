//! MLS for aoao rooms and sessions.
//!
//! One ciphersuite only: §6.6 fixes MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
//! the RFC 9420 mandatory-to-implement suite. Its signature scheme is Ed25519,
//! which is also the identity and device-certificate algorithm, so the MLS leaf
//! signing key is the device key and the credential identity is the member key.
//!
//! Key packages, welcomes and commits are returned as raw TLS-serialized bytes:
//! they travel inside ordinary events (kind 0/1/2), so this crate never touches
//! the wire format of aoao itself.

use openmls::prelude::tls_codec::*;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

/// The only ciphersuite aoao accepts (§6.6).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[derive(Debug)]
pub struct Error(String);

impl Error {
    fn new(what: impl std::fmt::Display) -> Self {
        Self(what.to_string())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// OpenMLS provider (rust crypto + in-memory storage).
///
/// Persisting group state across restarts is the next step; the API here takes
/// the provider explicitly so swapping in a storage-backed provider does not
/// change call sites.
pub struct Provider(OpenMlsRustCrypto);

impl Provider {
    pub fn new() -> Self {
        Self(OpenMlsRustCrypto::default())
    }

    fn inner(&self) -> &OpenMlsRustCrypto {
        &self.0
    }

    /// Snapshot of every MLS storage entry, for persisting group state across
    /// restarts. OpenMLS' memory provider keeps a flat key/value map, so a
    /// host can store this blob (SQLite BLOB) and restore it on open — the
    /// same shape a storage-backed provider would expose.
    pub fn snapshot(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let values = self
            .0
            .storage()
            .values
            .read()
            .unwrap_or_else(|e| e.into_inner());
        values.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    /// Load a snapshot produced by [`Provider::snapshot`]. Existing entries
    /// are overwritten; the caller restores before doing any MLS work.
    pub fn restore(&self, entries: &[(Vec<u8>, Vec<u8>)]) {
        let mut values = self
            .0
            .storage()
            .values
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for (k, v) in entries {
            values.insert(k.clone(), v.clone());
        }
    }
}

impl Default for Provider {
    fn default() -> Self {
        Self::new()
    }
}

/// Who signs MLS traffic: the device, on behalf of the member.
pub struct Identity {
    pub member: [u8; 32],
    pub device: [u8; 32],
    credential: CredentialWithKey,
    signer: SignatureKeyPair,
}

impl Identity {
    /// Derive the device public key from its 32-byte Ed25519 seed.
    pub fn from_seed(member: [u8; 32], device_seed: [u8; 32]) -> Result<Self> {
        let device = ed25519_dalek::SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes();
        Self::new(member, device, device_seed)
    }

    /// `device_seed` is the 32-byte Ed25519 seed whose public half is `device`.
    pub fn new(member: [u8; 32], device: [u8; 32], device_seed: [u8; 32]) -> Result<Self> {
        let signer = SignatureKeyPair::from_raw(
            CIPHERSUITE.signature_algorithm(),
            device_seed.to_vec(),
            device.to_vec(),
        );
        let credential = CredentialWithKey {
            credential: BasicCredential::new(member.to_vec()).into(),
            signature_key: device.to_vec().into(),
        };
        Ok(Self {
            member,
            device,
            credential,
            signer,
        })
    }

    fn register(&self, provider: &Provider) -> Result<()> {
        self.signer
            .store(provider.inner().storage())
            .map_err(Error::new)
    }
}

/// A KeyPackage for adding this device to a group (§8.3, out of band).
pub fn key_package(provider: &Provider, identity: &Identity) -> Result<Vec<u8>> {
    identity.register(provider)?;
    let bundle = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            provider.inner(),
            &identity.signer,
            identity.credential.clone(),
        )
        .map_err(Error::new)?;
    bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(Error::new)
}

/// Result of an add or remove: the commit that members must apply, plus the
/// welcome for newly added devices (empty on remove).
pub struct Commit {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

pub struct Group {
    inner: MlsGroup,
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build()
}

impl Group {
    /// Start a group; the creator is its only member at epoch 0.
    pub fn create(provider: &Provider, identity: &Identity, group_id: &[u8]) -> Result<Self> {
        identity.register(provider)?;
        let config = create_config();
        let inner = MlsGroup::new_with_group_id(
            provider.inner(),
            &identity.signer,
            &config,
            GroupId::from_slice(group_id),
            identity.credential.clone(),
        )
        .map_err(Error::new)?;
        Ok(Self { inner })
    }

    /// Join from a welcome (§8.3). The ratchet tree travels in the welcome's
    /// extension because the group is created with `use_ratchet_tree_extension`.
    ///
    /// The join config repeats that flag: the flag becomes part of the joined
    /// member's group configuration, and a commit it later sends carries the
    /// tree only if it is set. `MlsGroupJoinConfig::default()` has it off, which
    /// would make a welcome from a non-owner unjoinable.
    pub fn join(provider: &Provider, identity: &Identity, welcome: &[u8]) -> Result<Self> {
        identity.register(provider)?;
        let mut cursor = welcome;
        let message = MlsMessageIn::tls_deserialize(&mut cursor).map_err(Error::new)?;
        let welcome = match message.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(Error::new("not a welcome")),
        };
        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(provider.inner(), &join_config, welcome, None)
            .map_err(Error::new)?;
        let inner = staged.into_group(provider.inner()).map_err(Error::new)?;
        Ok(Self { inner })
    }

    /// Re-open a group from provider storage (§8.3 group state persists in
    /// the provider, so a restored snapshot brings the group back).
    pub fn load(provider: &Provider, group_id: &[u8]) -> Result<Self> {
        let inner = MlsGroup::load(provider.inner().storage(), &GroupId::from_slice(group_id))
            .map_err(Error::new)?
            .ok_or_else(|| Error::new("no such group"))?;
        Ok(Self { inner })
    }

    /// Apply an incoming MLS message (commit or proposal) so this member stays
    /// in step with the group epoch after someone adds or removes members.
    pub fn process(&mut self, provider: &Provider, message: &[u8]) -> Result<()> {
        let mut cursor = message;
        let message = MlsMessageIn::tls_deserialize(&mut cursor).map_err(Error::new)?;
        let protocol = message.try_into_protocol_message().map_err(Error::new)?;
        let processed = self
            .inner
            .process_message(provider.inner(), protocol)
            .map_err(Error::new)?;
        if let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() {
            self.inner
                .merge_staged_commit(provider.inner(), *staged)
                .map_err(Error::new)?;
        }
        Ok(())
    }

    pub fn add(
        &mut self,
        provider: &Provider,
        identity: &Identity,
        key_package: &[u8],
    ) -> Result<Commit> {
        let mut cursor = key_package;
        let key_package = KeyPackageIn::tls_deserialize(&mut cursor).map_err(Error::new)?;
        let key_package = key_package
            .validate(provider.inner().crypto(), ProtocolVersion::Mls10)
            .map_err(Error::new)?;
        let (commit, welcome, _group_info) = self
            .inner
            .add_members(provider.inner(), &identity.signer, &[key_package])
            .map_err(Error::new)?;
        self.inner
            .merge_pending_commit(provider.inner())
            .map_err(Error::new)?;
        Ok(Commit {
            commit: commit.tls_serialize_detached().map_err(Error::new)?,
            welcome: welcome.tls_serialize_detached().map_err(Error::new)?,
        })
    }

    /// Remove every leaf whose credential identity is `member`.
    pub fn remove(
        &mut self,
        provider: &Provider,
        identity: &Identity,
        member: &[u8; 32],
    ) -> Result<Commit> {
        let leaves: Vec<LeafNodeIndex> = self
            .inner
            .members()
            .filter(|m| m.credential.serialized_content() == member)
            .map(|m| m.index)
            .collect();
        if leaves.is_empty() {
            return Err(Error::new("not a member"));
        }
        let (commit, _welcome, _group_info) = self
            .inner
            .remove_members(provider.inner(), &identity.signer, &leaves)
            .map_err(Error::new)?;
        self.inner
            .merge_pending_commit(provider.inner())
            .map_err(Error::new)?;
        let commit = commit.tls_serialize_detached().map_err(Error::new)?;
        Ok(Commit {
            commit,
            welcome: Vec::new(),
        })
    }

    /// Encrypt one application message; the output is a PrivateMessage.
    pub fn encrypt(
        &mut self,
        provider: &Provider,
        identity: &Identity,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let out = self
            .inner
            .create_message(provider.inner(), &identity.signer, plaintext)
            .map_err(Error::new)?;
        out.tls_serialize_detached().map_err(Error::new)
    }

    /// Decrypt one application message and return the sender's identity.
    pub fn decrypt(
        &mut self,
        provider: &Provider,
        ciphertext: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32])> {
        let mut cursor = ciphertext;
        let incoming = MlsMessageIn::tls_deserialize(&mut cursor).map_err(Error::new)?;
        let protocol = match incoming.extract() {
            MlsMessageBodyIn::PrivateMessage(m) => ProtocolMessage::from(m),
            MlsMessageBodyIn::PublicMessage(m) => ProtocolMessage::from(m),
            _ => return Err(Error::new("not a protocol message")),
        };
        let processed = self
            .inner
            .process_message(provider.inner(), protocol)
            .map_err(Error::new)?;
        let sender =
            identity_of(processed.credential()).ok_or_else(|| Error::new("sender identity"))?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok((m.into_bytes(), sender)),
            _ => Err(Error::new("not an application message")),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.inner.epoch().as_u64()
    }

    /// RFC 9420 exporter secret for this epoch (§9.2): media key wrapping uses
    /// it so a per-object key only ever travels inside the room's ciphertext.
    /// The label is fixed by the protocol (`aoao media key`).
    pub fn exporter(&self, provider: &Provider, label: &str, len: usize) -> Result<Vec<u8>> {
        self.inner
            .export_secret(provider.inner().crypto(), label, &[], len)
            .map_err(Error::new)
    }

    /// Member identities currently in the group.
    pub fn members(&self) -> Vec<[u8; 32]> {
        self.inner
            .members()
            .filter_map(|m| identity_of(&m.credential))
            .collect()
    }

    pub fn group_id(&self) -> Vec<u8> {
        self.inner.group_id().as_slice().to_vec()
    }
}

fn identity_of(credential: &Credential) -> Option<[u8; 32]> {
    credential.serialized_content().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(member: u8, device: u8) -> Identity {
        Identity::from_seed([member; 32], [device; 32]).unwrap()
    }

    #[test]
    fn exporter_is_stable_within_an_epoch() {
        let provider = Provider::new();
        let me = identity(1, 2);
        let group = Group::create(&provider, &me, &[7u8; 32]).unwrap();
        let a = group.exporter(&provider, "aoao media key", 32).unwrap();
        let b = group.exporter(&provider, "aoao media key", 32).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        // A different label or length is a different secret.
        let other = group.exporter(&provider, "other label", 32).unwrap();
        assert_ne!(a, other);
        assert_eq!(
            group
                .exporter(&provider, "aoao media key", 16)
                .unwrap()
                .len(),
            16
        );
    }
}
