//! MLS round trip: two devices, an encrypted message, and a removal.

use ao_mls::{key_package, Group, Identity, Provider};

fn identity(member: u8, device: u8) -> Identity {
    Identity::from_seed([member; 32], [device; 32]).unwrap()
}

#[test]
fn two_devices_exchange_ciphertext() {
    // One provider per device: it owns that device's MLS key material.
    let a_provider = Provider::new();
    let b_provider = Provider::new();
    let alice = identity(1, 11);
    let bob = identity(2, 22);
    assert_eq!(
        alice.device,
        ed25519_dalek::SigningKey::from_bytes(&[11; 32])
            .verifying_key()
            .to_bytes()
    );

    let bob_kp = key_package(&b_provider, &bob).unwrap();
    let mut a_group = Group::create(&a_provider, &alice, b"room-1").unwrap();
    assert_eq!(a_group.epoch(), 0);
    assert_eq!(a_group.members(), vec![[1; 32]]);

    let commit = a_group.add(&a_provider, &alice, &bob_kp).unwrap();
    let mut b_group = Group::join(&b_provider, &bob, &commit.welcome).unwrap();
    assert_eq!(a_group.epoch(), 1);
    assert_eq!(b_group.epoch(), 1);
    assert_eq!(a_group.members().len(), 2);

    let plaintext = b"hello bob, this must not appear on the wire";
    let ciphertext = a_group.encrypt(&a_provider, &alice, plaintext).unwrap();
    assert!(
        !ciphertext.windows(plaintext.len()).any(|w| w == plaintext),
        "ciphertext must not contain the plaintext"
    );

    let (decrypted, sender) = b_group.decrypt(&b_provider, &ciphertext).unwrap();
    assert_eq!(decrypted, plaintext);
    assert_eq!(sender, alice.member);

    // Removal advances the epoch and drops the leaf.
    let commit = a_group.remove(&a_provider, &alice, &bob.member).unwrap();
    assert!(!commit.commit.is_empty());
    assert_eq!(a_group.epoch(), 2);
    assert_eq!(a_group.members(), vec![[1; 32]]);
}

#[test]
fn membership_tracks_credentials_not_devices() {
    let a_provider = Provider::new();
    let b_provider = Provider::new();
    let alice = identity(1, 11);
    let bob = identity(2, 22);
    let bob_kp = key_package(&b_provider, &bob).unwrap();
    let mut group = Group::create(&a_provider, &alice, b"room-2").unwrap();
    group.add(&a_provider, &alice, &bob_kp).unwrap();
    let mut members = group.members();
    members.sort();
    assert_eq!(members, vec![[1; 32], [2; 32]]);
    assert_eq!(group.group_id(), b"room-2".to_vec());
}

#[test]
fn provider_snapshot_keeps_a_group_usable_after_restore() {
    let a_provider = Provider::new();
    let b_provider = Provider::new();
    let alice = identity(3, 33);
    let bob = identity(4, 44);
    let bob_kp = key_package(&b_provider, &bob).unwrap();
    let mut a_group = Group::create(&a_provider, &alice, b"room-3").unwrap();
    let commit = a_group.add(&a_provider, &alice, &bob_kp).unwrap();
    let mut b_group = Group::join(&b_provider, &bob, &commit.welcome).unwrap();
    let ct = a_group.encrypt(&a_provider, &alice, b"persist me").unwrap();

    // A fresh provider seeded from Bob's snapshot must still decrypt: this is
    // what persisting group state across restarts relies on.
    let restored = Provider::new();
    restored.restore(&b_provider.snapshot());
    let (plain, _member) = b_group.decrypt(&restored, &ct).unwrap();
    assert_eq!(plain, b"persist me");
}
