//! Avatar acceptance (§3.5): the profile carries a reference, the bytes travel
//! as a media object on the owner's home access points, and a contact resolves
//! it through the card it already has.

use std::sync::Arc;

use ao_client_core::host::Storage;
use ao_client_core::{Client, Deps};
use ao_client_memory::{
    CounterRandom, FixedClock, MemKeystore, MemObjects, MemStorage, MemTransport,
};
use ao_core::hint::EndpointHint;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_700_000_000;
const AP1: &[u8] = b"ap1";
const AP2: &[u8] = b"ap2";

struct Rig {
    transport: Arc<MemTransport>,
    clock: Arc<FixedClock>,
}

impl Rig {
    fn new() -> Self {
        Self {
            transport: Arc::new(MemTransport::new()),
            clock: Arc::new(FixedClock::new(NOW)),
        }
    }
}

fn open_client(rig: &Rig, storage: Arc<MemStorage>, objects: Arc<MemObjects>, tag: u8) -> Client {
    let ks = MemKeystore::new();
    ks.preload("identity", &[tag; 32]);
    ks.preload("device", &[tag.wrapping_add(0x80); 32]);
    Client::open(Deps {
        storage,
        keystore: Arc::new(ks),
        transport: rig.transport.clone(),
        clock: rig.clock.clone(),
        random: Arc::new(CounterRandom::new()),
        objects,
    })
    .unwrap()
}

fn new_client(rig: &Rig, tag: u8) -> (Client, Arc<MemStorage>, Arc<MemObjects>) {
    let storage = Arc::new(MemStorage::new());
    let objects = Arc::new(MemObjects::new());
    let client = open_client(rig, storage.clone(), objects.clone(), tag);
    (client, storage, objects)
}

fn introduce(a: &mut Client, b: &mut Client, now: u64) {
    let card_a = a.my_contact_card(now).unwrap();
    let card_b = b.my_contact_card(now).unwrap();
    a.add_contact(&card_b, now).unwrap();
    b.add_contact(&card_a, now).unwrap();
}

fn pngish(tag: u8, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    for i in 0..len.saturating_sub(8) {
        bytes.push(tag.wrapping_add((i % 251) as u8));
    }
    bytes
}

#[test]
fn a_contact_reads_the_avatar_the_card_points_at() {
    let rig = Rig::new();
    let (mut a, a_storage, a_objects) = new_client(&rig, 31);
    let (mut b, _, _) = new_client(&rig, 32);
    // Distinct access points, so a fetch can only be satisfied by the owner's.
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP2.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let bytes = pngish(7, 4_096);
    let avatar = a.set_avatar(&bytes, "image/png", NOW).unwrap();
    assert_eq!(avatar.size, bytes.len() as u64);
    assert_eq!(avatar.mime, "image/png");
    assert_eq!(avatar.object_hash, ao_core::object_hash(&bytes));

    // An avatar is display data: uploading it writes no event to the log.
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 0);

    // Publishing the profile is what teaches the contact the reference and the
    // endpoints to ask for the object.
    a.set_profile("艾琳", Some(avatar.clone())).unwrap();
    assert_eq!(b.pull(a.member(), NOW).unwrap().applied, 1);
    let contact = b.contact(&a.member()).unwrap().expect("contact stored");
    assert_eq!(contact.avatar(), Some(&avatar));

    let fetched = b.avatar_bytes(&a.member(), &avatar).unwrap();
    assert_eq!(
        fetched, bytes,
        "sha/hash verified bytes come back unchanged"
    );
    let gets = rig.transport.blob_gets();
    assert!(gets > 0, "the first read must ask the owner's access point");

    // The plaintext is cached: a second render does not go to the network.
    assert_eq!(b.avatar_bytes(&a.member(), &avatar).unwrap(), bytes);
    assert_eq!(
        rig.transport.blob_gets(),
        gets,
        "the second read must hit the local cache"
    );

    // The owner keeps its own copy, so its own avatar renders offline too.
    assert_eq!(a.avatar_bytes(&a.member(), &avatar).unwrap(), bytes);
    assert_eq!(rig.transport.blob_gets(), gets);

    // A restart keeps both the reference and the plaintext: the picture shows
    // without asking any access point again.
    let mut restarted = open_client(&rig, a_storage.clone(), a_objects.clone(), 31);
    let profile = restarted.profile().unwrap().expect("profile persisted");
    assert_eq!(profile.avatar, Some(avatar.clone()));
    assert_eq!(
        restarted
            .avatar_bytes(&restarted.member(), &avatar)
            .unwrap(),
        bytes
    );
    assert_eq!(
        rig.transport.blob_gets(),
        gets,
        "a restart renders from the local copy"
    );
}

#[test]
fn an_avatar_without_an_access_point_is_refused_and_leaves_the_profile_alone() {
    let rig = Rig::new();
    let (mut a, _, _) = new_client(&rig, 33);

    let err = a.set_avatar(&pngish(1, 512), "image/png", NOW).unwrap_err();
    assert!(
        err.to_string().contains("home access point"),
        "unexpected error: {err}"
    );
    // Nothing was written: the profile still has no avatar.
    assert!(a.profile().unwrap().is_none());
    assert_eq!(rig.transport.blob_gets(), 0);

    // The protocol ceiling (§3.5) is enforced before anything is uploaded.
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    let big = pngish(2, ao_core::profile::MAX_AVATAR_BYTES as usize + 1);
    let err = a.set_avatar(&big, "image/png", NOW).unwrap_err();
    assert!(err.to_string().contains("max"), "unexpected error: {err}");
}

#[test]
fn an_upload_that_reaches_nobody_names_the_access_point_in_text() {
    let rig = Rig::new();
    let (mut a, _, _) = new_client(&rig, 41);

    // A decoded hint: the access point id travels as 32 raw bytes. Naming it in
    // the failure must not go through a text decode of those bytes — a public
    // key is not UTF-8, so the message would come out as mojibake.
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut hint = EndpointHint {
        version: 0,
        id: key.verifying_key().to_bytes(),
        addrs: Vec::new(),
        http: Vec::new(),
        issued_at: 0,
        expires_at: NOW + 3_600,
        retention: None,
        sig: [0; 64],
    };
    hint.sign(&key).unwrap();
    a.set_home_aps(&[hint.to_bytes().unwrap()]).unwrap();
    rig.transport.down(&hint.id);

    let err = a
        .set_avatar(&pngish(3, 1_024), "image/png", NOW)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("reached no access point"),
        "unexpected error: {err}"
    );
    let hex: String = hint.id.iter().take(8).map(|b| format!("{b:02x}")).collect();
    assert!(
        err.contains(&hex),
        "the failing access point must be named: {err}"
    );
    assert!(
        !err.contains(char::REPLACEMENT_CHARACTER),
        "the message must not print id bytes as text: {err:?}"
    );
}

#[test]
fn an_unreachable_owner_yields_an_error_not_bytes() {
    let rig = Rig::new();
    let (mut a, _, _) = new_client(&rig, 34);
    let (mut b, b_storage, _) = new_client(&rig, 35);
    a.set_home_aps(&[AP1.to_vec()]).unwrap();
    b.set_home_aps(&[AP2.to_vec()]).unwrap();
    introduce(&mut a, &mut b, NOW);

    let bytes = pngish(9, 2_048);
    let avatar = a.set_avatar(&bytes, "image/png", NOW).unwrap();
    a.set_profile("艾琳", Some(avatar.clone())).unwrap();
    b.pull(a.member(), NOW).unwrap();

    rig.transport.down(AP1);
    let err = b.avatar_bytes(&a.member(), &avatar).unwrap_err();
    assert!(
        err.to_string().contains("not available"),
        "unexpected error: {err}"
    );
    // A failed read caches nothing: the surface falls back to the initial and a
    // later attempt may still succeed.
    assert!(
        b_storage.media(&avatar.object_hash).unwrap().is_none(),
        "a failed read must not leave a media row behind"
    );

    rig.transport.up(AP1);
    assert_eq!(b.avatar_bytes(&a.member(), &avatar).unwrap(), bytes);
}
