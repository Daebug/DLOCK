//! Tests for the encrypted link between devices, over loopback TCP. All data here is fake.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};

use dlock_core::sync_link::{
    load_peers, save_peers, Accepted, DeviceKey, Link, LinkError, Peer, PublicKey, MAX_MESSAGE_BYTES,
};

const SECRET: [u8; 32] = [7; 32];

/// Runs `answer` on the first connection to a new loopback port, like the laptop does.
fn laptop<T: Send + 'static>(
    answer: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (SocketAddr, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let handle = thread::spawn(move || answer(listener.accept().expect("accept").0));
    (address, handle)
}

fn key() -> DeviceKey {
    DeviceKey::generate().expect("key")
}

/// The laptop side of a sync: the link and the phone's key.
fn accept_sync(stream: TcpStream, me: &DeviceKey, is_paired: impl Fn(&PublicKey) -> bool) -> Result<(Link, PublicKey), LinkError> {
    match Link::accept(stream, me, None, is_paired)? {
        Accepted::Sync { link, peer } => Ok((link, peer)),
        Accepted::Pair { .. } => panic!("expected a sync"),
    }
}

/// The laptop side of pairing while it shows a QR with `SECRET`: the link, phone key and code.
fn accept_pair(stream: TcpStream, me: &DeviceKey) -> Result<(Link, PublicKey, String), LinkError> {
    match Link::accept(stream, me, Some(&SECRET), |_| false)? {
        Accepted::Pair { link, peer, code } => Ok((link, peer, code)),
        Accepted::Sync { .. } => panic!("expected pairing"),
    }
}

#[test]
fn a_paired_phone_syncs_both_ways() {
    let (laptop_key, phone_key) = (key(), key());
    let (laptop_public, phone_public) = (*laptop_key.public(), *phone_key.public());
    let (address, laptop) = laptop(move |stream| {
        let (mut link, peer) = accept_sync(stream, &laptop_key, |key| *key == phone_public).expect("accept");
        let (kind, vault) = link.recv().expect("phone's vault");
        link.send(2, b"merged fake vault").expect("send merged");
        (peer, kind, vault)
    });

    let mut link = Link::connect(address, &phone_key, &laptop_public).expect("connect");
    link.send(1, b"fake vault").expect("send");
    assert_eq!(link.recv().expect("merged"), (2, b"merged fake vault".to_vec()));
    let (peer, kind, vault) = laptop.join().expect("laptop");
    assert_eq!(peer, phone_public, "laptop learns which phone it is");
    assert_eq!((kind, vault), (1, b"fake vault".to_vec()));
}

#[test]
fn an_unpaired_phone_is_turned_away() {
    let (laptop_key, phone_key) = (key(), key());
    let laptop_public = *laptop_key.public();
    let (address, laptop) = laptop(move |stream| accept_sync(stream, &laptop_key, |_| false).err());

    let phone = Link::connect(address, &phone_key, &laptop_public);
    assert!(matches!(laptop.join().expect("laptop"), Some(LinkError::UnknownDevice)));
    assert!(phone.is_err(), "the laptop hangs up before answering");
}

#[test]
fn a_phone_expecting_another_laptop_gets_nowhere() {
    let (laptop_key, phone_key) = (key(), key());
    let impostor = *key().public();
    let (address, laptop) = laptop(move |stream| accept_sync(stream, &laptop_key, |_| true).err());

    assert!(Link::connect(address, &phone_key, &impostor).is_err());
    assert!(matches!(laptop.join().expect("laptop"), Some(LinkError::Noise(_))));
}

#[test]
fn pairing_shows_the_same_code_on_both_devices() {
    let (laptop_key, phone_key) = (key(), key());
    let (laptop_public, phone_public) = (*laptop_key.public(), *phone_key.public());
    let (address, laptop) = laptop(move |stream| {
        let (_, peer, code) = accept_pair(stream, &laptop_key).expect("pair");
        (peer, code)
    });

    let (_, phone_code) = Link::pair_connect(address, &phone_key, &laptop_public, &SECRET).expect("pair");
    let (peer, laptop_code) = laptop.join().expect("laptop");
    assert_eq!(peer, phone_public);
    assert_eq!(phone_code, laptop_code);
    assert!(phone_code.len() == 6 && phone_code.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn pairing_with_the_wrong_code_fails() {
    let (laptop_key, phone_key) = (key(), key());
    let laptop_public = *laptop_key.public();
    let (address, laptop) = laptop(move |stream| accept_pair(stream, &laptop_key).err());

    assert!(Link::pair_connect(address, &phone_key, &laptop_public, &[8; 32]).is_err());
    assert!(matches!(laptop.join().expect("laptop"), Some(LinkError::Noise(_))));
}

#[test]
fn pairing_needs_the_laptop_to_show_its_qr() {
    let (laptop_key, phone_key) = (key(), key());
    let laptop_public = *laptop_key.public();
    let (address, laptop) = laptop(move |stream| Link::accept(stream, &laptop_key, None, |_| true).err());

    assert!(Link::pair_connect(address, &phone_key, &laptop_public, &SECRET).is_err());
    assert!(matches!(laptop.join().expect("laptop"), Some(LinkError::NotPairing)));
}

#[test]
fn a_large_vault_arrives_whole_and_an_empty_message_too() {
    let (laptop_key, phone_key) = (key(), key());
    let laptop_public = *laptop_key.public();
    let vault: Vec<u8> = (0..3 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    let expected = vault.clone();
    let (address, laptop) = laptop(move |stream| {
        let (mut link, _) = accept_sync(stream, &laptop_key, |_| true).expect("accept");
        (link.recv().expect("vault"), link.recv().expect("empty"))
    });

    let mut link = Link::connect(address, &phone_key, &laptop_public).expect("connect");
    link.send(1, &vault).expect("send vault");
    link.send(3, &[]).expect("send empty");
    let (big, empty) = laptop.join().expect("laptop");
    assert_eq!(big, (1, expected));
    assert_eq!(empty, (3, Vec::new()));
}

#[test]
fn a_message_over_the_limit_isnt_sent() {
    let (laptop_key, phone_key) = (key(), key());
    let laptop_public = *laptop_key.public();
    let (address, laptop) = laptop(move |stream| accept_sync(stream, &laptop_key, |_| true).map(|_| ()));

    let mut link = Link::connect(address, &phone_key, &laptop_public).expect("connect");
    laptop.join().expect("laptop").expect("accept");
    assert!(matches!(link.send(1, &vec![0; MAX_MESSAGE_BYTES + 1]), Err(LinkError::TooLarge)));
}

#[test]
fn a_changed_byte_on_the_way_is_detected() {
    let (laptop_key, phone_key) = (key(), key());
    let laptop_public = *laptop_key.public();
    let (laptop_address, laptop) = laptop(move |stream| {
        let (mut link, _) = accept_sync(stream, &laptop_key, |_| true).expect("accept");
        link.recv().err()
    });
    // Someone on the network relays everything but changes one byte of the first message after the
    // handshake (mode byte, the phone's handshake frame of 2 + 96 bytes, then 2 length bytes).
    let (proxy_address, proxy) = self::laptop(move |mut phone| {
        let mut to_laptop = TcpStream::connect(laptop_address).expect("relay");
        let mut back = to_laptop.try_clone().expect("clone");
        let mut to_phone = phone.try_clone().expect("clone");
        thread::spawn(move || std::io::copy(&mut back, &mut to_phone));
        let mut byte = [0; 1];
        let mut position = 0;
        while phone.read_exact(&mut byte).is_ok() {
            if position == 104 {
                byte[0] ^= 1;
            }
            position += 1;
            if to_laptop.write_all(&byte).is_err() {
                break;
            }
        }
    });

    let mut link = Link::connect(proxy_address, &phone_key, &laptop_public).expect("connect");
    link.send(1, b"fake vault").expect("send");
    assert!(matches!(laptop.join().expect("laptop"), Some(LinkError::Noise(_))));
    drop(link);
    proxy.join().expect("proxy");
}

#[test]
fn the_device_key_is_kept_and_a_damaged_file_isnt_replaced() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("sync_link");
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("sync-key.bin");
    let _ = std::fs::remove_file(&path);

    let first = DeviceKey::load_or_create(&path).expect("create");
    let again = DeviceKey::load_or_create(&path).expect("load");
    assert_eq!(first.public(), again.public());

    std::fs::write(&path, b"damaged").expect("damage");
    assert!(matches!(DeviceKey::load_or_create(&path), Err(LinkError::BadKeyFile)));
    assert_eq!(std::fs::read(&path).expect("read"), b"damaged", "not replaced");
}

#[test]
fn paired_devices_are_saved_and_read_back() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("sync_link");
    std::fs::create_dir_all(&dir).expect("create test folder");
    let path = dir.join("sync-devices.json");
    let _ = std::fs::remove_file(&path);
    assert!(load_peers(&path).expect("missing file").is_empty());

    let peers = vec![Peer {
        name: "Test phone".to_string(),
        public_key: *key().public(),
        address: Some("192.168.1.20:47810".to_string()),
        last_sync: Some(1_700_000_000),
    }];
    save_peers(&path, &peers).expect("save");
    assert_eq!(load_peers(&path).expect("load"), peers);

    std::fs::write(&path, "{").expect("damage");
    assert!(matches!(load_peers(&path), Err(LinkError::BadDevicesFile)));
}
