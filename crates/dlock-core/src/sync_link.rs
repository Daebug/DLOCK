//! The encrypted link between paired DLOCK devices on the local network: the Noise protocol
//! (`snow`) over a plain TCP connection. The phone always connects; the laptop answers.
//!
//! - Sync: `Noise_IK_25519_ChaChaPoly_BLAKE2s`. The phone knows the laptop's public key (from
//!   pairing); the laptop learns the phone's key from the first message and hangs up unless that
//!   key is paired. Both sides prove they hold their private key. The phone always sends first
//!   after the handshake: a replayed first message gets the laptop's answer but can't continue.
//! - Pairing: `Noise_IKpsk1_…`, the same plus a one-time 32-byte code from the laptop's QR, mixed
//!   into the phone's first message so the laptop refuses a wrong code before answering (with
//!   `psk2` the laptop would only find out after its own answer). Both screens then show a 6-digit
//!   code from the handshake hash for the user to compare.
//!
//! - Sharing (any two DLOCKs, not paired): `Noise_NNpsk0_…`, ephemeral keys only, keyed by the
//!   one-time 32-byte code in the QR of the device that waits for the connection. Only the device
//!   that scanned that QR can finish the handshake; nothing about either device is stored.
//!
//! Before the handshake the connecting side sends one plain byte saying which it wants (`S`, `P`
//! or `H` for sharing), so one laptop port serves sync and pairing; a wrong byte only makes the
//! handshake fail.
//!
//! On the wire every Noise message is a frame: a 2-byte big-endian length, then the message. An app
//! message is a type byte, a 4-byte big-endian length and the payload, split over as many frames as
//! needed (a Noise message holds at most 65535 bytes). Only encrypted vault files and summaries are
//! sent; keys are never logged.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use snow::{Builder, HandshakeState, TransportState};

const SYNC_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PAIR_PATTERN: &str = "Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s";
const SHARE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
/// Mixed into every handshake, so a future protocol version can't be confused with this one.
const PROLOGUE: &[u8] = b"DLOCK sync 1";
const MAX_NOISE_MESSAGE: usize = 65535;
const NOISE_TAG: usize = 16;
const HEADER_LEN: usize = 5;
const MODE_SYNC: u8 = b'S';
const MODE_PAIR: u8 = b'P';
const MODE_SHARE: u8 = b'H';

/// App message kinds (the type byte of [`Link::send`]).
pub mod kind {
    /// Pairing, both ways: the sender's device name (UTF-8).
    pub const HELLO: u8 = 1;
    /// Phone → laptop: send me your vault file (a new phone).
    pub const GET_VAULT: u8 = 2;
    /// Laptop → phone: the vault file.
    pub const VAULT: u8 = 3;
    /// Phone → laptop: here is my vault file (a new laptop that has none).
    pub const PUT_VAULT: u8 = 4;
    /// The request was carried out.
    pub const DONE: u8 = 5;
    /// The request was refused; the payload says why (UTF-8, shown to the user).
    pub const REFUSED: u8 = 6;
    /// Phone → laptop: sync; the payload is the phone's vault file. The laptop merges it and
    /// answers with [`VAULT`] (its merged file) or [`NEEDS_JOIN`].
    pub const SYNC: u8 = 7;
    /// Laptop → phone: the vaults aren't copies of one vault (or have different master passwords),
    /// so the phone must join them first (see `dlock_core::join`).
    pub const NEEDS_JOIN: u8 = 8;
    /// Sharing: a shared `.kdbx` file (encrypted with its own share password).
    pub const SHARE: u8 = 9;
}

/// Largest app message (a vault file is far smaller).
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a read or write may wait before the connection is given up.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the mode byte and the whole handshake may take together. The waiting side answers one
/// connection at a time, so a device that isn't paired (or has no QR code) can hold it only this
/// long, however slowly it sends.
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(15);

/// A device's public key (X25519).
pub type PublicKey = [u8; 32];
/// The one-time code in the laptop's pairing QR.
pub type PairingSecret = [u8; 32];

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("the connection failed: {0}")]
    Io(#[from] io::Error),

    #[error("the encrypted connection couldn't be set up or was tampered with ({0})")]
    Noise(#[from] snow::Error),

    #[error("this device isn't paired")]
    UnknownDevice,

    #[error("this laptop isn't showing a pairing QR code right now")]
    NotPairing,

    #[error("the message is larger than DLOCK allows")]
    TooLarge,

    #[error("the other device sent something DLOCK doesn't understand")]
    BadMessage,

    #[error("the sync key file is damaged; remove this device's pairings and pair again")]
    BadKeyFile,

    #[error("the paired devices file is damaged")]
    BadDevicesFile,
}

/// This device's own key pair. The private key is wiped from memory when dropped.
pub struct DeviceKey {
    private: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

impl DeviceKey {
    pub fn generate() -> Result<Self, LinkError> {
        let pair = Builder::new(params(SYNC_PATTERN)).generate_keypair()?;
        let public = pair.public.as_slice().try_into().map_err(|_| LinkError::BadKeyFile)?;
        Ok(Self { private: Zeroizing::new(pair.private), public })
    }

    /// Reads the key from `path` (private key then public key, 32 bytes each), or makes a new one
    /// and writes it there if the file doesn't exist. A damaged file is an error, not replaced: a
    /// new key would silently end every pairing.
    pub fn load_or_create(path: &Path) -> Result<Self, LinkError> {
        match fs::read(path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if bytes.len() != 64 {
                    return Err(LinkError::BadKeyFile);
                }
                let public = bytes[32..].try_into().map_err(|_| LinkError::BadKeyFile)?;
                Ok(Self { private: Zeroizing::new(bytes[..32].to_vec()), public })
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let key = Self::generate()?;
                let mut bytes = Zeroizing::new(key.private.to_vec());
                bytes.extend_from_slice(&key.public);
                write_atomically(path, &bytes)?;
                Ok(key)
            }
            Err(err) => Err(err.into()),
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }
}

/// A paired device, as the paired devices file stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    pub name: String,
    pub public_key: PublicKey,
    /// Where the laptop was last reached (kept on the phone), e.g. "192.168.1.20:47810".
    pub address: Option<String>,
    /// Unix time in seconds of the last finished sync.
    pub last_sync: Option<u64>,
}

/// Reads the paired devices file; a missing file means no paired devices.
pub fn load_peers(path: &Path) -> Result<Vec<Peer>, LinkError> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|_| LinkError::BadDevicesFile),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err.into()),
    }
}

pub fn save_peers(path: &Path, peers: &[Peer]) -> Result<(), LinkError> {
    let text = serde_json::to_string_pretty(peers).map_err(io::Error::other)?;
    write_atomically(path, text.as_bytes())
}

/// A connection the laptop accepted: a paired phone syncing, or a new phone pairing.
pub enum Accepted {
    Sync { link: Link, peer: PublicKey },
    Pair { link: Link, peer: PublicKey, code: String },
}

/// An open, encrypted connection after a finished handshake.
pub struct Link {
    stream: TcpStream,
    noise: TransportState,
}

impl Link {
    /// Phone side of a sync: connects to the laptop whose public key is `laptop`.
    pub fn connect(address: SocketAddr, me: &DeviceKey, laptop: &PublicKey) -> Result<Link, LinkError> {
        let stream = open(address, MODE_SYNC)?;
        let builder = builder(SYNC_PATTERN, me)?.remote_public_key(laptop)?;
        let (link, _, _) = handshake(stream, builder.build_initiator()?, |_| true, handshake_deadline())?;
        Ok(link)
    }

    /// Sharing, the side that scanned the QR: connects with the QR's one-time code.
    pub fn share_connect(address: SocketAddr, secret: &PairingSecret) -> Result<Link, LinkError> {
        let stream = open(address, MODE_SHARE)?;
        let state = share_builder(secret)?.build_initiator()?;
        let (link, _, _) = handshake(stream, state, |_| true, handshake_deadline())?;
        Ok(link)
    }

    /// Sharing, the side showing the QR: finishes the handshake on a connection it accepted. A
    /// connection without the QR's code fails here.
    pub fn share_accept(mut stream: TcpStream, secret: &PairingSecret) -> Result<Link, LinkError> {
        let deadline = handshake_deadline();
        let mut mode = [0];
        read_exact_by(&mut stream, &mut mode, deadline)?;
        if mode[0] != MODE_SHARE {
            return Err(LinkError::BadMessage);
        }
        let (link, _, _) = handshake(stream, share_builder(secret)?.build_responder()?, |_| true, deadline)?;
        Ok(link)
    }

    /// Phone side of pairing, with the laptop key and one-time code from the QR. Returns the
    /// 6-digit code to compare with the laptop's screen.
    pub fn pair_connect(
        address: SocketAddr,
        me: &DeviceKey,
        laptop: &PublicKey,
        secret: &PairingSecret,
    ) -> Result<(Link, String), LinkError> {
        let stream = open(address, MODE_PAIR)?;
        let builder = builder(PAIR_PATTERN, me)?.remote_public_key(laptop)?.psk(1, secret)?;
        let (link, _, code) = handshake(stream, builder.build_initiator()?, |_| true, handshake_deadline())?;
        Ok((link, code))
    }

    /// Laptop side. A sync finishes only if `is_paired` accepts the phone's key; pairing only while
    /// `pairing` holds the one-time code of the QR being shown (and the phone has the same code).
    pub fn accept(
        mut stream: TcpStream,
        me: &DeviceKey,
        pairing: Option<&PairingSecret>,
        is_paired: impl Fn(&PublicKey) -> bool,
    ) -> Result<Accepted, LinkError> {
        let deadline = handshake_deadline();
        let mut mode = [0];
        read_exact_by(&mut stream, &mut mode, deadline)?;
        match mode[0] {
            MODE_SYNC => {
                let state = builder(SYNC_PATTERN, me)?.build_responder()?;
                let (link, peer, _) = handshake(stream, state, is_paired, deadline)?;
                Ok(Accepted::Sync { link, peer: peer.ok_or(LinkError::BadMessage)? })
            }
            MODE_PAIR => {
                let secret = pairing.ok_or(LinkError::NotPairing)?;
                let state = builder(PAIR_PATTERN, me)?.psk(1, secret)?.build_responder()?;
                let (link, peer, code) = handshake(stream, state, |_| true, deadline)?;
                Ok(Accepted::Pair { link, peer: peer.ok_or(LinkError::BadMessage)?, code })
            }
            _ => Err(LinkError::BadMessage),
        }
    }

    /// Sends one app message: `kind` (what it is) and its payload.
    pub fn send(&mut self, kind: u8, payload: &[u8]) -> Result<(), LinkError> {
        if payload.len() > MAX_MESSAGE_BYTES {
            return Err(LinkError::TooLarge);
        }
        let mut plain = Vec::with_capacity(HEADER_LEN + payload.len());
        plain.push(kind);
        plain.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        plain.extend_from_slice(payload);
        let mut message = vec![0; MAX_NOISE_MESSAGE];
        for chunk in plain.chunks(MAX_NOISE_MESSAGE - NOISE_TAG) {
            let len = self.noise.write_message(chunk, &mut message)?;
            write_frame(&mut self.stream, &message[..len])?;
        }
        Ok(())
    }

    /// Waits for the next app message and returns its kind and payload.
    pub fn recv(&mut self) -> Result<(u8, Vec<u8>), LinkError> {
        let mut chunk = vec![0; MAX_NOISE_MESSAGE];
        let len = self.read_chunk(&mut chunk)?;
        if len < HEADER_LEN {
            return Err(LinkError::BadMessage);
        }
        let kind = chunk[0];
        let size = u32::from_be_bytes([chunk[1], chunk[2], chunk[3], chunk[4]]) as usize;
        if size > MAX_MESSAGE_BYTES {
            return Err(LinkError::TooLarge);
        }
        let mut payload = Vec::with_capacity(size);
        payload.extend_from_slice(&chunk[HEADER_LEN..len]);
        while payload.len() < size {
            let len = self.read_chunk(&mut chunk)?;
            payload.extend_from_slice(&chunk[..len]);
        }
        if payload.len() != size {
            return Err(LinkError::BadMessage);
        }
        Ok((kind, payload))
    }

    fn read_chunk(&mut self, chunk: &mut [u8]) -> Result<usize, LinkError> {
        let frame = read_frame(&mut self.stream)?;
        Ok(self.noise.read_message(&frame, chunk)?)
    }
}

/// Connects and says which handshake follows.
fn open(address: SocketAddr, mode: u8) -> Result<TcpStream, LinkError> {
    let mut stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&[mode])?;
    Ok(stream)
}

fn params(pattern: &str) -> snow::params::NoiseParams {
    #[allow(clippy::expect_used)] // fixed, valid pattern names
    pattern.parse().expect("valid Noise pattern")
}

fn builder<'a>(pattern: &str, me: &'a DeviceKey) -> Result<Builder<'a>, LinkError> {
    Ok(Builder::new(params(pattern)).local_private_key(&me.private)?.prologue(PROLOGUE)?)
}

fn share_builder(secret: &PairingSecret) -> Result<Builder<'_>, LinkError> {
    Ok(Builder::new(params(SHARE_PATTERN)).prologue(PROLOGUE)?.psk(0, secret)?)
}

/// Runs the handshake to the end. `accept_peer` is asked about the other side's key as soon as it
/// is known; refusing hangs up before anything else is sent. The handshake fails at `deadline`.
/// Returns the link, the other side's key (none when sharing: neither side has one) and the 6-digit
/// code.
fn handshake(
    mut stream: TcpStream,
    mut state: HandshakeState,
    accept_peer: impl Fn(&PublicKey) -> bool,
    deadline: Instant,
) -> Result<(Link, Option<PublicKey>, String), LinkError> {
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let mut message = vec![0; MAX_NOISE_MESSAGE];
    while !state.is_handshake_finished() {
        if state.is_my_turn() {
            let len = state.write_message(&[], &mut message)?;
            write_frame(&mut stream, &message[..len])?;
        } else {
            let mut len = [0; 2];
            read_exact_by(&mut stream, &mut len, deadline)?;
            let mut frame = vec![0; u16::from_be_bytes(len) as usize];
            read_exact_by(&mut stream, &mut frame, deadline)?;
            state.read_message(&frame, &mut message)?;
            if let Some(peer) = remote_key(&state)
                && !accept_peer(&peer)
            {
                return Err(LinkError::UnknownDevice);
            }
        }
    }
    let peer = remote_key(&state);
    let code = short_code(state.get_handshake_hash());
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    Ok((Link { stream, noise: state.into_transport_mode()? }, peer, code))
}

fn handshake_deadline() -> Instant {
    Instant::now() + HANDSHAKE_LIMIT
}

/// Like `read_exact`, but fails at `deadline` however slowly the bytes arrive (a read timeout
/// alone starts again with every byte).
fn read_exact_by(stream: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> Result<(), LinkError> {
    while !buf.is_empty() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
        stream.set_read_timeout(Some(left))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(read) => buf = &mut std::mem::take(&mut buf)[read..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn remote_key(state: &HandshakeState) -> Option<PublicKey> {
    state.get_remote_static().and_then(|key| key.try_into().ok())
}

/// Six digits from the handshake hash, the same on both devices only if nobody sits in between.
fn short_code(hash: &[u8]) -> String {
    let number = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 1_000_000;
    format!("{number:06}")
}

fn write_frame(stream: &mut TcpStream, message: &[u8]) -> Result<(), LinkError> {
    let len = u16::try_from(message.len()).map_err(|_| LinkError::TooLarge)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(message)?;
    Ok(())
}

fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, LinkError> {
    let mut len = [0; 2];
    stream.read_exact(&mut len)?;
    let mut frame = vec![0; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut frame)?;
    Ok(frame)
}

/// Writes to a temporary file first, then renames it over the old one, so the file is never
/// half-written.
fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), LinkError> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// A connected pair: the accepted side, and a thread sending `bytes` one at a time every `gap`.
    fn trickle(bytes: usize, gap: Duration) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        thread::spawn(move || {
            let mut sender = TcpStream::connect(address).expect("connect");
            for _ in 0..bytes {
                if sender.write_all(&[1]).is_err() {
                    return;
                }
                thread::sleep(gap);
            }
        });
        listener.accept().expect("accept").0
    }

    #[test]
    fn a_slow_sender_is_cut_off_at_the_deadline() {
        let mut stream = trickle(50, Duration::from_millis(50));
        let started = Instant::now();
        let mut buf = [0; 50];
        let result = read_exact_by(&mut stream, &mut buf, started + Duration::from_millis(400));
        assert!(matches!(result, Err(LinkError::Io(err)) if err.kind() == io::ErrorKind::TimedOut || err.kind() == io::ErrorKind::WouldBlock));
        assert!(started.elapsed() < Duration::from_millis(1500), "gave up near the deadline, not per byte");
    }

    #[test]
    fn a_normal_sender_is_read_in_full() {
        let mut stream = trickle(5, Duration::from_millis(10));
        let mut buf = [0; 5];
        read_exact_by(&mut stream, &mut buf, Instant::now() + Duration::from_secs(5)).expect("read");
        assert_eq!(buf, [1; 5]);
    }
}
