//! The protocol over TCP, for a daemon and a client on different machines.
//!
//! On one machine the daemon is reached through a Unix socket or a pipe,
//! and the kernel says who is on the other end. Across a network nothing
//! does, and everything can be read on the way. So both ends hold the same
//! secret key, handed over once as part of the address, and every byte is
//! encrypted and authenticated with it: whoever does not have the key can
//! neither read the traffic nor speak a word of the protocol.
//!
//! Each connection derives two fresh keys, one per direction, from the
//! shared key and a random value from each side, so that nothing recorded
//! from one connection can be replayed into another.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
/// Most plaintext in one record.
const RECORD: usize = 48 * 1024;
/// What each side sends first under its new key, to show it has the key.
const GREETING: &[u8] = b"droiddbg remote 1";
/// How long the other side may take over the greeting.
const GREETING_TIME: Duration = Duration::from_secs(10);

/// The secret both ends of a remote connection share.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// A new key from the system's random source.
    pub fn generate() -> io::Result<Key> {
        let mut key = [0u8; KEY_LEN];
        random(&mut key)?;
        Ok(Key(key))
    }

    /// Reads a key back from the text `Display` gives.
    pub fn parse(text: &str) -> Option<Key> {
        let text = text.trim();
        if text.len() != KEY_LEN * 2 || !text.is_ascii() {
            return None;
        }
        let mut key = [0u8; KEY_LEN];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Key(key))
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Where a remote client listens and the key it expects, as the one line
/// a person copies from one machine to the other: `host:port#key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    /// `host:port`.
    pub addr: String,
    pub key: Key,
}

impl Pairing {
    pub fn parse(text: &str) -> Result<Pairing, String> {
        let (addr, key) = text
            .trim()
            .split_once('#')
            .ok_or("the address has no '#' followed by a key")?;
        let (host, port) = addr
            .rsplit_once(':')
            .ok_or("the address has no ':' followed by a port")?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err("the address is not host:port".into());
        }
        let key = Key::parse(key).ok_or("the key after '#' is not 64 hexadecimal digits")?;
        Ok(Pairing {
            addr: addr.to_string(),
            key,
        })
    }
}

impl fmt::Display for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.addr, self.key)
    }
}

fn random(buf: &mut [u8]) -> io::Result<()> {
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

/// Which end of the connection this is; the two derive their keys in
/// mirror image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The end that listened: the client of the protocol.
    Listener,
    /// The end that connected: the daemon.
    Dialer,
}

fn cipher(key: &Key, listener_salt: &[u8], dialer_salt: &[u8], from: Side) -> ChaCha20Poly1305 {
    let mut hash = Sha256::new();
    hash.update(GREETING);
    hash.update(key.0);
    hash.update(listener_salt);
    hash.update(dialer_salt);
    hash.update(match from {
        Side::Listener => b"L",
        Side::Dialer => b"D",
    });
    ChaCha20Poly1305::new(&hash.finalize())
}

/// The nonce of a direction's `count`th record. A key is used for one
/// direction of one connection, so a counter never repeats under it.
fn nonce(count: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&count.to_le_bytes());
    Nonce::from(nonce)
}

pub struct SecureReader {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    count: u64,
    /// Decrypted and not yet handed out.
    plain: Vec<u8>,
    at: usize,
}

pub struct SecureWriter {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    count: u64,
}

fn refused(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

impl SecureReader {
    /// Reads one record into `self.plain`. `Ok(false)` is a clean end.
    fn record(&mut self) -> io::Result<bool> {
        let mut len = [0u8; 4];
        match self.stream.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
        let len = u32::from_le_bytes(len) as usize;
        if !(TAG_LEN..=RECORD + TAG_LEN).contains(&len) {
            return Err(refused("a record of impossible length"));
        }
        let mut sealed = vec![0u8; len];
        self.stream.read_exact(&mut sealed)?;
        self.plain = self
            .cipher
            .decrypt(&nonce(self.count), sealed.as_slice())
            .map_err(|_| refused("the other side does not have the same key"))?;
        self.at = 0;
        self.count += 1;
        Ok(true)
    }
}

impl Read for SecureReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.plain.len() {
            if !self.record()? {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.plain.len() - self.at);
        buf[..n].copy_from_slice(&self.plain[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for SecureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let part = &buf[..buf.len().min(RECORD)];
        let sealed = self
            .cipher
            .encrypt(&nonce(self.count), part)
            .map_err(|_| refused("cannot encrypt"))?;
        self.count += 1;
        let mut record = Vec::with_capacity(4 + sealed.len());
        record.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        record.extend_from_slice(&sealed);
        self.stream.write_all(&record)?;
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl SecureWriter {
    /// The connection underneath, for closing it or setting its options.
    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }
}

/// Turns a fresh TCP connection into an encrypted one, and makes sure the
/// other end holds `key` before returning. Fails with `InvalidData` if it
/// does not.
pub fn secure(
    stream: TcpStream,
    key: &Key,
    side: Side,
) -> io::Result<(SecureReader, SecureWriter)> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(GREETING_TIME))?;
    stream.set_write_timeout(Some(GREETING_TIME))?;
    let mut mine = [0u8; SALT_LEN];
    random(&mut mine)?;
    let mut theirs = [0u8; SALT_LEN];
    (&stream).write_all(&mine)?;
    (&stream).read_exact(&mut theirs)?;
    let (listener_salt, dialer_salt, other) = match side {
        Side::Listener => (&mine, &theirs, Side::Dialer),
        Side::Dialer => (&theirs, &mine, Side::Listener),
    };
    let mut writer = SecureWriter {
        stream: stream.try_clone()?,
        cipher: cipher(key, listener_salt, dialer_salt, side),
        count: 0,
    };
    let mut reader = SecureReader {
        stream,
        cipher: cipher(key, listener_salt, dialer_salt, other),
        count: 0,
        plain: Vec::new(),
        at: 0,
    };
    writer.write_all(GREETING)?;
    let mut greeting = [0u8; GREETING.len()];
    reader.read_exact(&mut greeting)?;
    if greeting != GREETING {
        return Err(refused("the other side does not speak this protocol"));
    }
    reader.stream.set_read_timeout(None)?;
    reader.stream.set_write_timeout(None)?;
    Ok((reader, writer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn pair(listener_key: &Key, dialer_key: &Key) -> (io::Result<()>, io::Result<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let key = dialer_key.clone();
        let dialer = thread::spawn(move || -> io::Result<Vec<u8>> {
            let (mut reader, mut writer) = secure(TcpStream::connect(addr)?, &key, Side::Dialer)?;
            let mut got = vec![0u8; 200_000];
            reader.read_exact(&mut got)?;
            writer.write_all(b"thanks")?;
            Ok(got)
        });
        let (stream, _) = listener.accept().unwrap();
        let listened = (|| {
            let (mut reader, mut writer) = secure(stream, listener_key, Side::Listener)?;
            let sent: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
            writer.write_all(&sent)?;
            let mut answer = [0u8; 6];
            reader.read_exact(&mut answer)?;
            assert_eq!(&answer, b"thanks");
            // The other side has hung up by now: a clean end, not an error.
            assert_eq!(reader.read(&mut answer)?, 0);
            Ok(())
        })();
        (listened, dialer.join().unwrap())
    }

    #[test]
    fn the_same_key_carries_data_both_ways() {
        let key = Key::generate().unwrap();
        let (listened, dialed) = pair(&key, &key);
        listened.unwrap();
        let got = dialed.unwrap();
        assert!(got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
    }

    #[test]
    fn another_key_gets_nowhere() {
        let (listened, dialed) = pair(&Key::generate().unwrap(), &Key::generate().unwrap());
        assert_eq!(listened.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(dialed.is_err());
    }

    #[test]
    fn what_goes_over_the_wire_is_not_the_data() {
        let key = Key::generate().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer_key = key.clone();
        let dialer = thread::spawn(move || {
            let (_, mut writer) =
                secure(TcpStream::connect(addr).unwrap(), &dialer_key, Side::Dialer).unwrap();
            writer.write_all(b"a very secret password").unwrap();
        });
        // Play the listener by hand, to see the raw bytes.
        let (mut raw, _) = listener.accept().unwrap();
        let (mut theirs, mine) = ([0u8; SALT_LEN], [7u8; SALT_LEN]);
        raw.write_all(&mine).unwrap();
        raw.read_exact(&mut theirs).unwrap();
        let mut ours = SecureWriter {
            stream: raw.try_clone().unwrap(),
            cipher: cipher(&key, &mine, &theirs, Side::Listener),
            count: 0,
        };
        ours.write_all(GREETING).unwrap();
        dialer.join().unwrap();
        let mut wire = Vec::new();
        raw.read_to_end(&mut wire).unwrap();
        assert!(wire.len() > b"a very secret password".len());
        assert!(!wire.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn a_pairing_line_survives_the_round_trip() {
        let key = Key::generate().unwrap();
        let line = format!("203.0.113.7:7333#{key}");
        let pairing = Pairing::parse(&format!("  {line}\n")).unwrap();
        assert_eq!(pairing.addr, "203.0.113.7:7333");
        assert_eq!(pairing.key, key);
        assert_eq!(pairing.to_string(), line);
        for bad in [
            "203.0.113.7:7333",
            "203.0.113.7#00",
            ":7333#00",
            "host:port#zz",
        ] {
            assert!(Pairing::parse(bad).is_err(), "{bad}");
        }
    }
}
