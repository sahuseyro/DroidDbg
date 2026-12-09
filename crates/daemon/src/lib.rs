//! The DroidDbg daemon: accepts clients on a Unix socket and serves the
//! protocol defined in `droiddbg-proto`.
//!
//! The daemon runs as root and can read and write the memory of any
//! process, so every connection is authenticated by the peer's uid
//! (`SO_PEERCRED`) before a single request is read.

mod android;
mod anr;
mod conn;
mod launch;
pub mod pseudo;

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use droiddbg_proto::secure::{secure, Pairing, SecureWriter, Side};
use droiddbg_proto::socket_addr;

pub use conn::Policy;

#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Uids allowed to connect, in addition to root.
    pub allowed_uids: Vec<u32>,
}

impl Config {
    fn allows(&self, uid: u32) -> bool {
        uid == 0 || self.allowed_uids.contains(&uid)
    }
}

/// Binds the listening socket. A leading `@` selects the abstract
/// namespace; for filesystem paths a stale socket file is replaced.
pub fn bind(addr: &str) -> io::Result<UnixListener> {
    if !addr.starts_with('@') {
        let _ = std::fs::remove_file(addr);
    }
    UnixListener::bind_addr(&socket_addr(addr)?)
}

/// Uid of the process on the other end of the socket.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for the size passed.
    let ret = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Serves a single client over this process's stdin and stdout, returning
/// when stdin closes.
///
/// This is how the Android app talks to the daemon: it starts
/// `su -c droiddbgd --stdio` and owns both pipes, so there is no socket for
/// other apps to reach and the daemon exits together with the app.
pub fn serve_stdio() {
    conn::run(io::stdin().lock(), Box::new(io::stdout()), Policy::OPEN);
}

/// How long to wait before trying an unreachable client again.
const REDIAL: Duration = Duration::from_secs(5);
const DIAL_TIME: Duration = Duration::from_secs(10);

/// Makes the kernel notice within a minute or so that the other end of
/// `stream` is gone, as happens to phones that change networks.
fn keep_alive(stream: &TcpStream) {
    let set = |level, name, value: libc::c_int| {
        // SAFETY: `value` is a valid int for the length passed.
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                level,
                name,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
}

fn dial(pairing: &Pairing) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in pairing.addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, DIAL_TIME) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Serves one client that is on another machine: connects out to where it
/// listens, proves and checks the shared key, and serves it as any other
/// client, within `policy`. Connects again whenever the connection is
/// lost, until `stop` is set; returns an error only for a wrong key, which
/// trying again does not cure.
///
/// The daemon connects out rather than listening, because a phone is
/// seldom reachable from outside, and because this way it speaks only to
/// the one place its owner named. What happens is reported on stderr, one
/// line each, for whoever started it to show.
pub fn serve_remote(pairing: &Pairing, policy: Policy, stop: &RemoteStop) -> io::Result<()> {
    while !stop.is_set() {
        let secured = dial(pairing).and_then(|stream| {
            keep_alive(&stream);
            secure(stream, &pairing.key, Side::Dialer)
        });
        match secured {
            Ok((reader, writer)) => {
                eprintln!("droiddbgd: remote: connected to {}", pairing.addr);
                stop.hold(&writer);
                conn::run(reader, Box::new(writer), policy);
                stop.release();
                eprintln!("droiddbgd: remote: disconnected");
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                eprintln!("droiddbgd: remote: refused: {e}");
                return Err(e);
            }
            Err(e) => eprintln!("droiddbgd: remote: cannot reach {}: {e}", pairing.addr),
        }
        let waited = std::time::Instant::now();
        while !stop.is_set() && waited.elapsed() < REDIAL {
            thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(())
}

/// Ends [`serve_remote`] from another thread, cleanly: the connection is
/// closed, so its debug sessions detach as they do when a client leaves.
#[derive(Default)]
pub struct RemoteStop {
    set: AtomicBool,
    stream: Mutex<Option<TcpStream>>,
}

impl RemoteStop {
    pub fn stop(&self) {
        self.set.store(true, Ordering::SeqCst);
        if let Some(stream) = &*self.stream.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    fn hold(&self, writer: &SecureWriter) {
        let stream = writer.stream().try_clone().ok();
        *self.stream.lock().unwrap_or_else(|e| e.into_inner()) = stream;
        // A stop that came in between must not be missed.
        if self.is_set() {
            self.stop();
        }
    }

    fn release(&self) {
        *self.stream.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Accepts clients until the listener fails. Each client gets its own
/// thread; its debug sessions end when it disconnects.
pub fn serve(listener: UnixListener, config: Config) -> io::Result<()> {
    let config = Arc::new(config);
    for stream in listener.incoming() {
        let stream = stream?;
        match peer_uid(&stream) {
            Ok(uid) if config.allows(uid) => {
                let reader = stream.try_clone()?;
                thread::Builder::new()
                    .name("client".into())
                    .spawn(move || conn::run(reader, Box::new(stream), Policy::OPEN))?;
            }
            Ok(uid) => eprintln!("droiddbgd: rejected connection from uid {uid}"),
            Err(e) => eprintln!("droiddbgd: cannot identify peer: {e}"),
        }
    }
    Ok(())
}
