//! The DroidDbg daemon: accepts clients on a Unix socket and serves the
//! protocol defined in `droiddbg-proto`.
//!
//! The daemon runs as root and can read and write the memory of any
//! process, so every connection is authenticated by the peer's uid
//! (`SO_PEERCRED`) before a single request is read.

mod conn;
mod launch;
pub mod pseudo;

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::thread;

use droiddbg_proto::socket_addr;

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
    conn::run(io::stdin().lock(), Box::new(io::stdout()));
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
                    .spawn(move || conn::run(reader, Box::new(stream)))?;
            }
            Ok(uid) => eprintln!("droiddbgd: rejected connection from uid {uid}"),
            Err(e) => eprintln!("droiddbgd: cannot identify peer: {e}"),
        }
    }
    Ok(())
}
