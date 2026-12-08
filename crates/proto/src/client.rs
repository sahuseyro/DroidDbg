use std::collections::VecDeque;
use std::io;
use std::os::unix::net::{SocketAddr, UnixStream};

use crate::{
    read_frame, write_frame, Command, Event, Frame, ProtoError, Reply, Request, ServerMessage,
};

/// Resolves a socket address string. A leading `@` selects the Linux
/// abstract namespace, anything else is a filesystem path.
pub fn socket_addr(addr: &str) -> io::Result<SocketAddr> {
    match addr.strip_prefix('@') {
        Some(name) => {
            #[cfg(target_os = "android")]
            use std::os::android::net::SocketAddrExt;
            #[cfg(target_os = "linux")]
            use std::os::linux::net::SocketAddrExt;
            SocketAddr::from_abstract_name(name.as_bytes())
        }
        None => SocketAddr::from_pathname(addr),
    }
}

/// Blocking client. Events that arrive while waiting for a response are
/// queued and can be drained with [`Client::take_events`].
pub struct Client {
    stream: UnixStream,
    next_id: u64,
    events: VecDeque<Event>,
}

impl Client {
    pub fn connect(addr: &str) -> Result<Self, ProtoError> {
        let stream = UnixStream::connect_addr(&socket_addr(addr)?)?;
        Ok(Self {
            stream,
            next_id: 1,
            events: VecDeque::new(),
        })
    }

    /// Sends a command and waits for its reply.
    pub fn call(&mut self, cmd: Command, payload: &[u8]) -> Result<Frame<Reply>, ProtoError> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.stream, &Request { id, cmd }, payload)?;
        loop {
            let frame: Frame<ServerMessage> = read_frame(&mut self.stream)?;
            match frame.msg {
                ServerMessage::Event(ev) => self.events.push_back(ev),
                ServerMessage::Response(resp) if resp.id == id => {
                    if let Some(err) = resp.error {
                        return Err(ProtoError::Remote {
                            code: err.code,
                            message: err.message,
                        });
                    }
                    let msg = resp.result.ok_or(ProtoError::UnexpectedReply)?;
                    return Ok(Frame {
                        msg,
                        payload: frame.payload,
                    });
                }
                ServerMessage::Response(_) => return Err(ProtoError::UnexpectedReply),
            }
        }
    }

    /// Blocks until the next event arrives.
    pub fn wait_event(&mut self) -> Result<Event, ProtoError> {
        if let Some(ev) = self.events.pop_front() {
            return Ok(ev);
        }
        loop {
            let frame: Frame<ServerMessage> = read_frame(&mut self.stream)?;
            if let ServerMessage::Event(ev) = frame.msg {
                return Ok(ev);
            }
        }
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        self.events.drain(..).collect()
    }
}
