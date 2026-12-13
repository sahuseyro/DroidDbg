//! Wire protocol shared by the DroidDbg daemon and its clients.
//!
//! Every message is one frame:
//!
//! ```text
//! [u32 LE json_len][u32 LE payload_len][json bytes][payload bytes]
//! ```
//!
//! The JSON part carries the typed message, the payload carries raw bytes
//! (memory contents, search patterns) so they never need text encoding.
//! See `docs/PROTOCOL.md` for the full description.

mod client;
pub mod dump;
mod frame;
pub mod guard;
mod message;
pub mod secure;
pub mod signal;
pub mod signature;

pub use client::{socket_addr, Client};
pub use frame::{read_frame, write_frame, Frame, MAX_JSON_LEN, MAX_PAYLOAD_LEN};
pub use message::*;

/// Bumped on every incompatible protocol change.
pub const PROTOCOL_VERSION: u32 = 4;

/// Default socket address. A leading `@` selects the abstract namespace.
pub const DEFAULT_SOCKET: &str = "@droiddbg";

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed message: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame too large ({what}: {len} bytes)")]
    TooLarge { what: &'static str, len: usize },
    #[error("connection closed")]
    Closed,
    #[error("{code:?}: {message}")]
    Remote { code: ErrorCode, message: String },
    #[error("unexpected reply from daemon")]
    UnexpectedReply,
}
