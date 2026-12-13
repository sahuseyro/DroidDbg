//! Process inspection and the ptrace debug engine behind DroidDbg.
//!
//! Everything here works on any Linux kernel, so it is developed and tested
//! on a desktop and cross-compiled for Android.

pub mod arm32;
pub mod art;
pub mod changed;
pub mod debug;
pub mod disasm;
pub mod ehabi;
pub mod expr;
pub mod jni;
pub mod mem;
pub mod patch;
pub mod procfs;
pub mod refs;
pub mod regs;
pub mod scan;
mod spawn;
pub mod strings;
pub mod symbols;
pub mod syscalls;
pub mod unwind;
pub mod watch;

use std::io;

use droiddbg_proto::ErrorCode;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no such process or thread: {0}")]
    NoSuchProcess(i32),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("thread {0} is not stopped")]
    NotStopped(i32),
    #[error("cannot access memory at {addr:#x}")]
    MemoryFault { addr: u64 },
    #[error("the process has exited")]
    Exited,
    #[error("{0}")]
    BadRequest(String),
    #[error("{op} failed: {source}")]
    Os { op: &'static str, source: io::Error },
}

impl Error {
    pub fn code(&self) -> ErrorCode {
        match self {
            Error::NoSuchProcess(_) => ErrorCode::NoSuchProcess,
            Error::PermissionDenied(_) => ErrorCode::PermissionDenied,
            Error::NotStopped(_) => ErrorCode::NotStopped,
            Error::MemoryFault { .. } => ErrorCode::MemoryFault,
            Error::Exited => ErrorCode::NotAttached,
            Error::BadRequest(_) => ErrorCode::BadRequest,
            Error::Os { .. } => ErrorCode::Internal,
        }
    }

    /// Maps an OS error from an operation on `pid` to the closest variant.
    pub(crate) fn from_io(op: &'static str, pid: i32, source: io::Error) -> Self {
        match source.raw_os_error() {
            Some(libc::ESRCH) | Some(libc::ENOENT) => Error::NoSuchProcess(pid),
            Some(libc::EPERM) | Some(libc::EACCES) => {
                Error::PermissionDenied(format!("{op} on {pid}: {source}"))
            }
            _ => Error::Os { op, source },
        }
    }
}
