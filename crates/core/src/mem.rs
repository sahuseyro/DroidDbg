//! Target memory access through `/proc/pid/mem`.
//!
//! This path needs no ptrace attachment, works on running processes and
//! writes through read-only mappings (code patching), which is why it is
//! preferred over `PTRACE_PEEKDATA` and `process_vm_readv`.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;

use crate::{Error, Result};

pub struct ProcMem {
    pid: i32,
    file: File,
}

impl ProcMem {
    pub fn open(pid: i32, writable: bool) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(writable)
            .open(format!("/proc/{pid}/mem"))
            .map_err(|e| Error::from_io("open mem", pid, e))?;
        Ok(Self { pid, file })
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Reads as many bytes as are accessible starting at `addr`. Stops at
    /// the first unmapped page; fails only if nothing could be read.
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            match self
                .file
                .read_at(&mut buf[done..], addr.wrapping_add(done as u64))
            {
                Ok(0) | Err(_) => break,
                Ok(n) => done += n,
            }
        }
        if done == 0 && !buf.is_empty() {
            return Err(Error::MemoryFault { addr });
        }
        Ok(done)
    }

    /// Writes `data` at `addr`. Fails if nothing could be written; a short
    /// count means the write ran into an unmapped page.
    pub fn write(&self, addr: u64, data: &[u8]) -> Result<usize> {
        let mut done = 0;
        while done < data.len() {
            match self
                .file
                .write_at(&data[done..], addr.wrapping_add(done as u64))
            {
                Ok(0) | Err(_) => break,
                Ok(n) => done += n,
            }
        }
        if done == 0 && !data.is_empty() {
            return Err(Error::MemoryFault { addr });
        }
        Ok(done)
    }
}

pub fn read_memory(pid: i32, addr: u64, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = ProcMem::open(pid, false)?.read(addr, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn write_memory(pid: i32, addr: u64, data: &[u8]) -> Result<usize> {
    ProcMem::open(pid, true)?.write(addr, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_own_memory() {
        let me = std::process::id() as i32;
        let mut target = *b"droiddbg-before";
        let addr = target.as_mut_ptr() as u64;

        assert_eq!(
            read_memory(me, addr, target.len()).unwrap(),
            b"droiddbg-before"
        );
        assert_eq!(write_memory(me, addr + 9, b"after!").unwrap(), 6);
        assert_eq!(&std::hint::black_box(target), b"droiddbg-after!");
    }

    #[test]
    fn unmapped_address_faults() {
        let me = std::process::id() as i32;
        assert!(matches!(
            read_memory(me, 0x10, 8),
            Err(Error::MemoryFault { addr: 0x10 })
        ));
        assert!(matches!(
            write_memory(me, 0x10, b"x"),
            Err(Error::MemoryFault { .. })
        ));
    }
}
