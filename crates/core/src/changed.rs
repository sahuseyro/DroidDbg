//! Code that is no longer what its file says: what a hook, a patch or an
//! unpacker wrote over a library after it was loaded.
//!
//! Code is mapped straight from its file, and on aarch64 and x86_64 the
//! loader writes nothing into it, so every byte of an executable mapping
//! that differs from the file was written there by something else.

use std::fs::File;
use std::ops::Range;
use std::os::unix::fs::FileExt;

use crate::{Error, Result};

/// Differences closer together than this are one change: a hook writes a
/// few instructions, and some of their bytes may happen to be as before.
pub const JOIN: usize = 8;

/// The stretches where `now` differs from `was`, in the length both have.
pub fn differences(was: &[u8], now: &[u8]) -> Vec<Range<usize>> {
    let len = was.len().min(now.len());
    let mut found: Vec<Range<usize>> = Vec::new();
    // Most code is unchanged: compare a word at a time until a difference.
    let mut at = 0;
    while at < len {
        let step = 8.min(len - at);
        if was[at..at + step] == now[at..at + step] {
            at += step;
            continue;
        }
        for i in at..at + step {
            if was[i] == now[i] {
                continue;
            }
            match found.last_mut() {
                Some(last) if i - last.end <= JOIN => last.end = i + 1,
                _ => found.push(i..i + 1),
            }
        }
        at += step;
    }
    found
}

/// Reads `len` bytes at `offset` of the file `path` as `pid` sees it, or
/// as many as the file has there.
pub fn read_file(pid: i32, path: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
    let file = File::open(format!("/proc/{pid}/root{path}"))
        .or_else(|_| File::open(path))
        .map_err(|e| Error::from_io("open the file of a mapping", pid, e))?;
    let size = file
        .metadata()
        .map_err(|e| Error::from_io("read the size of a file", pid, e))?
        .len();
    let len = len.min(size.saturating_sub(offset));
    let mut data = vec![0u8; len as usize];
    file.read_exact_at(&mut data, offset)
        .map_err(|e| Error::from_io("read a file", pid, e))?;
    Ok(data)
}

/// Whether the path of a mapping names a file that can be read back: not
/// one deleted since, nor one that only ever was in memory.
pub fn is_readable_file(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("/memfd:") && !path.ends_with(" (deleted)")
}

/// Executable mappings the kernel makes for every process, which are no
/// sign of code made at run time.
pub fn is_kernel_code(path: &str) -> bool {
    matches!(
        path,
        "[vdso]" | "[vsyscall]" | "[vectors]" | "[uprobes]" | "[sigpage]"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearby_differences_are_one_change() {
        let was = vec![0u8; 64];
        let mut now = was.clone();
        now[3] = 1;
        now[10] = 1; // within JOIN of the first
        now[40] = 1;
        now[41] = 2;
        assert_eq!(differences(&was, &now), vec![3..11, 40..42]);
        assert!(differences(&was, &was).is_empty());
        // Only the length both have is compared.
        assert_eq!(differences(&was[..5], &now), vec![3..4]);
    }

    #[test]
    fn a_file_is_read_as_the_process_sees_it() {
        let me = std::process::id() as i32;
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        let path = exe.to_str().unwrap();
        let head = read_file(me, path, 0, 4).unwrap();
        assert_eq!(head, b"\x7fELF");
        let size = std::fs::metadata(path).unwrap().len();
        assert_eq!(read_file(me, path, size - 2, 100).unwrap().len(), 2);
        assert!(is_readable_file(path));
        assert!(!is_readable_file("/memfd:jit-cache (deleted)"));
        assert!(!is_readable_file("[anon:dalvik-jit-code-cache]"));
        assert!(is_kernel_code("[vdso]"));
    }
}
