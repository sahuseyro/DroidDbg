//! Byte-pattern search over a process's readable memory.

use droiddbg_proto::MapRegion;
use memchr::memmem::Finder;

use crate::mem::ProcMem;
use crate::{procfs, Error, Result};

const CHUNK: usize = 1 << 20;
const PAGE: u64 = 4096;

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// Only search writable regions (heap, stack, data), skipping code and
    /// read-only file mappings.
    pub writable_only: bool,
    pub max_matches: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            writable_only: false,
            max_matches: 1000,
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct ScanResult {
    pub addrs: Vec<u64>,
    /// True when the search stopped early at `max_matches`.
    pub truncated: bool,
}

fn wanted(region: &MapRegion, opts: &ScanOptions) -> bool {
    region.readable()
        && (!opts.writable_only || region.writable())
        // Kernel-provided pages that either fault or hold nothing useful.
        && !matches!(region.path.as_str(), "[vvar]" | "[vvar_vclock]" | "[vsyscall]")
}

/// Searches every matching region of `pid` for `pattern`.
pub fn scan(pid: i32, pattern: &[u8], opts: ScanOptions) -> Result<ScanResult> {
    if pattern.is_empty() {
        return Err(Error::BadRequest("empty search pattern".into()));
    }
    let regions = procfs::maps(pid)?;
    let mem = ProcMem::open(pid, false)?;
    let finder = Finder::new(pattern);
    let overlap = pattern.len() - 1;
    let mut result = ScanResult::default();
    let mut buf = vec![0u8; overlap + CHUNK];

    for region in regions.iter().filter(|r| wanted(r, &opts)) {
        let mut pos = region.start;
        // Bytes kept from the previous chunk so matches that straddle a
        // chunk boundary are found.
        let mut carry = 0usize;
        while pos < region.end {
            let want = ((region.end - pos) as usize).min(CHUNK);
            let got = match mem.read(pos, &mut buf[carry..carry + want]) {
                Ok(n) => n,
                Err(_) => {
                    // Unreadable page: skip it and restart without carry.
                    pos = (pos + PAGE) & !(PAGE - 1);
                    carry = 0;
                    continue;
                }
            };
            let filled = carry + got;
            let base = pos - carry as u64;
            for idx in finder.find_iter(&buf[..filled]) {
                if result.addrs.len() >= opts.max_matches {
                    result.truncated = true;
                    return Ok(result);
                }
                result.addrs.push(base + idx as u64);
            }
            pos += got as u64;
            carry = filled.min(overlap);
            buf.copy_within(filled - carry..filled, 0);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> i32 {
        std::process::id() as i32
    }

    #[test]
    fn finds_pattern_in_own_heap() {
        // Built at runtime so the needle is not also present in .rodata.
        let needle: Vec<u8> = (0..24u8).map(|i| i.wrapping_mul(37) ^ 0xA5).collect();
        let mut haystack = vec![0u8; 3 * CHUNK];
        // One copy straddles a chunk boundary whatever the region alignment.
        let offsets = [5usize, CHUNK - 7, 2 * CHUNK + 123];
        for off in offsets {
            haystack[off..off + needle.len()].copy_from_slice(&needle);
        }
        let base = haystack.as_ptr() as u64;

        let found = scan(
            me(),
            &needle,
            ScanOptions {
                writable_only: true,
                max_matches: 100,
            },
        )
        .unwrap();
        for off in offsets {
            assert!(
                found.addrs.contains(&(base + off as u64)),
                "missing match at +{off:#x}"
            );
        }
        assert!(!found.truncated);
    }

    #[test]
    fn honours_max_matches() {
        let block = vec![0x5Au8; 4096];
        let found = scan(
            me(),
            &block[..8],
            ScanOptions {
                writable_only: true,
                max_matches: 3,
            },
        )
        .unwrap();
        assert_eq!(found.addrs.len(), 3);
        assert!(found.truncated);
    }

    #[test]
    fn rejects_empty_pattern() {
        assert!(matches!(
            scan(me(), &[], ScanOptions::default()),
            Err(Error::BadRequest(_))
        ));
    }
}
