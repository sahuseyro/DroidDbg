//! Remembering what memory looked like before it was changed, so a change
//! can be listed and undone.

use droiddbg_proto::Patch;

use crate::mem::ProcMem;
use crate::Result;

/// A patch with its original bytes and the bytes there now.
pub type Listed = (Patch, Vec<u8>, Vec<u8>);

/// The changes made to one process: for each changed range, the bytes it
/// had before the first change. Ranges never overlap or touch.
#[derive(Default)]
pub struct PatchSet {
    /// Sorted by address.
    ranges: Vec<(u64, Vec<u8>)>,
}

impl PatchSet {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Notes that the bytes at `addr`, which were `old`, are being
    /// overwritten. Bytes changed before keep the original they already
    /// have, and ranges that now meet become one.
    pub fn record(&mut self, addr: u64, old: &[u8]) {
        if old.is_empty() {
            return;
        }
        let end = addr + old.len() as u64;
        let mut start = addr;
        let mut bytes = old.to_vec();
        let mut kept = Vec::with_capacity(self.ranges.len() + 1);
        for (at, original) in std::mem::take(&mut self.ranges) {
            let at_end = at + original.len() as u64;
            if at_end < start || at > end {
                kept.push((at, original));
                continue;
            }
            // Meets or overlaps: grow the new range over it, and let its
            // bytes, which are older, win where both cover.
            let new_start = start.min(at);
            let new_end = (start + bytes.len() as u64).max(at_end);
            let mut merged = vec![0u8; (new_end - new_start) as usize];
            let offset = (start - new_start) as usize;
            merged[offset..offset + bytes.len()].copy_from_slice(&bytes);
            let offset = (at - new_start) as usize;
            merged[offset..offset + original.len()].copy_from_slice(&original);
            start = new_start;
            bytes = merged;
        }
        kept.push((start, bytes));
        kept.sort_by_key(|(at, _)| *at);
        self.ranges = kept;
    }

    /// The patches with their original and current bytes. A range whose
    /// memory is back to what it was, or can no longer be read, is dropped.
    pub fn list(&mut self, pid: i32) -> Result<Vec<Listed>> {
        if self.ranges.is_empty() {
            return Ok(Vec::new());
        }
        let mem = ProcMem::open(pid, false)?;
        let mut out = Vec::new();
        self.ranges.retain(|(addr, original)| {
            let mut current = vec![0u8; original.len()];
            let whole = mem.read(*addr, &mut current).ok() == Some(original.len());
            if !whole || current == *original {
                return false;
            }
            let patch = Patch {
                addr: *addr,
                len: original.len() as u32,
            };
            out.push((patch, original.clone(), current));
            true
        });
        Ok(out)
    }

    /// Writes the original bytes back over the patch containing `addr`, or
    /// over every patch. Returns how many were undone.
    pub fn revert(&mut self, pid: i32, addr: Option<u64>) -> Result<usize> {
        let chosen = |at: u64, len: usize| match addr {
            None => true,
            Some(a) => (at..at + len as u64).contains(&a),
        };
        if !self.ranges.iter().any(|(at, o)| chosen(*at, o.len())) {
            return Ok(0);
        }
        let mem = ProcMem::open(pid, true)?;
        let mut undone = 0;
        let mut failure = None;
        self.ranges.retain(|(at, original)| {
            if !chosen(*at, original.len()) {
                return true;
            }
            match mem.write(*at, original) {
                Ok(n) if n == original.len() => {
                    undone += 1;
                    false
                }
                Ok(_) => true,
                Err(e) => {
                    failure.get_or_insert(e);
                    true
                }
            }
        });
        match failure {
            Some(e) if undone == 0 => Err(e),
            _ => Ok(undone),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::write_memory;

    fn ranges(set: &PatchSet) -> Vec<(u64, Vec<u8>)> {
        set.ranges.clone()
    }

    #[test]
    fn writes_that_meet_become_one_patch_and_keep_the_oldest_bytes() {
        let mut set = PatchSet::default();
        set.record(0x100, &[1, 2]);
        set.record(0x110, &[9]);
        assert_eq!(ranges(&set), vec![(0x100, vec![1, 2]), (0x110, vec![9])]);

        // Right after the first: one range.
        set.record(0x102, &[3]);
        assert_eq!(ranges(&set), vec![(0x100, vec![1, 2, 3]), (0x110, vec![9])]);

        // Over bytes already changed: what was recorded first stays.
        set.record(0x101, &[0xaa, 0xbb, 4]);
        assert_eq!(
            ranges(&set),
            vec![(0x100, vec![1, 2, 3, 4]), (0x110, vec![9])]
        );

        // Bridging two ranges joins them.
        set.record(0x104, &[5, 6, 7, 8, 5, 6, 7, 8, 5, 6, 7, 8]);
        assert_eq!(
            ranges(&set),
            vec![(
                0x100,
                vec![1, 2, 3, 4, 5, 6, 7, 8, 5, 6, 7, 8, 5, 6, 7, 8, 9]
            )]
        );
    }

    #[test]
    fn lists_and_reverts_changes_to_own_memory() {
        let me = std::process::id() as i32;
        let mut data = *b"0123456789abcdef";
        let addr = data.as_mut_ptr() as u64;
        let mut set = PatchSet::default();

        set.record(addr + 2, &data[2..5]);
        write_memory(me, addr + 2, b"XYZ").unwrap();
        set.record(addr + 10, &data[10..11]);
        write_memory(me, addr + 10, b"!").unwrap();

        let listed = set.list(me).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].0.addr, addr + 2);
        assert_eq!(listed[0].1, b"234");
        assert_eq!(listed[0].2, b"XYZ");

        assert_eq!(set.revert(me, Some(addr + 3)).unwrap(), 1);
        assert_eq!(&std::hint::black_box(data)[..10], b"0123456789");
        assert_eq!(std::hint::black_box(data)[10], b'!');

        // A patch written back by hand is no patch any more.
        write_memory(me, addr + 10, b"a").unwrap();
        assert!(set.list(me).unwrap().is_empty());
        assert!(set.is_empty());
        assert_eq!(set.revert(me, None).unwrap(), 0);
    }
}
