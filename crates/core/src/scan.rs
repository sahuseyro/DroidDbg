//! Byte-pattern search over a process's readable memory.

use droiddbg_proto::{MapRegion, ScanFilter, ValueKind};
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
    let mut addrs = Vec::new();
    let truncated = each_match(pid, pattern, opts.writable_only, |addr| {
        // Stop at the first match beyond the limit, not at the limit, so
        // that `truncated` is only set when something was left out.
        if addrs.len() >= opts.max_matches {
            return false;
        }
        addrs.push(addr);
        true
    })?;
    Ok(ScanResult { addrs, truncated })
}

/// Calls `found` with each address where `pattern` occurs, in address
/// order, until it returns false. Returns whether it did.
fn each_match(
    pid: i32,
    pattern: &[u8],
    writable_only: bool,
    mut found: impl FnMut(u64) -> bool,
) -> Result<bool> {
    let opts = ScanOptions {
        writable_only,
        max_matches: 0,
    };
    let regions = procfs::maps(pid)?;
    let mem = ProcMem::open(pid, false)?;
    let finder = Finder::new(pattern);
    let overlap = pattern.len() - 1;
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
                if !found(base + idx as u64) {
                    return Ok(true);
                }
            }
            pos += got as u64;
            carry = filled.min(overlap);
            buf.copy_within(filled - carry..filled, 0);
        }
    }
    Ok(false)
}

/// The most places a value search keeps. A first search for a common value
/// such as zero finds far more; the search is then marked as cut short.
pub const MAX_VALUE_MATCHES: usize = 4_000_000;

/// A value search in progress: where the value was found, and what was
/// there when it was last looked at, so the next look can tell what changed.
pub struct ValueSearch {
    pub kind: ValueKind,
    pub width: usize,
    /// Sorted.
    pub addrs: Vec<u64>,
    /// `width` bytes for each address.
    pub values: Vec<u8>,
    pub truncated: bool,
}

fn compare(kind: ValueKind, a: &[u8], b: &[u8]) -> Option<std::cmp::Ordering> {
    fn int(bytes: &[u8]) -> i64 {
        let mut wide = [0u8; 8];
        wide[..bytes.len()].copy_from_slice(bytes);
        let shift = 64 - 8 * bytes.len() as u32;
        (i64::from_le_bytes(wide) << shift) >> shift
    }
    match (kind, a.len()) {
        (ValueKind::Float, 4) => f32::from_le_bytes(a.try_into().ok()?)
            .partial_cmp(&f32::from_le_bytes(b.try_into().ok()?)),
        (ValueKind::Float, 8) => f64::from_le_bytes(a.try_into().ok()?)
            .partial_cmp(&f64::from_le_bytes(b.try_into().ok()?)),
        _ => Some(int(a).cmp(&int(b))),
    }
}

impl ValueSearch {
    /// Finds every place in `pid` that holds `value`, at addresses that are
    /// multiples of its width, which is where programs keep their numbers.
    pub fn start(pid: i32, value: &[u8], kind: ValueKind, writable_only: bool) -> Result<Self> {
        let width = value.len();
        if !matches!(width, 1 | 2 | 4 | 8) {
            return Err(Error::BadRequest(
                "a value is 1, 2, 4 or 8 bytes wide".into(),
            ));
        }
        if kind == ValueKind::Float && width < 4 {
            return Err(Error::BadRequest(
                "a floating point value is 4 or 8 bytes wide".into(),
            ));
        }
        let mut addrs = Vec::new();
        let truncated = each_match(pid, value, writable_only, |addr| {
            if addr % width as u64 != 0 {
                return true;
            }
            if addrs.len() >= MAX_VALUE_MATCHES {
                return false;
            }
            addrs.push(addr);
            true
        })?;
        let values = value.repeat(addrs.len());
        Ok(ValueSearch {
            kind,
            width,
            addrs,
            values,
            truncated,
        })
    }

    pub fn len(&self) -> usize {
        self.addrs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    /// The value last seen at the `index`th address.
    pub fn value(&self, index: usize) -> &[u8] {
        &self.values[index * self.width..(index + 1) * self.width]
    }

    /// Reads every place again and keeps those that pass `filter`; places
    /// that can no longer be read are dropped. `value` is what `Equal`
    /// compares with.
    pub fn refine(&mut self, pid: i32, filter: ScanFilter, value: &[u8]) -> Result<()> {
        if filter == ScanFilter::Equal && value.len() != self.width {
            return Err(Error::BadRequest(format!(
                "this search is for {}-byte values",
                self.width
            )));
        }
        let mem = ProcMem::open(pid, false)?;
        let width = self.width;
        let mut kept_addrs = Vec::new();
        let mut kept_values = Vec::new();
        let mut window = vec![0u8; 1 << 16];
        let mut base = 0u64;
        let mut filled = 0usize;

        for (index, &addr) in self.addrs.iter().enumerate() {
            // Neighbouring addresses are served from one read.
            if addr < base || addr + width as u64 > base + filled as u64 {
                base = addr;
                filled = mem.read(base, &mut window).unwrap_or(0);
                if filled < width {
                    filled = 0;
                    continue;
                }
            }
            let offset = (addr - base) as usize;
            let now = &window[offset..offset + width];
            let before = &self.values[index * width..(index + 1) * width];
            use std::cmp::Ordering::{Equal, Greater, Less};
            let keep = match filter {
                ScanFilter::Any => true,
                ScanFilter::Equal => now == value,
                ScanFilter::Changed => now != before,
                ScanFilter::Unchanged => now == before,
                ScanFilter::Increased => compare(self.kind, now, before) == Some(Greater),
                ScanFilter::Decreased => compare(self.kind, now, before) == Some(Less),
            };
            // Float zero and minus zero are different bytes but not a change.
            let keep = match filter {
                ScanFilter::Changed if self.kind == ValueKind::Float => {
                    keep && compare(self.kind, now, before) != Some(Equal)
                }
                _ => keep,
            };
            if keep {
                kept_addrs.push(addr);
                kept_values.extend_from_slice(now);
            }
        }
        self.addrs = kept_addrs;
        self.values = kept_values;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> i32 {
        std::process::id() as i32
    }

    #[test]
    fn value_search_narrows_down_to_the_value_that_changes() {
        // Three copies of an unlikely number; one of them is the "score".
        let mut cells = vec![0u32; 4096];
        for i in [10, 500, 3000] {
            cells[i] = 0x5eed_1e57;
        }
        let base = cells.as_ptr() as u64;
        let at = |i: usize| base + 4 * i as u64;
        let mut search =
            ValueSearch::start(me(), &0x5eed_1e57u32.to_le_bytes(), ValueKind::Int, true).unwrap();
        for i in [10, 500, 3000] {
            assert!(search.addrs.contains(&at(i)), "missing cell {i}");
        }
        assert!(!search.truncated);

        std::hint::black_box(&mut cells)[500] += 5;
        search.refine(me(), ScanFilter::Unchanged, &[]).unwrap();
        assert!(search.addrs.contains(&at(10)) && !search.addrs.contains(&at(500)));

        std::hint::black_box(&mut cells)[10] -= 1;
        std::hint::black_box(&mut cells)[3000] += 1;
        let mut up = ValueSearch {
            kind: search.kind,
            width: search.width,
            addrs: search.addrs.clone(),
            values: search.values.clone(),
            truncated: false,
        };
        up.refine(me(), ScanFilter::Increased, &[]).unwrap();
        assert_eq!(up.addrs, vec![at(3000)]);
        assert_eq!(up.value(0), 0x5eed_1e58u32.to_le_bytes());

        search.refine(me(), ScanFilter::Decreased, &[]).unwrap();
        assert_eq!(search.addrs, vec![at(10)]);
        search
            .refine(me(), ScanFilter::Equal, &0x5eed_1e56u32.to_le_bytes())
            .unwrap();
        assert_eq!(search.len(), 1);
        search.refine(me(), ScanFilter::Changed, &[]).unwrap();
        assert!(search.is_empty());
    }

    #[test]
    fn values_compare_as_signed_integers_and_as_floats() {
        use std::cmp::Ordering::{Greater, Less};
        let int = |a: i32, b: i32| compare(ValueKind::Int, &a.to_le_bytes(), &b.to_le_bytes());
        assert_eq!(int(-1, 1), Some(Less));
        assert_eq!(int(7, -7), Some(Greater));
        assert_eq!(compare(ValueKind::Int, &[0xff], &[0x01]), Some(Less));
        let float = |a: f32, b: f32| compare(ValueKind::Float, &a.to_le_bytes(), &b.to_le_bytes());
        assert_eq!(float(-0.5, 0.25), Some(Less));
        assert_eq!(float(f32::NAN, 0.0), None);
        assert!(matches!(
            ValueSearch::start(me(), &[1, 2, 3], ValueKind::Int, true),
            Err(Error::BadRequest(_))
        ));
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
