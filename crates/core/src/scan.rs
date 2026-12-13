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
    collect(pid, &Needle::exact(pattern)?, None, opts)
}

/// Searches for a signature: `pattern`, of which only the bits set in
/// `mask` count, so that the bytes that differ from one build of a program
/// to the next can be left open. `within` keeps the search to a range of
/// addresses, such as one library.
pub fn scan_signature(
    pid: i32,
    pattern: &[u8],
    mask: &[u8],
    within: Option<(u64, u64)>,
    opts: ScanOptions,
) -> Result<ScanResult> {
    collect(pid, &Needle::masked(pattern, mask)?, within, opts)
}

fn collect(
    pid: i32,
    needle: &Needle,
    within: Option<(u64, u64)>,
    opts: ScanOptions,
) -> Result<ScanResult> {
    let mut addrs = Vec::new();
    let truncated = each_match(pid, needle, within, opts.writable_only, 1, |addr| {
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

/// What a search looks for: a run of bytes, of which some bits may be
/// left open.
struct Needle<'a> {
    pattern: &'a [u8],
    /// The bits of each byte that count; `None` when they all do.
    mask: Option<&'a [u8]>,
    /// Where the longest run of whole bytes begins in the pattern, and how
    /// long it is. Memory is searched for that run, and the rest is
    /// compared only where it is found.
    anchor: (usize, usize),
}

impl<'a> Needle<'a> {
    fn exact(pattern: &'a [u8]) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::BadRequest("empty search pattern".into()));
        }
        Ok(Needle {
            pattern,
            mask: None,
            anchor: (0, pattern.len()),
        })
    }

    fn masked(pattern: &'a [u8], mask: &'a [u8]) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::BadRequest("empty search pattern".into()));
        }
        if mask.len() != pattern.len() {
            return Err(Error::BadRequest(format!(
                "a signature's mask is as long as its pattern: {} bytes, not {}",
                pattern.len(),
                mask.len()
            )));
        }
        // The longest run of bytes that are given whole; of two as long,
        // the one with more kinds of byte in it, which is found in fewer
        // places.
        let mut best = (0usize, 0usize, 0usize);
        let mut at = 0;
        while at < mask.len() {
            if mask[at] != 0xff {
                at += 1;
                continue;
            }
            let run = mask[at..].iter().take_while(|&&bits| bits == 0xff).count();
            let mut kinds = pattern[at..at + run].to_vec();
            kinds.sort_unstable();
            kinds.dedup();
            if (run, kinds.len()) > (best.1, best.2) {
                best = (at, run, kinds.len());
            }
            at += run;
        }
        if best.1 == 0 {
            return Err(Error::BadRequest(
                "a signature needs at least one byte that is given whole".into(),
            ));
        }
        Ok(Needle {
            pattern,
            mask: Some(mask),
            anchor: (best.0, best.1),
        })
    }

    /// Whether `bytes`, as long as the pattern, are what is looked for.
    fn holds(&self, bytes: &[u8]) -> bool {
        match self.mask {
            None => true,
            Some(mask) => bytes
                .iter()
                .zip(self.pattern)
                .zip(mask)
                .all(|((have, want), bits)| (have ^ want) & bits == 0),
        }
    }
}

/// Calls `found` with each address where what `needle` describes occurs,
/// in address order, until it returns false. Returns whether it did. Only
/// addresses that are multiples of `align` are looked at.
fn each_match(
    pid: i32,
    needle: &Needle,
    within: Option<(u64, u64)>,
    writable_only: bool,
    align: u64,
    mut found: impl FnMut(u64) -> bool,
) -> Result<bool> {
    let opts = ScanOptions {
        writable_only,
        max_matches: 0,
    };
    let regions = procfs::maps(pid)?;
    let mem = ProcMem::open(pid, false)?;
    let len = needle.pattern.len();
    let (anchor_at, anchor_len) = needle.anchor;
    let finder = Finder::new(&needle.pattern[anchor_at..anchor_at + anchor_len]);
    let overlap = len - 1;
    let mut buf = vec![0u8; overlap + CHUNK];

    for region in regions.iter().filter(|r| wanted(r, &opts)) {
        let (mut pos, end) = match within {
            Some((from, to)) => (region.start.max(from), region.end.min(to)),
            None => (region.start, region.end),
        };
        // Bytes kept from the previous chunk so matches that straddle a
        // chunk boundary are found.
        let mut carry = 0usize;
        while pos < end {
            let want = ((end - pos) as usize).min(CHUNK);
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
            // Every place is looked at, also one that overlaps a match
            // before it: a run of zeros holds a zero at each of its bytes.
            let mut from = anchor_at;
            while from + anchor_len <= filled {
                let Some(hit) = finder.find(&buf[from..filled]) else {
                    break;
                };
                let start = from + hit - anchor_at;
                let addr = base + start as u64;
                let misplaced = addr % align;
                if misplaced != 0 {
                    from = start + (align - misplaced) as usize + anchor_at;
                    continue;
                }
                from = start + align as usize + anchor_at;
                // One that runs past what is read is met again in the next chunk.
                if start + len > filled || !needle.holds(&buf[start..start + len]) {
                    continue;
                }
                if !found(addr) {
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
        let needle = Needle::exact(value)?;
        let truncated = each_match(pid, &needle, None, writable_only, width as u64, |addr| {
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

    /// Bytes no other part of this process holds in this order.
    fn unlikely(len: usize, seed: u8) -> Vec<u8> {
        (0..len as u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(seed) ^ 0x6b)
            .collect()
    }

    #[test]
    fn a_signature_leaves_open_what_its_mask_does() {
        // Three places that differ only in the bytes the signature leaves
        // open, and one that differs in a byte it does not.
        let stem = unlikely(20, 0x31);
        let mut haystack = vec![0u8; 3 * CHUNK];
        let places = [77usize, CHUNK - 9, 2 * CHUNK + 4000];
        for (nth, &at) in places.iter().enumerate() {
            haystack[at..at + 20].copy_from_slice(&stem);
            haystack[at + 6] = 0x10 + nth as u8;
            haystack[at + 7] = 0xf0 - nth as u8;
            // Its high half is given, its low half is open.
            haystack[at + 12] = (stem[12] & 0xf0) | nth as u8;
        }
        let odd = CHUNK + 500;
        haystack[odd..odd + 20].copy_from_slice(&stem);
        haystack[odd + 12] = stem[12] ^ 0x80;
        let base = haystack.as_ptr() as u64;

        let mut mask = vec![0xffu8; 20];
        mask[6] = 0;
        mask[7] = 0;
        mask[12] = 0xf0;
        let opts = ScanOptions {
            writable_only: true,
            max_matches: 100,
        };
        let found = scan_signature(me(), &stem, &mask, None, opts).unwrap();
        let here: Vec<u64> = found
            .addrs
            .iter()
            .copied()
            .filter(|a| (base..base + haystack.len() as u64).contains(a))
            .collect();
        assert_eq!(
            here,
            places.map(|at| base + at as u64).to_vec(),
            "found {here:x?} from {base:#x}"
        );

        // Kept to a range, only what lies in it is found.
        let within = Some((base + CHUNK as u64 - 100, base + CHUNK as u64 + 100));
        let found = scan_signature(me(), &stem, &mask, within, opts).unwrap();
        assert_eq!(found.addrs, vec![base + (CHUNK - 9) as u64]);
        // One that begins in the range and ends beyond it is not in it.
        let cut = Some((base, base + 77 + 19));
        assert!(scan_signature(me(), &stem, &mask, cut, opts)
            .unwrap()
            .addrs
            .is_empty());
    }

    #[test]
    fn a_signature_is_found_where_its_fixed_bytes_overlap_themselves() {
        // The longest run given whole is two zeros, and what is looked for
        // begins inside a run of them.
        let tail = unlikely(6, 0x57);
        let mut haystack = vec![0x11u8; 4096];
        let at = 1000;
        haystack[at - 3..at + 2].fill(0);
        haystack[at + 2] = 0xc3;
        haystack[at + 3..at + 9].copy_from_slice(&tail);
        let base = haystack.as_ptr() as u64;

        // 00 00 ?? then the tail, one byte at a time with gaps between.
        let mut pattern = vec![0u8, 0, 0];
        let mut mask = vec![0xffu8, 0xff, 0];
        for (nth, &byte) in tail.iter().enumerate() {
            pattern.push(byte);
            mask.push(if nth % 2 == 0 { 0xff } else { 0 });
        }
        let opts = ScanOptions {
            writable_only: true,
            max_matches: 100,
        };
        let found = scan_signature(me(), &pattern, &mask, None, opts).unwrap();
        assert!(
            found.addrs.contains(&(base + at as u64)),
            "found {:x?}, wanted {:#x}",
            found.addrs,
            base + at as u64
        );

        assert!(matches!(
            scan_signature(me(), &[1, 2], &[0xf0, 0x0f], None, opts),
            Err(Error::BadRequest(_))
        ));
        assert!(matches!(
            scan_signature(me(), &[1, 2], &[0xff], None, opts),
            Err(Error::BadRequest(_))
        ));
    }

    #[test]
    fn every_place_a_pattern_occurs_is_found_also_where_they_overlap() {
        let mark = unlikely(16, 0x09);
        let mut haystack = vec![0x22u8; 4096];
        haystack[100..116].copy_from_slice(&mark);
        // Five of one byte hold four pairs of it.
        haystack[116..121].fill(0xee);
        haystack[121..137].copy_from_slice(&mark);
        let base = haystack.as_ptr() as u64;
        let opts = ScanOptions {
            writable_only: true,
            max_matches: 100,
        };
        // What is looked for is itself somewhere in this process's memory.
        let inside = |pattern: &[u8]| -> Vec<u64> {
            let found = scan(me(), pattern, opts).unwrap();
            let all = found.addrs.into_iter();
            all.filter(|a| (base..base + 4096).contains(a)).collect()
        };
        let mut pattern = mark.clone();
        pattern.extend([0xee, 0xee]);
        assert_eq!(inside(&pattern), vec![base + 100]);
        let mut pairs = vec![0xee, 0xee];
        pairs.extend(&mark);
        assert_eq!(inside(&pairs), vec![base + 119]);

        // Three of a run in a row hold two of it twice over, the second
        // beginning inside the first.
        let unit = unlikely(8, 0xd3);
        for nth in 0..3 {
            haystack[2000 + 8 * nth..2008 + 8 * nth].copy_from_slice(&unit);
        }
        let twice = unit.repeat(2);
        assert_eq!(inside(&twice), vec![base + 2000, base + 2008]);
    }

    #[test]
    fn a_value_is_found_where_bytes_before_it_look_like_its_start() {
        // A zero that follows a number ending in zeros: the zero bytes
        // begin one byte before a place a number can be at.
        let mut cells = vec![0x0101_0101u32; 1024];
        cells[300] = 0x0000_0001;
        cells[301] = 0;
        cells[302] = 0x0700_0000;
        let base = cells.as_ptr() as u64;
        let search = ValueSearch::start(me(), &0u32.to_le_bytes(), ValueKind::Int, true).unwrap();
        assert!(
            search.addrs.contains(&(base + 4 * 301)),
            "the zero at cell 301 was passed over"
        );
        assert!(search.addrs.iter().all(|addr| addr % 4 == 0));
    }
}
