//! Finding text in a process's memory.
//!
//! A string is a run of printable characters, stored either as UTF-8 or as
//! UTF-16 with the low byte first. Nothing has to end it: text in memory is
//! not always followed by a zero.

use droiddbg_proto::FoundString;

use crate::mem::ProcMem;
use crate::{Error, Result};

const CHUNK: usize = 1 << 20;
const PAGE: u64 = 4096;
/// A longer run is cut into pieces of this many bytes.
const MAX_TEXT: usize = 512;
/// The most memory one request searches.
pub const MAX_RANGE: u64 = 1 << 30;

pub struct Options<'a> {
    pub min_len: usize,
    /// Keep only strings containing this, compared without case.
    pub query: &'a str,
    pub max: usize,
}

/// How many bytes the UTF-8 character at the start of `bytes` takes, if it
/// is one worth showing: printable, and not a control character.
fn utf8_len(bytes: &[u8]) -> Option<usize> {
    let first = *bytes.first()?;
    let len = match first {
        0x20..=0x7e | b'\t' => return Some(1),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let text = std::str::from_utf8(bytes.get(..len)?).ok()?;
    let c = text.chars().next()?;
    // U+0080..U+009F are control characters; the rest of what decodes is
    // text in some script.
    (!c.is_control() && c != '\u{feff}' && c != '\u{fffd}').then_some(len)
}

/// The most characters of a text shown beside the instruction that uses it.
const MAX_SHOWN: usize = 96;
/// The fewest characters that are taken for a text rather than a chance.
const MIN_SHOWN: usize = 3;

/// The text that starts at the first byte of `data` and ends with a zero,
/// as a C string or a UTF-16 one does: the text itself with line breaks
/// written as `\n`, whether it is UTF-16, and whether it was cut short.
/// Unlike a search through memory, this asks for the terminating zero,
/// because the question is whether an address some code takes is a string.
pub fn at(data: &[u8]) -> Option<(String, bool, bool)> {
    let mut text = String::new();
    let mut chars = 0;
    let mut pos = 0;
    let narrow = loop {
        if chars == MAX_SHOWN {
            break Some(true);
        }
        match data.get(pos) {
            Some(0) => break Some(false),
            Some(b'\n') => text.push_str("\\n"),
            Some(b'\r') => text.push_str("\\r"),
            Some(_) => match utf8_len(&data[pos..]) {
                Some(n) => {
                    // Checked to be one whole character.
                    text.push_str(std::str::from_utf8(&data[pos..pos + n]).ok()?);
                    pos += n - 1;
                }
                None => break None,
            },
            // The memory read ends before the text does.
            None => break Some(true),
        }
        pos += 1;
        chars += 1;
    };
    if let Some(cut) = narrow {
        if chars >= MIN_SHOWN {
            return Some((text, false, cut));
        }
    }

    let mut text = String::new();
    for pair in data.chunks_exact(2) {
        match (pair[0], pair[1]) {
            (0, 0) => {
                return (text.len() >= MIN_SHOWN).then_some((text, true, false));
            }
            (c @ 0x20..=0x7e, 0) => text.push(c as char),
            _ => return None,
        }
        if text.len() == MAX_SHOWN {
            return Some((text, true, true));
        }
    }
    None
}

/// Strings in `data`, which starts at address `base`. `complete` says
/// whether `data` ends where the searched range ends: if not, a run that
/// reaches the end is left for the next call, and the number of bytes
/// consumed is returned so the caller can carry the rest over.
fn collect(
    data: &[u8],
    base: u64,
    complete: bool,
    opts: &Options,
    needle: &str,
    out: &mut Vec<FoundString>,
) -> usize {
    let mut pos = 0;
    while pos < data.len() {
        if out.len() >= opts.max {
            return data.len();
        }
        // UTF-16: printable ASCII with a zero after each character.
        let mut wide = 0;
        while pos + wide * 2 + 1 < data.len()
            && wide * 2 < MAX_TEXT
            && matches!(data[pos + wide * 2], 0x20..=0x7e)
            && data[pos + wide * 2 + 1] == 0
        {
            wide += 1;
        }
        if wide >= opts.min_len.max(2) {
            let end = pos + wide * 2;
            if end + 1 >= data.len() && !complete {
                return pos;
            }
            let text: String = (0..wide).map(|i| data[pos + i * 2] as char).collect();
            push(out, base + pos as u64, text, true, needle);
            pos = end;
            continue;
        }

        let mut len = 0;
        let mut chars = 0;
        while len < MAX_TEXT {
            match utf8_len(&data[pos + len..]) {
                Some(n) => {
                    len += n;
                    chars += 1;
                }
                None => break,
            }
        }
        if len == 0 {
            pos += 1;
            continue;
        }
        // The run may go on in memory not read yet.
        if pos + len + 4 > data.len() && !complete && len < MAX_TEXT {
            return pos;
        }
        if chars >= opts.min_len {
            // Checked character by character above.
            let text = String::from_utf8_lossy(&data[pos..pos + len]).into_owned();
            push(out, base + pos as u64, text, false, needle);
        }
        pos += len;
    }
    data.len()
}

fn push(out: &mut Vec<FoundString>, addr: u64, text: String, wide: bool, needle: &str) {
    if needle.is_empty() || text.to_lowercase().contains(needle) {
        out.push(FoundString { addr, text, wide });
    }
}

/// Searches `len` bytes of `pid`'s memory at `addr`. Pages that cannot be
/// read are skipped. The flag is true when `opts.max` cut the search short.
pub fn find(pid: i32, addr: u64, len: u64, opts: &Options) -> Result<(Vec<FoundString>, bool)> {
    if len == 0 || len > MAX_RANGE {
        return Err(Error::BadRequest(format!(
            "a string search covers 1 to {MAX_RANGE} bytes"
        )));
    }
    if opts.min_len < 2 {
        return Err(Error::BadRequest(
            "strings have at least two characters".into(),
        ));
    }
    let end = addr
        .checked_add(len)
        .ok_or_else(|| Error::BadRequest("the range runs past the end of memory".into()))?;
    let mem = ProcMem::open(pid, false)?;
    let needle = opts.query.to_lowercase();
    let mut out = Vec::new();
    // Room for a chunk and for the unfinished run carried over before it.
    let mut buf = vec![0u8; MAX_TEXT + 8 + CHUNK];
    let mut carry = 0usize;
    let mut pos = addr;

    while pos < end && out.len() < opts.max {
        let want = ((end - pos) as usize).min(CHUNK);
        let got = match mem.read(pos, &mut buf[carry..carry + want]) {
            Ok(n) => n,
            Err(_) => {
                // An unreadable page ends whatever ran up to it.
                collect(
                    &buf[..carry],
                    pos - carry as u64,
                    true,
                    opts,
                    &needle,
                    &mut out,
                );
                carry = 0;
                pos = (pos + PAGE) & !(PAGE - 1);
                continue;
            }
        };
        let filled = carry + got;
        let base = pos - carry as u64;
        pos += got as u64;
        let used = collect(&buf[..filled], base, pos >= end, opts, &needle, &mut out);
        carry = filled - used;
        buf.copy_within(used..filled, 0);
    }
    let truncated = out.len() >= opts.max;
    out.truncate(opts.max);
    Ok((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(min_len: usize, query: &str) -> Options<'_> {
        Options {
            min_len,
            query,
            max: 1000,
        }
    }

    #[test]
    fn a_text_at_an_address_needs_its_zero() {
        assert_eq!(
            at(b"usage: %s\n\0junk"),
            Some(("usage: %s\\n".to_string(), false, false))
        );
        assert_eq!(
            at("gr\u{fc}\u{df}e\0".as_bytes()),
            Some(("gr\u{fc}\u{df}e".to_string(), false, false))
        );
        assert_eq!(
            at(b"h\0e\0l\0l\0o\0\0\0"),
            Some(("hello".to_string(), true, false))
        );
        // Too short to tell from chance, and text that runs into bytes
        // that are no text.
        assert_eq!(at(b"ab\0"), None);
        assert_eq!(at(b"abcdef\x01\0"), None);
        assert_eq!(at(b"\0abc\0"), None);
        assert_eq!(at(&[]), None);
        // A long one is cut, and so is one the read ends inside.
        let long = [b'a'; 300];
        let (text, wide, cut) = at(&long).unwrap();
        assert_eq!((text.len(), wide, cut), (MAX_SHOWN, false, true));
        assert_eq!(at(b"abcd"), Some(("abcd".to_string(), false, true)));
    }

    fn texts(data: &[u8], min_len: usize) -> Vec<(u64, String, bool)> {
        let mut out = Vec::new();
        collect(data, 0x1000, true, &opts(min_len, ""), "", &mut out);
        out.into_iter().map(|s| (s.addr, s.text, s.wide)).collect()
    }

    #[test]
    fn finds_plain_and_wide_text() {
        let mut data = vec![0u8, 1, 2];
        data.extend_from_slice(b"hello world");
        data.extend_from_slice(&[0, 0xff, 0x80]);
        data.extend_from_slice(b"ab\0"); // too short
        for c in b"wide" {
            data.extend_from_slice(&[*c, 0]);
        }
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice("şifre: çğü".as_bytes());
        let found = texts(&data, 4);
        assert_eq!(
            found,
            vec![
                (0x1003, "hello world".to_string(), false),
                (0x1014, "wide".to_string(), true),
                (0x101e, "şifre: çğü".to_string(), false),
            ]
        );
    }

    #[test]
    fn control_characters_and_broken_utf8_end_a_string() {
        assert_eq!(
            texts(b"abcd\x07efgh\xc3zzzz", 4),
            vec![
                (0x1000, "abcd".to_string(), false),
                (0x1005, "efgh".to_string(), false),
                (0x100a, "zzzz".to_string(), false),
            ]
        );
    }

    #[test]
    fn finds_text_in_own_memory_across_chunks() {
        // Built at run time, so the only copies are the ones placed here.
        let needle: String = (0..40)
            .map(|i| (b'a' + (i * 7 % 26) as u8) as char)
            .collect();
        let mut haystack = vec![0u8; 3 * CHUNK];
        let offsets = [17usize, CHUNK - 9, 2 * CHUNK + 300];
        for off in offsets {
            haystack[off..off + needle.len()].copy_from_slice(needle.as_bytes());
        }
        let base = haystack.as_ptr() as u64;
        let (found, truncated) = find(
            std::process::id() as i32,
            base,
            haystack.len() as u64,
            &opts(8, &needle.to_uppercase()),
        )
        .unwrap();
        assert!(!truncated);
        let addrs: Vec<u64> = found.iter().map(|s| s.addr).collect();
        assert_eq!(
            addrs,
            offsets.map(|o| base + o as u64),
            "found {:?}",
            found.iter().map(|s| &s.text).collect::<Vec<_>>()
        );
        assert!(found.iter().all(|s| s.text == needle));
    }

    #[test]
    fn rejects_bad_requests() {
        let me = std::process::id() as i32;
        assert!(matches!(
            find(me, 0x1000, 0, &opts(4, "")),
            Err(Error::BadRequest(_))
        ));
        assert!(matches!(
            find(me, 0x1000, 16, &opts(1, "")),
            Err(Error::BadRequest(_))
        ));
    }
}
