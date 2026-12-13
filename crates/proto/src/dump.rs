//! Files taken back out of a process's memory: a library as it is loaded,
//! laid out again the way its file was, and files of Java code the runtime
//! holds.
//!
//! What is here only arranges bytes; reading them is left to the caller,
//! which may be talking to a daemon on another machine. A read is given an
//! address and a length and answers with what it could read from there,
//! which may be less, or nothing.

/// The smallest page: memory is readable or not a page at a time.
pub const PAGE: u64 = 0x1000;

/// The most a rebuilt library or a found file of Java code may come to.
pub const MAX_FILE: u64 = 1 << 30;

/// Reads target memory: up to `len` bytes from `addr`, fewer where the
/// memory ends or cannot be read.
pub trait Reader {
    fn read(&mut self, addr: u64, len: usize) -> Vec<u8>;
}

impl<F: FnMut(u64, usize) -> Vec<u8>> Reader for F {
    fn read(&mut self, addr: u64, len: usize) -> Vec<u8> {
        self(addr, len)
    }
}

/// How much is asked for at once.
const CHUNK: usize = 1 << 20;

/// Bytes read from a stretch of memory, with what could not be read
/// counted and left as zeros.
#[derive(Debug, Default)]
pub struct Bytes {
    pub data: Vec<u8>,
    pub missing: u64,
}

/// Reads `len` bytes from `addr`. A page that cannot be read is left as
/// zeros and counted, and the read goes on after it.
pub fn read_stretch(reader: &mut impl Reader, addr: u64, len: u64) -> Bytes {
    let mut out = Bytes {
        data: Vec::with_capacity(len.min(MAX_FILE) as usize),
        missing: 0,
    };
    while (out.data.len() as u64) < len {
        let at = addr + out.data.len() as u64;
        let want = (len - out.data.len() as u64).min(CHUNK as u64) as usize;
        let got = reader.read(at, want);
        let n = got.len().min(want);
        out.data.extend_from_slice(&got[..n]);
        if n < want {
            // Up to the end of the page that could not be read.
            let stop = (at + n as u64 + 1).next_multiple_of(PAGE).min(addr + len);
            let gap = stop - (at + n as u64);
            out.data.resize(out.data.len() + gap as usize, 0);
            out.missing += gap;
        }
    }
    out
}

/// A library laid out again as its file was, from memory.
#[derive(Debug)]
pub struct Image {
    pub data: Vec<u8>,
    /// Bytes of its parts that could not be read, left as zeros.
    pub missing: u64,
    /// 32 or 64.
    pub bits: u8,
    /// How many parts the loader mapped.
    pub segments: usize,
    /// How far the library was moved from the addresses its file gives:
    /// the image base to set in a disassembler for its addresses to be
    /// those of the process.
    pub bias: u64,
    /// Addresses in its table of dynamic links that the loader had moved
    /// to where the library is, put back to what the file says.
    pub restored: usize,
}

fn field(data: &[u8], at: usize, width: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(width)?)?;
    let mut word = [0u8; 8];
    word[..width].copy_from_slice(bytes);
    Some(u64::from_le_bytes(word))
}

fn set_field(data: &mut [u8], at: usize, width: usize, value: u64) {
    if let Some(bytes) = data.get_mut(at..at + width) {
        bytes.copy_from_slice(&value.to_le_bytes()[..width]);
    }
}

/// The kinds of entries in the table of dynamic links whose value is an
/// address in the library.
const DYNAMIC_ADDRESSES: &[u64] = &[
    3,           // DT_PLTGOT
    4,           // DT_HASH
    5,           // DT_STRTAB
    6,           // DT_SYMTAB
    7,           // DT_RELA
    12,          // DT_INIT
    13,          // DT_FINI
    17,          // DT_REL
    21,          // DT_DEBUG
    23,          // DT_JMPREL
    25,          // DT_INIT_ARRAY
    26,          // DT_FINI_ARRAY
    32,          // DT_PREINIT_ARRAY
    36,          // DT_RELR
    0x6000_000f, // DT_ANDROID_REL
    0x6000_0011, // DT_ANDROID_RELA
    0x6fff_e000, // DT_ANDROID_RELR
    0x6fff_fef5, // DT_GNU_HASH
    0x6fff_fff0, // DT_VERSYM
    0x6fff_fffc, // DT_VERDEF
    0x6fff_fffe, // DT_VERNEED
];

struct Part {
    kind: u32,
    offset: u64,
    vaddr: u64,
    file_size: u64,
}

/// Lays the library whose ELF header is at `base` out again as its file
/// was: each part the loader mapped is put back at its place in the file,
/// read from memory as it is now. What the loader filled in, and anything
/// the program changed or unpacked since, is kept as it is in memory.
///
/// The section headers are not loaded, so the file has none: tools read it
/// by its program headers, as the loader does. Where the loader rewrote the
/// table of dynamic links to hold addresses in memory, as glibc does, they
/// are put back to the addresses the file gives.
pub fn rebuild_elf(reader: &mut impl Reader, base: u64) -> Result<Image, String> {
    let header = reader.read(base, 64);
    if !header.starts_with(b"\x7fELF") {
        return Err(format!("there is no ELF header at {base:#x}"));
    }
    let wide = match header.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err("the ELF header names no word size".into()),
    };
    if header.get(5) != Some(&1) {
        return Err("only little-endian code is read".into());
    }
    let (word, ph_offset, ph_size, ph_count) = if wide {
        (8, field(&header, 0x20, 8), 0x36, 0x38)
    } else {
        (4, field(&header, 0x1c, 4), 0x2a, 0x2c)
    };
    let entry_size = field(&header, ph_size, 2).unwrap_or(0) as usize;
    let count = field(&header, ph_count, 2).unwrap_or(0) as usize;
    let ph_offset = ph_offset.ok_or("the ELF header is cut short")?;
    let expected = if wide { 56 } else { 32 };
    if entry_size != expected || count == 0 || count > 256 {
        return Err("the program headers are not laid out as ELF has them".into());
    }
    let table = reader.read(base + ph_offset, entry_size * count);
    if table.len() < entry_size * count {
        return Err("the program headers cannot all be read".into());
    }
    let parts: Vec<Part> = table
        .chunks(entry_size)
        .map(|entry| {
            let at = |wide_at, narrow_at| {
                if wide {
                    field(entry, wide_at, 8)
                } else {
                    field(entry, narrow_at, 4)
                }
                .unwrap_or(0)
            };
            Part {
                kind: field(entry, 0, 4).unwrap_or(0) as u32,
                offset: at(8, 4),
                vaddr: at(16, 8),
                file_size: at(32, 16),
            }
        })
        .collect();
    const LOAD: u32 = 1;
    const DYNAMIC: u32 = 2;
    let loads: Vec<&Part> = parts.iter().filter(|p| p.kind == LOAD).collect();
    let first = loads
        .iter()
        .min_by_key(|p| p.vaddr)
        .ok_or("the library maps no parts")?;
    // Where the address 0 of the file's own numbering lies in memory.
    let bias = base.wrapping_sub(first.vaddr.wrapping_sub(first.offset));
    let headers_end = ph_offset + (entry_size * count) as u64;
    let len = loads
        .iter()
        .map(|p| p.offset.saturating_add(p.file_size))
        .max()
        .unwrap_or(0)
        .max(headers_end);
    if len > MAX_FILE {
        return Err(format!(
            "the library would come to {len} bytes, more than is dumped"
        ));
    }
    let mut data = vec![0u8; len as usize];
    let mut missing = 0;
    for part in &loads {
        let bytes = read_stretch(reader, bias.wrapping_add(part.vaddr), part.file_size);
        let at = part.offset as usize;
        data[at..at + bytes.data.len()].copy_from_slice(&bytes.data);
        missing += bytes.missing;
    }
    // The loader reads the headers it needs from memory, but they are the
    // file's, so the first bytes are put back as read, in case a part
    // overlaid them.
    let head = reader.read(base, headers_end as usize);
    data[..head.len()].copy_from_slice(&head);

    // No section headers came along.
    let (sh_offset, sh_count, sh_names) = if wide {
        (0x28, 0x3c, 0x3e)
    } else {
        (0x20, 0x30, 0x32)
    };
    set_field(&mut data, sh_offset, word, 0);
    set_field(&mut data, sh_count, 2, 0);
    set_field(&mut data, sh_names, 2, 0);

    let low = first.vaddr;
    let high = loads
        .iter()
        .map(|p| p.vaddr.saturating_add(p.file_size))
        .max()
        .unwrap_or(low);
    let mut restored = 0;
    if bias != 0 {
        for dynamic in parts.iter().filter(|p| p.kind == DYNAMIC) {
            let start = dynamic.offset as usize;
            let end = (dynamic.offset + dynamic.file_size).min(len) as usize;
            let mut at = start;
            while at + 2 * word <= end {
                let tag = field(&data, at, word).unwrap_or(0);
                if tag == 0 {
                    break;
                }
                let value = field(&data, at + word, word).unwrap_or(0);
                let moved = value.wrapping_sub(bias);
                if DYNAMIC_ADDRESSES.contains(&tag) && value >= bias && (low..high).contains(&moved)
                {
                    set_field(&mut data, at + word, word, moved);
                    restored += 1;
                }
                at += 2 * word;
            }
        }
    }
    Ok(Image {
        data,
        missing,
        bits: if wide { 64 } else { 32 },
        segments: loads.len(),
        bias,
        restored,
    })
}

/// What the header of a file of Java code says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dex {
    /// The format version, such as `035` or `039`.
    pub version: String,
    /// Compact dex, which Android 9 and 10 keep in their `.vdex` files and
    /// whose shared data lies outside the bytes the header counts.
    pub compact: bool,
    /// How many bytes the file is long.
    pub size: u32,
    /// The checksum the header gives.
    pub checksum: u32,
}

/// The size of a dex header: enough to tell one.
pub const DEX_HEADER: usize = 0x70;

/// Reads the header at the start of `bytes`, if that is a dex file.
pub fn dex_header(bytes: &[u8]) -> Option<Dex> {
    let compact = match bytes.get(..4)? {
        b"dex\n" => false,
        b"cdex" => true,
        _ => return None,
    };
    let version = bytes.get(4..7)?;
    if !version.iter().all(u8::is_ascii_digit) || bytes.get(7) != Some(&0) {
        return None;
    }
    let word = |at| field(bytes, at, 4).map(|v| v as u32);
    let size = word(0x20)?;
    let header_size = word(0x24)?;
    let endian = word(0x28)?;
    if endian != 0x1234_5678 || (size as usize) < DEX_HEADER || size as u64 > MAX_FILE {
        return None;
    }
    if !compact && header_size as usize != DEX_HEADER {
        return None;
    }
    Some(Dex {
        version: String::from_utf8_lossy(version).into_owned(),
        compact,
        size,
        checksum: word(8)?,
    })
}

/// The Adler-32 checksum a dex header gives of everything after it.
pub fn dex_checksum(file: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in file.get(12..).unwrap_or_default().chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// A file name made only of letters, digits and `._-`, from `text`.
pub fn file_name(text: &str) -> String {
    let name: String = text
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' => c,
            _ => '_',
        })
        .collect();
    let name = name.trim_matches('.');
    match name.is_empty() {
        true => "dump".into(),
        false => name.chars().take(120).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory as a map of stretches, the rest unreadable.
    struct Fake(Vec<(u64, Vec<u8>)>);

    impl Reader for Fake {
        fn read(&mut self, addr: u64, len: usize) -> Vec<u8> {
            for (start, bytes) in &self.0 {
                let end = start + bytes.len() as u64;
                if (*start..end).contains(&addr) {
                    let from = (addr - start) as usize;
                    let to = (from + len).min(bytes.len());
                    return bytes[from..to].to_vec();
                }
            }
            Vec::new()
        }
    }

    #[test]
    fn what_cannot_be_read_is_left_as_zeros_and_counted() {
        let mut memory = Fake(vec![
            (0x1000, vec![1; 0x1000]),
            // 0x2000..0x3000 is not mapped.
            (0x3000, vec![3; 0x800]),
        ]);
        let bytes = read_stretch(&mut memory, 0x1800, 0x1900);
        assert_eq!(bytes.data.len(), 0x1900);
        assert_eq!(bytes.missing, 0x1000);
        assert!(bytes.data[..0x800].iter().all(|&b| b == 1));
        assert!(bytes.data[0x800..0x1800].iter().all(|&b| b == 0));
        assert!(bytes.data[0x1800..].iter().all(|&b| b == 3));
    }

    /// A 64-bit library with two parts, loaded at `base` with its dynamic
    /// table moved as glibc moves it.
    fn loaded(base: u64) -> Fake {
        let mut first = vec![0u8; 0x1000];
        first[..4].copy_from_slice(b"\x7fELF");
        first[4] = 2;
        first[5] = 1;
        set_field(&mut first, 0x20, 8, 0x40); // program headers
        set_field(&mut first, 0x28, 8, 0x5000); // section headers
        set_field(&mut first, 0x36, 2, 56);
        set_field(&mut first, 0x38, 2, 3);
        set_field(&mut first, 0x3c, 2, 20);
        let phdr = |first: &mut Vec<u8>, i: usize, kind: u64, offset: u64, vaddr: u64, size| {
            let at = 0x40 + i * 56;
            set_field(first, at, 4, kind);
            set_field(first, at + 8, 8, offset);
            set_field(first, at + 16, 8, vaddr);
            set_field(first, at + 32, 8, size);
            set_field(first, at + 40, 8, size);
        };
        phdr(&mut first, 0, 1, 0, 0, 0x1000);
        // The second part is a page further on in memory than in the file.
        phdr(&mut first, 1, 1, 0x1000, 0x2000, 0x800);
        phdr(&mut first, 2, 2, 0x1100, 0x2100, 0x40);
        let mut second = vec![7u8; 0x800];
        // DT_STRTAB, moved to where the library is; DT_NEEDED, not an address.
        set_field(&mut second, 0x100, 8, 5);
        set_field(&mut second, 0x108, 8, base + 0x2400);
        set_field(&mut second, 0x110, 8, 1);
        set_field(&mut second, 0x118, 8, 0x22);
        set_field(&mut second, 0x120, 8, 0);
        set_field(&mut second, 0x128, 8, 0);
        Fake(vec![(base, first), (base + 0x2000, second)])
    }

    #[test]
    fn a_library_is_laid_out_again_as_its_file_was() {
        let base = 0x7000_0000;
        let image = rebuild_elf(&mut loaded(base), base).unwrap();
        assert_eq!((image.bits, image.segments, image.missing), (64, 2, 0));
        assert_eq!(image.data.len(), 0x1800);
        assert!(image.data.starts_with(b"\x7fELF"));
        // The second part sits right after the first, as in the file.
        assert_eq!(image.data[0x1000], 7);
        // No section headers, and the moved address is put back.
        assert_eq!(field(&image.data, 0x28, 8), Some(0));
        assert_eq!(field(&image.data, 0x3c, 2), Some(0));
        assert_eq!(field(&image.data, 0x1108, 8), Some(0x2400));
        assert_eq!(field(&image.data, 0x1118, 8), Some(0x22));
        assert_eq!(image.restored, 1);

        assert!(rebuild_elf(&mut loaded(base), base + 0x2000).is_err());
    }

    #[test]
    fn a_dex_header_is_told_from_bytes_that_only_start_like_one() {
        let mut file = vec![0u8; 0x80];
        file[..8].copy_from_slice(b"dex\n039\0");
        set_field(&mut file, 0x20, 4, 0x80);
        set_field(&mut file, 0x24, 4, 0x70);
        set_field(&mut file, 0x28, 4, 0x1234_5678);
        let sum = dex_checksum(&file);
        set_field(&mut file, 8, 4, sum as u64);
        let dex = dex_header(&file).unwrap();
        assert_eq!(dex.version, "039");
        assert_eq!((dex.size, dex.compact, dex.checksum), (0x80, false, sum));
        assert_eq!(dex_checksum(&file), sum);

        let mut wrong = file.clone();
        set_field(&mut wrong, 0x28, 4, 0x7856_3412);
        assert_eq!(dex_header(&wrong), None);
        assert_eq!(dex_header(b"dex\nabc\0"), None);
        assert_eq!(dex_header(b"dex\n0"), None);
    }

    #[test]
    fn a_file_name_keeps_only_what_is_safe() {
        assert_eq!(file_name("libgame.so"), "libgame.so");
        assert_eq!(file_name("../../etc/x y"), "_.._etc_x_y");
        assert_eq!(file_name("..."), "dump");
    }
}
