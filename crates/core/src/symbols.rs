//! Symbol names for addresses in a target, read from the ELF files it has
//! mapped.
//!
//! Libraries are read through `/proc/pid/root`, so the target's own view of
//! the file system is used. A library an app loads straight out of its APK
//! is found too: the ELF image then starts somewhere inside the file, at
//! the offset of one of the file's mappings.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use droiddbg_proto::{ImageRef, MapRegion, SymbolInfo, SymbolRef, SymbolType};
use object::{
    Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, RelocationFlags,
    RelocationTarget, SymbolFlags, SymbolKind,
};

use crate::mem::ProcMem;
use crate::{procfs, Result};

/// Files larger than this are not searched for symbols.
const MAX_FILE: u64 = 512 * 1024 * 1024;
/// A compressed symbol table larger than this is not unpacked.
const MAX_SET_ASIDE: usize = 64 * 1024 * 1024;
/// A symbol without a size is taken to cover at most this much.
const UNSIZED_REACH: u64 = 0x1000;
/// A function whose length the unwind table does not give is taken to
/// cover at most this much.
const UNMEASURED_REACH: u64 = 0x1_0000;

struct Segment {
    offset: u64,
    vaddr: u64,
    file_size: u64,
    /// How much memory the part takes. More than is in the file where it
    /// ends in variables that start out as nothing, for which the file
    /// only says how much room to leave.
    mem_size: u64,
}

/// The largest page an Android device has; a part of a file takes up
/// memory to the end of its last one.
const PAGE: u64 = 0x4000;

/// How many mappings back from one that is no file its file is looked
/// for: the room left after a file's last part comes right after it, in
/// one mapping or two.
const ROOM_AFTER: usize = 3;

struct Symbol {
    addr: u64,
    size: u64,
    /// As stored in the file; demangled only when shown.
    name: Box<str>,
    /// A variable, table or constant rather than code.
    data: bool,
    /// Code in the Thumb encoding of 32-bit ARM.
    thumb: bool,
}

/// One function of a file, as [`Process::functions`] lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    /// Where it starts in memory.
    pub addr: u64,
    /// How many bytes long it is; 0 where nothing says.
    pub len: u64,
    /// Its name, demangled, where a symbol gives it one.
    pub name: Option<String>,
}

/// The parts of one ELF image the debugger uses.
struct Module {
    segments: Vec<Segment>,
    /// Sorted by address, one per address.
    symbols: Vec<Symbol>,
    /// Where each function starts and ends, sorted, as the file's unwind
    /// table has them. A file stripped of its symbols still says this much.
    /// The end equals the start where the table does not give it.
    functions: Vec<(u64, u64)>,
    /// The slots the loader fills with the address of something another
    /// file defines, and the name it looks that up by.
    imports: Vec<(u64, Box<str>)>,
    /// The functions the loader picks one of several for, by the address
    /// of the routine that picks, and the slots of this file that hold
    /// what a routine answered, each with its routine's address.
    chosen: Vec<(u64, Box<str>)>,
    answers: Vec<(u64, u64)>,
    /// Every name the file gives others with its address, sorted by name:
    /// also those that share an address with another, of which `symbols`
    /// keeps one.
    exported: Vec<(Box<str>, u64)>,
    /// Whether the code is 32-bit ARM.
    arm: bool,
    /// Where 32-bit ARM code keeps the table that says how to get from
    /// each function back to its caller, and how long it is.
    unwind_table: (u64, u64),
    /// Where a file of compiled Java code has the runtime fill things in.
    filled: Filled,
}

/// The stretches of memory in which the Android runtime fills in, as a
/// program first uses them, what its compiled Java code works with: the
/// methods it calls, a word each, and the classes and texts it names, half
/// a word each. Each is given by its first address and the one after its
/// last, and is empty in a file that is not compiled Java.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Filled {
    pub methods: (u64, u64),
    pub objects: (u64, u64),
}

/// The stretch the dynamic symbol called `name` covers.
fn stretch(file: &object::File, name: &str) -> (u64, u64) {
    file.dynamic_symbols()
        .find(|symbol| symbol.name() == Ok(name))
        .map(|symbol| (symbol.address(), symbol.address() + symbol.size()))
        .unwrap_or_default()
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Reads `.eh_frame_hdr`, the sorted table through which an unwinder finds
/// the record of the function an address is in.
fn function_ranges(file: &object::File) -> Vec<(u64, u64)> {
    let read = |name| {
        let section = file.section_by_name(name)?;
        Some((section.address(), section.data().ok()?))
    };
    let Some((table_addr, table)) = read(".eh_frame_hdr") else {
        return Vec::new();
    };
    // Version 1, a count as a 32-bit number and entries as pairs of signed
    // 32-bit offsets from the table itself: what every linker writes.
    if table.len() < 4 || table[0] != 1 || table[2] != 0x03 || table[3] != 0x3b {
        return Vec::new();
    }
    // The pointer to the records before the count is 4 or 8 bytes wide.
    let entries = match table[1] & 0x0f {
        0x03 | 0x0b => 12,
        0x04 | 0x0c => 16,
        _ => return Vec::new(),
    };
    let Some(count) = u32_at(table, entries - 4) else {
        return Vec::new();
    };
    let from_table = |offset: u32| table_addr.wrapping_add(offset as i32 as i64 as u64);
    let records = read(".eh_frame");
    // A record is its length, a link to its header, then where the
    // function starts, relative to that very field, and how long it is.
    let length = |record: u64, start: u64| {
        let (addr, data) = records?;
        let field = record.checked_sub(addr)?.checked_add(8)?;
        let begin = u32_at(data, field as usize)?;
        let says = (addr + field).wrapping_add(begin as i32 as i64 as u64);
        // Written some other way if it does not come out at the start.
        (says == start).then_some(())?;
        u32_at(data, field as usize + 4).map(u64::from)
    };
    let mut functions: Vec<(u64, u64)> = (0..count as usize)
        .map_while(|i| {
            let start = from_table(u32_at(table, entries + i * 8)?);
            let record = from_table(u32_at(table, entries + i * 8 + 4)?);
            Some((start, start + length(record, start).unwrap_or(0)))
        })
        .collect();
    functions.sort_unstable();
    functions
}

/// The functions and variables `file` gives a name and an address.
fn defined(file: &object::File) -> Vec<Symbol> {
    let arm = file.architecture() == object::Architecture::Arm;
    file.symbols()
        .chain(file.dynamic_symbols())
        .filter(|s| {
            s.is_definition()
                && s.address() != 0
                && matches!(s.kind(), SymbolKind::Text | SymbolKind::Data)
        })
        .filter_map(|s| {
            let name = s.name().ok()?;
            let data = s.kind() == SymbolKind::Data;
            // 32-bit ARM marks a function in Thumb code by an odd address;
            // the function itself is at the even one below.
            let thumb = arm && !data && s.address() & 1 == 1;
            // `$x` and `$d` only mark where code and data alternate.
            (!name.is_empty() && !name.starts_with('$')).then(|| Symbol {
                addr: s.address() - thumb as u64,
                size: s.size(),
                name: name.into(),
                data,
                thumb,
            })
        })
        .collect()
}

/// The functions `file` has several of under one name, such as a `strlen`
/// for each kind of processor. The symbol's address is not the function's:
/// it is that of a routine the loader calls once to learn which to use.
fn chosen_at_load(file: &object::File) -> Vec<(u64, Box<str>)> {
    file.symbols()
        .chain(file.dynamic_symbols())
        .filter(|s| {
            let chosen = matches!(
                s.flags(),
                SymbolFlags::Elf { st_info, .. } if st_info.st_type() == object::elf::STT_GNU_IFUNC
            );
            chosen && !s.is_undefined() && s.address() != 0
        })
        .filter_map(|s| {
            let name = s.name().ok().filter(|name| !name.is_empty())?;
            Some((s.address(), name.into()))
        })
        .collect()
}

/// The slots of `file` the loader fills with what such a routine answers,
/// each with the address of its routine.
fn answers(file: &object::File) -> Vec<(u64, u64)> {
    let asks = match file.architecture() {
        object::Architecture::Aarch64 => object::elf::R_AARCH64_IRELATIVE,
        object::Architecture::X86_64 => object::elf::R_X86_64_IRELATIVE,
        _ => return Vec::new(),
    };
    file.dynamic_relocations()
        .into_iter()
        .flatten()
        .filter(|(_, relocation)| {
            matches!(relocation.flags(), RelocationFlags::Elf { r_type } if r_type == asks)
        })
        .map(|(slot, relocation)| (slot, relocation.addend() as u64))
        .collect()
}

/// The names a stripped file keeps for a debugger in `.gnu_debugdata`: a
/// second, compressed file inside it that holds little but a symbol table.
/// Android's system libraries name the functions they do not export there.
fn set_aside(file: &object::File) -> Vec<Symbol> {
    let packed = file
        .section_by_name(".gnu_debugdata")
        .and_then(|section| section.data().ok())
        .filter(|packed| packed.len() <= MAX_SET_ASIDE);
    let Some(mut packed) = packed else {
        return Vec::new();
    };
    let mut inner = Vec::new();
    if lzma_rs::xz_decompress(&mut packed, &mut inner).is_err() {
        return Vec::new();
    }
    object::File::parse(inner.as_slice())
        .map(|inner| defined(&inner))
        .unwrap_or_default()
}

/// A whole number as the packed relocation table writes it: seven bits to a
/// byte, lowest first, the last byte's seventh bit giving the sign.
fn sleb128(data: &mut &[u8]) -> Option<i64> {
    let mut value = 0i64;
    let mut shift = 0;
    loop {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        if shift < 64 {
            value |= i64::from(byte & 0x7f) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                value |= -1 << shift;
            }
            return Some(value);
        }
    }
}

/// The slots filled by symbol that Android's packed relocation table lists,
/// with the number of the symbol each is filled from. The table gives the
/// relocations in groups, with what a group has in common said once.
fn packed_relocations(file: &object::File) -> Vec<(u64, object::SymbolIndex)> {
    const BY_INFO: i64 = 1;
    const BY_OFFSET_DELTA: i64 = 2;
    const BY_ADDEND: i64 = 4;
    const HAS_ADDEND: i64 = 8;
    let mut found = Vec::new();
    // Where the number of the symbol starts in what a relocation says of
    // itself: a 32-bit file leaves eight bits below it, a 64-bit one 32.
    let symbol_from = if file.is_64() { 32 } else { 8 };
    for section in file.sections() {
        let Some(mut data) = section
            .data()
            .ok()
            .and_then(|data| data.strip_prefix(b"APS2"))
        else {
            continue;
        };
        let data = &mut data;
        let mut read = || -> Option<()> {
            let mut left = sleb128(data)?;
            let mut offset = sleb128(data)? as u64;
            while left > 0 {
                let size = sleb128(data)?;
                let flags = sleb128(data)?;
                if size <= 0 || size > left {
                    return None;
                }
                let has = |flag| flags & flag != 0;
                let offset_delta = match has(BY_OFFSET_DELTA) {
                    true => Some(sleb128(data)?),
                    false => None,
                };
                let info = match has(BY_INFO) {
                    true => Some(sleb128(data)?),
                    false => None,
                };
                if has(BY_ADDEND) && has(HAS_ADDEND) {
                    sleb128(data)?;
                }
                for _ in 0..size {
                    let delta = match offset_delta {
                        Some(delta) => delta,
                        None => sleb128(data)?,
                    };
                    offset = offset.wrapping_add(delta as u64);
                    let info = match info {
                        Some(info) => info,
                        None => sleb128(data)?,
                    };
                    if has(HAS_ADDEND) && !has(BY_ADDEND) {
                        sleb128(data)?;
                    }
                    // The upper part is the symbol; none is number 0.
                    let symbol = (info as u64 >> symbol_from) as usize;
                    if symbol != 0 {
                        found.push((offset, object::SymbolIndex(symbol)));
                    }
                }
                left -= size;
            }
            Some(())
        };
        // A table cut short still gave what came before the cut.
        let _ = read();
    }
    found
}

impl Module {
    fn parse(data: &[u8]) -> Option<Module> {
        let file = object::File::parse(data).ok()?;
        let segments = file
            .segments()
            .map(|s| {
                let (offset, file_size) = s.file_range();
                Segment {
                    offset,
                    vaddr: s.address(),
                    file_size,
                    mem_size: s.size(),
                }
            })
            .collect();
        let mut symbols = defined(&file);
        symbols.extend(set_aside(&file));
        // Of several names for one address keep the public one: `getpid`
        // rather than `__getpid`.
        let underscores = |s: &Symbol| s.name.bytes().take_while(|&b| b == b'_').count();
        symbols.sort_by(|a, b| {
            (a.addr, underscores(a), a.name.len()).cmp(&(b.addr, underscores(b), b.name.len()))
        });
        symbols.dedup_by_key(|s| s.addr);
        let functions = function_ranges(&file);
        let imports = file
            .dynamic_relocations()
            .into_iter()
            .flatten()
            .filter_map(|(slot, relocation)| match relocation.target() {
                RelocationTarget::Symbol(index) => Some((slot, index)),
                _ => None,
            })
            .chain(packed_relocations(&file))
            .filter_map(|(slot, index)| {
                let symbol = file.dynamic_symbol_table()?.symbol_by_index(index).ok()?;
                // A thread's own variable: its slot holds an offset into
                // each thread's storage, not an address.
                if symbol.kind() == SymbolKind::Tls {
                    return None;
                }
                let name = symbol.name().ok().filter(|name| !name.is_empty())?;
                Some((slot, name.into()))
            })
            .collect();
        Some(Module {
            segments,
            symbols,
            functions,
            imports,
            chosen: chosen_at_load(&file),
            answers: answers(&file),
            exported: {
                let mut names: Vec<(Box<str>, u64)> = file
                    .dynamic_symbols()
                    .filter(|s| s.is_definition())
                    .filter_map(|s| {
                        let name = s.name().ok().filter(|n| !n.is_empty())?;
                        // The address of a Thumb function is odd.
                        Some((name.into(), s.address() & !1))
                    })
                    .collect();
                names.sort_unstable();
                names.dedup();
                names
            },
            arm: file.architecture() == object::Architecture::Arm,
            unwind_table: file
                .section_by_name(".ARM.exidx")
                .map(|section| (section.address(), section.size()))
                .unwrap_or_default(),
            filled: Filled {
                methods: stretch(&file, "oatbssmethods"),
                objects: stretch(&file, "oatbssroots"),
            },
        })
    }

    /// Where the function `vaddr` lies in starts, by the unwind table.
    fn function_start(&self, vaddr: u64) -> Option<u64> {
        let index = self.functions.partition_point(|f| f.0 <= vaddr);
        let (start, end) = self.functions[index.checked_sub(1)?];
        let reach = if end > start {
            end - start
        } else {
            UNMEASURED_REACH
        };
        (vaddr - start < reach).then_some(start)
    }

    /// Virtual address, as the file numbers them, of a file offset.
    fn vaddr_at(&self, offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|s| offset >= s.offset && offset - s.offset < s.file_size)
            .map(|s| offset - s.offset + s.vaddr)
    }

    /// As [`Module::vaddr_at`], for memory as well that the file only
    /// lends its page to: what follows a part's last byte in the file is
    /// still that part.
    fn vaddr_near(&self, offset: u64) -> Option<u64> {
        self.vaddr_at(offset).or_else(|| {
            self.segments
                .iter()
                .filter(|s| s.offset <= offset)
                .max_by_key(|s| s.offset)
                .filter(|s| offset - s.offset < s.mem_size.next_multiple_of(PAGE))
                .map(|s| offset - s.offset + s.vaddr)
        })
    }

    fn offset_of(&self, vaddr: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|s| vaddr >= s.vaddr && vaddr - s.vaddr < s.file_size)
            .map(|s| vaddr - s.vaddr + s.offset)
    }

    fn lookup(&self, vaddr: u64) -> Option<(&Symbol, u64)> {
        let index = self.symbols.partition_point(|s| s.addr <= vaddr);
        let symbol = &self.symbols[index.checked_sub(1)?];
        let offset = vaddr - symbol.addr;
        let reach = if symbol.size == 0 {
            UNSIZED_REACH
        } else {
            symbol.size
        };
        (offset < reach).then_some((symbol, offset))
    }
}

/// C++ and Rust names as a person would write them, without parameters
/// and without the type answered with, which a template's name carries.
pub fn demangle(name: &str) -> String {
    if let Ok(rust) = rustc_demangle::try_demangle(name) {
        return format!("{rust:#}");
    }
    if name.starts_with("_Z") {
        if let Ok(symbol) = cpp_demangle::Symbol::new(name) {
            let options = cpp_demangle::DemangleOptions::new()
                .no_params()
                .no_return_type();
            if let Ok(text) = symbol.demangle_with_options(&options) {
                return text;
            }
        }
    }
    name.to_string()
}

fn open(pid: i32, path: &str) -> Option<File> {
    if !path.starts_with('/') {
        return None;
    }
    File::open(format!("/proc/{pid}/root{path}"))
        .or_else(|_| File::open(path))
        .ok()
}

fn is_elf_at(file: &File, offset: u64) -> bool {
    let mut magic = [0u8; 4];
    file.read_exact_at(&mut magic, offset).is_ok() && &magic == b"\x7fELF"
}

/// Reads the ELF image that starts at `base` in `file`.
fn read_image(file: &mut File, base: u64) -> Option<Vec<u8>> {
    let size = file.metadata().ok()?.len();
    if base == 0 {
        if size > MAX_FILE {
            return None;
        }
        let mut data = Vec::with_capacity(size as usize);
        file.read_to_end(&mut data).ok()?;
        return Some(data);
    }
    // Inside an archive the image ends where its section headers do.
    let mut header = [0u8; 64];
    file.read_exact_at(&mut header, base).ok()?;
    let section_offset = u64::from_le_bytes(header[0x28..0x30].try_into().ok()?);
    let entry_size = u16::from_le_bytes([header[0x3a], header[0x3b]]) as u64;
    let entries = u16::from_le_bytes([header[0x3c], header[0x3d]]) as u64;
    let len = (section_offset + entry_size * entries).min(size.checked_sub(base)?);
    if len > MAX_FILE {
        return None;
    }
    let mut data = vec![0u8; len as usize];
    file.read_exact_at(&mut data, base).ok()?;
    Some(data)
}

fn short_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let (haystack, needle) = (haystack.as_bytes(), needle.as_bytes());
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Parsed modules, kept for as long as a client is connected so each file
/// is read once.
#[derive(Default)]
pub struct Symbols {
    /// By path and the offset the image starts at; `None` for files that
    /// hold no usable image.
    modules: HashMap<(String, u64), Option<Arc<Module>>>,
}

impl Symbols {
    /// Takes a snapshot of the target's mappings to resolve against.
    pub fn process(&mut self, pid: i32) -> Result<Process<'_>> {
        Ok(Process {
            pid,
            regions: procfs::maps(pid)?,
            symbols: self,
        })
    }
}

/// One target's address space, with names.
pub struct Process<'a> {
    pid: i32,
    regions: Vec<MapRegion>,
    symbols: &'a mut Symbols,
}

impl Process<'_> {
    /// The target's mappings, lowest first.
    pub fn regions(&self) -> &[MapRegion] {
        &self.regions
    }

    pub fn region_at(&self, addr: u64) -> Option<&MapRegion> {
        let index = self.regions.partition_point(|r| r.end <= addr);
        self.regions.get(index).filter(|r| r.start <= addr)
    }

    /// Where in `region`'s file the ELF image it belongs to starts.
    fn image_base(&self, region: &MapRegion, file: &File) -> Option<u64> {
        if is_elf_at(file, 0) {
            return Some(0);
        }
        let mut offsets: Vec<u64> = self
            .regions
            .iter()
            .filter(|r| r.path == region.path && r.offset <= region.offset)
            .map(|r| r.offset)
            .collect();
        offsets.sort_unstable();
        offsets.dedup();
        offsets.into_iter().rev().find(|&o| is_elf_at(file, o))
    }

    fn module(&mut self, region: &MapRegion) -> Option<(u64, Arc<Module>)> {
        // The common case, a plain library, needs no look at the file.
        let plain = (region.path.clone(), 0);
        if let Some(cached) = self.symbols.modules.get(&plain) {
            return cached.as_ref().map(|m| (0, Arc::clone(m)));
        }
        let found = open(self.pid, &region.path).and_then(|file| {
            let base = self.image_base(region, &file)?;
            Some((file, base))
        });
        let Some((mut file, base)) = found else {
            // Not a file, or one with no image in it: do not look again.
            self.symbols.modules.insert(plain, None);
            return None;
        };
        let key = (region.path.clone(), base);
        if let Some(cached) = self.symbols.modules.get(&key) {
            return cached.as_ref().map(|m| (base, Arc::clone(m)));
        }
        let module = read_image(&mut file, base)
            .and_then(|data| Module::parse(&data))
            .map(Arc::new);
        self.symbols.modules.insert(key, module.clone());
        module.map(|m| (base, m))
    }

    /// The file `addr` belongs to, where in that file its image starts,
    /// the image, and the address the image gives the place. Memory that
    /// is no file belongs to the file mapped right before it when that
    /// file leaves room there: its variables that start out as nothing.
    fn located(&mut self, addr: u64) -> Option<(String, u64, Arc<Module>, u64)> {
        let index = self.regions.partition_point(|r| r.end <= addr);
        let region = self.regions.get(index).filter(|r| r.start <= addr)?.clone();
        if let Some((base, module)) = self.module(&region) {
            let offset = (region.offset + (addr - region.start)).checked_sub(base)?;
            let vaddr = module.vaddr_near(offset)?;
            return Some((region.path, base, module, vaddr));
        }
        if region.path.starts_with('/') {
            return None;
        }
        let mut next = region.start;
        for back in (index.saturating_sub(ROOM_AFTER)..index).rev() {
            let before = self.regions[back].clone();
            if before.end != next {
                return None;
            }
            next = before.start;
            if !before.path.starts_with('/') {
                continue;
            }
            let (base, module) = self.module(&before)?;
            let last = (before.offset + (before.end - before.start - 1)).checked_sub(base)?;
            let vaddr = module.vaddr_near(last)? + (addr - before.end) + 1;
            let room = module
                .segments
                .iter()
                .any(|s| vaddr >= s.vaddr && vaddr - s.vaddr < s.mem_size);
            return room.then_some((before.path, base, module, vaddr));
        }
        None
    }

    /// The symbol `addr` lies in.
    pub fn name(&mut self, addr: u64) -> Option<SymbolRef> {
        let mut symbol = self.name_as_stored(addr)?;
        symbol.name = demangle(&symbol.name);
        Some(symbol)
    }

    /// As [`Process::name`], with the name as the file has it: a C++ or
    /// Rust function then goes by the whole of what tells it from another
    /// of the same name, where the readable form may leave it a C
    /// function's.
    pub fn name_as_stored(&mut self, addr: u64) -> Option<SymbolRef> {
        let (path, _, module, vaddr) = self.located(addr)?;
        let (symbol, offset) = module.lookup(vaddr)?;
        Some(SymbolRef {
            module: short_name(&path).to_string(),
            name: symbol.name.to_string(),
            offset,
        })
    }

    /// The library or program `addr` lies in, and the address the file
    /// itself gives the place.
    pub fn image(&mut self, addr: u64) -> Option<ImageRef> {
        let (path, base, _, vaddr) = self.located(addr)?;
        let name = short_name(&path);
        Some(ImageRef {
            module: match base {
                0 => name.to_string(),
                base => format!("{name}@{base:#x}"),
            },
            addr: vaddr,
        })
    }

    /// Whether the 32-bit ARM code at `addr` is in the Thumb encoding, by
    /// the symbol of the function it lies in. `None` where no symbol says,
    /// or the code is not 32-bit ARM.
    pub fn thumb_at(&mut self, addr: u64) -> Option<bool> {
        let region = self.region_at(addr)?.clone();
        let (base, module) = self.module(&region)?;
        let offset = (region.offset + (addr - region.start)).checked_sub(base)?;
        let (symbol, _) = module.lookup(module.vaddr_at(offset)?)?;
        (module.arm && !symbol.data).then_some(symbol.thumb)
    }

    /// Where in memory the 32-bit ARM code at `addr` has the table that
    /// leads from its functions to their callers, and its length in bytes.
    pub fn unwind_table(&mut self, addr: u64) -> Option<(u64, u64)> {
        let region = self.region_at(addr)?.clone();
        let (base, module) = self.module(&region)?;
        let (table, len) = module.unwind_table;
        (len > 0).then_some(())?;
        Some((self.placed(&region.path, base, &module, table)?, len))
    }

    /// Where the function `addr` lies in starts, as the unwind table of
    /// its file has it: an answer for code that has no symbols left.
    pub fn function_start(&mut self, addr: u64) -> Option<u64> {
        let region = self.region_at(addr)?.clone();
        let (base, module) = self.module(&region)?;
        let offset = (region.offset + (addr - region.start)).checked_sub(base)?;
        let vaddr = module.vaddr_at(offset)?;
        Some(addr - (vaddr - module.function_start(vaddr)?))
    }

    /// What the file mapped at `addr` takes from other files: where in
    /// memory the loader put each address, and the name it went by. This
    /// names a call for what its author called, also when the function that
    /// answers to the name is one of several the loader chose from.
    pub fn imports(&mut self, addr: u64) -> Vec<(u64, String)> {
        let Some(region) = self.region_at(addr).cloned() else {
            return Vec::new();
        };
        let Some((base, module)) = self.module(&region) else {
            return Vec::new();
        };
        module
            .imports
            .iter()
            .filter_map(|(slot, name)| {
                let file_offset = module.offset_of(*slot)? + base;
                let mapped = self.regions.iter().find(|r| {
                    r.path == region.path
                        && file_offset >= r.offset
                        && file_offset - r.offset < r.len()
                })?;
                Some((mapped.start + (file_offset - mapped.offset), demangle(name)))
            })
            .collect()
    }

    /// Whether `addr` is where the file mapped there has the loader find
    /// `name`: the file gives that name to exactly this address, maybe as
    /// well as another, or `name` is one the loader chooses a function for
    /// among several of the file's. A name may be given as the file stores
    /// it or demangled.
    pub fn defines(&mut self, addr: u64, name: &str) -> bool {
        let Some((_, _, module, vaddr)) = self.located(addr) else {
            return false;
        };
        let name = name.split('@').next().unwrap_or(name);
        let readable = name.contains("::");
        let same = |stored: &str| stored == name || (readable && demangle(stored) == name);
        let start = module.exported.partition_point(|(n, _)| &**n < name);
        let given = module.exported[start..]
            .iter()
            .take_while(|(n, _)| &**n == name)
            .any(|&(_, at)| at == vaddr);
        given
            || (readable
                && module
                    .exported
                    .iter()
                    .any(|(n, at)| *at == vaddr && same(n)))
            || module.chosen.iter().any(|(_, chosen)| same(chosen))
    }

    /// Where the file of compiled Java code mapped at `addr` has the
    /// runtime fill things in, as addresses in the target.
    pub fn filled(&mut self, addr: u64) -> Filled {
        let found = (|| {
            let region = self.region_at(addr)?.clone();
            let (base, module) = self.module(&region)?;
            let offset = (region.offset + (addr - region.start)).checked_sub(base)?;
            // That memory is not in the file: it lies as far from the
            // code as the file says, wherever the code was put.
            let moved = addr.wrapping_sub(module.vaddr_at(offset)?);
            let placed =
                |(start, end): (u64, u64)| (start.wrapping_add(moved), end.wrapping_add(moved));
            let filled = module.filled;
            Some(Filled {
                methods: placed(filled.methods),
                objects: placed(filled.objects),
            })
        })();
        found.unwrap_or_default()
    }

    /// Every function of the file mapped at `addr`, lowest first, where it
    /// is in memory: those a symbol names and those only the unwind table
    /// knows of, which a file stripped of its symbols still has.
    pub fn functions(&mut self, addr: u64) -> Vec<Function> {
        let Some(region) = self.region_at(addr).cloned() else {
            return Vec::new();
        };
        let Some((base, module)) = self.module(&region) else {
            return Vec::new();
        };
        let mut by_start: BTreeMap<u64, (u64, Option<&str>)> = BTreeMap::new();
        for &(start, end) in &module.functions {
            by_start.entry(start).or_insert((end - start, None));
        }
        for symbol in module.symbols.iter().filter(|s| !s.data) {
            let entry = by_start.entry(symbol.addr).or_insert((0, None));
            if symbol.size > 0 {
                entry.0 = symbol.size;
            }
            entry.1 = Some(&symbol.name);
        }
        // Each part of the file is placed whole: where one went is worked
        // out once.
        let mut placed: HashMap<u64, Option<u64>> = HashMap::new();
        let mut out = Vec::with_capacity(by_start.len());
        for (vaddr, (len, name)) in by_start {
            let Some(segment) = module
                .segments
                .iter()
                .find(|s| vaddr >= s.vaddr && vaddr - s.vaddr < s.file_size)
            else {
                continue;
            };
            let at = *placed
                .entry(segment.vaddr)
                .or_insert_with(|| self.placed(&region.path, base, &module, segment.vaddr));
            if let Some(at) = at {
                out.push(Function {
                    addr: at + (vaddr - segment.vaddr),
                    len,
                    name: name.map(demangle),
                });
            }
        }
        out
    }

    /// How many bytes the function that starts at exactly `addr` is long,
    /// where its symbol or the unwind table gives that.
    pub fn function_len(&mut self, addr: u64) -> Option<u64> {
        let region = self.region_at(addr)?.clone();
        let (base, module) = self.module(&region)?;
        let offset = (region.offset + (addr - region.start)).checked_sub(base)?;
        let vaddr = module.vaddr_at(offset)?;
        let by_symbol = module
            .lookup(vaddr)
            .filter(|(symbol, offset)| *offset == 0 && symbol.size > 0)
            .map(|(symbol, _)| symbol.size);
        by_symbol.or_else(|| {
            let index = module.functions.partition_point(|f| f.0 < vaddr);
            let &(start, end) = module.functions.get(index)?;
            (start == vaddr && end > start).then(|| end - start)
        })
    }

    /// Where in memory the address `vaddr` of the image at `base` in the
    /// file `path` is.
    fn placed(&self, path: &str, base: u64, module: &Module, vaddr: u64) -> Option<u64> {
        let file_offset = module.offset_of(vaddr)? + base;
        // A program may also have the file in memory just to read it, a
        // second time and all of it. The copy that is run is the one with
        // code in it, so of several places the one to take is code, or
        // what can be written, or what lies nearest the file's code.
        let code: Vec<u64> = self
            .regions
            .iter()
            .filter(|r| r.path == path && r.perms.contains('x'))
            .map(|r| r.start)
            .collect();
        let mapped = self
            .regions
            .iter()
            .filter(|r| {
                r.path == path && file_offset >= r.offset && file_offset - r.offset < r.len()
            })
            .min_by_key(|r| {
                let apart = code.iter().map(|at| at.abs_diff(r.start)).min();
                (
                    !r.perms.contains('x'),
                    !r.perms.contains('w'),
                    apart.unwrap_or(0),
                )
            })?;
        Some(mapped.start + (file_offset - mapped.offset))
    }

    /// The function the loader settled on for the name whose routine is at
    /// `routine` in the image at `base` in `path`: what a slot filled with
    /// the routine's answer holds, in that file or in one that takes the
    /// name from it.
    fn settled_on(
        &mut self,
        path: &str,
        base: u64,
        module: &Module,
        routine: u64,
        name: &str,
    ) -> Option<u64> {
        let memory = ProcMem::open(self.pid, false).ok()?;
        let held = |process: &Self, slot: u64| {
            let mut word = [0u8; 8];
            (memory.read(slot, &mut word).ok()? == 8).then_some(())?;
            let addr = u64::from_le_bytes(word);
            // The answer is code of the file that has the name.
            process
                .region_at(addr)
                .filter(|r| r.path == path && r.perms.contains('x'))
                .map(|_| addr)
        };
        let own = module
            .answers
            .iter()
            .filter(|(_, asked)| *asked == routine)
            .find_map(|(slot, _)| held(self, self.placed(path, base, module, *slot)?));
        if own.is_some() {
            return own;
        }
        let regions = self.regions.clone();
        let mut seen: Vec<(&str, u64)> = Vec::new();
        for region in regions.iter().filter(|r| r.path.starts_with('/')) {
            let Some((other_base, other)) = self.module(region) else {
                continue;
            };
            if seen.contains(&(region.path.as_str(), other_base)) {
                continue;
            }
            seen.push((&region.path, other_base));
            let found = other
                .imports
                .iter()
                .filter(|(_, import)| &**import == name)
                .find_map(|(slot, _)| {
                    held(self, self.placed(&region.path, other_base, &other, *slot)?)
                });
            if found.is_some() {
                return found;
            }
        }
        None
    }

    /// Symbols whose name contains `query`, best matches first. A query
    /// with `::` in it matches when every part is in the name, which is how
    /// a mangled C++ name holds them.
    pub fn find(
        &mut self,
        query: &str,
        max: usize,
        only: Option<SymbolType>,
    ) -> (Vec<SymbolInfo>, bool) {
        let parts: Vec<&str> = query.split("::").filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return (Vec::new(), false);
        }
        let regions = self.regions.clone();
        let mut seen: Vec<(String, u64)> = Vec::new();
        let mut found: Vec<(u8, SymbolInfo)> = Vec::new();
        for region in regions.iter().filter(|r| r.path.starts_with('/')) {
            let Some((base, module)) = self.module(region) else {
                continue;
            };
            let key = (region.path.clone(), base);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let asked = |name: &str| parts.iter().all(|p| contains_ignore_case(name, p));
            let kind = |symbol: &Symbol| match symbol.data {
                true => SymbolType::Data,
                false => SymbolType::Function,
            };
            let mut matches: Vec<(&str, u64, u64, SymbolType)> = module
                .symbols
                .iter()
                .filter(|symbol| asked(&symbol.name))
                .filter(|symbol| only.map_or(true, |only| only == kind(symbol)))
                .filter_map(|symbol| {
                    let addr = self.placed(&region.path, base, &module, symbol.addr)?;
                    Some((&*symbol.name, addr, symbol.size, kind(symbol)))
                })
                .collect();
            // A name the loader chose a function for is where that
            // function is, not where the routine that chose is.
            let functions = only != Some(SymbolType::Data);
            for (routine, name) in module.chosen.iter().filter(|(_, name)| asked(name)) {
                if !functions {
                    break;
                }
                if let Some(addr) = self.settled_on(&region.path, base, &module, *routine, name) {
                    let size = self.function_len(addr).unwrap_or(0);
                    matches.retain(|(other, ..)| other != &&**name);
                    matches.push((name, addr, size, SymbolType::Function));
                }
            }
            for (stored, addr, size, kind) in matches {
                let name = demangle(stored);
                let rank = if name.eq_ignore_ascii_case(query) {
                    0
                } else if name.len() >= query.len()
                    && name.as_bytes()[..query.len()].eq_ignore_ascii_case(query.as_bytes())
                {
                    1
                } else {
                    2
                };
                found.push((
                    rank,
                    SymbolInfo {
                        module: short_name(&region.path).to_string(),
                        name,
                        addr,
                        size,
                        kind,
                    },
                ));
            }
        }
        found.sort_by(|a, b| {
            (a.0, a.1.name.len(), &a.1.name, a.1.addr).cmp(&(
                b.0,
                b.1.name.len(),
                &b.1.name,
                b.1.addr,
            ))
        });
        let truncated = found.len() > max;
        found.truncate(max);
        (found.into_iter().map(|(_, s)| s).collect(), truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Room a file only says to leave, and more of it than a page.
    #[no_mangle]
    static mut DROIDDBG_ROOM_LEFT: [u8; 0x1_0000] = [0; 0x1_0000];

    #[test]
    fn a_variable_the_file_only_leaves_room_for_is_named() {
        let me = std::process::id() as i32;
        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();

        let start = std::ptr::addr_of!(DROIDDBG_ROOM_LEFT) as u64;
        for into in [0, 0x8000, 0xffff] {
            let name = process
                .name(start + into)
                .expect("the variable has a symbol");
            assert_eq!(name.name, "DROIDDBG_ROOM_LEFT", "at {into:#x}");
            assert_eq!(name.offset, into);
        }
        // Some of it is in memory that is no file, and still the file's.
        let outside = (0..0x1_0000).step_by(0x1000).any(|into| {
            let region = process.region_at(start + into).unwrap();
            !region.path.starts_with('/')
        });
        assert!(outside, "all of the variable is in the file's own mappings");
        let image = process.image(start + 0xffff).unwrap();
        assert_eq!(image.addr, process.image(start).unwrap().addr + 0xffff);
    }

    #[test]
    fn names_a_libc_function_in_this_process() {
        let me = std::process::id() as i32;
        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();

        let getpid = libc::getpid as *const () as u64;
        let name = process.name(getpid).expect("getpid has a symbol");
        assert_eq!((name.name.as_str(), name.offset), ("getpid", 0));
        assert!(name.module.starts_with("libc"), "{}", name.module);
        assert_eq!(process.name(getpid + 2).unwrap().offset, 2);

        // The stack belongs to no file.
        let local = 0u8;
        assert_eq!(process.name(&local as *const u8 as u64), None);
    }

    #[inline(never)]
    fn sum_of_squares(upto: u64) -> u64 {
        (1..=std::hint::black_box(upto)).map(|n| n * n).sum()
    }

    #[test]
    fn unwind_tables_say_where_a_function_starts() {
        let me = std::process::id() as i32;
        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();
        assert_eq!(sum_of_squares(3), 14);

        let start = sum_of_squares as *const () as u64;
        assert_eq!(process.function_start(start), Some(start));
        assert_eq!(process.function_start(start + 5), Some(start));
        // The same for a library, and nothing for memory that is no file's.
        let getpid = libc::getpid as *const () as u64;
        assert_eq!(process.function_start(getpid + 2), Some(getpid));
        // How long each is, is known as well, but only from its start.
        assert!(process.function_len(start).is_some_and(|len| len > 8));
        assert!(process.function_len(getpid).is_some_and(|len| len > 2));
        assert_eq!(process.function_len(start + 5), None);
        let local = 0u8;
        assert_eq!(process.function_start(&local as *const u8 as u64), None);
    }

    #[test]
    fn imports_are_listed_by_the_name_asked_for() {
        let me = std::process::id() as i32;
        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();

        // This program takes its C library from another file.
        let here = imports_are_listed_by_the_name_asked_for as *const () as u64;
        let imports = process.imports(here);
        let (slot, _) = imports
            .iter()
            .find(|(_, name)| name == "getpid" || name == "malloc" || name == "memcpy")
            .unwrap_or_else(|| panic!("{imports:?}"));
        // The loader has put an address of the library there.
        // SAFETY: the slot is a pointer in this program's own tables.
        let filled = unsafe { *(*slot as *const u64) };
        assert!(process.region_at(filled).is_some(), "{filled:#x}");
        let local = 0u8;
        assert!(process.imports(&local as *const u8 as u64).is_empty());
    }

    #[test]
    fn finds_symbols_by_name_at_their_address() {
        let me = std::process::id() as i32;
        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();

        let (found, _) = process.find("getpid", 50, None);
        let exact = &found[0];
        assert_eq!(exact.name, "getpid");
        assert_eq!(exact.addr, libc::getpid as *const () as u64);
        assert_eq!(exact.kind, SymbolType::Function);
        assert!(process
            .find("no_such_symbol_anywhere", 5, None)
            .0
            .is_empty());

        // A variable is told from a function, and either can be left out.
        let named = |found: &[SymbolInfo], name: &str| found.iter().any(|s| s.name == name);
        let (data, _) = process.find("_IO_2_1_stdout_", 200, Some(SymbolType::Data));
        assert!(named(&data, "_IO_2_1_stdout_"));
        assert!(data.iter().all(|s| s.kind == SymbolType::Data));
        let (functions, _) = process.find("_IO_2_1_stdout_", 200, Some(SymbolType::Function));
        assert!(!named(&functions, "_IO_2_1_stdout_"));
        assert!(!named(
            &process.find("getpid", 50, Some(SymbolType::Data)).0,
            "getpid"
        ));
    }

    #[test]
    fn a_library_also_held_just_to_be_read_is_found_where_it_runs() {
        let me = std::process::id() as i32;
        let at = libc::getpid as *const () as u64;
        let path = procfs::maps(me)
            .unwrap()
            .into_iter()
            .find(|r| (r.start..r.end).contains(&at))
            .unwrap()
            .path;
        // All of the file a second time, as a program that checks its
        // libraries against what is on disk has it.
        let file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len() as usize;
        // SAFETY: a new read-only mapping of a file, nothing is replaced.
        let copy = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                std::os::fd::AsRawFd::as_raw_fd(&file),
                0,
            )
        };
        assert_ne!(copy, libc::MAP_FAILED);

        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();
        let (found, _) = process.find("getpid", 50, None);
        assert_eq!(found[0].name, "getpid");
        assert_eq!(found[0].addr, at);
        // SAFETY: the mapping made above, which nothing else knows of.
        unsafe { libc::munmap(copy, len) };
    }

    #[test]
    fn a_function_the_loader_chose_is_found_by_its_name() {
        let me = std::process::id() as i32;
        let mut symbols = Symbols::default();
        let mut process = symbols.process(me).unwrap();

        // The C library has a strlen for each kind of processor; the one
        // in use is what the name must lead to.
        let in_use = libc::strlen as *const () as u64;
        let (found, _) = process.find("strlen", 50, None);
        let exact = found.iter().find(|s| s.name == "strlen").expect("strlen");
        assert_eq!(exact.addr, in_use);
    }

    /// A stripped library made of
    ///
    ///   static int kept_aside(int x) { return x * 3 + 1; }
    ///   int shown(int x) { return kept_aside(x) + kept_aside(x + 1); }
    ///
    /// whose symbol table went into `.gnu_debugdata`, compressed in several
    /// blocks as Android's build does it.
    const SET_ASIDE: &[u8] = include_bytes!("../tests/data/minidebug.elf");

    #[test]
    fn names_set_aside_for_a_debugger_are_read() {
        let module = Module::parse(SET_ASIDE).unwrap();
        let name = |addr| module.lookup(addr).map(|(symbol, _)| &*symbol.name);
        // The one the file exports, and the one only the packed table has.
        assert_eq!(name(0x1005), Some("shown"));
        assert_eq!(name(0x1000), Some("kept_aside"));
    }

    /// A library for AArch64 that takes `environ` and `stdout` from the C
    /// library, linked with `--pack-dyn-relocs=android` as Android's own
    /// libraries are: the two are listed in the packed table only.
    const PACKED: &[u8] = include_bytes!("../tests/data/packed.elf");

    #[test]
    fn imports_in_a_packed_table_are_listed() {
        let module = Module::parse(PACKED).unwrap();
        let slot = |name: &str| {
            module
                .imports
                .iter()
                .find(|(_, import)| &**import == name)
                .map(|(slot, _)| *slot)
        };
        assert_eq!(slot("environ"), Some(0x29c8));
        assert_eq!(slot("stdout"), Some(0x29d0));
        // And those of the plain table beside it as before.
        assert_eq!(slot("strlen"), Some(0x2a10));
    }

    /// A library for 32-bit ARM made of
    ///
    ///   __attribute__((target("thumb"))) int in_thumb(int x) { return x * 3 + 1; }
    ///   __attribute__((target("arm"))) int in_arm(int x) { return in_thumb(x) + 2; }
    ///   int a_table[4] = {1, 2, 3, 4};
    ///
    /// so with a function in each of the two encodings.
    const THUMB: &[u8] = include_bytes!("../tests/data/thumb.elf");

    #[test]
    fn a_32_bit_library_says_which_encoding_each_function_is_in() {
        use crate::arm32::{decode_run, Mode};

        let module = Module::parse(THUMB).unwrap();
        assert!(module.arm);
        let at = |addr| {
            let (symbol, offset) = module.lookup(addr).unwrap();
            (&*symbol.name, offset, symbol.thumb, symbol.data)
        };
        // The file gives in_thumb the odd address 0x1221; the code is at
        // the even one, and an address inside it counts from there.
        assert_eq!(at(0x1220), ("in_thumb", 0, true, false));
        assert_eq!(at(0x1222), ("in_thumb", 2, true, false));
        assert_eq!(at(0x1228), ("in_arm", 0, false, false));
        assert_eq!(at(0x32e8), ("a_table", 0, false, true));

        // Read each as what it is, the code is what was written.
        let code = |addr: u64, len: usize, mode| {
            let offset = module.offset_of(addr).unwrap() as usize;
            let listing = decode_run(mode, &THUMB[offset..offset + len], addr, 8);
            let text: Vec<String> = listing.into_iter().map(|(_, insn)| insn.text).collect();
            text.join("; ")
        };
        assert_eq!(
            code(0x1220, 8, Mode::Thumb),
            "add.w r0, r0, r0, lsl 1; adds r0, 0x1; bx lr"
        );
        assert_eq!(
            code(0x1228, 20, Mode::Arm),
            "push {fp, lr}; mov fp, sp; bl 0x1260; add r0, r0, 0x2; pop {fp, pc}"
        );
    }

    /// A library for 32-bit ARM, built with the tables that lead from a
    /// function to its caller, made of
    ///
    ///   int outside(int *p);
    ///   __attribute__((target("thumb"))) int in_thumb(int x) {
    ///       int a[40]; a[0] = x; return outside(a) + x; }
    ///   __attribute__((target("arm"))) int in_arm(int x) {
    ///       int big[300]; big[0] = x; return in_thumb(outside(big)) + 2; }
    const UNWIND: &[u8] = include_bytes!("../tests/data/unwind.elf");

    #[test]
    fn a_32_bit_function_is_left_by_the_table_its_compiler_wrote() {
        let module = Module::parse(UNWIND).unwrap();
        let (table, len) = module.unwind_table;
        assert_eq!((table, len), (0x1d8, 0x18));

        // The file as it lies in memory, and a stack at 0x9000 holding
        // what in_thumb saved: r4, r6, r7 and where to return to.
        let saved: Vec<u8> = [4u32, 6, 7, 0x2001]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let read = |addr: u64, buf: &mut [u8]| {
            let (from, at) = match addr {
                0x9000.. => (&saved[..], (addr - 0x9000) as usize),
                _ => (UNWIND, addr as usize),
            };
            from.get(at..at + buf.len())
                .map(|found| buf.copy_from_slice(found))
                .is_some()
        };
        // in_thumb, stopped after its call to outside: `push {r4, r6, r7,
        // lr}; add r7, sp, #8` left r7 pointing 8 above what was saved,
        // and the stack pointer has moved further down since.
        let mut regs = [0u32; 16];
        regs[7] = 0x9008;
        regs[13] = 0x8f60;
        use crate::ehabi::{caller, Found};
        assert_eq!(caller(&read, &mut regs, table, len, 0x1228), Found::Caller);
        assert_eq!((regs[4], regs[6], regs[7]), (4, 6, 7));
        assert_eq!((regs[13], regs[15]), (0x9010, 0x2001));

        // in_arm keeps r4, r5, r11 and lr, and finds them through r11.
        let mut regs = [0u32; 16];
        regs[11] = 0x9008;
        regs[13] = 0x8000;
        assert_eq!(caller(&read, &mut regs, table, len, 0x1248), Found::Caller);
        // The stub that calls into another library says it leads nowhere.
        assert_eq!(
            caller(&read, &mut regs, table, len, 0x1260),
            Found::Outermost
        );
        assert_eq!((regs[4], regs[5], regs[11]), (4, 6, 7));
        assert_eq!((regs[13], regs[15]), (0x9010, 0x2001));
    }

    #[test]
    fn demangles_rust_and_cpp() {
        assert_eq!(
            demangle("_ZN3art9ArtMethod6InvokeEPNS_6ThreadEPjjPNS_6JValueEPKc"),
            "art::ArtMethod::Invoke"
        );
        assert_eq!(
            demangle("_ZN4core3fmt5write17h0123456789abcdefE"),
            "core::fmt::write"
        );
        assert_eq!(demangle("malloc"), "malloc");
        // A template's name says what it answers with; that is left out.
        assert_eq!(
            demangle("_ZN2fb6detail9getHolderINS0_7JObjectEEENS0_3refIT_EEPKS4_"),
            "fb::detail::getHolder<fb::detail::JObject>"
        );
    }
}
