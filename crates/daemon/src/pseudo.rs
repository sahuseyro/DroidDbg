//! A function of the target read back as C.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use droiddbg_core::disasm::{self, Arch, Takes};
use droiddbg_core::mem::ProcMem;
use droiddbg_core::strings;
use droiddbg_core::symbols::{demangle, Process};
use droiddbg_decomp::Target;
use droiddbg_proto::{InstructionKind, SymbolRef};

/// How much memory is read to see whether a number is the address of a text.
const TEXT_PEEK: usize = 400;
/// How many instructions of a function are read to see whether all it does
/// is jump on to another.
const STUB: usize = 4;

pub struct Pseudocode {
    pub entry: u64,
    pub symbol: Option<SymbolRef>,
    pub text: String,
}

/// Puts back, in `data` read from `addr`, the code that breakpoint traps
/// stand in for.
pub fn unhide(data: &mut [u8], addr: u64, hidden: &[(u64, Vec<u8>)]) {
    for (at, original) in hidden {
        for (i, byte) in original.iter().enumerate() {
            let slot = (at + i as u64)
                .checked_sub(addr)
                .and_then(|offset| data.get_mut(offset as usize));
            if let Some(slot) = slot {
                *slot = *byte;
            }
        }
    }
}

struct Live<'a, 'p> {
    memory: &'a ProcMem,
    hidden: &'a [(u64, Vec<u8>)],
    process: &'a mut Process<'p>,
    /// The names by which the file being read takes things from other
    /// files, by the address the loader found for each.
    imports: HashMap<u64, String>,
}

impl Live<'_, '_> {
    fn pointer_at(&mut self, addr: u64) -> Option<u64> {
        let mut word = [0u8; 8];
        (self.read(addr, &mut word) == 8).then(|| u64::from_le_bytes(word))
    }

    /// The name of the symbol that starts at exactly `addr`.
    fn symbol_at(&mut self, addr: u64) -> Option<String> {
        // What the function's own file imports goes by the name it asked for.
        self.stored_at(addr).map(|name| demangle(&name))
    }

    /// As [`Live::symbol_at`], with the name as the file it is from has it.
    fn stored_at(&mut self, addr: u64) -> Option<String> {
        if let Some(name) = self.imports.get(&addr) {
            return Some(name.clone());
        }
        let symbol = self.process.name_as_stored(addr)?;
        (symbol.offset == 0).then_some(symbol.name)
    }

    /// Where the code at `addr` goes, if it is a stub that only jumps on:
    /// the entries through which a library calls into another are.
    fn stub_target(&mut self, addr: u64) -> Option<u64> {
        let arch = Arch::NATIVE;
        let mut code = [0u8; 32];
        let got = self.read(addr, &mut code);
        let mut run = disasm::decode_run(arch, &code[..got], addr, STUB);
        disasm::resolve_pairs(arch, &mut run);
        let mut slot = None;
        for (_, insn) in run {
            let pointer = (insn.takes == Takes::Pointer)
                .then_some(insn.target)
                .flatten();
            match insn.kind {
                InstructionKind::Other => slot = slot.or(pointer),
                InstructionKind::Jump => {
                    return match slot.or(pointer) {
                        Some(slot) => self.pointer_at(slot),
                        None => insn.target,
                    };
                }
                _ => return None,
            }
        }
        None
    }

    /// What a number in the C text stands for, if it is the address of a
    /// named thing or of a text.
    fn literal(&mut self, value: u64) -> Option<String> {
        self.process.region_at(value)?;
        if let Some(name) = self.symbol_at(value) {
            return Some(format!("&{name}"));
        }
        let mut peek = [0u8; TEXT_PEEK];
        let got = self.read(value, &mut peek);
        let (text, wide, cut) = strings::at(&peek[..got])?;
        Some(format!(
            "{}\"{}{}\"",
            if wide { "L" } else { "" },
            text.replace('"', "\\\""),
            if cut { "…" } else { "" }
        ))
    }

    /// Replaces the addresses written out in `text` by what is there.
    fn annotate(&mut self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut pos = 0;
        while let Some(found) = text[pos..].find("0x") {
            let start = pos + found;
            let digits = bytes[start + 2..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            let end = start + 2 + digits;
            pos = end;
            // Part of a name such as func_0x1234 is not a number.
            let in_name =
                start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            // Small numbers are counts and offsets; no mapping starts so low.
            if in_name || !(5..=16).contains(&digits) {
                continue;
            }
            let Ok(value) = u64::from_str_radix(&text[start + 2..end], 16) else {
                continue;
            };
            if let Some(literal) = self.literal(value) {
                out.push_str(&text[copied..start]);
                out.push_str(&literal);
                copied = end;
            }
        }
        out.push_str(&text[copied..]);
        self.name_globals(&out)
    }

    /// Gives the variables the decompiler names by type and address, such
    /// as `pcRam000055ad068ff450`, the symbol at that address, or the short
    /// `DAT_55ad068ff450` Ghidra itself writes for data that has none.
    fn name_globals(&mut self, text: &str) -> String {
        name_globals(text, |addr| self.symbol_at(addr))
    }
}

fn name_globals(text: &str, mut symbol_at: impl FnMut(u64) -> Option<String>) -> String {
    {
        const DIGITS: usize = 16;
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut pos = 0;
        while let Some(found) = text[pos..].find("Ram") {
            let digits = pos + found + 3;
            pos = digits;
            let end = digits + DIGITS;
            let Some(Ok(addr)) = text
                .get(digits..end)
                .map(|hex| u64::from_str_radix(hex, 16))
            else {
                continue;
            };
            // The letters in front say what type the decompiler took it for.
            let start = bytes[..digits - 3]
                .iter()
                .rposition(|b| !(b.is_ascii_lowercase() || *b == b'_'))
                .map_or(0, |before| before + 1);
            let whole = |at: Option<&u8>| !at.is_some_and(|b| b.is_ascii_alphanumeric());
            if start < copied
                || !whole(start.checked_sub(1).map(|i| &bytes[i]))
                || !whole(bytes.get(end))
            {
                continue;
            }
            out.push_str(&text[copied..start]);
            match symbol_at(addr) {
                Some(name) => out.push_str(&name),
                None => out.push_str(&format!("DAT_{addr:x}")),
            }
            copied = end;
            pos = end;
        }
        out.push_str(&text[copied..]);
        out
    }
}

impl Live<'_, '_> {
    /// Whether the code of the function at `addr` has a way back to its
    /// caller: a return, or a jump out of itself to something that may
    /// return in its place. Without either it can only end in a call to
    /// something that never returns, or not at all.
    fn has_a_way_back(&mut self, addr: u64) -> bool {
        let Some(len) = self.process.function_len(addr) else {
            return true;
        };
        if len > MAX_SCANNED {
            return true;
        }
        let mut code = vec![0u8; len as usize];
        if self.read(addr, &mut code) != code.len() {
            return true;
        }
        let inside = addr..addr + len;
        disasm::decode_all(Arch::NATIVE, &code, addr)
            .into_iter()
            .any(|(_, insn)| match insn.kind {
                InstructionKind::Return | InstructionKind::Invalid => true,
                InstructionKind::Jump | InstructionKind::Branch => {
                    !insn.target.is_some_and(|to| inside.contains(&to))
                        || insn.takes == Takes::Pointer
                }
                InstructionKind::Call | InstructionKind::Other => false,
            })
    }
}

/// Functions of the C library and the C++ runtime that never return.
const NEVER_RETURN: &[&str] = &[
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "pthread_exit",
    "err",
    "errx",
    "__assert",
    "__assert2",
    "__assert_fail",
    "__assert_rtn",
    "__stack_chk_fail",
    "__fortify_fatal",
    "__libc_fatal",
    "__android_log_assert",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "__cxa_bad_typeid",
    "__cxa_pure_virtual",
    "__cxa_call_unexpected",
    "_Unwind_Resume",
    "std::terminate",
    "std::unexpected",
    "std::__throw_bad_alloc",
    "std::__throw_length_error",
    "std::__throw_out_of_range",
    "std::__throw_logic_error",
    "std::__throw_bad_function_call",
    "std::__ndk1::__throw_length_error",
    "std::__ndk1::__throw_out_of_range",
    "std::__ndk1::__throw_bad_function_call",
    "core::panicking::panic",
    "core::panicking::panic_fmt",
    "core::panicking::panic_bounds_check",
    "core::option::unwrap_failed",
    "core::result::unwrap_failed",
    "std::process::exit",
    "std::process::abort",
];

/// What the kernel calls the system call of this number on this processor,
/// or a name made of the number for one it has none for.
fn syscall_name(number: u32) -> String {
    match syscalls::Sysno::new(number as usize) {
        Some(known) => known.name().to_string(),
        None => format!("syscall_{number}"),
    }
}

/// The longest function whose code is read to see whether it returns.
const MAX_SCANNED: u64 = 0x1_0000;

impl Target for Live<'_, '_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        let got = self.memory.read(addr, buf).unwrap_or(0);
        unhide(&mut buf[..got], addr, self.hidden);
        got
    }

    fn name(&mut self, addr: u64) -> Option<String> {
        if let Some(number) = droiddbg_decomp::syscall_number(addr) {
            return Some(syscall_name(number));
        }
        if let Some(name) = self.symbol_at(addr) {
            return Some(name);
        }
        let target = self.stub_target(addr)?;
        self.symbol_at(target)
    }

    fn returns(&mut self, addr: u64) -> bool {
        if let Some(number) = droiddbg_decomp::syscall_number(addr) {
            return !matches!(syscall_name(number).as_str(), "exit" | "exit_group");
        }
        // What is called through a stub is the function it leads to.
        let addr = match self.symbol_at(addr) {
            Some(_) => addr,
            None => self.stub_target(addr).unwrap_or(addr),
        };
        match self.symbol_at(addr) {
            Some(name) if NEVER_RETURN.contains(&name.as_str()) => false,
            _ => self.has_a_way_back(addr),
        }
    }

    fn named_in_c(&mut self, addr: u64) -> bool {
        let stored = match self.stored_at(addr) {
            Some(stored) => Some(stored),
            None => self
                .stub_target(addr)
                .and_then(|target| self.stored_at(target)),
        };
        // A C++ function may read `snprintf` once its name is made
        // readable, and be another function altogether.
        stored.is_some_and(|stored| demangle(&stored) == stored)
    }

    fn starts(&mut self, addr: u64) -> bool {
        // The unwind table knows best where it covers the address: a name
        // may also stand for a place inside a function written by hand.
        match self.process.function_start(addr) {
            Some(start) => start == addr,
            None => self.name(addr).is_some(),
        }
    }

    fn constant(&mut self) -> Vec<(u64, u64)> {
        self.process
            .regions()
            .iter()
            .filter(|region| region.readable() && !region.writable() && region.end > region.start)
            .map(|region| (region.start, region.end - 1))
            .collect()
    }
}

/// Remarks the decompiler heads a function with that tell its reader
/// nothing: code it found could never run, and how it went about its work.
const NOISE: [&str; 2] = [
    "/* WARNING: Removing unreachable block",
    "/* WARNING: Restarted to delay deadcode elimination",
];

/// The decompiler's text without the remarks in [`NOISE`].
fn without_noise(text: &str) -> String {
    let mut kept = Vec::new();
    let mut in_noise = false;
    for line in text.lines() {
        in_noise = in_noise || NOISE.iter().any(|noise| line.starts_with(noise));
        if !in_noise {
            kept.push(line);
        } else if line.contains("*/") {
            in_noise = false;
        }
    }
    kept.join("\n").trim().to_string()
}

/// Where the processor descriptions are unpacked, once per run.
fn spec() -> Result<&'static PathBuf, String> {
    static SPEC: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    SPEC.get_or_init(|| {
        // The temporary directory the daemon was started with may be one
        // it cannot use; Android always has the second.
        let temp = std::env::temp_dir();
        droiddbg_decomp::spec_dir(&temp)
            .or_else(|_| droiddbg_decomp::spec_dir("/data/local/tmp".as_ref()))
            .map_err(|e| {
                format!(
                    "cannot unpack the decompiler's files into {}: {e}",
                    temp.display()
                )
            })
    })
    .as_ref()
    .map_err(Clone::clone)
}

/// Decompiles the function `addr` lies in. `hidden` is the code that
/// breakpoint traps stand in for.
pub fn decompile(
    memory: &ProcMem,
    hidden: &[(u64, Vec<u8>)],
    process: &mut Process<'_>,
    addr: u64,
) -> Result<Pseudocode, String> {
    let arch = droiddbg_decomp::Arch::native()
        .ok_or_else(|| "this processor is not one the decompiler knows".to_string())?;
    // Of the starts a symbol and the unwind table give, the nearer one: a
    // stripped file's symbols are few, and far from most of its code.
    let by_symbol = process.name(addr).map(|s| addr - s.offset);
    let by_unwind = process.function_start(addr);
    let entry = by_symbol.max(by_unwind).unwrap_or(addr);
    let symbol = process.name(entry).filter(|s| s.offset == 0);
    let slots = process.imports(entry);
    let mut live = Live {
        memory,
        hidden,
        process,
        imports: HashMap::new(),
    };
    for (slot, name) in slots {
        if let Some(found) = live.pointer_at(slot).filter(|found| *found != 0) {
            live.imports.entry(found).or_insert(name);
        }
    }
    let text = droiddbg_decomp::decompile(spec()?, arch, entry, &mut live)?;
    let text = live.annotate(&without_noise(&text));
    Ok(Pseudocode {
        entry,
        symbol,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::{name_globals, without_noise};

    #[test]
    fn globals_go_by_symbol_or_by_address() {
        let text = "  pcVar1 = pcRam000055ad068ff450;\n  \
                    uRam000055ad068ff458._4_4_ = 1;\n  \
                    return _iRam000055ad068ff460 + program0x1;";
        let named = name_globals(text, |addr| {
            (addr == 0x55ad068ff450).then(|| "stackp".into())
        });
        assert_eq!(
            named,
            "  pcVar1 = stackp;\n  DAT_55ad068ff458._4_4_ = 1;\n  \
             return DAT_55ad068ff460 + program0x1;"
        );
    }

    #[test]
    fn remarks_about_the_decompilers_own_work_are_dropped() {
        let text = "\n/* WARNING: Removing unreachable block (ram,0x1000) */\n\
                    /* WARNING: Restarted to delay deadcode elimination for\n   space: stack */\n\
                    /* WARNING: Unknown calling convention */\n\nvoid f(void)\n\n{\n  return;\n}\n";
        assert_eq!(
            without_noise(text),
            "/* WARNING: Unknown calling convention */\n\nvoid f(void)\n\n{\n  return;\n}"
        );
    }
}
