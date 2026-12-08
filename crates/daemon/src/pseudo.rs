//! A function of the target read back as C.

use std::path::PathBuf;
use std::sync::OnceLock;

use droiddbg_core::disasm::{self, Arch, Takes};
use droiddbg_core::mem::ProcMem;
use droiddbg_core::strings;
use droiddbg_core::symbols::Process;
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
}

impl Live<'_, '_> {
    fn pointer_at(&mut self, addr: u64) -> Option<u64> {
        let mut word = [0u8; 8];
        (self.read(addr, &mut word) == 8).then(|| u64::from_le_bytes(word))
    }

    /// The name of the symbol that starts at exactly `addr`.
    fn symbol_at(&mut self, addr: u64) -> Option<String> {
        let symbol = self.process.name(addr)?;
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
        out
    }
}

impl Target for Live<'_, '_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        let got = self.memory.read(addr, buf).unwrap_or(0);
        unhide(&mut buf[..got], addr, self.hidden);
        got
    }

    fn name(&mut self, addr: u64) -> Option<String> {
        if let Some(name) = self.symbol_at(addr) {
            return Some(name);
        }
        let target = self.stub_target(addr)?;
        self.symbol_at(target)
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
    let mut live = Live {
        memory,
        hidden,
        process,
    };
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
    use super::without_noise;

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
