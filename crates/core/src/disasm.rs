//! Instruction decoding for the two architectures DroidDbg runs on.
//!
//! The decoders print pc-relative operands as `$+0x40`. A debugger shows
//! where that is, so [`decode`] rewrites them to absolute addresses and
//! reports the address separately as the instruction's target.

use droiddbg_proto::InstructionKind;
use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Aarch64,
    X86_64,
}

impl Arch {
    /// The architecture of this build, which is also the target's.
    #[cfg(target_arch = "aarch64")]
    pub const NATIVE: Arch = Arch::Aarch64;
    #[cfg(target_arch = "x86_64")]
    pub const NATIVE: Arch = Arch::X86_64;

    /// Longest possible instruction, in bytes.
    pub fn max_len(self) -> usize {
        match self {
            Arch::Aarch64 => 4,
            Arch::X86_64 => 15,
        }
    }

    /// The instruction a software breakpoint replaces the original with.
    pub fn trap(self) -> &'static [u8] {
        match self {
            // brk #0
            Arch::Aarch64 => &[0x00, 0x00, 0x20, 0xd4],
            // int3
            Arch::X86_64 => &[0xcc],
        }
    }

    /// How far past the trap instruction the pc is when the trap reports.
    pub fn pc_after_trap(self) -> u64 {
        match self {
            Arch::Aarch64 => 0,
            Arch::X86_64 => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    pub len: u8,
    pub text: String,
    pub kind: InstructionKind,
    /// Destination of a direct branch, or the address a pc-relative operand
    /// names.
    pub target: Option<u64>,
    /// What the instruction does with `target`.
    pub takes: Takes,
}

/// What an instruction does with the address it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Takes {
    /// Goes there, reads or writes data there, or names nothing.
    #[default]
    Nothing,
    /// Computes the address itself, as `lea` and `adr` do: what is stored
    /// there may be a text worth showing.
    Address,
    /// Loads a pointer stored there, or calls or jumps through it.
    Pointer,
}

/// Decodes the instruction at the start of `bytes`, which sit at `addr`.
/// Bytes that are no instruction come back as a data directive, so a
/// listing can always continue.
pub fn decode(arch: Arch, bytes: &[u8], addr: u64) -> Decoded {
    let decoded = match arch {
        Arch::Aarch64 => decode_aarch64(bytes),
        Arch::X86_64 => decode_x86_64(bytes),
    };
    let Some((len, raw)) = decoded else {
        return invalid(arch, bytes);
    };
    let kind = classify(&raw);
    // adrp counts from the start of the page, x86 from the next instruction.
    let base = match arch {
        Arch::Aarch64 if raw.starts_with("adrp ") => addr & !0xfff,
        Arch::Aarch64 => addr,
        Arch::X86_64 => addr.wrapping_add(len as u64),
    };
    let (text, mut target) = absolute_operands(&raw, base);
    let direct = target.is_some();
    if target.is_none() {
        target = rip_relative(&raw, base);
    }
    let mnemonic = raw.split_whitespace().next().unwrap_or_default();
    let takes = match (arch, target) {
        (_, None) => Takes::Nothing,
        // A direct branch goes to its target; one through memory, as calls
        // to other libraries are made, goes where the pointer there says.
        (Arch::X86_64, _) if direct => Takes::Nothing,
        (Arch::X86_64, _) if mnemonic == "lea" => Takes::Address,
        (Arch::X86_64, _) if raw.contains("qword [rip") => Takes::Pointer,
        (Arch::Aarch64, _) if mnemonic == "adr" => Takes::Address,
        (Arch::Aarch64, _) if raw.starts_with("ldr x") => Takes::Pointer,
        _ => Takes::Nothing,
    };
    Decoded {
        len,
        text,
        kind,
        target,
        takes,
    }
}

/// The number of the general register `name`: `x16` and `w16` are both 16.
fn a64_register(name: &str) -> Option<usize> {
    let number = name.strip_prefix('x').or_else(|| name.strip_prefix('w'))?;
    number.parse().ok().filter(|n| *n < 31)
}

/// An immediate operand as the decoder prints it: `#0x18`, `#-0x8`.
fn a64_immediate(text: &str) -> Option<i64> {
    let text = text.strip_prefix('#')?;
    let (digits, negative) = match text.strip_prefix('-') {
        Some(rest) => (rest, true),
        None => (text, false),
    };
    let value = i64::from_str_radix(digits.strip_prefix("0x")?, 16).ok()?;
    Some(if negative { -value } else { value })
}

/// The base register and offset of a plain `[x0]` or `[x0, #0x18]` operand
/// at the end of `text`. Forms that also change the base are left alone.
fn a64_memory(text: &str) -> Option<(usize, i64)> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(", ");
    let base = a64_register(parts.next()?)?;
    let offset = match parts.next() {
        Some(imm) => a64_immediate(imm)?,
        None => 0,
    };
    parts.next().is_none().then_some((base, offset))
}

/// Works out the addresses aarch64 code builds in two steps. A program
/// reaches its data with `adrp`, which gives a page, and an `add` or a
/// load that supplies the rest; neither instruction names the address on
/// its own. Following the registers through a run of instructions gives
/// the second of each pair its target.
pub fn resolve_pairs(arch: Arch, run: &mut [(u64, Decoded)]) {
    if arch != Arch::Aarch64 {
        return;
    }
    // The address each register is known to hold.
    let mut known: [Option<u64>; 31] = [None; 31];
    for (_, insn) in run.iter_mut() {
        match insn.kind {
            InstructionKind::Other => {}
            // A conditional branch changes no register.
            InstructionKind::Branch => continue,
            // Past any other, the registers are someone else's.
            _ => {
                known = [None; 31];
                continue;
            }
        }
        let text = insn.text.clone();
        let (mnemonic, operands) = text.split_once(' ').unwrap_or((&text, ""));
        let (first, rest) = operands.split_once(", ").unwrap_or((operands, ""));
        let dest = a64_register(first);
        match mnemonic {
            "adrp" | "adr" => {
                if let Some(d) = dest {
                    known[d] = insn.target;
                }
                continue;
            }
            "add" => {
                let mut parts = rest.split(", ");
                let source = parts.next().and_then(a64_register);
                let imm = parts.next().and_then(a64_immediate);
                let plain = parts.next().is_none();
                let address = match (source.and_then(|s| known[s]), imm) {
                    (Some(base), Some(imm)) if plain => Some(base.wrapping_add(imm as u64)),
                    _ => None,
                };
                if let Some(address) = address {
                    insn.target = Some(address);
                    insn.takes = Takes::Address;
                }
                if let Some(d) = dest.filter(|_| first.starts_with('x')) {
                    known[d] = address;
                }
                continue;
            }
            _ => {}
        }
        let loads = mnemonic.starts_with("ldr") || mnemonic.starts_with("ldur");
        let stores = mnemonic.starts_with("str") || mnemonic.starts_with("stur");
        if loads || stores {
            if let Some((base, offset)) = a64_memory(rest) {
                if let Some(page) = known[base] {
                    insn.target = Some(page.wrapping_add(offset as u64));
                    if mnemonic == "ldr" && first.starts_with('x') {
                        insn.takes = Takes::Pointer;
                    }
                }
            }
        }
        // Whatever else writes a register leaves it holding something
        // this does not follow. A store's first operand is only read.
        if !stores {
            if let Some(d) = dest {
                known[d] = None;
            }
        }
    }
}

fn decode_aarch64(bytes: &[u8]) -> Option<(u8, String)> {
    let word = bytes.get(..4)?;
    let inst = yaxpeax_arm::armv8::a64::InstDecoder::default()
        .decode(&mut U8Reader::new(word))
        .ok()?;
    let text = inst.to_string();
    // The decoder prints some reserved encodings instead of rejecting them.
    (!text.contains("invalid")).then_some((4, text))
}

fn decode_x86_64(bytes: &[u8]) -> Option<(u8, String)> {
    let inst = yaxpeax_x86::amd64::InstDecoder::default()
        .decode(&mut U8Reader::new(bytes))
        .ok()?;
    Some((inst.len().to_const() as u8, inst.to_string()))
}

fn invalid(arch: Arch, bytes: &[u8]) -> Decoded {
    let (len, text) = match (arch, bytes) {
        (Arch::Aarch64, [a, b, c, d, ..]) => (
            4,
            format!(".word {:#010x}", u32::from_le_bytes([*a, *b, *c, *d])),
        ),
        (_, [first, ..]) => (1, format!(".byte {first:#04x}")),
        (_, []) => (1, "??".to_string()),
    };
    Decoded {
        len,
        text,
        kind: InstructionKind::Invalid,
        target: None,
        takes: Takes::Nothing,
    }
}

fn classify(text: &str) -> InstructionKind {
    let mnemonic = text.split_whitespace().next().unwrap_or_default();
    match mnemonic {
        "call" | "bl" => InstructionKind::Call,
        "jmp" | "b" | "br" => InstructionKind::Jump,
        "cbz" | "cbnz" | "tbz" | "tbnz" | "jrcxz" | "jecxz" | "loop" | "loopz" | "loopnz" => {
            InstructionKind::Branch
        }
        // blr, and its pointer-authenticating forms such as blraaz.
        m if m.starts_with("blr") => InstructionKind::Call,
        m if m.starts_with("bra") => InstructionKind::Jump,
        m if m.starts_with("ret") || m == "iret" || m == "iretq" => InstructionKind::Return,
        m if m.starts_with("b.") || m.starts_with('j') => InstructionKind::Branch,
        _ => InstructionKind::Other,
    }
}

/// Replaces every `$+0x10` / `$-0x10` in `text` with the address it means
/// and returns the last one found.
fn absolute_operands(text: &str, base: u64) -> (String, Option<u64>) {
    let mut out = String::with_capacity(text.len() + 8);
    let mut target = None;
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let parsed = tail[1..]
            .strip_prefix('+')
            .map(|t| (t, false))
            .or_else(|| tail[1..].strip_prefix('-').map(|t| (t, true)))
            .and_then(|(t, negative)| {
                let digits = t.strip_prefix("0x")?;
                let end = digits
                    .find(|c: char| !c.is_ascii_hexdigit())
                    .unwrap_or(digits.len());
                let offset = u64::from_str_radix(&digits[..end], 16).ok()?;
                Some((offset, negative, &digits[end..]))
            });
        match parsed {
            Some((offset, negative, after)) => {
                let addr = if negative {
                    base.wrapping_sub(offset)
                } else {
                    base.wrapping_add(offset)
                };
                out.push_str(&format!("{addr:#x}"));
                target = Some(addr);
                rest = after;
            }
            None => {
                out.push('$');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    (out, target)
}

/// The address an x86 `[rip + 0x10]` operand refers to.
fn rip_relative(text: &str, next: u64) -> Option<u64> {
    let operand = &text[text.find("[rip ")? + 5..];
    let negative = operand.starts_with('-');
    let digits = operand.get(2..)?.strip_prefix("0x")?;
    let end = digits.find(']')?;
    let offset = u64::from_str_radix(&digits[..end], 16).ok()?;
    Some(if negative {
        next.wrapping_sub(offset)
    } else {
        next.wrapping_add(offset)
    })
}

/// Decodes up to `count` instructions from `bytes`, which start at `addr`.
/// Stops early when the bytes run out in the middle of an instruction.
pub fn decode_run(arch: Arch, bytes: &[u8], addr: u64, count: usize) -> Vec<(u64, Decoded)> {
    run(arch, bytes, addr, count, false)
}

/// Decodes all of `bytes`, which start at `addr` and are known to end where
/// an instruction ends, as the bytes `start_before` lined up do. Nothing is
/// left out, so the instructions reach the end without a gap.
pub fn decode_all(arch: Arch, bytes: &[u8], addr: u64) -> Vec<(u64, Decoded)> {
    run(arch, bytes, addr, usize::MAX, true)
}

fn run(arch: Arch, bytes: &[u8], addr: u64, count: usize, whole: bool) -> Vec<(u64, Decoded)> {
    let mut out = Vec::with_capacity(count.min(bytes.len()));
    let mut offset = 0usize;
    while out.len() < count && offset < bytes.len() {
        let rest = &bytes[offset..];
        if arch == Arch::Aarch64 && rest.len() < 4 {
            break;
        }
        let decoded = decode(arch, rest, addr + offset as u64);
        // A decode that failed where the buffer ends may just be cut short.
        if !whole
            && decoded.kind == InstructionKind::Invalid
            && rest.len() < arch.max_len()
            && !out.is_empty()
        {
            break;
        }
        let len = decoded.len as usize;
        out.push((addr + offset as u64, decoded));
        offset += len;
    }
    out
}

/// Whether the instruction at the start of `bytes` enters the kernel. A
/// system call can wait on another thread, so it has to be run rather than
/// single-stepped while the other threads are held still.
pub fn is_syscall(arch: Arch, bytes: &[u8]) -> bool {
    match arch {
        // svc, with any immediate.
        Arch::Aarch64 => word(bytes, 0).is_some_and(|w| w & 0xffe0_001f == 0xd400_0001),
        // syscall
        Arch::X86_64 => bytes.starts_with(&[0x0f, 0x05]),
    }
}

fn word(bytes: &[u8], index: usize) -> Option<u32> {
    let at = index * 4;
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The longest load-exclusive to store-exclusive sequence looked for.
const ATOMIC_SEQUENCE_MAX: usize = 16;

/// If `bytes`, which start at `addr`, begin an aarch64 load-exclusive /
/// store-exclusive sequence, returns every address the sequence can leave
/// through: the instruction after the store and the targets of conditional
/// branches out of it.
///
/// Such a sequence cannot be single-stepped. Each step is an exception, an
/// exception drops the exclusive reservation, the store then fails and the
/// code loops back to try again, forever. It has to run in one go.
pub fn atomic_sequence_exits(arch: Arch, bytes: &[u8], addr: u64) -> Option<Vec<u64>> {
    const EXCLUSIVE_MASK: u32 = 0x3fc0_0000;
    const LOAD_EXCLUSIVE: u32 = 0x0840_0000;
    const STORE_EXCLUSIVE: u32 = 0x0800_0000;

    if arch != Arch::Aarch64 || word(bytes, 0)? & EXCLUSIVE_MASK != LOAD_EXCLUSIVE {
        return None;
    }
    let mut targets = Vec::new();
    for index in 1..=ATOMIC_SEQUENCE_MAX {
        let at = addr + index as u64 * 4;
        let insn = word(bytes, index)?;
        if insn & EXCLUSIVE_MASK == STORE_EXCLUSIVE {
            let end = at + 4;
            let mut exits = vec![end];
            for target in targets {
                if !(addr..end).contains(&target) && !exits.contains(&target) {
                    exits.push(target);
                }
            }
            return Some(exits);
        }
        let decoded = decode(arch, &insn.to_le_bytes(), at);
        match decoded.kind {
            InstructionKind::Other => {}
            InstructionKind::Branch => targets.push(decoded.target?),
            // Not a sequence a compiler writes; leave it to a plain step.
            _ => return None,
        }
    }
    None
}

/// How many bytes [`atomic_sequence_exits`] wants to see.
pub const ATOMIC_SEQUENCE_BYTES: usize = (ATOMIC_SEQUENCE_MAX + 1) * 4;

/// Finds where to start decoding so that `before` instructions end exactly
/// at `addr`. `bytes` are the bytes directly below `addr`.
///
/// Fixed-width code just counts back. Variable-width code cannot be decoded
/// backwards, so every start in the window is tried and the earliest one
/// whose instructions line up with `addr` wins: a wrong start almost always
/// falls back into step with the real instructions within a few of them.
pub fn start_before(arch: Arch, bytes: &[u8], addr: u64, before: usize) -> u64 {
    if before == 0 || bytes.is_empty() {
        return addr;
    }
    let low = addr - bytes.len() as u64;
    match arch {
        Arch::Aarch64 => {
            let available = (bytes.len() / 4).min(before) as u64;
            (addr & !3).saturating_sub(available * 4).max(low)
        }
        Arch::X86_64 => {
            // A start that needs no undecodable bytes to line up is far
            // more likely to be the real one; settle for others only if
            // there is none.
            for clean in [true, false] {
                for start in 0..bytes.len() {
                    let mut starts = Vec::new();
                    let mut offset = start;
                    let mut valid = true;
                    while offset < bytes.len() {
                        let insn = decode(arch, &bytes[offset..], 0);
                        valid &= insn.kind != InstructionKind::Invalid;
                        starts.push(offset);
                        offset += insn.len as usize;
                    }
                    if offset == bytes.len() && (valid || !clean) {
                        let keep = starts.len().min(before);
                        return low + starts[starts.len() - keep] as u64;
                    }
                }
            }
            addr
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a64(word: u32, addr: u64) -> Decoded {
        decode(Arch::Aarch64, &word.to_le_bytes(), addr)
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn atomic_sequences_are_found_with_their_exits() {
        // A compare-and-swap as compilers write it:
        //   ldaxr x8, [x0]; cmp x8, x1; b.ne +12; stlxr w9, x2, [x0]; cbnz w9, -16
        let cas = words(&[
            0xc85f_fc08,
            0xeb01_011f,
            0x5400_0061,
            0xc809_fc02,
            0x35ff_ff89,
        ]);
        assert_eq!(
            atomic_sequence_exits(Arch::Aarch64, &cas, 0x1000),
            Some(vec![0x1010, 0x1014])
        );

        // A plain increment leaves only through its end.
        //   ldxr w8, [x0]; add w8, w8, #1; stxr w9, w8, [x0]
        let add = words(&[0x885f_7c08, 0x1100_0508, 0x8809_7c08]);
        assert_eq!(
            atomic_sequence_exits(Arch::Aarch64, &add, 0x2000),
            Some(vec![0x200c])
        );

        // Not at a load-exclusive, cut short, or not aarch64 at all.
        assert_eq!(
            atomic_sequence_exits(Arch::Aarch64, &add[4..], 0x2004),
            None
        );
        assert_eq!(
            atomic_sequence_exits(Arch::Aarch64, &add[..8], 0x2000),
            None
        );
        assert_eq!(atomic_sequence_exits(Arch::X86_64, &add, 0x2000), None);
        // An ordinary load and an LSE compare-and-swap are neither.
        assert_eq!(
            atomic_sequence_exits(Arch::Aarch64, &words(&[0xf940_0008]), 0),
            None
        );
        assert_eq!(
            atomic_sequence_exits(Arch::Aarch64, &words(&[0xc8a1_7c02]), 0),
            None
        );
    }

    #[test]
    fn system_calls_are_recognised() {
        assert!(is_syscall(Arch::Aarch64, &words(&[0xd400_0001])));
        assert!(!is_syscall(Arch::Aarch64, &words(&[0xd420_0000])));
        assert!(is_syscall(Arch::X86_64, &[0x0f, 0x05]));
        assert!(!is_syscall(Arch::X86_64, &[0x90]));
    }

    #[test]
    fn aarch64_branches_get_absolute_targets() {
        let bl = a64(0x9400_0010, 0x1000);
        assert_eq!(bl.text, "bl 0x1040");
        assert_eq!(bl.kind, InstructionKind::Call);
        assert_eq!(bl.target, Some(0x1040));

        let back = a64(0x17ff_ffff, 0x1000);
        assert_eq!(back.text, "b 0xffc");
        assert_eq!(back.kind, InstructionKind::Jump);

        let cbz = a64(0xb400_0040, 0x2000);
        assert_eq!(cbz.text, "cbz x0, 0x2008");
        assert_eq!(cbz.kind, InstructionKind::Branch);

        assert_eq!(a64(0x5400_0041, 0).kind, InstructionKind::Branch);
        assert_eq!(a64(0xd63f_0100, 0).kind, InstructionKind::Call);
        assert_eq!(a64(0xd65f_03c0, 0).kind, InstructionKind::Return);
        assert_eq!(a64(0xa9bf_7bfd, 0).kind, InstructionKind::Other);
    }

    #[test]
    fn aarch64_adrp_counts_from_the_page() {
        // adrp x16, +0x2000
        let adrp = a64(0xd000_0010, 0x7000_1234);
        assert_eq!(adrp.target, Some(0x7000_3000));
        assert_eq!(adrp.text, "adrp x16, 0x70003000");
    }

    #[test]
    fn aarch64_pairs_name_the_address_they_build() {
        // adrp x0; add x0, x0, #0; adrp x16; ldr x17, [x16, #0x18];
        // ldr x1, [x0]; ldrb w2, [x0, #4]; ldr x3, <literal>; adr x4;
        // add x16, x16, #0x18; br x17; str w5, [x0, #8]
        let code = words(&[
            0x9000_0000,
            0x9100_0000,
            0x9000_0010,
            0xf940_0e11,
            0xf940_0001,
            0x3940_1002,
            0x5800_0103,
            0x1000_00e4,
            0x9100_6210,
            0xd61f_0220,
            0xb900_0805,
        ]);
        let mut run = decode_all(Arch::Aarch64, &code, 0x7000_1000);
        resolve_pairs(Arch::Aarch64, &mut run);
        let seen: Vec<_> = run.iter().map(|(_, d)| (d.target, d.takes)).collect();
        assert_eq!(
            seen,
            [
                (Some(0x7000_1000), Takes::Nothing),
                (Some(0x7000_1000), Takes::Address),
                (Some(0x7000_1000), Takes::Nothing),
                (Some(0x7000_1018), Takes::Pointer),
                (Some(0x7000_1000), Takes::Pointer),
                (Some(0x7000_1004), Takes::Nothing),
                (Some(0x7000_1038), Takes::Pointer),
                (Some(0x7000_1038), Takes::Address),
                (Some(0x7000_1018), Takes::Address),
                (None, Takes::Nothing),
                // The jump ends what is known about the registers.
                (None, Takes::Nothing),
            ],
            "{run:#?}"
        );
    }

    #[test]
    fn x86_operands_say_what_they_take() {
        // lea rdi, [rip + 0x10]
        let lea = decode(Arch::X86_64, &[0x48, 0x8d, 0x3d, 0x10, 0, 0, 0], 0x1000);
        assert_eq!((lea.target, lea.takes), (Some(0x1017), Takes::Address));
        // call qword [rip + 0x2f52]
        let call = decode(Arch::X86_64, &[0xff, 0x15, 0x52, 0x2f, 0, 0], 0x1000);
        assert_eq!(call.kind, InstructionKind::Call);
        assert_eq!((call.target, call.takes), (Some(0x3f58), Takes::Pointer));
        // call +0x10 goes straight there.
        let direct = decode(Arch::X86_64, &[0xe8, 0x10, 0, 0, 0], 0x1000);
        assert_eq!(direct.takes, Takes::Nothing);
        // mov eax, dword [rip + 0x10] reads a number, not a pointer.
        let load = decode(Arch::X86_64, &[0x8b, 0x05, 0x10, 0, 0, 0], 0x1000);
        assert_eq!((load.target, load.takes), (Some(0x1016), Takes::Nothing));
    }

    #[test]
    fn aarch64_garbage_is_a_word() {
        let bad = a64(0xffff_ffff, 0);
        assert_eq!(bad.kind, InstructionKind::Invalid, "{}", bad.text);
        assert_eq!(bad.text, ".word 0xffffffff");
        assert_eq!(bad.len, 4);
    }

    #[test]
    fn x86_targets_count_from_the_next_instruction() {
        let call = decode(Arch::X86_64, &[0xe8, 0x10, 0, 0, 0], 0x1000);
        assert_eq!((call.len, call.kind), (5, InstructionKind::Call));
        assert_eq!(call.text, "call 0x1015");
        assert_eq!(call.target, Some(0x1015));

        let jmp = decode(Arch::X86_64, &[0xeb, 0xfe], 0x1000);
        assert_eq!(jmp.text, "jmp 0x1000");
        assert_eq!(jmp.kind, InstructionKind::Jump);

        assert_eq!(
            decode(Arch::X86_64, &[0x74, 0x05], 0).kind,
            InstructionKind::Branch
        );
        assert_eq!(
            decode(Arch::X86_64, &[0xc3], 0).kind,
            InstructionKind::Return
        );
        assert_eq!(
            decode(Arch::X86_64, &[0xff, 0xd0], 0).kind,
            InstructionKind::Call
        );
    }

    #[test]
    fn x86_rip_relative_operands_name_their_address() {
        // mov rax, qword [rip + 0x20]
        let mov = decode(Arch::X86_64, &[0x48, 0x8b, 0x05, 0x20, 0, 0, 0], 0x4000);
        assert_eq!(mov.kind, InstructionKind::Other);
        assert_eq!(mov.target, Some(0x4027));
        // An indirect call through a pc-relative slot is still a call.
        let call = decode(Arch::X86_64, &[0xff, 0x15, 0x10, 0, 0, 0], 0x4000);
        assert_eq!(call.kind, InstructionKind::Call);
        assert_eq!(call.target, Some(0x4016));
    }

    #[test]
    fn runs_and_backward_starts_line_up() {
        // push rbp; mov rbp, rsp; call +0x10; ret
        let code = [0x55, 0x48, 0x89, 0xe5, 0xe8, 0x10, 0, 0, 0, 0xc3];
        let run = decode_run(Arch::X86_64, &code, 0x100, 10);
        let addrs: Vec<u64> = run.iter().map(|(a, _)| *a).collect();
        assert_eq!(addrs, [0x100, 0x101, 0x104, 0x109]);

        // Two instructions before the ret at 0x109 start at the mov.
        assert_eq!(start_before(Arch::X86_64, &code[..9], 0x109, 2), 0x101);
        assert_eq!(start_before(Arch::X86_64, &code[..9], 0x109, 0), 0x109);
        // 0x06 is no instruction in 64-bit code: the start after it wins
        // over the earlier one that would have to show it as a byte.
        assert_eq!(
            start_before(Arch::X86_64, &[0x06, 0x90, 0x90], 0x103, 3),
            0x101
        );
        // What was lined up is decoded to its end, undecodable bytes too.
        assert_eq!(decode_run(Arch::X86_64, &[0x90, 0x06], 0x100, 9).len(), 1);
        let all = decode_all(Arch::X86_64, &[0x90, 0x06], 0x100);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].0, 0x101);
        assert_eq!(start_before(Arch::Aarch64, &[0; 16], 0x2010, 3), 0x2004);
        assert_eq!(start_before(Arch::Aarch64, &[0; 8], 0x2010, 3), 0x2008);
    }
}
