//! Instruction decoding for 32-bit ARM code, which a 64-bit Android still
//! runs for apps built only for older phones.
//!
//! Such code comes in two encodings that a program switches between: ARM,
//! four bytes an instruction, and Thumb, two or four. Nothing in the bytes
//! says which; the caller has to know, from the lowest bit of a function's
//! address or from its symbol.

use droiddbg_proto::InstructionKind;
use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::InstDecoder;

use crate::disasm::{Decoded, Takes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Arm,
    Thumb,
}

impl Mode {
    /// What the processor adds to an instruction's address before it uses
    /// it as `pc`: the address of the instruction two further on.
    fn pc_ahead(self) -> u64 {
        match self {
            Mode::Arm => 8,
            Mode::Thumb => 4,
        }
    }
}

const CONDITIONS: [&str; 16] = [
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

fn classify(text: &str) -> InstructionKind {
    let (mnemonic, operands) = text.split_once(' ').unwrap_or((text, ""));
    // Thumb marks the width of some instructions: `b.w`, `bl.w`.
    let mnemonic = mnemonic.split('.').next().unwrap_or(mnemonic);
    // A call or a return made on a condition is one still: `blne`, and
    // `bxls lr`, which is how the functions that make system calls come
    // back. Only these are looked at, since `bls` is a jump on a
    // condition and not a call on one.
    let mnemonic = match mnemonic
        .len()
        .checked_sub(2)
        .map(|at| mnemonic.split_at(at))
    {
        Some((plain, condition))
            if CONDITIONS.contains(&condition)
                && matches!(
                    plain,
                    "bl" | "blx" | "bx" | "pop" | "ldm" | "ldmia" | "mov" | "ldr"
                ) =>
        {
            plain
        }
        _ => mnemonic,
    };
    let loads_pc = operands.split(['{', ',', ' ', '}']).any(|r| r == "pc");
    let into_pc = operands.trim_start().starts_with("pc,");
    match mnemonic {
        "bl" | "blx" => InstructionKind::Call,
        "bx" if operands.trim() == "lr" => InstructionKind::Return,
        "mov" if into_pc && operands.trim_end().ends_with("lr") => InstructionKind::Return,
        // The one register a function saved, taken back off the stack.
        "ldr" if into_pc && operands.contains("[sp]") => InstructionKind::Return,
        "b" | "bx" | "tbb" | "tbh" => InstructionKind::Jump,
        "mov" | "ldr" if into_pc => InstructionKind::Jump,
        "cbz" | "cbnz" => InstructionKind::Branch,
        // How a function that saved lr comes back.
        "pop" | "ldm" | "ldmia" if loads_pc => InstructionKind::Return,
        m => match m.strip_prefix('b') {
            Some(condition) if CONDITIONS.contains(&condition) => InstructionKind::Branch,
            _ => InstructionKind::Other,
        },
    }
}

/// A number as the decoder prints it, `0x10` or `-0x10`, added to `base`.
fn offset_from(base: u64, text: &str) -> Option<u64> {
    let (digits, negative) = match text.strip_prefix('-') {
        Some(rest) => (rest, true),
        None => (text, false),
    };
    let offset = u64::from_str_radix(digits.strip_prefix("0x")?, 16).ok()?;
    Some(if negative {
        base.wrapping_sub(offset)
    } else {
        base.wrapping_add(offset)
    })
}

/// The address a `[pc, 0x10]` operand names: where the compiler put a
/// constant the instruction loads. The processor rounds pc down to a word
/// for this.
fn pc_relative(text: &str, pc: u64) -> Option<u64> {
    let operand = &text[text.find("[pc, ")? + 5..];
    offset_from(pc & !3, &operand[..operand.find(']')?])
}

/// The address `adr` computes, and the instruction with that address in
/// place of the offset: the decoder prints `adr r0, 0x4` in Thumb and
/// `adr r0, pc, 0x4` in ARM.
fn adr(text: &str, pc: u64) -> Option<(String, u64)> {
    let (register, rest) = text.strip_prefix("adr ")?.split_once(", ")?;
    let offset = rest.strip_prefix("pc, ").unwrap_or(rest);
    let target = offset_from(pc & !3, offset)? & 0xffff_ffff;
    Some((format!("adr {register}, {target:#x}"), target))
}

/// The low `bits` of `value` as a signed number.
fn signed(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as i64
}

/// Where a branch with its destination in the instruction goes. Worked
/// out from the bits, as the decoder's own offsets count from a different
/// place for each form.
fn branch_target(mode: Mode, bytes: &[u8], addr: u64) -> Option<u64> {
    let pc = addr.wrapping_add(mode.pc_ahead());
    let to = |offset: i64| Some(pc.wrapping_add(offset as u64) & 0xffff_ffff);
    match mode {
        Mode::Arm => {
            let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
            let offset = signed(word & 0x00ff_ffff, 24) << 2;
            match (word >> 28, word & 0x0e00_0000) {
                // blx: also to Thumb code, which may start on a half word.
                (0xf, 0x0a00_0000) => to(offset + ((word >> 23) & 2) as i64),
                (0xf, _) => None,
                // b and bl, on any condition.
                (_, 0x0a00_0000) => to(offset),
                _ => None,
            }
        }
        Mode::Thumb => {
            let first = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?) as u32;
            match first >> 11 {
                // A branch on a condition; 14 and 15 mean something else.
                0b11010 | 0b11011 if (first >> 8) & 0xf < 14 => {
                    return to(signed(first & 0xff, 8) << 1)
                }
                0b11100 => return to(signed(first & 0x7ff, 11) << 1),
                _ => {}
            }
            // cbz and cbnz only go forward.
            if first & 0xf500 == 0xb100 {
                return to((((first >> 9) & 1) << 6 | ((first >> 3) & 0x1f) << 1) as i64);
            }
            if first >> 11 != 0b11110 {
                return None;
            }
            let second = u16::from_le_bytes(bytes.get(2..4)?.try_into().ok()?) as u32;
            if second & 0x8000 == 0 {
                return None;
            }
            let sign = (first >> 10) & 1;
            let (j1, j2) = ((second >> 13) & 1, (second >> 11) & 1);
            let low = second & 0x7ff;
            if second & 0x5000 == 0 {
                // On a condition, with a shorter reach. Other things
                // share these bits when the condition would be 14 or 15.
                if (first >> 6) & 0xf >= 14 {
                    return None;
                }
                let offset = sign << 20 | j2 << 19 | j1 << 18 | (first & 0x3f) << 12 | low << 1;
                return to(signed(offset, 21));
            }
            let (i1, i2) = (!(j1 ^ sign) & 1, !(j2 ^ sign) & 1);
            let offset = sign << 24 | i1 << 23 | i2 << 22 | (first & 0x3ff) << 12 | low << 1;
            let offset = signed(offset, 25);
            if second & 0x1000 == 0 {
                // blx to ARM code, which starts on a word.
                return Some((pc & !3).wrapping_add((offset & !3) as u64) & 0xffff_ffff);
            }
            to(offset)
        }
    }
}

/// `text` with the `$+0x10` the decoder printed replaced by `target`.
fn with_target(text: &str, target: u64) -> String {
    let Some(at) = text.find('$') else {
        return text.to_string();
    };
    let tail = &text[at + 1..];
    let end = tail
        .find(|c: char| !(c.is_ascii_hexdigit() || "+-x".contains(c)))
        .unwrap_or(tail.len());
    format!("{}{target:#x}{}", &text[..at], &tail[end..])
}

fn invalid(mode: Mode, bytes: &[u8]) -> Decoded {
    let (len, text) = match (mode, bytes) {
        (Mode::Arm, [a, b, c, d, ..]) => (
            4,
            format!(".word {:#010x}", u32::from_le_bytes([*a, *b, *c, *d])),
        ),
        // Its first half says how long a Thumb instruction is, known or
        // not: taking a long one for two short ones would put everything
        // after it out of step.
        (Mode::Thumb, [a, b, c, d, ..]) if long_thumb(u16::from_le_bytes([*a, *b]) as u32) => (
            4,
            format!(
                ".short {:#06x}, {:#06x}",
                u16::from_le_bytes([*a, *b]),
                u16::from_le_bytes([*c, *d])
            ),
        ),
        (Mode::Thumb, [a, b, ..]) => (2, format!(".short {:#06x}", u16::from_le_bytes([*a, *b]))),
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

/// Decodes the instruction at the start of `bytes`, which sit at `addr`.
pub fn decode(mode: Mode, bytes: &[u8], addr: u64) -> Decoded {
    let decoder = match mode {
        Mode::Arm => InstDecoder::armv7(),
        Mode::Thumb => InstDecoder::armv7_thumb(),
    };
    let Ok(inst) = decoder.decode(&mut U8Reader::new(bytes)) else {
        return invalid(mode, bytes);
    };
    let raw = inst.to_string();
    if raw.contains("invalid") {
        return invalid(mode, bytes);
    }
    let pc = addr.wrapping_add(mode.pc_ahead());
    let kind = classify(&raw);
    let (text, target, takes) = if let Some(target) = branch_target(mode, bytes, addr) {
        (with_target(&raw, target), Some(target), Takes::Nothing)
    } else if let Some((text, target)) = adr(&raw, pc) {
        (text, Some(target), Takes::Address)
    } else if let Some(target) = pc_relative(&raw, pc) {
        let takes = if raw.starts_with("ldr ") {
            Takes::Pointer
        } else {
            Takes::Nothing
        };
        (raw, Some(target & 0xffff_ffff), takes)
    } else {
        (raw, None, Takes::Nothing)
    };
    Decoded {
        len: inst.len().to_const() as u8,
        text,
        kind,
        target,
        takes,
    }
}

/// Whether what [`decode`] made of the instruction at the start of `bytes`
/// is not to be relied on for its text: the decoder knows the processor as
/// it was some years ago. It does not know vector and floating-point
/// instructions at all, and a few later ones it takes for older ones that
/// look alike. A caller with a fuller description of the processor at hand
/// asks that instead.
pub fn doubtful(mode: Mode, bytes: &[u8], decoded: &Decoded) -> bool {
    if decoded.kind == InstructionKind::Invalid {
        return true;
    }
    let mnemonic = decoded.text.split([' ', '.']).next().unwrap_or("");
    // What it could only read as an instruction for some coprocessor.
    if matches!(
        mnemonic.trim_end_matches('2'),
        "cdp" | "mcr" | "mrc" | "ldc" | "stc" | "mcrr" | "mrrc"
    ) {
        return true;
    }
    match mode {
        Mode::Arm => word(bytes, 0).is_some_and(|w| {
            // Loads and stores that take or give up exclusive hold of
            // memory, in the forms that also order it: read as the forms
            // that do not.
            w & 0x0f80_00f0 == 0x0180_0090 && (w >> 8) & 0xf != 0xf && w >> 28 != 0xf
        }),
        Mode::Thumb => match (half(bytes, 0), half(bytes, 2)) {
            (Some(first), Some(second)) => {
                // The same, printed without what they work on.
                (first & 0xffe0 == 0xe8c0 && second & 0x80 != 0)
                    // And a checksum step read as an addition.
                    || (first & 0xffe0 == 0xfac0 && second & 0xf0c0 == 0xf080)
            }
            _ => false,
        },
    }
}

/// Decodes up to `count` instructions from `bytes`, which start at `addr`.
pub fn decode_run(mode: Mode, bytes: &[u8], addr: u64, count: usize) -> Vec<(u64, Decoded)> {
    let mut out = Vec::with_capacity(count.min(bytes.len()));
    let mut offset = 0usize;
    let shortest = match mode {
        Mode::Arm => 4,
        Mode::Thumb => 2,
    };
    while out.len() < count && bytes.len() - offset >= shortest {
        let decoded = decode(mode, &bytes[offset..], addr + offset as u64);
        // A long instruction cut off by the end of the buffer.
        if decoded.kind == InstructionKind::Invalid && bytes.len() - offset < 4 && !out.is_empty() {
            break;
        }
        let len = decoded.len as usize;
        out.push((addr + offset as u64, decoded));
        offset += len;
    }
    out
}

/// Finds where to start decoding so that `before` instructions end exactly
/// at `addr`; `bytes` are the bytes directly below it. ARM code counts
/// back. Thumb code cannot be read backwards, so the earliest start whose
/// instructions line up with `addr` is taken.
pub fn start_before(mode: Mode, bytes: &[u8], addr: u64, before: usize) -> u64 {
    if before == 0 || bytes.is_empty() {
        return addr;
    }
    let low = addr - bytes.len() as u64;
    match mode {
        Mode::Arm => {
            let available = (bytes.len() / 4).min(before) as u64;
            addr.saturating_sub(available * 4).max(low)
        }
        Mode::Thumb => {
            for clean in [true, false] {
                for start in (bytes.len() % 2..bytes.len()).step_by(2) {
                    let mut starts = Vec::new();
                    let mut offset = start;
                    let mut valid = true;
                    while offset < bytes.len() {
                        let insn = decode(mode, &bytes[offset..], 0);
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

fn half(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as u32)
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Whether a Thumb instruction that starts with `first` is four bytes long.
fn long_thumb(first: u32) -> bool {
    matches!(first >> 11, 0b11101..=0b11111)
}

/// The instruction a software breakpoint replaces the one at the start of
/// `code` with: an undefined one the kernel reports as a breakpoint. In
/// Thumb code it is as long as what it replaces, so that a run of
/// instructions made conditional together stays in step.
pub fn trap(mode: Mode, code: &[u8]) -> &'static [u8] {
    match mode {
        Mode::Arm => &[0xf0, 0x01, 0xf0, 0xe7],
        Mode::Thumb if half(code, 0).is_some_and(long_thumb) => &[0xf0, 0xf7, 0x00, 0xa0],
        Mode::Thumb => &[0x01, 0xde],
    }
}

/// Whether the instruction at the start of `bytes` enters the kernel.
pub fn is_syscall(mode: Mode, bytes: &[u8]) -> bool {
    match mode {
        // svc, on any condition but "never".
        Mode::Arm => {
            word(bytes, 0).is_some_and(|w| w & 0x0f00_0000 == 0x0f00_0000 && w >> 28 != 15)
        }
        Mode::Thumb => half(bytes, 0).is_some_and(|h| h & 0xff00 == 0xdf00),
    }
}

/// Which encoding code without a symbol is more likely in. Nearly every
/// ARM instruction runs always, which its top four bits say; a run of
/// Thumb instructions seldom has those bits in those places.
pub fn guess(code: &[u8]) -> Mode {
    let words = code.chunks_exact(4).take(4);
    let total = words.len();
    let always = words.filter(|w| w[3] >> 4 == 0xe).count();
    if total > 0 && always * 4 >= total * 3 {
        Mode::Arm
    } else {
        Mode::Thumb
    }
}

/// Where the stub at `addr` takes the address it jumps to from, if `code`
/// read there is one of the stubs a linker makes for calling a function of
/// another file. They are ARM code of a few fixed shapes, with or without
/// a step from Thumb in front.
pub fn stub_slot(code: &[u8], addr: u64) -> Option<u64> {
    // `bx pc; nop`, which goes on in ARM at the next word.
    if code.starts_with(&[0x78, 0x47, 0xc0, 0x46]) {
        return stub_slot(&code[4..], addr + 4);
    }
    let w: Vec<u32> = code
        .chunks_exact(4)
        .take(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        .collect();
    // A number an instruction holds as eight bits turned to their place.
    let turned = |insn: u32| (insn & 0xff).rotate_right((insn >> 8 & 0xf) * 2) as u64;
    let pc = addr + 8;
    match w.as_slice() {
        // add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!
        [a, b, c, ..]
            if a & 0xffff_f000 == 0xe28f_c000
                && b & 0xffff_f000 == 0xe28c_c000
                && c & 0xffff_f000 == 0xe5bc_f000 =>
        {
            Some((pc + turned(*a) + turned(*b) + (c & 0xfff) as u64) & 0xffff_ffff)
        }
        // ldr ip, [pc, #4]; add ip, ip, pc; ldr pc, [ip]; and how far
        [0xe59f_c004, 0xe08c_c00f, 0xe59c_f000, far] => {
            Some((*far as u64 + addr + 12) & 0xffff_ffff)
        }
        _ => None,
    }
}

/// Whether `addr`, as a pointer with its lowest bit saying Thumb, is where
/// a call returns to: the instruction just before it is a call.
pub fn follows_call(addr: u64, read: &dyn Fn(u64, &mut [u8]) -> bool) -> bool {
    let mut before = [0u8; 4];
    let Some(start) = (addr & !1).checked_sub(4) else {
        return false;
    };
    if !read(start, &mut before) {
        return false;
    }
    if addr & 1 == 0 {
        let word = u32::from_le_bytes(before);
        // bl on a condition, blx to an address, blx to a register.
        return (word & 0x0f00_0000 == 0x0b00_0000 && word >> 28 != 15)
            || word & 0xfe00_0000 == 0xfa00_0000
            || word & 0x0fff_fff0 == 0x012f_ff30;
    }
    let (first, second) = (
        u16::from_le_bytes([before[0], before[1]]) as u32,
        u16::from_le_bytes([before[2], before[3]]) as u32,
    );
    // bl or blx to an address, four bytes; blx to a register, two.
    (first >> 11 == 0b11110 && second & 0xc000 == 0xc000) || second & 0xff87 == 0x4780
}

/// Where the call that returns to `addr` goes, if the call itself says:
/// `addr` is a pointer with its lowest bit saying Thumb, and one that
/// [`follows_call`]. `None` for a call through a register.
pub fn call_target(addr: u64, read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<u64> {
    let mut before = [0u8; 4];
    let start = (addr & !1).checked_sub(4)?;
    if !read(start, &mut before) {
        return None;
    }
    if addr & 1 == 0 {
        return branch_target(Mode::Arm, &before, start);
    }
    // The two bytes before a short call through a register can look like
    // the start of a long one; then where it would go is not code, or not
    // the start of anything, and no harm comes of it.
    match half(&before, 0) {
        Some(first) if first >> 11 == 0b11110 => branch_target(Mode::Thumb, &before, start),
        _ => None,
    }
}

/// The 32-bit number a Thumb instruction spells in twelve bits.
fn thumb_immediate(bits: u32) -> u32 {
    let low = bits & 0xff;
    if bits >> 10 == 0 {
        return match (bits >> 8) & 3 {
            0 => low,
            1 => low << 16 | low,
            2 => low << 24 | low << 8,
            _ => low << 24 | low << 16 | low << 8 | low,
        };
    }
    (0x80 | (low & 0x7f)).rotate_right(bits >> 7)
}

/// What the instructions in `code`, a function's first ones up to where
/// it now stands, have put on the stack: a word for each four bytes from
/// the stack pointer up, the register saved there or `None` for room that
/// was only made. Nothing when the instructions are not all there, or one
/// of them jumps, or moves the stack pointer in a way not followed here:
/// then this cannot be told from reading straight through.
pub fn saved_at_start(mode: Mode, code: &[u8]) -> Option<Vec<Option<usize>>> {
    let mut stack: Vec<Option<usize>> = Vec::new();
    let push = |stack: &mut Vec<Option<usize>>, registers: u32| {
        let saved = (0..16).filter(|r| registers >> r & 1 == 1).map(Some);
        drop(stack.splice(0..0, saved));
    };
    let room = |stack: &mut Vec<Option<usize>>, bytes: u32| {
        if bytes % 4 != 0 || bytes > 0x10000 {
            return None;
        }
        drop(stack.splice(0..0, std::iter::repeat(None).take(bytes as usize / 4)));
        Some(())
    };
    let mut at = 0;
    while at < code.len() {
        match mode {
            Mode::Arm => {
                let w = word(code, at)?;
                at += 4;
                let always = w >> 28 == 0xe;
                if w & 0xffff_0000 == 0xe92d_0000 {
                    push(&mut stack, w & 0xffff);
                } else if w & 0xffff_0fff == 0xe52d_0004 {
                    push(&mut stack, 1 << ((w >> 12) & 0xf));
                } else if w & 0xffff_f000 == 0xe24d_d000 {
                    room(&mut stack, (w & 0xff).rotate_right(2 * ((w >> 8) & 0xf)))?;
                } else if always && w & 0x0fbf_0e00 == 0x0d2d_0a00 {
                    // Floating point registers, pushed.
                    room(&mut stack, (w & 0xff) * 4)?;
                } else {
                    let class = (w >> 25) & 7;
                    let (to, base) = ((w >> 12) & 0xf, (w >> 16) & 0xf);
                    let writes_back = w & 1 << 21 != 0 || w & 1 << 24 == 0;
                    let stops = match class {
                        // Arithmetic and moves, and jumps through a register.
                        0 | 1 => {
                            matches!(w & 0x0fff_ffd0, 0x012f_ff10)
                                || (matches!(to, 13 | 15) && (w >> 23) & 3 != 2)
                        }
                        // One register read or written.
                        2 | 3 => (base == 13 && writes_back) || (to == 15 && w & 1 << 20 != 0),
                        // Several.
                        4 => (base == 13 && w & 1 << 21 != 0) || (w & 0x0010_8000 == 0x0010_8000),
                        5 => true,
                        // Floating point registers taken back off.
                        6 => base == 13 && w & 1 << 21 != 0,
                        _ => false,
                    };
                    if stops {
                        return None;
                    }
                }
            }
            Mode::Thumb => {
                let first = half(code, at)?;
                if !long_thumb(first) {
                    at += 2;
                    if first & 0xfe00 == 0xb400 {
                        push(&mut stack, (first & 0xff) | (first & 0x100) << 6);
                    } else if first & 0xff80 == 0xb080 {
                        room(&mut stack, (first & 0x7f) * 4)?;
                    } else {
                        let stops = first & 0xfe00 == 0xbc00
                            || first & 0xff80 == 0xb000
                            // A jump, on a condition or not; 0xdf is a
                            // system call, which comes back.
                            || (first & 0xf000 == 0xd000 && first >> 8 != 0xdf)
                            || first & 0xf800 == 0xe000
                            || first & 0xff00 == 0x4700
                            || first & 0xf500 == 0xb100
                            // add and mov into sp or pc.
                            || (first & 0xfd00 == 0x4400 && matches!(first & 0x87, 0x85 | 0x87));
                        if stops {
                            return None;
                        }
                    }
                    continue;
                }
                let second = half(code, at + 2)?;
                at += 4;
                let to = (second >> 8) & 0xf;
                if first == 0xe92d {
                    push(&mut stack, second & 0x5fff);
                } else if first == 0xf84d && second & 0x0fff == 0x0d04 {
                    push(&mut stack, 1 << (second >> 12));
                } else if first & 0xfbef == 0xf1ad && second & 0x8f00 == 0x0d00 {
                    let bits = (first >> 10 & 1) << 11 | (second >> 12 & 7) << 8 | (second & 0xff);
                    room(&mut stack, thumb_immediate(bits))?;
                } else if first & 0xfbff == 0xf2ad && second & 0x8f00 == 0x0d00 {
                    let bits = (first >> 10 & 1) << 11 | (second >> 12 & 7) << 8 | (second & 0xff);
                    room(&mut stack, bits)?;
                } else if first & 0xffbf == 0xed2d && second & 0x0e00 == 0x0a00 {
                    room(&mut stack, (second & 0xff) * 4)?;
                } else {
                    let stops = (first & 0xf800 == 0xf000 && second & 0x8000 != 0)
                        // Several registers read or written with sp moved,
                        // and jumps through a table.
                        || (first & 0xfe4f == 0xe80d && first & 0x20 != 0)
                        || first & 0xfff0 == 0xe8d0 && second & 0xffe0 == 0xf000
                        // Arithmetic into sp.
                        || (first & 0xf800 == 0xf000 && second & 0x8000 == 0 && to == 13)
                        || (first & 0xfe00 == 0xea00 && to == 13)
                        // A read into pc, or one that moves sp.
                        || (first & 0xfe50 == 0xf850 && second >> 12 == 15)
                        || (first & 0xff0f == 0xf80d && second & 0x0900 == 0x0900);
                    if stops {
                        return None;
                    }
                }
            }
        }
    }
    Some(stack)
}

/// The calls a stopped 32-bit thread is inside, innermost first, each as
/// where it runs and the stack pointer there. Beyond the innermost, which
/// the registers give, these are the words on the stack that point to
/// just after a call: 32-bit code has no chain of frames to follow, so a
/// word left over from an earlier call can show up as one too many.
///
/// `fits` is asked about each such word whose call says where it goes:
/// given where the frame found before it is running, and that
/// destination, whether the one can have been called by the other.
pub fn backtrace(
    pc: u64,
    sp: u64,
    lr: u64,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
    is_code: &dyn Fn(u64) -> bool,
    fits: &mut dyn FnMut(u64, u64) -> bool,
    max: usize,
) -> Vec<(u64, u64)> {
    /// How far up the stack to look, in words.
    const REACH: u64 = 4096;
    let mut returns = |word: u64, inside: u64| {
        is_code(word & !1)
            && follows_call(word, read)
            && call_target(word, read).map_or(true, |to| fits(inside, to))
    };
    let mut frames = vec![(pc, sp)];
    if returns(lr, pc) {
        frames.push((lr & !1, sp));
    }
    for index in 0..REACH {
        if frames.len() >= max {
            break;
        }
        let at = sp + index * 4;
        let mut word = [0u8; 4];
        if !read(at, &mut word) {
            break;
        }
        let word = u32::from_le_bytes(word) as u64;
        // What the link register already gave is not given twice in a row.
        let last = frames.last().map_or(pc, |f| f.0);
        if last != word & !1 && returns(word, last) {
            frames.push((word & !1, at + 4));
        }
    }
    frames.truncate(max.max(1));
    frames
}

/// The longest load-exclusive to store-exclusive sequence looked for.
const ATOMIC_SEQUENCE_MAX: usize = 16;

/// How many bytes [`atomic_sequence_exits`] wants to see.
pub const ATOMIC_SEQUENCE_BYTES: usize = (ATOMIC_SEQUENCE_MAX + 1) * 4;

/// Whether the instruction at the start of `bytes` loads or stores
/// exclusively: `Some(true)` for a load, `Some(false)` for a store.
fn exclusive(mode: Mode, bytes: &[u8]) -> Option<bool> {
    match mode {
        Mode::Arm => {
            let w = word(bytes, 0)?;
            // ldrex and strex, and their byte, half and double forms.
            match w & 0x0f90_0ff0 {
                0x0190_0f90 => Some(true),
                0x0180_0f90 => Some(false),
                _ => None,
            }
        }
        Mode::Thumb => {
            let (first, second) = (half(bytes, 0)?, half(bytes, 2)?);
            let sized = matches!((second >> 4) & 0xf, 4 | 5 | 7);
            match first & 0xfff0 {
                0xe850 => Some(true),
                0xe840 => Some(false),
                0xe8d0 if sized => Some(true),
                0xe8c0 if sized => Some(false),
                _ => None,
            }
        }
    }
}

/// If `bytes`, which start at `addr`, begin a load-exclusive to
/// store-exclusive sequence, returns every address it can leave through:
/// the instruction after the store, and where branches lead out of it.
/// Such a sequence cannot be single-stepped: each step drops the
/// reservation, the store fails and the code tries again for ever.
pub fn atomic_sequence_exits(mode: Mode, bytes: &[u8], addr: u64) -> Option<Vec<u64>> {
    if !exclusive(mode, bytes)? {
        return None;
    }
    let mut targets = Vec::new();
    let mut offset = decode(mode, bytes, addr).len as usize;
    for _ in 0..ATOMIC_SEQUENCE_MAX {
        let rest = bytes.get(offset..)?;
        let at = addr + offset as u64;
        let insn = decode(mode, rest, at);
        if exclusive(mode, rest) == Some(false) {
            let end = at + insn.len as u64;
            let mut exits = vec![end];
            for target in targets {
                if !(addr..end).contains(&target) && !exits.contains(&target) {
                    exits.push(target);
                }
            }
            return Some(exits);
        }
        match insn.kind {
            InstructionKind::Other => {}
            InstructionKind::Branch => targets.push(insn.target?),
            // Not a sequence a compiler writes; leave it to a plain step.
            _ => return None,
        }
        offset += insn.len as usize;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stub_says_where_it_takes_its_target_from() {
        // As the linker of the Android NDK made it, for `puts`, whose
        // address the loader was to put at 0x24f0.
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let stub = words(&[0xe28f_c600, 0xe28c_ca01, 0xe5bc_f0e8, 0xd4d4_d4d4]);
        assert_eq!(stub_slot(&stub, 0x1400), Some(0x24f0));
        // The same reached from Thumb.
        let mut stepped = vec![0x78, 0x47, 0xc0, 0x46];
        stepped.extend_from_slice(&stub);
        assert_eq!(stub_slot(&stepped, 0x13fc), Some(0x24f0));
        // And the long kind, with how far it is in a word of its own.
        let long = words(&[0xe59f_c004, 0xe08c_c00f, 0xe59c_f000, 0x0000_1000]);
        assert_eq!(stub_slot(&long, 0x2000), Some(0x300c));
        // A function is not a stub.
        let function = words(&[0xe92d_4c70, 0xe28d_b010, 0xe351_0001, 0xba00_0009]);
        assert_eq!(stub_slot(&function, 0x1_0000), None);
    }

    #[test]
    fn an_instruction_it_does_not_know_keeps_its_length() {
        // vmov.i32 q8, #0, then mov r5, r0: the first is four bytes long,
        // and taken for two it would have what follows read from its
        // second half.
        let code: Vec<u8> = [0xefc0u16, 0x0050, 0x4605]
            .iter()
            .flat_map(|half| half.to_le_bytes())
            .collect();
        let run = decode_run(Mode::Thumb, &code, 0x1000, 8);
        assert_eq!(run.len(), 2);
        assert_eq!(run[0].1.len, 4);
        assert_eq!(run[0].1.kind, InstructionKind::Invalid);
        assert_eq!(run[0].1.text, ".short 0xefc0, 0x0050");
        assert_eq!((run[1].0, run[1].1.text.as_str()), (0x1004, "mov r5, r0"));
        // A short one it does not know is still short.
        assert_eq!(thumb(&[0xde01]).len, 2);
    }

    #[test]
    fn what_it_reads_wrongly_is_known_to_be_in_doubt() {
        let doubt = |mode, bytes: &[u8]| doubtful(mode, bytes, &decode(mode, bytes, 0x1000));
        let arm = |word: u32| doubt(Mode::Arm, &word.to_le_bytes());
        let thumb = |halves: [u16; 2]| {
            let bytes: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
            doubt(Mode::Thumb, &bytes)
        };
        // vmov.i32 q8, #0 and vldr d0, [r0, #8]: not known at all.
        assert!(arm(0xf2c0_0050) && arm(0xed90_0b02));
        assert!(thumb([0xefc0, 0x0050]) && thumb([0xed90, 0x0b02]));
        // vmaxnm.f32 s0, s1, s2, read as work for a coprocessor.
        assert!(arm(0xfe80_0a81));
        // stlex r3, r2, [r0] and lda r1, [r0], read as strex and ldrex
        // or without what they work on.
        assert!(arm(0xe180_3e92) && arm(0xe190_1c9f));
        assert!(thumb([0xe8c0, 0x2fe3]) && thumb([0xe8d0, 0x1faf]));
        // crc32b r0, r1, r2, read as qadd.
        assert!(thumb([0xfac1, 0xf082]));
        // What it reads rightly: strex, ldrex, a table jump, an addition.
        assert!(!arm(0xe180_3f92) && !arm(0xe190_1f9f) && !arm(0xe080_0001));
        assert!(!thumb([0xe840, 0x2300]) && !thumb([0xe8d0, 0xf001]));
        assert!(!thumb([0xfa81, 0xf082]) && !thumb([0x4605, 0x460c]));
    }

    #[test]
    fn a_breakpoint_is_as_long_as_what_it_replaces() {
        assert_eq!(trap(Mode::Arm, &[0; 4]).len(), 4);
        // push {r7, lr} is two bytes; push.w {r4-r11, lr} is four.
        assert_eq!(trap(Mode::Thumb, &[0x80, 0xb5]), &[0x01, 0xde]);
        assert_eq!(trap(Mode::Thumb, &[0x2d, 0xe9, 0xf0, 0x4f]).len(), 4);
    }

    #[test]
    fn what_a_function_has_saved_is_read_from_its_start() {
        let arm =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let thumb =
            |halves: &[u16]| -> Vec<u8> { halves.iter().flat_map(|h| h.to_le_bytes()).collect() };

        // How bionic makes a system call of more than four arguments:
        // mov ip, sp; push {r4-r7}; ldm ip, {r4-r6}; ldr r7, [pc, #20]; svc 0.
        let call = arm(&[
            0xe1a0_c00d,
            0xe92d_00f0,
            0xe89c_0070,
            0xe59f_7014,
            0xef00_0000,
        ]);
        assert_eq!(
            saved_at_start(Mode::Arm, &call),
            Some(vec![Some(4), Some(5), Some(6), Some(7)])
        );
        assert_eq!(saved_at_start(Mode::Arm, &call[..4]), Some(vec![]));
        // Once it has taken them back off, or called something, reading
        // straight through says nothing.
        assert_eq!(
            saved_at_start(Mode::Arm, &arm(&[0xe92d_00f0, 0xe8bd_00f0])),
            None
        );
        assert_eq!(
            saved_at_start(Mode::Arm, &arm(&[0xe92d_4800, 0xeb00_000a])),
            None
        );
        // push {r11, lr}; sub sp, sp, #16.
        assert_eq!(
            saved_at_start(Mode::Arm, &arm(&[0xe92d_4800, 0xe24d_d010])),
            Some(vec![None, None, None, None, Some(11), Some(14)])
        );

        // push {r4, r5, r7, lr}; add r7, sp, #8; sub sp, #8.
        assert_eq!(
            saved_at_start(Mode::Thumb, &thumb(&[0xb5b0, 0xaf02, 0xb082])),
            Some(vec![None, None, Some(4), Some(5), Some(7), Some(14)])
        );
        // push.w {r4-r11, lr}; sub.w sp, sp, #260.
        let wide = saved_at_start(Mode::Thumb, &thumb(&[0xe92d, 0x4ff0, 0xf5ad, 0x7d82])).unwrap();
        assert_eq!(wide.len(), 65 + 9);
        assert_eq!(wide[65..67], [Some(4), Some(5)]);
        assert_eq!(
            saved_at_start(Mode::Thumb, &thumb(&[0xb580, 0xf000, 0xf801])),
            None
        );
        assert_eq!(saved_at_start(Mode::Thumb, &thumb(&[0xb580, 0xbd80])), None);
    }

    #[test]
    fn calls_and_returns_on_a_condition_are_calls_and_returns() {
        let kind = |word: u32| {
            let insn = decode(Mode::Arm, &word.to_le_bytes(), 0x1000);
            (insn.kind, insn.text)
        };
        // bxls lr, popeq {r4, pc}, mov pc, lr, ldr pc, [sp], #4.
        for word in [0x912f_ff1e, 0x08bd_8010, 0xe1a0_f00e, 0xe49d_f004] {
            assert_eq!(kind(word).0, InstructionKind::Return, "{:?}", kind(word));
        }
        // blne, blxne r3.
        for word in [0x1b00_000a, 0x112f_ff33] {
            assert_eq!(kind(word).0, InstructionKind::Call, "{:?}", kind(word));
        }
        // bls and ble only jump; bx r3 and ldr pc, [ip, #8]! go elsewhere.
        for word in [0x9a00_0001, 0xda00_0001] {
            assert_eq!(kind(word).0, InstructionKind::Branch, "{:?}", kind(word));
        }
        for word in [0xe12f_ff13, 0xe5bc_f008] {
            assert_eq!(kind(word).0, InstructionKind::Jump, "{:?}", kind(word));
        }
    }

    #[test]
    fn a_call_says_where_it_goes_unless_it_is_through_a_register() {
        let code: Vec<u8> = [0xeb00_000au32, 0xe12f_ff33]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let read = |addr: u64, buf: &mut [u8]| {
            let at = (addr - 0x1000) as usize;
            code.get(at..at + buf.len())
                .map(|bytes| buf.copy_from_slice(bytes))
                .is_some()
        };
        assert!(follows_call(0x1004, &read));
        assert_eq!(call_target(0x1004, &read), Some(0x1030));
        assert!(follows_call(0x1008, &read));
        assert_eq!(call_target(0x1008, &read), None);
    }

    #[test]
    fn system_calls_and_encodings_are_told_apart() {
        // svc 0 in each encoding.
        assert!(is_syscall(Mode::Arm, &0xef00_0000u32.to_le_bytes()));
        assert!(!is_syscall(Mode::Arm, &0xe92d_4bf0u32.to_le_bytes()));
        assert!(is_syscall(Mode::Thumb, &[0x00, 0xdf]));
        assert!(!is_syscall(Mode::Thumb, &[0x80, 0xb5]));

        // push; mov; bl; add as ARM, and the Thumb function of the tests.
        let arm: Vec<u8> = [0xe92d_4800u32, 0xe1a0_b00d, 0xeb00_000a, 0xe280_0002]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        assert_eq!(guess(&arm), Mode::Arm);
        let thumb: Vec<u8> = [
            0xeb00u16, 0x0040, 0x3001, 0x4770, 0xb580, 0xf000, 0xf801, 0xbd80,
        ]
        .iter()
        .flat_map(|h| h.to_le_bytes())
        .collect();
        assert_eq!(guess(&thumb), Mode::Thumb);
    }

    #[test]
    fn the_stack_is_searched_for_where_calls_return_to() {
        // Code at 0x1000: a Thumb bl.w (4 bytes) then a 2-byte instruction;
        // at 0x2000: an ARM bl. A stack at 0x8000.
        let mut memory = std::collections::BTreeMap::new();
        let mut put = |addr: u64, bytes: &[u8]| {
            for (i, b) in bytes.iter().enumerate() {
                memory.insert(addr + i as u64, *b);
            }
        };
        put(0x1000, &[0x00, 0xf0, 0x01, 0xf8, 0x80, 0xbd]);
        put(0x2000, &0xeb00_000au32.to_le_bytes());
        put(0x2004, &0xe280_0002u32.to_le_bytes());
        let stack: [u32; 6] = [7, 0x1005, 0x1003, 0x9999, 0x2004, 0];
        for (i, word) in stack.iter().enumerate() {
            put(0x8000 + i as u64 * 4, &word.to_le_bytes());
        }
        let read = |addr: u64, buf: &mut [u8]| {
            buf.iter_mut()
                .enumerate()
                .all(|(i, b)| memory.get(&(addr + i as u64)).map(|v| *b = *v).is_some())
        };
        let is_code = |addr: u64| (0x1000..0x3000).contains(&addr);

        // Just after the Thumb call, and just after the ARM one; 0x1003
        // points into code but not to after a call, 7 and 0x9999 to none.
        assert!(follows_call(0x1005, &read));
        assert!(!follows_call(0x1003, &read));
        assert!(follows_call(0x2004, &read));
        let mut any = |_: u64, _: u64| true;
        let frames = backtrace(0x1100, 0x8000, 0, &read, &is_code, &mut any, 16);
        assert_eq!(
            frames,
            [(0x1100, 0x8000), (0x1004, 0x8008), (0x2004, 0x8014)]
        );
        // A link register that holds a return address comes second, once.
        let frames = backtrace(0x1100, 0x8000, 0x1005, &read, &is_code, &mut any, 2);
        assert_eq!(frames, [(0x1100, 0x8000), (0x1004, 0x8000)]);
        // A call that goes somewhere the frame before it is not running
        // was left there by an earlier one. The Thumb call goes to 0x1006,
        // the ARM one to 0x2030.
        let mut asked = Vec::new();
        let mut fits = |inside: u64, to: u64| {
            asked.push((inside, to));
            to != 0x1006
        };
        let frames = backtrace(0x1100, 0x8000, 0, &read, &is_code, &mut fits, 16);
        assert_eq!(frames, [(0x1100, 0x8000), (0x2004, 0x8014)]);
        assert_eq!(asked, [(0x1100, 0x1006), (0x1100, 0x2030)]);
    }

    #[test]
    fn an_atomic_sequence_is_run_to_where_it_leaves() {
        // ldrex r1, [r0]; add r1, r1, #1; strex r2, r1, [r0]; cmp r2, #0; bne
        let add: Vec<u8> = [
            0xe190_1f9fu32,
            0xe281_1001,
            0xe180_2f91,
            0xe352_0000,
            0x1aff_fffa,
        ]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
        assert_eq!(
            atomic_sequence_exits(Mode::Arm, &add, 0x1000),
            Some(vec![0x100c])
        );
        // The same in Thumb: ldrex r1, [r0]; adds r1, #1; strex r2, r1, [r0]
        let add: Vec<u8> = [0xe850u16, 0x1f00, 0x3101, 0xe840, 0x1200, 0x2a00]
            .iter()
            .flat_map(|h| h.to_le_bytes())
            .collect();
        assert_eq!(
            atomic_sequence_exits(Mode::Thumb, &add, 0x1000),
            Some(vec![0x100a])
        );
        // What starts with something else is stepped as usual.
        assert_eq!(atomic_sequence_exits(Mode::Arm, &add[4..], 0x1000), None);
    }

    fn arm(word: u32) -> Decoded {
        decode(Mode::Arm, &word.to_le_bytes(), 0x1000)
    }

    fn thumb(halves: &[u16]) -> Decoded {
        let bytes: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
        decode(Mode::Thumb, &bytes, 0x1000)
    }

    fn seen(insn: &Decoded) -> (&str, InstructionKind, Option<u64>) {
        (insn.text.as_str(), insn.kind, insn.target)
    }

    #[test]
    fn arm_code_is_read_as_arm() {
        use InstructionKind::*;
        // What an AArch64 decoder made `subs x26, x26, x0, lsl #56` of.
        assert_eq!(seen(&arm(0xeb00_e35a)), ("bl 0x39d70", Call, Some(0x39d70)));
        assert_eq!(
            seen(&arm(0xe92d_4bf0)),
            ("push {r4, r5, r6, r7, r8, sb, fp, lr}", Other, None)
        );
        assert_eq!(seen(&arm(0xe12f_ff1e)), ("bx lr", Return, None));
        assert_eq!(arm(0xe8bd_8bf0).kind, Return);
        assert_eq!(
            seen(&arm(0x0a00_0001)),
            ("beq 0x100c", Branch, Some(0x100c))
        );
        // A branch back: b . - 8
        assert_eq!(arm(0xeaff_fffc).target, Some(0xff8));
    }

    #[test]
    fn thumb_code_is_read_as_thumb() {
        use InstructionKind::*;
        assert_eq!(seen(&thumb(&[0xb580])), ("push {r7, lr}", Other, None));
        assert_eq!(thumb(&[0xb580]).len, 2);
        assert_eq!(seen(&thumb(&[0xbd80])), ("pop {r7, pc}", Return, None));
        assert_eq!(
            seen(&thumb(&[0xd000])),
            ("beq 0x1004", Branch, Some(0x1004))
        );
        assert_eq!(seen(&thumb(&[0xe000])), ("b 0x1004", Jump, Some(0x1004)));
        assert_eq!(
            seen(&thumb(&[0xb108])),
            ("cbz r0, 0x1006", Branch, Some(0x1006))
        );
        let bl = thumb(&[0xf000, 0xf801]);
        assert_eq!(
            (seen(&bl), bl.len),
            (("bl.w 0x1006", Call, Some(0x1006)), 4)
        );
        assert_eq!(
            seen(&thumb(&[0xf000, 0xb802])),
            ("b.w 0x1008", Jump, Some(0x1008))
        );
        // blx goes to ARM code, on a word boundary, here backwards.
        assert_eq!(thumb(&[0xf7ff, 0xeffe]).target, Some(0x1000));
    }

    #[test]
    fn constants_beside_the_code_are_found() {
        let load = arm(0xe59f_0004);
        assert_eq!((load.target, load.takes), (Some(0x100c), Takes::Pointer));
        let load = thumb(&[0x4801]);
        assert_eq!((load.target, load.takes), (Some(0x1008), Takes::Pointer));
        let address = thumb(&[0xa001]);
        assert_eq!(address.text, "adr r0, 0x1008");
        assert_eq!(address.takes, Takes::Address);
        assert_eq!(arm(0xe28f_0000).text, "adr r0, 0x1008");
    }

    #[test]
    fn a_listing_lines_up_with_where_it_was_asked_for() {
        // push {r7, lr}; bl.w; pop {r7, pc}
        let code: Vec<u8> = [0xb580u16, 0xf000, 0xf801, 0xbd80]
            .iter()
            .flat_map(|h| h.to_le_bytes())
            .collect();
        let run = decode_run(Mode::Thumb, &code, 0x2000, 8);
        let starts: Vec<u64> = run.iter().map(|(at, _)| *at).collect();
        assert_eq!(starts, [0x2000, 0x2002, 0x2006]);
        // Two instructions before the pop: the push and the long bl.
        assert_eq!(start_before(Mode::Thumb, &code[..6], 0x2006, 2), 0x2000);
        assert_eq!(start_before(Mode::Thumb, &code[..6], 0x2006, 1), 0x2002);
        assert_eq!(start_before(Mode::Arm, &[0; 8], 0x2008, 1), 0x2004);
        // What is no instruction still takes its place in the listing.
        assert_eq!(arm(0xffff_ffff).kind, InstructionKind::Invalid);
    }
}
