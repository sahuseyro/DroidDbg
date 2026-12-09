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
    let loads_pc = operands.split(['{', ',', ' ', '}']).any(|r| r == "pc");
    match mnemonic {
        "bl" | "blx" => InstructionKind::Call,
        "bx" if operands.trim() == "lr" => InstructionKind::Return,
        "b" | "bx" | "tbb" | "tbh" => InstructionKind::Jump,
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

#[cfg(test)]
mod tests {
    use super::*;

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
