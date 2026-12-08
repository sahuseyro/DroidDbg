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
    if target.is_none() {
        target = rip_relative(&raw, base);
    }
    Decoded {
        len,
        text,
        kind,
        target,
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
    let mut out = Vec::with_capacity(count.min(bytes.len()));
    let mut offset = 0usize;
    while out.len() < count && offset < bytes.len() {
        let rest = &bytes[offset..];
        if arch == Arch::Aarch64 && rest.len() < 4 {
            break;
        }
        let decoded = decode(arch, rest, addr + offset as u64);
        // A decode that failed where the buffer ends may just be cut short.
        if decoded.kind == InstructionKind::Invalid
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
            for start in 0..bytes.len() {
                let mut starts = Vec::new();
                let mut offset = start;
                while offset < bytes.len() {
                    starts.push(offset);
                    offset += decode(arch, &bytes[offset..], 0).len as usize;
                }
                if offset == bytes.len() {
                    let keep = starts.len().min(before);
                    return low + starts[starts.len() - keep] as u64;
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
        assert_eq!(start_before(Arch::Aarch64, &[0; 16], 0x2010, 3), 0x2004);
        assert_eq!(start_before(Arch::Aarch64, &[0; 8], 0x2010, 3), 0x2008);
    }
}
