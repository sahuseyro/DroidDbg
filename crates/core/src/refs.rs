//! Finding what refers to an address.
//!
//! Code refers to an address by calling it, jumping to it, or computing it
//! relative to the program counter. All of that can be read off the
//! instruction bytes, so executable memory is searched without a full
//! disassembly, which would be far too slow for the hundreds of megabytes
//! of code an Android app maps. Memory refers to an address by holding it
//! as a pointer, which is an ordinary byte search.

use droiddbg_proto::{MapRegion, RefKind};

use crate::disasm::Arch;
use crate::mem::ProcMem;
use crate::scan::{scan, ScanOptions};
use crate::{procfs, Result};

const CHUNK: usize = 1 << 20;
const PAGE: u64 = 4096;
/// Bytes read beyond a chunk so an instruction pair or an operand that
/// straddles its end is still seen whole.
const LOOKAHEAD: usize = 16;

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// The reference the aarch64 instruction `word` at `pc` makes, given the
/// instruction after it, to tell what an `adrp` builds.
fn aarch64_ref(word: u32, next: Option<u32>, pc: u64) -> Option<(u64, RefKind)> {
    let rel = |imm: u64, bits: u32| pc.wrapping_add((sign_extend(imm, bits) << 2) as u64);
    let w = word as u64;
    // b, bl
    if word & 0x7c00_0000 == 0x1400_0000 {
        let kind = if word >> 31 == 1 {
            RefKind::Call
        } else {
            RefKind::Jump
        };
        return Some((rel(w & 0x03ff_ffff, 26), kind));
    }
    // b.cond, cbz, cbnz
    if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
        return Some((rel((w >> 5) & 0x7_ffff, 19), RefKind::Branch));
    }
    // tbz, tbnz
    if word & 0x7e00_0000 == 0x3600_0000 {
        return Some((rel((w >> 5) & 0x3fff, 14), RefKind::Branch));
    }
    // ldr (literal), all its forms
    if word & 0x3b00_0000 == 0x1800_0000 {
        return Some((rel((w >> 5) & 0x7_ffff, 19), RefKind::Address));
    }
    if word & 0x1f00_0000 == 0x1000_0000 {
        let imm = sign_extend(((w >> 5) & 0x7_ffff) << 2 | (w >> 29) & 3, 21);
        // adr
        if word >> 31 == 0 {
            return Some((pc.wrapping_add(imm as u64), RefKind::Address));
        }
        // adrp gives a page; the instruction after adds the rest.
        let page = (pc & !0xfff).wrapping_add((imm << 12) as u64);
        let reg = word & 31;
        let next = next?;
        let base = (next >> 5) & 31;
        let imm12 = ((next >> 10) & 0xfff) as u64;
        // add xN, xN, #imm
        if next & 0xffc0_0000 == 0x9100_0000 && base == reg {
            return Some((page + imm12, RefKind::Address));
        }
        // ldr / str with an unsigned offset, scaled by the access size
        if next & 0x3b00_0000 == 0x3900_0000 && base == reg {
            let scale = next >> 30;
            return Some((page + (imm12 << scale), RefKind::Address));
        }
    }
    None
}

/// References to `target` among the x86_64 code bytes `code` at `base`.
/// Every position is tried as the end of a 32-bit displacement, and the
/// bytes before it decide what kind of instruction that would be.
fn x86_refs(code: &[u8], base: u64, limit: usize, target: u64, out: &mut Vec<(u64, RefKind)>) {
    // Displacements ending up to three bytes past `limit` belong to this
    // chunk; the next one starts with those that end four bytes in.
    for end in 4..=code.len().min(limit + 3) {
        let disp = i32::from_le_bytes([code[end - 4], code[end - 3], code[end - 2], code[end - 1]]);
        if (base + end as u64).wrapping_add(disp as i64 as u64) != target {
            continue;
        }
        let before = |n: usize| (end >= 4 + n).then(|| code[end - 4 - n]);
        let found = match (before(2), before(1)) {
            (_, Some(0xe8)) => Some((1, RefKind::Call)),
            (_, Some(0xe9)) => Some((1, RefKind::Jump)),
            (Some(0x0f), Some(0x80..=0x8f)) => Some((2, RefKind::Branch)),
            // A ModRM byte selecting [rip + disp32], after a one-byte
            // opcode and, usually, a REX prefix.
            (_, Some(modrm)) if modrm & 0xc7 == 0x05 => {
                let rex = matches!(before(3), Some(0x40..=0x4f));
                Some((if rex { 3 } else { 2 }, RefKind::Address))
            }
            _ => None,
        };
        if let Some((back, kind)) = found {
            let start = end - 4 - back.min(end - 4);
            out.push((base + start as u64, kind));
        }
    }
}

fn code_refs(
    arch: Arch,
    code: &[u8],
    base: u64,
    limit: usize,
    target: u64,
    out: &mut Vec<(u64, RefKind)>,
) {
    match arch {
        Arch::Aarch64 => {
            let word = |i: usize| {
                code.get(i..i + 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            };
            let mut i = (4 - (base % 4) as usize) % 4;
            while i < limit {
                let Some(w) = word(i) else { break };
                // Nearly every word is something else: test the few bits
                // that all of these share before looking closer.
                if w & 0x1c00_0000 == 0x1400_0000
                    || w & 0x1f00_0000 == 0x1000_0000
                    || w & 0x3b00_0000 == 0x1800_0000
                {
                    let pc = base + i as u64;
                    if let Some((to, kind)) = aarch64_ref(w, word(i + 4), pc) {
                        if to == target {
                            out.push((pc, kind));
                        }
                    }
                }
                i += 4;
            }
        }
        Arch::X86_64 => x86_refs(code, base, limit, target, out),
    }
}

/// Code and memory that refer to `target`, code first, each in address
/// order. The flag is true when there were more than `max`.
pub fn find(pid: i32, target: u64, max: usize) -> Result<(Vec<(u64, RefKind)>, bool)> {
    let regions = procfs::maps(pid)?;
    let mem = ProcMem::open(pid, false)?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; CHUNK + LOOKAHEAD];

    for region in regions.iter().filter(|r| r.executable() && !special(r)) {
        let mut pos = region.start;
        while pos < region.end && out.len() <= max {
            let chunk = ((region.end - pos) as usize).min(CHUNK);
            let want = ((region.end - pos) as usize).min(CHUNK + LOOKAHEAD);
            match mem.read(pos, &mut buf[..want]) {
                Ok(got) => {
                    code_refs(
                        Arch::NATIVE,
                        &buf[..got],
                        pos,
                        chunk.min(got),
                        target,
                        &mut out,
                    );
                    pos += chunk.min(got).max(1) as u64;
                    if got < chunk {
                        // Ran into an unreadable page: go on after it.
                        pos = (pos + PAGE) & !(PAGE - 1);
                    }
                }
                Err(_) => pos = (pos + PAGE) & !(PAGE - 1),
            }
        }
    }

    if out.len() <= max {
        let room = max + 1 - out.len();
        let pointers = scan(
            pid,
            &target.to_le_bytes(),
            ScanOptions {
                writable_only: false,
                max_matches: room,
            },
        )?;
        out.extend(pointers.addrs.into_iter().map(|a| (a, RefKind::Pointer)));
    }
    let truncated = out.len() > max;
    out.truncate(max);
    Ok((out, truncated))
}

fn special(region: &MapRegion) -> bool {
    matches!(region.path.as_str(), "[vsyscall]" | "[vvar]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aarch64_instructions_give_their_targets() {
        let pc = 0x7000_1000u64;
        // bl +0x20
        assert_eq!(
            aarch64_ref(0x9400_0008, None, pc),
            Some((pc + 0x20, RefKind::Call))
        );
        // b -8
        assert_eq!(
            aarch64_ref(0x17ff_fffe, None, pc),
            Some((pc - 8, RefKind::Jump))
        );
        // b.eq +0x10
        assert_eq!(
            aarch64_ref(0x5400_0080, None, pc),
            Some((pc + 0x10, RefKind::Branch))
        );
        // cbz x0, +0x40
        assert_eq!(
            aarch64_ref(0xb400_0200, None, pc),
            Some((pc + 0x40, RefKind::Branch))
        );
        // tbnz w3, #5, +0xc
        assert_eq!(
            aarch64_ref(0x3728_0063, None, pc),
            Some((pc + 0xc, RefKind::Branch))
        );
        // adr x1, +0x14
        assert_eq!(
            aarch64_ref(0x1000_00a1, None, pc),
            Some((pc + 0x14, RefKind::Address))
        );
        // ldr x2, +0x18 (literal)
        assert_eq!(
            aarch64_ref(0x5800_00c2, None, pc),
            Some((pc + 0x18, RefKind::Address))
        );
        // adrp x8, +2 pages; add x8, x8, #0x1b0
        assert_eq!(
            aarch64_ref(0xd000_0008, Some(0x9106_c108), pc),
            Some((0x7000_3000 + 0x1b0, RefKind::Address))
        );
        // adrp x16, +1 page; ldr x17, [x16, #0x298]: what a PLT stub does
        assert_eq!(
            aarch64_ref(0xb000_0010, Some(0xf941_4e11), pc),
            Some((0x7000_2000 + 0x298, RefKind::Address))
        );
        // adrp alone, or followed by something unrelated, names nothing
        assert_eq!(aarch64_ref(0xd000_0008, Some(0xd503_201f), pc), None);
        assert_eq!(aarch64_ref(0xd000_0008, None, pc), None);
        // nop, ret, mov
        for word in [0xd503_201fu32, 0xd65f_03c0, 0xaa01_03e0] {
            assert_eq!(aarch64_ref(word, None, pc), None);
        }
    }

    #[test]
    fn x86_displacements_are_classified() {
        let base = 0x40_1000u64;
        let target = 0x40_2000u64;
        let rel =
            |at: usize, len: usize| (target as i64 - (base as i64 + (at + len) as i64)) as i32;
        let mut code = Vec::new();
        // 0: call target
        code.push(0xe8);
        code.extend_from_slice(&rel(0, 5).to_le_bytes());
        // 5: jmp target
        code.push(0xe9);
        code.extend_from_slice(&rel(5, 5).to_le_bytes());
        // 10: jne target
        code.extend_from_slice(&[0x0f, 0x85]);
        code.extend_from_slice(&rel(10, 6).to_le_bytes());
        // 16: lea rax, [rip + target]
        code.extend_from_slice(&[0x48, 0x8d, 0x05]);
        code.extend_from_slice(&rel(16, 7).to_le_bytes());
        // 23: call somewhere else
        code.push(0xe8);
        code.extend_from_slice(&0x1234i32.to_le_bytes());

        let mut found = Vec::new();
        x86_refs(&code, base, code.len(), target, &mut found);
        assert_eq!(
            found,
            vec![
                (base, RefKind::Call),
                (base + 5, RefKind::Jump),
                (base + 10, RefKind::Branch),
                (base + 16, RefKind::Address),
            ]
        );
    }

    #[test]
    fn finds_a_pointer_to_an_address_in_own_memory() {
        // An address nothing else can hold: one inside this test's own data.
        let value = Box::new(0u64);
        let target = &*value as *const u64 as u64;
        let holder = Box::new(std::hint::black_box(target));
        let (found, _) = find(std::process::id() as i32, target, 100).unwrap();
        let at = &*holder as *const u64 as u64;
        assert!(
            found.contains(&(at, RefKind::Pointer)),
            "no pointer at {at:#x} among {found:x?}"
        );
    }
}
