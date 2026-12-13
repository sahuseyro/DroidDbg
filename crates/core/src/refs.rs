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
/// straddles its end is still seen whole, and so is the word 32-bit ARM
/// code keeps a little after itself for an instruction to load.
const LOOKAHEAD: usize = 4096 + 16;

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

/// What is looked for in 32-bit ARM code.
#[derive(Clone, Copy)]
struct Sought {
    target: u64,
    /// Whether the target is code, a pointer to which may be odd to say
    /// that the code is Thumb.
    code: bool,
}

impl Sought {
    fn is(&self, addr: u64) -> bool {
        let addr = addr & 0xffff_ffff;
        addr == self.target || (self.code && addr == self.target | 1)
    }
}

/// A reference found in 32-bit ARM code, and whether it was found by
/// reading the bytes as Thumb.
type Narrow = (u64, RefKind, bool);

/// The word of four bytes at `addr`, where the bytes at hand reach it.
fn word_at(code: &[u8], base: u64, addr: u64) -> Option<u32> {
    let at = usize::try_from(addr.checked_sub(base)?).ok()?;
    let bytes = code.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// How many instructions after one that loads a word are looked at for
/// the one that adds the place it is at itself, which is how code that
/// runs wherever it is loaded comes by an address.
const ADDS_WITHIN: usize = 8;

/// References to what is sought among the bytes `code` at `base`, read as
/// ARM instructions.
fn arm_refs(code: &[u8], base: u64, limit: usize, sought: Sought, out: &mut Vec<Narrow>) {
    let word = |i: usize| word_at(code, base, base + i as u64);
    let mut found = |pc: u64, kind: RefKind| out.push((pc, kind, false));
    let mut i = (4 - (base % 4) as usize) % 4;
    while i < limit {
        let Some(w) = word(i) else { break };
        let pc = base + i as u64;
        i += 4;
        let cond = w >> 28;
        let far = (sign_extend((w & 0x00ff_ffff) as u64, 24) << 2) as u64;
        // blx to Thumb code, which may start halfway through a word
        if w & 0xfe00_0000 == 0xfa00_0000 {
            let half = ((w >> 24) & 1) as u64 * 2;
            if sought.is(pc.wrapping_add(8).wrapping_add(far) + half) {
                found(pc, RefKind::Call);
            }
            continue;
        }
        if cond == 0xf {
            continue;
        }
        // b, bl
        if w & 0x0e00_0000 == 0x0a00_0000 {
            if sought.is(pc.wrapping_add(8).wrapping_add(far)) {
                found(
                    pc,
                    match (w & 0x0100_0000 != 0, cond) {
                        (true, _) => RefKind::Call,
                        (false, 0xe) => RefKind::Jump,
                        (false, _) => RefKind::Branch,
                    },
                );
            }
            continue;
        }
        // add or sub of a number to the place the instruction is at
        let number = (w & 0xff).rotate_right(((w >> 8) & 0xf) * 2) as u64;
        match w & 0x0fff_0000 {
            0x028f_0000 if sought.is(pc + 8 + number) => found(pc, RefKind::Address),
            0x024f_0000 if sought.is((pc + 8).wrapping_sub(number)) => found(pc, RefKind::Address),
            _ => {}
        }
        // movw, then movt into the same register
        if w & 0x0ff0_0000 == 0x0300_0000 {
            let half = |w: u32| ((w >> 4) & 0xf000 | w & 0xfff) as u64;
            if let Some(next) =
                word(i).filter(|next| next & 0x0ff0_0000 == 0x0340_0000 && (next ^ w) & 0xf000 == 0)
            {
                if sought.is(half(next) << 16 | half(w)) {
                    found(pc, RefKind::Address);
                }
            }
            continue;
        }
        // ldr of a word kept near the code
        if w & 0x0f7f_0000 != 0x051f_0000 {
            continue;
        }
        let reg = (w >> 12) & 0xf;
        let offset = (w & 0xfff) as u64;
        let kept = match w & 0x0080_0000 {
            0 => (pc + 8).wrapping_sub(offset),
            _ => pc + 8 + offset,
        };
        let Some(value) = word_at(code, base, kept) else {
            continue;
        };
        if sought.is(value as u64) {
            found(pc, RefKind::Address);
            continue;
        }
        for later in 0..ADDS_WITHIN {
            let Some(next) = word(i + later * 4) else {
                break;
            };
            let (first, second) = ((next >> 16) & 0xf, next & 0xf);
            // add rd, pc, reg, either way round, or ldr rd, [pc, reg]
            let adds = next & 0x0fe0_0ff0 == 0x0080_0000
                && ((first, second) == (15, reg) || (first, second) == (reg, 15));
            let loads = next & 0x0ff0_0ff0 == 0x0790_0000 && (first, second) == (15, reg);
            if adds || loads {
                let at = base + (i + later * 4) as u64;
                if sought.is((value as u64).wrapping_add(at + 8)) {
                    found(at, RefKind::Address);
                }
                break;
            }
        }
    }
}

/// As [`arm_refs`], with the bytes read as Thumb instructions.
fn thumb_refs(code: &[u8], base: u64, limit: usize, sought: Sought, out: &mut Vec<Narrow>) {
    let half = |i: usize| {
        code.get(i..i + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as u32)
    };
    let mut found = |pc: u64, kind: RefKind| out.push((pc, kind, true));
    // The word a load takes, and after it the add of where that add is.
    let loaded = |i: usize, reg: u32, kept: u64, out: &mut dyn FnMut(u64, RefKind)| {
        let Some(value) = word_at(code, base, kept) else {
            return;
        };
        let pc = base + i as u64;
        if sought.is(value as u64) {
            return out(pc, RefKind::Address);
        }
        let mut at = i;
        for _ in 0..ADDS_WITHIN {
            at += match half(at) {
                Some(h) if h >= 0xe800 => 4,
                Some(_) => 2,
                None => return,
            };
            let Some(h) = half(at) else { return };
            // add reg, pc
            if h & 0xff78 == 0x4478 && (h & 7 | (h >> 4) & 8) == reg {
                let place = base + at as u64;
                if sought.is((value as u64).wrapping_add(place + 4)) {
                    out(place, RefKind::Address);
                }
                return;
            }
        }
    };
    let mut i = (base % 2) as usize;
    while i < limit {
        let Some(h) = half(i) else { break };
        let pc = base + i as u64;
        let ahead = pc + 4;
        let aligned = ahead & !3;
        if h < 0xe800 {
            let near = |bits: u32, width: u32| {
                ahead.wrapping_add((sign_extend(bits as u64, width) << 1) as u64)
            };
            match h {
                // b
                _ if h & 0xf800 == 0xe000 => {
                    if sought.is(near(h & 0x7ff, 11)) {
                        found(pc, RefKind::Jump);
                    }
                }
                // b on a condition
                _ if h & 0xf000 == 0xd000 && (h >> 8) & 0xf < 0xe => {
                    if sought.is(near(h & 0xff, 8)) {
                        found(pc, RefKind::Branch);
                    }
                }
                // cbz, cbnz
                _ if h & 0xf500 == 0xb100 => {
                    let forward = ((h >> 9) & 1) << 6 | ((h >> 3) & 0x1f) << 1;
                    if sought.is(ahead + forward as u64) {
                        found(pc, RefKind::Branch);
                    }
                }
                // adr
                _ if h & 0xf800 == 0xa000 => {
                    if sought.is(aligned + (h & 0xff) as u64 * 4) {
                        found(pc, RefKind::Address);
                    }
                }
                // ldr of a word kept near the code
                _ if h & 0xf800 == 0x4800 => {
                    let kept = aligned + (h & 0xff) as u64 * 4;
                    loaded(i, (h >> 8) & 7, kept, &mut found);
                }
                _ => {}
            }
            i += 2;
            continue;
        }
        let Some(second) = half(i + 2) else { break };
        let sign = (h >> 10) & 1;
        let (j1, j2) = ((second >> 13) & 1, (second >> 11) & 1);
        if h & 0xf800 == 0xf000 && second & 0x8000 != 0 {
            let low = second & 0x7ff;
            let wide = sign << 23 | (j1 ^ sign ^ 1) << 22 | (j2 ^ sign ^ 1) << 21;
            let wide = (sign_extend((wide | (h & 0x3ff) << 11 | low) as u64, 24) << 1) as u64;
            match (second >> 14 & 1, second >> 12 & 1) {
                (1, 1) if sought.is(ahead.wrapping_add(wide)) => found(pc, RefKind::Call),
                // blx to ARM code, which starts on a whole word
                (1, 0) if low & 1 == 0 && sought.is(aligned.wrapping_add(wide)) => {
                    found(pc, RefKind::Call)
                }
                (0, 1) if sought.is(ahead.wrapping_add(wide)) => found(pc, RefKind::Jump),
                (0, 0) if (h >> 6) & 0xf < 0xe => {
                    let bits = sign << 19 | j2 << 18 | j1 << 17 | (h & 0x3f) << 11 | low;
                    let to = ahead.wrapping_add((sign_extend(bits as u64, 20) << 1) as u64);
                    if sought.is(to) {
                        found(pc, RefKind::Branch);
                    }
                }
                _ => {}
            }
        } else if h & 0xff7f == 0xf85f {
            // ldr.w of a word kept near the code
            let offset = (second & 0xfff) as u64;
            let kept = match h & 0x80 {
                0 => aligned.wrapping_sub(offset),
                _ => aligned + offset,
            };
            loaded(i, second >> 12, kept, &mut found);
        } else if second & 0x8000 == 0 {
            let number = (sign << 11 | (second >> 12 & 7) << 8 | second & 0xff) as u64;
            match h & 0xfbff {
                // adr.w, forwards and backwards
                0xf20f if sought.is(aligned + number) => found(pc, RefKind::Address),
                0xf2af if sought.is(aligned.wrapping_sub(number)) => found(pc, RefKind::Address),
                _ => {}
            }
            // movw, then movt into the same register
            if h & 0xfbf0 == 0xf240 {
                let value = |h: u32, second: u32| {
                    (h & 0xf) << 12 | (second >> 12 & 7) << 8 | (h >> 10 & 1) << 11 | second & 0xff
                };
                if let (Some(h2), Some(second2)) = (half(i + 4), half(i + 6)) {
                    let pairs = h2 & 0xfbf0 == 0xf2c0
                        && second2 & 0x8000 == 0
                        && (second2 ^ second) & 0x0f00 == 0;
                    let whole = (value(h2, second2) << 16 | value(h, second)) as u64;
                    if pairs && sought.is(whole) {
                        found(pc, RefKind::Address);
                    }
                }
            }
        }
        i += 4;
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
    let mut out = Vec::new();
    sweep(pid, max, &mut out, |code, base, limit, out| {
        code_refs(Arch::NATIVE, code, base, limit, target, out)
    })?;
    pointers(pid, &target.to_le_bytes(), max, &mut out)?;
    Ok(cut(out, max))
}

/// As [`find`], in a 32-bit ARM process. Its code is in two encodings and
/// the bytes do not say which, so they are read as both, and `thumb` is
/// asked which of the two the code at each place found really is. `code`
/// says whether the target is code, pointers to which may be odd.
pub fn find_narrow(
    pid: i32,
    target: u64,
    code: bool,
    max: usize,
    mut thumb: impl FnMut(u64) -> bool,
) -> Result<(Vec<(u64, RefKind)>, bool)> {
    let sought = Sought { target, code };
    let mut out = Vec::new();
    sweep(pid, max, &mut out, |bytes, base, limit, out| {
        let mut found = Vec::new();
        arm_refs(bytes, base, limit, sought, &mut found);
        thumb_refs(bytes, base, limit, sought, &mut found);
        found.retain(|&(addr, _, as_thumb)| thumb(addr) == as_thumb);
        found.sort_unstable_by_key(|&(addr, ..)| addr);
        out.extend(found.into_iter().map(|(addr, kind, _)| (addr, kind)));
    })?;
    let pointer = |addr: u64| (addr as u32).to_le_bytes();
    pointers(pid, &pointer(target), max, &mut out)?;
    if code {
        pointers(pid, &pointer(target | 1), max, &mut out)?;
    }
    Ok(cut(out, max))
}

/// Hands `look` the target's code a chunk at a time: the bytes, where
/// they are, and how many of them are the chunk's own, the rest being
/// what follows it.
fn sweep(
    pid: i32,
    max: usize,
    out: &mut Vec<(u64, RefKind)>,
    mut look: impl FnMut(&[u8], u64, usize, &mut Vec<(u64, RefKind)>),
) -> Result<()> {
    let regions = procfs::maps(pid)?;
    let mem = ProcMem::open(pid, false)?;
    let mut buf = vec![0u8; CHUNK + LOOKAHEAD];

    for region in regions.iter().filter(|r| r.executable() && !special(r)) {
        let mut pos = region.start;
        while pos < region.end && out.len() <= max {
            let chunk = ((region.end - pos) as usize).min(CHUNK);
            let want = ((region.end - pos) as usize).min(CHUNK + LOOKAHEAD);
            match mem.read(pos, &mut buf[..want]) {
                Ok(got) => {
                    look(&buf[..got], pos, chunk.min(got), out);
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
    Ok(())
}

/// Adds the places in memory that hold `pointer`, while there is room.
fn pointers(pid: i32, pointer: &[u8], max: usize, out: &mut Vec<(u64, RefKind)>) -> Result<()> {
    if out.len() <= max {
        let found = scan(
            pid,
            pointer,
            ScanOptions {
                writable_only: false,
                max_matches: max + 1 - out.len(),
            },
        )?;
        out.extend(found.addrs.into_iter().map(|a| (a, RefKind::Pointer)));
    }
    Ok(())
}

fn cut(mut out: Vec<(u64, RefKind)>, max: usize) -> (Vec<(u64, RefKind)>, bool) {
    let truncated = out.len() > max;
    out.truncate(max);
    (out, truncated)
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

    /// A little 32-bit ARM code as an assembler made it, loaded at
    /// 0x10000: Thumb first, then a word it loads, and from 0x1043c ARM,
    /// with a word of its own at 0x10470.
    fn narrow_code() -> Vec<u8> {
        const THUMB: [u16; 26] = [
            0xf000, 0xfa3a, // 10000: bl 0x10478
            0xf000, 0xba38, // 10004: b.w 0x10478
            0xf000, 0x8236, // 10008: beq.w 0x10478
            0xe010, // 1000c: b 0x10030
            0xd00f, // 1000e: beq 0x10030
            0xb170, // 10010: cbz r0, 0x10030
            0xbf00, // 10012: nop
            0xf000, 0xea2e, // 10014: blx 0x10474
            0xa106, // 10018: adr r1, 0x10034
            0x4a06, // 1001a: ldr r2, [pc, #0x18]
            0x447a, // 1001c: add r2, pc
            0xf8df, 0x9014, // 1001e: ldr.w r9, [pc, #0x14]
            0x44f9, // 10022: add r9, pc
            0xf245, 0x6378, // 10024: movw r3, #0x5678
            0xf2c1, 0x2334, // 10028: movt r3, #0x1234
            0xf20f, 0x4408, // 1002c: adr.w r4, 0x10438
            0x4770, // 10030: bx lr
            0xbf00,
        ];
        const ARM: [u32; 15] = [
            0xeb00_000d, // 1043c: bl 0x10478
            0xea00_000c, // 10440: b 0x10478
            0x0a00_000b, // 10444: beq 0x10478
            0xfa00_000a, // 10448: blx 0x10478
            0xe28f_101c, // 1044c: adr r1, 0x10470
            0xe59f_2018, // 10450: ldr r2, [pc, #0x18]
            0xe08f_2002, // 10454: add r2, pc, r2
            0xe59f_3010, // 10458: ldr r3, [pc, #0x10]
            0xe320_f000, // 1045c: nop
            0xe79f_3003, // 10460: ldr r3, [pc, r3]
            0xe305_3678, // 10464: movw r3, #0x5678
            0xe341_3234, // 10468: movt r3, #0x1234
            0xe12f_ff1e, // 1046c: bx lr
            0x0000_2000, // 10470
            0xe12f_ff1e, // 10474: bx lr
        ];
        let mut code: Vec<u8> = THUMB.iter().flat_map(|h| h.to_le_bytes()).collect();
        code.extend_from_slice(&0x1000u32.to_le_bytes());
        code.resize(0x43c, 0);
        code.extend(ARM.iter().flat_map(|w| w.to_le_bytes()));
        code.extend_from_slice(&0x4770u16.to_le_bytes());
        code
    }

    /// Where the code above refers to `target`, read as one encoding.
    fn narrow_refs(thumb: bool, target: u64) -> Vec<(u64, RefKind)> {
        let code = narrow_code();
        let sought = Sought {
            target,
            code: false,
        };
        let mut found = Vec::new();
        // The instructions end where the words they load begin.
        match thumb {
            true => thumb_refs(&code, 0x10000, 0x34, sought, &mut found),
            false => arm_refs(&code[0x43c..], 0x1043c, 0x34, sought, &mut found),
        }
        assert!(found.iter().all(|&(_, _, as_thumb)| as_thumb == thumb));
        found
            .into_iter()
            .map(|(addr, kind, _)| (addr, kind))
            .collect()
    }

    #[test]
    fn thumb_instructions_give_their_targets() {
        let refs = |target| narrow_refs(true, target);
        assert_eq!(
            refs(0x10478),
            [
                (0x10000, RefKind::Call),
                (0x10004, RefKind::Jump),
                (0x10008, RefKind::Branch)
            ]
        );
        assert_eq!(
            refs(0x10030),
            [
                (0x1000c, RefKind::Jump),
                (0x1000e, RefKind::Branch),
                (0x10010, RefKind::Branch)
            ]
        );
        // ARM code, which blx goes over to.
        assert_eq!(refs(0x10474), [(0x10014, RefKind::Call)]);
        assert_eq!(refs(0x10034), [(0x10018, RefKind::Address)]);
        assert_eq!(refs(0x10438), [(0x1002c, RefKind::Address)]);
        assert_eq!(refs(0x1234_5678), [(0x10024, RefKind::Address)]);
        // A word loaded, and where the add is added to it.
        assert_eq!(refs(0x1000 + 0x1001c + 4), [(0x1001c, RefKind::Address)]);
        assert_eq!(refs(0x1000 + 0x10022 + 4), [(0x10022, RefKind::Address)]);
        // The word itself, where it is the address.
        assert_eq!(
            refs(0x1000),
            [(0x1001a, RefKind::Address), (0x1001e, RefKind::Address)]
        );
        assert_eq!(refs(0x10476), []);
    }

    #[test]
    fn arm_instructions_give_their_targets() {
        let refs = |target| narrow_refs(false, target);
        assert_eq!(
            refs(0x10478),
            [
                (0x1043c, RefKind::Call),
                (0x10440, RefKind::Jump),
                (0x10444, RefKind::Branch),
                (0x10448, RefKind::Call)
            ]
        );
        assert_eq!(refs(0x10470), [(0x1044c, RefKind::Address)]);
        assert_eq!(refs(0x1234_5678), [(0x10464, RefKind::Address)]);
        assert_eq!(refs(0x2000 + 0x10454 + 8), [(0x10454, RefKind::Address)]);
        // The add may come an instruction or two after the load.
        assert_eq!(refs(0x2000 + 0x10460 + 8), [(0x10460, RefKind::Address)]);
        assert_eq!(
            refs(0x2000),
            [(0x10450, RefKind::Address), (0x10458, RefKind::Address)]
        );
    }

    #[test]
    fn a_pointer_to_thumb_code_may_be_odd() {
        let sought = |code| Sought {
            target: 0x10478,
            code,
        };
        assert!(sought(true).is(0x10479) && sought(true).is(0x10478));
        assert!(!sought(false).is(0x10479) && !sought(true).is(0x1047a));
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
