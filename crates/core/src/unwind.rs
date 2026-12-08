//! Call stacks, by following the chain of frame pointers.
//!
//! Each function that keeps a frame pointer stores its caller's frame
//! pointer and its own return address next to each other on the stack, so
//! the chain can be walked without any debug information. Android builds
//! its aarch64 code this way. Code built without frame pointers, common on
//! x86_64, ends the walk early: every address is checked before it is
//! believed, so the result is short rather than wrong.

use droiddbg_proto::Registers;

use crate::disasm::Arch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    /// The program counter for the innermost frame, the return address
    /// for the others.
    pub pc: u64,
    /// The stack pointer the frame had when it made its call.
    pub sp: u64,
}

/// What the walk needs to know about the process.
pub struct Target<'a> {
    /// Fills the buffer from memory at the address, or reports failure.
    pub read: &'a dyn Fn(u64, &mut [u8]) -> bool,
    /// Whether the address lies in executable memory.
    pub is_code: &'a dyn Fn(u64) -> bool,
    /// Where the function around the program counter starts, if a symbol
    /// says so.
    pub function_start: Option<u64>,
    /// The bits of a pointer that are address. Return addresses on the
    /// stack can carry an authentication code above them.
    pub address_mask: u64,
}

impl Target<'_> {
    fn word(&self, addr: u64) -> Option<u64> {
        let mut buf = [0u8; 8];
        (self.read)(addr, &mut buf).then(|| u64::from_le_bytes(buf))
    }

    fn insn(&self, addr: u64) -> Option<u32> {
        let mut buf = [0u8; 4];
        (self.read)(addr, &mut buf).then(|| u32::from_le_bytes(buf))
    }
}

fn register(regs: &Registers, name: &str) -> u64 {
    regs.values
        .iter()
        .find(|r| r.name == name)
        .map_or(0, |r| r.value)
}

/// The mask that keeps the address bits of a pointer, for a process whose
/// highest mapping ends at `highest`.
pub fn address_mask(highest: u64) -> u64 {
    match highest.saturating_sub(1).leading_zeros() {
        0 => u64::MAX,
        zeros => (1u64 << (64 - zeros)) - 1,
    }
}

/// Walks the stack of a stopped thread, innermost frame first.
pub fn backtrace(arch: Arch, regs: &Registers, target: &Target, max: usize) -> Vec<Frame> {
    let mut frames = vec![Frame {
        pc: regs.pc,
        sp: regs.sp,
    }];
    let frame_pointer = match arch {
        Arch::Aarch64 => {
            // Until a function has saved the link register, that is the
            // only place its return address is.
            if link_register_is_live(regs.pc, target) {
                let lr = register(regs, "x30") & target.address_mask;
                if (target.is_code)(lr) {
                    frames.push(Frame {
                        pc: lr,
                        sp: regs.sp,
                    });
                }
            }
            register(regs, "x29")
        }
        Arch::X86_64 => {
            // Before `push rbp; mov rbp, rsp` has run, the frame pointer
            // is still the caller's and the return address is on top.
            // The same holds at the first instruction of any function,
            // whether or not it goes on to set up a frame.
            let at_entry = (target.function_start == Some(regs.pc)).then_some(0);
            if let Some(slot) = at_entry.or_else(|| x86_entry_return_slot(regs.pc, target)) {
                let slot = regs.sp + slot;
                match target.word(slot) {
                    Some(ret) if (target.is_code)(ret) => frames.push(Frame {
                        pc: ret,
                        sp: slot + 8,
                    }),
                    _ => {}
                }
            }
            register(regs, "rbp")
        }
    };

    let mut fp = frame_pointer;
    // Frames lie above the stack pointer, each above the one before.
    let mut floor = regs.sp;
    while frames.len() < max.max(1) {
        if fp < floor || fp % 8 != 0 {
            break;
        }
        let (Some(next), Some(ret)) = (target.word(fp), target.word(fp + 8)) else {
            break;
        };
        let ret = ret & target.address_mask;
        if !(target.is_code)(ret) {
            break;
        }
        frames.push(Frame {
            pc: ret,
            sp: fp + 16,
        });
        floor = fp + 16;
        fp = next;
    }
    frames.truncate(max.max(1));
    frames
}

/// How far back from the program counter a function's entry is looked for.
const PROLOGUE_SEARCH: u64 = 512;

/// Whether x30 still holds the return address of the function at `pc`:
/// true in a function that never saves it, before the instruction that
/// saves it, and after the one that restores it.
fn link_register_is_live(pc: u64, target: &Target) -> bool {
    const PAIR_MASK: u32 = 0xffc0_7fff;
    // stp x29, x30, [sp, #n]! and stp x29, x30, [sp, #n]
    const SAVES: [u32; 2] = [0xa980_7bfd, 0xa900_7bfd];
    // ldp x29, x30, [sp], #n and ldp x29, x30, [sp, #n]
    const RESTORES: [u32; 2] = [0xa8c0_7bfd, 0xa940_7bfd];
    const RET: u32 = 0xd65f_03c0;

    let start = target.function_start.filter(|start| *start <= pc);
    let low = start
        .unwrap_or(0)
        .max(pc.saturating_sub(PROLOGUE_SEARCH * 4));
    let mut addr = pc;
    while addr >= low + 4 {
        addr -= 4;
        let Some(insn) = target.insn(addr) else {
            // Ran off the start of the mapping without seeing a save.
            return true;
        };
        if RESTORES.contains(&(insn & PAIR_MASK)) {
            return true;
        }
        if SAVES.contains(&(insn & PAIR_MASK)) {
            return false;
        }
        // Without a symbol, the end of the function before this one is
        // the best sign of where this one starts.
        if start.is_none() && insn == RET {
            return true;
        }
    }
    // Reached the function's first instruction, or searched far enough to
    // be deep inside a function that has surely set up its frame.
    start == Some(low)
}

/// If `pc` is in the first instructions of an x86_64 function that sets up
/// a frame pointer, returns where the return address is, relative to the
/// stack pointer.
fn x86_entry_return_slot(pc: u64, target: &Target) -> Option<u64> {
    let mut code = [0u8; 8];
    if !(target.read)(pc, &mut code) {
        return None;
    }
    let code = code
        .strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa])
        .unwrap_or(&code);
    if code.starts_with(&[0x55]) {
        // push rbp
        Some(0)
    } else if code.starts_with(&[0x48, 0x89, 0xe5]) {
        // mov rbp, rsp
        Some(8)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use droiddbg_proto::Register;

    use super::*;

    const CODE: std::ops::Range<u64> = 0x40_0000..0x50_0000;

    /// Memory made of 4-byte cells.
    struct Memory(HashMap<u64, u32>);

    impl Memory {
        fn new() -> Self {
            Memory(HashMap::new())
        }
        fn word(&mut self, addr: u64, value: u64) {
            self.0.insert(addr, value as u32);
            self.0.insert(addr + 4, (value >> 32) as u32);
        }
        fn insn(&mut self, addr: u64, value: u32) {
            self.0.insert(addr, value);
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
            for (i, chunk) in buf.chunks_mut(4).enumerate() {
                let Some(cell) = self.0.get(&(addr + i as u64 * 4)) else {
                    return false;
                };
                chunk.copy_from_slice(&cell.to_le_bytes()[..chunk.len()]);
            }
            true
        }
    }

    fn regs(arch: &str, pc: u64, sp: u64, named: &[(&str, u64)]) -> Registers {
        Registers {
            arch: arch.into(),
            pc,
            sp,
            values: named
                .iter()
                .map(|(name, value)| Register {
                    name: (*name).into(),
                    value: *value,
                })
                .collect(),
        }
    }

    fn walk(arch: Arch, regs: &Registers, memory: &Memory, start: Option<u64>) -> Vec<u64> {
        let read = |addr: u64, buf: &mut [u8]| memory.read(addr, buf);
        let is_code = |addr: u64| CODE.contains(&addr);
        let target = Target {
            read: &read,
            is_code: &is_code,
            function_start: start,
            address_mask: address_mask(0x80_0000_0000),
        };
        backtrace(arch, regs, &target, 16)
            .iter()
            .map(|f| f.pc)
            .collect()
    }

    /// Two frames on the stack: the current function called from 0x401000,
    /// that one from 0x402000.
    fn stack(memory: &mut Memory) -> u64 {
        memory.word(0x7000, 0x7020);
        memory.word(0x7008, 0x40_1000);
        memory.word(0x7020, 0);
        memory.word(0x7028, 0x40_2000);
        0x7000
    }

    #[test]
    fn masks_keep_the_address_bits() {
        assert_eq!(address_mask(0x80_0000_0000), 0x7f_ffff_ffff);
        assert_eq!(address_mask(0x7fff_ffff_f000), 0x7fff_ffff_ffff);
        assert_eq!(address_mask(u64::MAX), u64::MAX);
    }

    #[test]
    fn aarch64_inside_a_function_follows_the_frames() {
        let mut memory = Memory::new();
        let fp = stack(&mut memory);
        // stp x29, x30, [sp, #-32]!; mov x29, sp; nop; <pc>
        memory.insn(0x40_0100, 0xa9be_7bfd);
        memory.insn(0x40_0104, 0x9100_03fd);
        memory.insn(0x40_0108, 0xd503_201f);
        // x30 is stale here: it points back into this function.
        let regs = regs(
            "aarch64",
            0x40_010c,
            0x6ff0,
            &[("x29", fp), ("x30", 0x40_0108)],
        );
        assert_eq!(
            walk(Arch::Aarch64, &regs, &memory, Some(0x40_0100)),
            [0x40_010c, 0x40_1000, 0x40_2000]
        );
        // The same without a symbol: the previous function's ret marks the start.
        memory.insn(0x40_00fc, 0xd65f_03c0);
        assert_eq!(
            walk(Arch::Aarch64, &regs, &memory, None),
            [0x40_010c, 0x40_1000, 0x40_2000]
        );
    }

    #[test]
    fn aarch64_at_a_function_entry_takes_the_caller_from_x30() {
        let mut memory = Memory::new();
        let fp = stack(&mut memory);
        memory.insn(0x40_00fc, 0xd65f_03c0);
        memory.insn(0x40_0100, 0xa9be_7bfd);
        // Nothing has run yet: x29 is the caller's frame and x30, here
        // with an authentication code on top, the way back to the caller.
        let regs = regs(
            "aarch64",
            0x40_0100,
            0x6ff0,
            &[("x29", fp), ("x30", 0x002a_0000_0040_0800)],
        );
        let expected = [0x40_0100, 0x40_0800, 0x40_1000, 0x40_2000];
        assert_eq!(
            walk(Arch::Aarch64, &regs, &memory, Some(0x40_0100)),
            expected
        );
        assert_eq!(walk(Arch::Aarch64, &regs, &memory, None), expected);
    }

    #[test]
    fn aarch64_after_the_frame_is_torn_down_uses_x30_again() {
        let mut memory = Memory::new();
        let fp = stack(&mut memory);
        memory.insn(0x40_0100, 0xa9be_7bfd);
        // ldp x29, x30, [sp], #32; <pc> ret
        memory.insn(0x40_0104, 0xa8c2_7bfd);
        memory.insn(0x40_0108, 0xd65f_03c0);
        let regs = regs(
            "aarch64",
            0x40_0108,
            0x7000,
            &[("x29", fp), ("x30", 0x40_0800)],
        );
        assert_eq!(
            walk(Arch::Aarch64, &regs, &memory, Some(0x40_0100)),
            [0x40_0108, 0x40_0800, 0x40_1000, 0x40_2000]
        );
    }

    #[test]
    fn x86_64_follows_rbp_and_handles_the_prologue() {
        let mut memory = Memory::new();
        let fp = stack(&mut memory);
        memory.word(0x40_0200, 0x9090_9090_9090_9090);
        let inside = regs("x86_64", 0x40_0200, 0x6ff0, &[("rbp", fp)]);
        assert_eq!(
            walk(Arch::X86_64, &inside, &memory, None),
            [0x40_0200, 0x40_1000, 0x40_2000]
        );

        // At `push rbp`, the return address is on top of the stack.
        memory.word(0x40_0300, 0x9090_9090_e589_4855);
        memory.word(0x6ff8, 0x40_0800);
        let entry = regs("x86_64", 0x40_0300, 0x6ff8, &[("rbp", fp)]);
        assert_eq!(
            walk(Arch::X86_64, &entry, &memory, None),
            [0x40_0300, 0x40_0800, 0x40_1000, 0x40_2000]
        );

        // The first instruction of a function that sets up no frame.
        let leaf = regs("x86_64", 0x40_0200, 0x6ff8, &[("rbp", fp)]);
        assert_eq!(
            walk(Arch::X86_64, &leaf, &memory, Some(0x40_0200)),
            [0x40_0200, 0x40_0800, 0x40_1000, 0x40_2000]
        );
    }

    #[test]
    fn a_frame_pointer_used_for_something_else_ends_the_walk() {
        let mut memory = Memory::new();
        memory.word(0x40_0200, 0x9090_9090_9090_9090);
        // Not a stack address, and nothing readable there.
        let regs1 = regs("x86_64", 0x40_0200, 0x6ff0, &[("rbp", 0x1234_5678)]);
        assert_eq!(walk(Arch::X86_64, &regs1, &memory, None), [0x40_0200]);
        // Readable, but what would be the return address is not code.
        memory.word(0x7000, 0x7020);
        memory.word(0x7008, 0xdead_beef_0000);
        let regs2 = regs("x86_64", 0x40_0200, 0x6ff0, &[("rbp", 0x7000)]);
        assert_eq!(walk(Arch::X86_64, &regs2, &memory, None), [0x40_0200]);
    }
}
