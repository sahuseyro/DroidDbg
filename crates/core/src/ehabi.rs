//! Finding the callers of a 32-bit ARM function from the tables its
//! compiler left for exceptions.
//!
//! 32-bit ARM code keeps no chain of frames on the stack. What says how to
//! get from a function back to its caller is a table in each library,
//! `.ARM.exidx`: for every function a short program of steps such as "add
//! 8 to the stack pointer" and "take r4, r5 and lr off the stack". Running
//! that program on a copy of the registers gives the registers of the
//! caller. This is how a C++ exception finds its way out, so nearly every
//! library on Android has the table.

/// Reads memory of the target; false if not all of it could be read.
pub type Read<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

const SP: usize = 13;
const LR: usize = 14;
const PC: usize = 15;

/// A function no caller can be found for, as its table entry says.
const CANNOT_UNWIND: u32 = 1;
/// More words of steps than any real entry has.
const MOST_WORDS: u32 = 64;

fn word(read: Read, addr: u64) -> Option<u32> {
    let mut bytes = [0u8; 4];
    read(addr, &mut bytes).then(|| u32::from_le_bytes(bytes))
}

/// The address a table word names: 31 bits, counted from where it stands.
fn relative(at: u64, value: u32) -> u64 {
    let offset = ((value << 1) as i32 >> 1) as i64;
    (at as i64).wrapping_add(offset) as u64 & 0xffff_ffff
}

/// The entry for the function `pc` lies in, of the `len` bytes of table at
/// `table`: the last one whose function starts at or before `pc`.
fn entry(read: Read, table: u64, len: u64, pc: u64) -> Option<u64> {
    let starts = |index: u64| {
        let at = table + index * 8;
        word(read, at).map(|value| relative(at, value))
    };
    let (mut low, mut high) = (0, len / 8);
    while low < high {
        let middle = low + (high - low) / 2;
        if starts(middle)? <= pc {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low.checked_sub(1).map(|index| table + index * 8)
}

/// What the table had to say about a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// The registers are now those of its caller.
    Caller,
    /// It has no caller to go back to: a thread's first function.
    Outermost,
    /// Nothing usable: no entry, or one that could not be followed.
    Nothing,
}

/// The steps of the entry at `entry`, in the order they are taken.
fn steps(read: Read, entry: u64) -> Option<Vec<u8>> {
    let second = word(read, entry + 4)?;
    let low_bytes = |value: u32, count: usize| value.to_be_bytes()[4 - count..].to_vec();
    if second & 0x8000_0000 != 0 {
        // Three steps in the entry itself.
        return ((second >> 24) & 0xf == 0).then(|| low_bytes(second, 3));
    }
    // Elsewhere, in one of three layouts.
    let at = relative(entry + 4, second);
    let first = word(read, at)?;
    let (mut found, more, rest) = if first & 0x8000_0000 == 0 {
        // After the address of a routine of the language's own.
        let next = word(read, at + 4)?;
        (low_bytes(next, 3), next >> 24, at + 8)
    } else {
        match (first >> 24) & 0xf {
            0 => (low_bytes(first, 3), 0, at + 4),
            1 | 2 => (low_bytes(first, 2), (first >> 16) & 0xff, at + 4),
            _ => return None,
        }
    };
    if more > MOST_WORDS {
        return None;
    }
    for index in 0..more as u64 {
        found.extend(word(read, rest + index * 4)?.to_be_bytes());
    }
    Some(found)
}

/// Takes the registers numbered by the set bits of `mask`, lowest first,
/// off the stack at `vsp`.
fn pop(read: Read, regs: &mut [u32; 16], vsp: &mut u32, mask: u32) -> Option<()> {
    for register in (0..16).filter(|r| mask & (1 << r) != 0) {
        regs[register] = word(read, *vsp as u64)?;
        *vsp = vsp.wrapping_add(4);
    }
    // A stack pointer that was itself saved is where the stack goes on.
    if mask & (1 << SP) != 0 {
        *vsp = regs[SP];
    }
    Some(())
}

/// Runs `steps` on `regs`, turning a function's registers into those its
/// caller had when it made the call.
fn run(read: Read, regs: &mut [u32; 16], steps: &[u8]) -> Option<()> {
    let mut vsp = regs[SP];
    let mut pc_given = false;
    let mut steps = steps.iter().copied();
    while let Some(step) = steps.next() {
        match step {
            0x00..=0x3f => vsp = vsp.wrapping_add(((step as u32 & 0x3f) << 2) + 4),
            0x40..=0x7f => vsp = vsp.wrapping_sub(((step as u32 & 0x3f) << 2) + 4),
            0x80..=0x8f => {
                let mask = (step as u32 & 0xf) << 8 | steps.next()? as u32;
                if mask == 0 {
                    return None;
                }
                pc_given |= mask & 0x800 != 0;
                pop(read, regs, &mut vsp, mask << 4)?;
            }
            0x9d | 0x9f => return None,
            0x90..=0x9e => vsp = regs[(step & 0xf) as usize],
            0xa0..=0xa7 => pop(read, regs, &mut vsp, (0x10 << ((step & 7) + 1)) - 0x10)?,
            0xa8..=0xaf => {
                let mask = (0x10 << ((step & 7) + 1)) - 0x10;
                pop(read, regs, &mut vsp, mask | 1 << LR)?;
            }
            0xb0 => break,
            0xb1 => {
                let mask = steps.next()? as u32;
                if mask == 0 || mask & 0xf0 != 0 {
                    return None;
                }
                pop(read, regs, &mut vsp, mask)?;
            }
            0xb2 => {
                let (mut value, mut shift) = (0u32, 0);
                loop {
                    let byte = steps.next()?;
                    value |= (byte as u32 & 0x7f).checked_shl(shift)?;
                    shift += 7;
                    if byte & 0x80 == 0 {
                        break;
                    }
                }
                vsp = vsp.wrapping_add(0x204).wrapping_add(value << 2);
            }
            // Floating-point registers saved with a word of padding.
            0xb3 => vsp = vsp.wrapping_add(((steps.next()? as u32 & 0xf) + 1) * 8 + 4),
            0xb8..=0xbf => vsp = vsp.wrapping_add(((step as u32 & 7) + 1) * 8 + 4),
            // And without.
            0xc6 | 0xc8 | 0xc9 => vsp = vsp.wrapping_add(((steps.next()? as u32 & 0xf) + 1) * 8),
            0xc7 => {
                let mask = steps.next()? as u32;
                if mask == 0 || mask & 0xf0 != 0 {
                    return None;
                }
                vsp = vsp.wrapping_add(mask.count_ones() * 4);
            }
            0xc0..=0xc5 | 0xd0..=0xd7 => vsp = vsp.wrapping_add(((step as u32 & 7) + 1) * 8),
            _ => return None,
        }
    }
    if !pc_given {
        regs[PC] = regs[LR];
    }
    regs[SP] = vsp;
    Some(())
}

/// Turns `regs`, the registers `r0` to `r15` of a function that is at
/// `pc`, into those of its caller, by the `len` bytes of table at `table`.
pub fn caller(read: Read, regs: &mut [u32; 16], table: u64, len: u64, pc: u64) -> Found {
    let Some(entry) = entry(read, table, len, pc) else {
        return Found::Nothing;
    };
    if word(read, entry + 4) == Some(CANNOT_UNWIND) {
        return Found::Outermost;
    }
    match steps(read, entry).and_then(|steps| run(read, regs, &steps)) {
        Some(()) => Found::Caller,
        None => Found::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct Memory(BTreeMap<u64, u8>);

    impl Memory {
        fn words(&mut self, addr: u64, words: &[u32]) {
            for (i, word) in words.iter().enumerate() {
                for (j, byte) in word.to_le_bytes().iter().enumerate() {
                    self.0.insert(addr + (i * 4 + j) as u64, *byte);
                }
            }
        }

        fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
            buf.iter_mut()
                .enumerate()
                .all(|(i, b)| self.0.get(&(addr + i as u64)).map(|v| *b = *v).is_some())
        }
    }

    /// A word that names `target` from `at`.
    fn to(at: u64, target: u64) -> u32 {
        (target.wrapping_sub(at) as u32) & 0x7fff_ffff
    }

    #[test]
    fn a_function_is_left_the_way_its_table_says() {
        let mut memory = Memory(BTreeMap::new());
        // Three functions at 0x1000, 0x1100 and 0x1200, their table at
        // 0x4000, and what does not fit in the table at 0x5000.
        memory.words(
            0x4000,
            &[
                // push {r4, lr}; sub sp, #8: add 8, take r4 and lr.
                to(0x4000, 0x1000),
                0x8001_a8b0,
                // Nothing leads out of this one.
                to(0x4008, 0x1100),
                CANNOT_UNWIND,
                // Too long for the entry: its steps are at 0x5000.
                to(0x4010, 0x1200),
                to(0x4014, 0x5000),
            ],
        );
        // push {r4, r5, r11, lr}; mov r11, sp; and more room than one
        // step can give back: the stack is where r11 says, then take
        // r4, r5, r11 and lr.
        memory.words(0x5000, &[0x8101_9b84, 0x83b0_b0b0]);
        // The stack: two words of room, then r4 and lr.
        memory.words(0x8000, &[0xdead, 0xbeef, 0x44, 0x2001]);
        // And one for the third function, found through r11.
        memory.words(0x9000, &[0x4, 0x5, 0xb, 0x3001]);
        let read = |addr: u64, buf: &mut [u8]| memory.read(addr, buf);

        let mut regs = [0u32; 16];
        regs[SP] = 0x8000;
        regs[LR] = 0x7777;
        assert_eq!(caller(&read, &mut regs, 0x4000, 24, 0x1010), Found::Caller);
        assert_eq!((regs[4], regs[SP], regs[PC]), (0x44, 0x8010, 0x2001));

        assert_eq!(
            caller(&read, &mut regs, 0x4000, 24, 0x1104),
            Found::Outermost
        );
        // Before the first function there is nothing.
        assert_eq!(caller(&read, &mut regs, 0x4000, 24, 0xfff), Found::Nothing);

        let mut regs = [0u32; 16];
        regs[SP] = 0x8800;
        regs[11] = 0x9000;
        assert_eq!(caller(&read, &mut regs, 0x4000, 24, 0x1234), Found::Caller);
        assert_eq!(
            (regs[4], regs[5], regs[11], regs[SP], regs[PC]),
            (4, 5, 0xb, 0x9010, 0x3001)
        );
    }
}
