//! Naming of the general-purpose register set returned by
//! `PTRACE_GETREGSET(NT_PRSTATUS)`.

use droiddbg_proto::{Register, Registers};

struct Layout {
    arch: &'static str,
    names: &'static [&'static str],
    pc: usize,
    sp: usize,
}

#[cfg(target_arch = "aarch64")]
const LAYOUT: Layout = Layout {
    arch: "aarch64",
    names: &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30", "sp", "pc", "pstate",
    ],
    pc: 32,
    sp: 31,
};

#[cfg(target_arch = "x86_64")]
const LAYOUT: Layout = Layout {
    arch: "x86_64",
    names: &[
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx", "rdx",
        "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base", "gs_base", "ds",
        "es", "fs", "gs",
    ],
    pc: 16,
    sp: 19,
};

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("DroidDbg supports aarch64 (Android) and x86_64 (emulator, development) only");

pub const ARCH: &str = LAYOUT.arch;

/// Number of 64-bit words in the register set.
pub const WORDS: usize = LAYOUT.names.len();

/// Which of those words are the program counter and the stack pointer.
pub const PC: usize = LAYOUT.pc;
pub const SP: usize = LAYOUT.sp;

/// The registers of a 32-bit ARM thread, which a 64-bit kernel hands over
/// as eighteen half-size words: `r0` to `r15`, the status word, and the
/// first argument of the system call it is in.
///
/// They are kept in the same array as a 64-bit thread's, with the stack
/// pointer and the program counter in the places those have there, so that
/// what only needs those two reads either kind alike.
pub mod narrow {
    use droiddbg_proto::{Register, Registers};

    use super::{PC, SP, WORDS};

    /// How many words the kernel gives.
    pub const KERNEL_WORDS: usize = 18;
    const KERNEL_SP: usize = 13;
    const KERNEL_LR: usize = 14;
    const KERNEL_PC: usize = 15;
    const KERNEL_CPSR: usize = 16;
    const KERNEL_ORIG_R0: usize = 17;

    /// Where the link register, the status word and the system call's
    /// first argument are kept; `r0` to `r12` are words 0 to 12.
    #[cfg(target_arch = "aarch64")]
    pub const LR: usize = 30;
    #[cfg(target_arch = "aarch64")]
    pub const CPSR: usize = 33;
    #[cfg(target_arch = "aarch64")]
    const ORIG_R0: usize = 29;
    // No x86 kernel runs ARM code; these only let the layout be tested.
    #[cfg(target_arch = "x86_64")]
    pub const LR: usize = 20;
    #[cfg(target_arch = "x86_64")]
    pub const CPSR: usize = 21;
    #[cfg(target_arch = "x86_64")]
    const ORIG_R0: usize = 22;

    /// The bit of the status word that says the thread runs Thumb code.
    pub const THUMB: u64 = 1 << 5;

    const NAMES: [(&str, usize); 17] = [
        ("r0", 0),
        ("r1", 1),
        ("r2", 2),
        ("r3", 3),
        ("r4", 4),
        ("r5", 5),
        ("r6", 6),
        ("r7", 7),
        ("r8", 8),
        ("r9", 9),
        ("r10", 10),
        ("r11", 11),
        ("r12", 12),
        ("sp", SP),
        ("lr", LR),
        ("pc", PC),
        ("cpsr", CPSR),
    ];

    /// The kernel's words, laid out as this debugger keeps them.
    pub fn to_raw(kernel: &[u32; KERNEL_WORDS]) -> [u64; WORDS] {
        let mut raw = [0u64; WORDS];
        for (word, value) in raw.iter_mut().zip(&kernel[..KERNEL_SP]) {
            *word = *value as u64;
        }
        raw[SP] = kernel[KERNEL_SP] as u64;
        raw[LR] = kernel[KERNEL_LR] as u64;
        raw[PC] = kernel[KERNEL_PC] as u64;
        raw[CPSR] = kernel[KERNEL_CPSR] as u64;
        raw[ORIG_R0] = kernel[KERNEL_ORIG_R0] as u64;
        raw
    }

    /// And back, for the kernel to take.
    pub fn to_kernel(raw: &[u64; WORDS]) -> [u32; KERNEL_WORDS] {
        let mut kernel = [0u32; KERNEL_WORDS];
        for (word, value) in kernel[..KERNEL_SP].iter_mut().zip(raw) {
            *word = *value as u32;
        }
        kernel[KERNEL_SP] = raw[SP] as u32;
        kernel[KERNEL_LR] = raw[LR] as u32;
        kernel[KERNEL_PC] = raw[PC] as u32;
        kernel[KERNEL_CPSR] = raw[CPSR] as u32;
        kernel[KERNEL_ORIG_R0] = raw[ORIG_R0] as u32;
        kernel
    }

    /// Which word holds the register called `name`; `r13` to `r15` are
    /// the stack pointer, the link register and the program counter.
    pub fn index(name: &str) -> Option<usize> {
        let name = match name {
            "r13" => "sp",
            "r14" => "lr",
            "r15" => "pc",
            "fp" => "r11",
            "ip" => "r12",
            other => other,
        };
        NAMES.iter().find(|(n, _)| *n == name).map(|(_, i)| *i)
    }

    pub fn from_raw(raw: &[u64; WORDS]) -> Registers {
        Registers {
            arch: "arm".to_string(),
            pc: raw[PC],
            sp: raw[SP],
            values: NAMES
                .iter()
                .map(|(name, index)| Register {
                    name: (*name).to_string(),
                    value: raw[*index],
                })
                .collect(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_32_bit_threads_registers_keep_their_values_both_ways() {
            let mut kernel = [0u32; KERNEL_WORDS];
            for (i, word) in kernel.iter_mut().enumerate() {
                *word = 0x1000_0000 + i as u32;
            }
            let raw = to_raw(&kernel);
            assert_eq!(to_kernel(&raw), kernel);
            assert_eq!(raw[PC], 0x1000_000f);
            assert_eq!(raw[SP], 0x1000_000d);

            let shown = from_raw(&raw);
            assert_eq!(
                (shown.arch.as_str(), shown.pc, shown.sp),
                ("arm", raw[PC], raw[SP])
            );
            let value = |name: &str| shown.values.iter().find(|r| r.name == name).unwrap().value;
            assert_eq!(value("r7"), 0x1000_0007);
            assert_eq!(value("lr"), 0x1000_000e);
            assert_eq!(value("cpsr"), 0x1000_0010);
            assert_eq!(index("r15"), Some(PC));
            assert_eq!(index("r14"), index("lr"));
            assert_eq!(index("x0"), None);
        }
    }
}

/// Which word holds the register called `name`.
pub fn index(name: &str) -> Option<usize> {
    LAYOUT.names.iter().position(|n| *n == name)
}

/// Builds the protocol register set from the raw kernel words.
pub fn from_raw(raw: &[u64]) -> Registers {
    let values = LAYOUT
        .names
        .iter()
        .zip(raw)
        .map(|(name, &value)| Register {
            name: (*name).to_string(),
            value,
        })
        .collect();
    Registers {
        arch: LAYOUT.arch.to_string(),
        pc: raw.get(LAYOUT.pc).copied().unwrap_or(0),
        sp: raw.get(LAYOUT.sp).copied().unwrap_or(0),
        values,
    }
}
