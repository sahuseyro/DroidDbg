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
