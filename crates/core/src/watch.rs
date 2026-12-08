//! Hardware watchpoints: the processor's debug registers, set per thread
//! through ptrace.
//!
//! The two architectures differ in when the stop happens. x86 reports a
//! watchpoint after the access; aarch64 reports it before, with the
//! instruction still to run. The engine evens that out, see
//! `Engine::finish_watch`.

use std::io;

use droiddbg_proto::{WatchAccess, Watchpoint};
use libc::{c_int, c_long, pid_t};

/// Most watchpoints offered. Both architectures have at least this many
/// debug registers on nearly all hardware; `apply` fails where they do not.
pub const MAX_WATCHPOINTS: usize = 4;

fn ptrace(request: c_int, tid: pid_t, addr: usize, data: usize) -> io::Result<c_long> {
    // SAFETY: the pointer-carrying requests used in this module pass
    // addresses of live locals; all others pass plain integers.
    let ret = unsafe { libc::ptrace(request as _, tid, addr, data) };
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// Checks what the debug registers can express.
pub fn validate(watch: &Watchpoint) -> Result<(), String> {
    if !matches!(watch.len, 1 | 2 | 4 | 8) {
        return Err("a watchpoint covers 1, 2, 4 or 8 bytes".into());
    }
    if watch.addr % watch.len as u64 != 0 {
        return Err(format!(
            "a {}-byte watchpoint must start at a multiple of {}",
            watch.len, watch.len
        ));
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;

    const PTRACE_PEEKUSER: c_int = 3;
    const PTRACE_POKEUSER: c_int = 6;
    /// `offsetof(struct user, u_debugreg)`.
    const DEBUGREG: usize = 848;
    const DR6: usize = 6;
    const DR7: usize = 7;

    fn poke(tid: i32, reg: usize, value: u64) -> io::Result<()> {
        ptrace(PTRACE_POKEUSER, tid, DEBUGREG + reg * 8, value as usize).map(|_| ())
    }

    /// Makes `tid`'s debug registers hold exactly `watches`.
    pub fn apply(tid: i32, watches: &[Watchpoint]) -> io::Result<()> {
        // Disable everything first: the kernel refuses to change the
        // address of a slot that is switched on.
        poke(tid, DR7, 0)?;
        let mut control = 0u64;
        for (slot, watch) in watches.iter().enumerate() {
            poke(tid, slot, watch.addr)?;
            let access: u64 = match watch.access {
                WatchAccess::Write => 0b01,
                WatchAccess::ReadWrite => 0b11,
            };
            let len: u64 = match watch.len {
                1 => 0b00,
                2 => 0b01,
                4 => 0b11,
                _ => 0b10,
            };
            control |= 1 << (slot * 2) | access << (16 + slot * 4) | len << (18 + slot * 4);
        }
        if control != 0 {
            poke(tid, DR7, control)?;
        }
        Ok(())
    }

    /// If the trap `tid` just reported came from a watchpoint, returns the
    /// address of that watchpoint.
    pub fn hit(tid: i32, watches: &[Watchpoint]) -> Option<u64> {
        // A failed read is -1, which the status register never holds.
        let status = ptrace(PTRACE_PEEKUSER, tid, DEBUGREG + DR6 * 8, 0).ok()?;
        let slot = (0..watches.len()).find(|slot| status as u64 & (1 << slot) != 0)?;
        let _ = poke(tid, DR6, 0);
        Some(watches[slot].addr)
    }

    /// Whether the access is still to happen when the stop is reported.
    pub const STOPS_BEFORE_ACCESS: bool = false;
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;

    const PTRACE_GETSIGINFO: c_int = 0x4202;
    const PTRACE_GETREGSET: c_int = 0x4204;
    const PTRACE_SETREGSET: c_int = 0x4205;
    const NT_ARM_HW_WATCH: usize = 0x403;
    const TRAP_HWBKPT: c_int = 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Slot {
        addr: u64,
        ctrl: u32,
        pad: u32,
    }

    /// `struct user_hwdebug_state`, cut down to the slots used here.
    #[repr(C)]
    #[derive(Default)]
    struct State {
        info: u32,
        pad: u32,
        slots: [Slot; MAX_WATCHPOINTS],
    }

    pub fn apply(tid: i32, watches: &[Watchpoint]) -> io::Result<()> {
        let mut state = State::default();
        // Asking for the header alone tells how many slots there are.
        let mut iov = libc::iovec {
            iov_base: (&mut state as *mut State).cast(),
            iov_len: 8,
        };
        ptrace(
            PTRACE_GETREGSET,
            tid,
            NT_ARM_HW_WATCH,
            &mut iov as *mut _ as usize,
        )?;
        let available = ((state.info & 0xff) as usize).min(MAX_WATCHPOINTS);
        if watches.len() > available {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("this processor has {available} watchpoint registers"),
            ));
        }
        for (slot, watch) in state.slots.iter_mut().zip(watches) {
            let access: u32 = match watch.access {
                WatchAccess::Write => 0b10,
                WatchAccess::ReadWrite => 0b11,
            };
            // One bit per watched byte, counted from the address.
            let bytes: u32 = (1 << watch.len) - 1;
            slot.addr = watch.addr;
            // Enabled, for user mode.
            slot.ctrl = 1 | 0b10 << 1 | access << 3 | bytes << 5;
        }
        let mut iov = libc::iovec {
            iov_base: (&mut state as *mut State).cast(),
            iov_len: 8 + available * std::mem::size_of::<Slot>(),
        };
        ptrace(
            PTRACE_SETREGSET,
            tid,
            NT_ARM_HW_WATCH,
            &mut iov as *mut _ as usize,
        )?;
        Ok(())
    }

    pub fn hit(tid: i32, watches: &[Watchpoint]) -> Option<u64> {
        // SAFETY: an all-zero siginfo is a valid value to overwrite.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        ptrace(PTRACE_GETSIGINFO, tid, 0, &mut info as *mut _ as usize).ok()?;
        if info.si_signo != libc::SIGTRAP || info.si_code != TRAP_HWBKPT {
            return None;
        }
        // SAFETY: for this signal and code the kernel filled in the address.
        let accessed = unsafe { info.si_addr() } as u64;
        // The reported address is where the access began, which can be a
        // little below the watched bytes when a wider access covers them.
        let nearest = watches.iter().min_by_key(|w| w.addr.abs_diff(accessed))?;
        Some(nearest.addr)
    }

    pub const STOPS_BEFORE_ACCESS: bool = true;
}

pub use arch::{apply, hit, STOPS_BEFORE_ACCESS};
