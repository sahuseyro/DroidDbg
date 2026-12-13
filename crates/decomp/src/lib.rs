//! Machine code to C, by the decompiler of [Ghidra](https://ghidra-sre.org).
//!
//! The decompiler is compiled from `third_party/ghidra` and reads the code it
//! works on through a [`Target`], so it can follow a live process as well as
//! a buffer.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libz_sys as _;

/// The instruction sets the bundled processor descriptions cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
    /// 32-bit ARM, as a 64-bit ARM machine also runs it. `thumb` says the
    /// function to read is in the Thumb instruction set.
    Arm {
        thumb: bool,
    },
}

impl Arch {
    /// The one this program itself is built for, if it is covered.
    pub fn native() -> Option<Arch> {
        if cfg!(target_arch = "x86_64") {
            Some(Arch::X86_64)
        } else if cfg!(target_arch = "aarch64") {
            Some(Arch::Aarch64)
        } else {
            None
        }
    }

    fn language(self) -> &'static CStr {
        let id: &[u8] = match self {
            Arch::X86_64 => b"x86:LE:64:default:gcc\0",
            Arch::Aarch64 => b"AARCH64:LE:64:v8A:default\0",
            Arch::Arm { .. } => b"ARM:LE:32:v8:default\0",
        };
        CStr::from_bytes_with_nul(id).expect("ends in its only NUL")
    }

    /// The file among the descriptions that says how instructions are read.
    fn instructions(self) -> &'static CStr {
        let file: &[u8] = match self {
            Arch::X86_64 => b"x86-64.sla\0",
            Arch::Aarch64 => b"AARCH64.sla\0",
            Arch::Arm { .. } => b"ARM8_le.sla\0",
        };
        CStr::from_bytes_with_nul(file).expect("ends in its only NUL")
    }

    /// Where the stand-ins for system calls are: addresses no code lives at.
    fn syscalls(self) -> u64 {
        match self {
            Arch::Arm { .. } => SYSCALLS_NARROW,
            _ => SYSCALLS,
        }
    }
}

/// Where the code being decompiled lives.
pub trait Target {
    /// Fills `buf` from the memory at `addr` and returns how many bytes of
    /// it could be read.
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize;

    /// The name of the function that starts at exactly `addr`.
    fn name(&mut self, addr: u64) -> Option<String>;

    /// Memory that does not change, as first and last address of each
    /// stretch. What code loads from there is taken for a constant, which
    /// is what lets a call through a table of addresses be named.
    fn constant(&mut self) -> Vec<(u64, u64)> {
        Vec::new()
    }

    /// Registers whose value on entering the function is known, by the
    /// name the processor description gives each. Code written to a
    /// convention that keeps a register for one thing, as compiled Java
    /// keeps one for its thread, is read with that thing in its place.
    fn held(&mut self) -> Vec<(&'static str, u64)> {
        Vec::new()
    }

    /// Whether the function at `addr` ever returns to its caller. After a
    /// call to one that does not, such as `abort`, nothing runs: taking the
    /// code that follows for more of the function garbles it.
    fn returns(&mut self, _addr: u64) -> bool {
        true
    }

    /// Whether the function at `addr` is the C function its name says: one
    /// that is takes its arguments as that function is declared to. A C++
    /// function, whose name once made readable may be the same, does not.
    fn named_in_c(&mut self, _addr: u64) -> bool {
        true
    }

    /// Whether a function starts at exactly `addr`. A jump there from the
    /// end of another function hands on to it, and is read as a call; a
    /// jump anywhere else is within the function being read.
    fn starts(&mut self, addr: u64) -> bool {
        self.name(addr).is_some()
    }
}

/// How well-known functions of the C library are called, and the types
/// they use: what lets a call be shown with the arguments it really has.
const DECLARATIONS: &str = concat!(
    include_str!("declarations.h"),
    "\n",
    include_str!("jni.h"),
    "\0"
);

/// Where the stand-ins for system calls are: an address no code lives at.
const SYSCALLS: u64 = 0xffff_ffff_0000_0000;
/// The same for a 32-bit target, whose addresses end below that: the
/// lowest pages, which no program is given.
const SYSCALLS_NARROW: u64 = 0x1000;
/// How far apart two of them are; as in `decomp.cc`.
const SYSCALL_STEP: u64 = 4;
const SYSCALL_COUNT: u64 = 0x1000;

/// The number of the system call `addr` stands for. A system call is read
/// as a call to a function, and [`Target::name`] and [`Target::returns`]
/// are asked about that function at an address this tells apart. The name
/// to give is the kernel's, such as `openat`; it is shown as `sys_openat`.
pub fn syscall_number(addr: u64) -> Option<u32> {
    let base = if addr < SYSCALLS {
        SYSCALLS_NARROW
    } else {
        SYSCALLS
    };
    let offset = addr.checked_sub(base)?;
    (offset % SYSCALL_STEP == 0 && offset / SYSCALL_STEP < SYSCALL_COUNT)
        .then_some((offset / SYSCALL_STEP) as u32)
}

type ReadFn = unsafe extern "C" fn(*mut c_void, u64, *mut u8, c_int) -> c_int;
type NameFn = unsafe extern "C" fn(*mut c_void, u64, *mut c_char, c_int) -> c_int;
type ReturnsFn = unsafe extern "C" fn(*mut c_void, u64) -> c_int;

extern "C" {
    fn ddbg_decompile(
        specdir: *const c_char,
        language: *const c_char,
        thumb: c_int,
        entry: u64,
        constant: *const u64,
        ranges: c_int,
        declared: *const c_char,
        held: *const c_char,
        syscalls: u64,
        read: ReadFn,
        name: NameFn,
        returns: ReturnsFn,
        starts: ReturnsFn,
        named_in_c: ReturnsFn,
        ctx: *mut c_void,
        out: *mut *mut c_char,
    ) -> c_int;
    fn ddbg_disassemble(
        specdir: *const c_char,
        slafile: *const c_char,
        thumb: c_int,
        addr: u64,
        bytes: *const u8,
        len: c_int,
        out: *mut *mut c_char,
    ) -> c_int;
    fn ddbg_free(text: *mut c_char);
}

unsafe extern "C" fn read_target(ctx: *mut c_void, addr: u64, buf: *mut u8, size: c_int) -> c_int {
    let Ok(size) = usize::try_from(size) else {
        return 0;
    };
    // SAFETY: `ctx` is the target `decompile` passed and `buf` holds `size`
    // bytes, both for the length of this call.
    let (target, buf) = unsafe {
        (
            &mut *(ctx as *mut &mut dyn Target),
            std::slice::from_raw_parts_mut(buf, size),
        )
    };
    // A panic must not unwind into the C++ that called this.
    catch_unwind(AssertUnwindSafe(|| target.read(addr, buf)))
        .map_or(0, |got| got.min(size) as c_int)
}

unsafe extern "C" fn name_target(
    ctx: *mut c_void,
    addr: u64,
    buf: *mut c_char,
    cap: c_int,
) -> c_int {
    let Ok(cap) = usize::try_from(cap) else {
        return 0;
    };
    // SAFETY: as in `read_target`.
    let (target, buf) = unsafe {
        (
            &mut *(ctx as *mut &mut dyn Target),
            std::slice::from_raw_parts_mut(buf.cast::<u8>(), cap),
        )
    };
    let Ok(Some(name)) = catch_unwind(AssertUnwindSafe(|| target.name(addr))) else {
        return 0;
    };
    let len = name.len().min(cap);
    buf[..len].copy_from_slice(&name.as_bytes()[..len]);
    len as c_int
}

unsafe extern "C" fn returns_target(ctx: *mut c_void, addr: u64) -> c_int {
    // SAFETY: as in `read_target`.
    let target = unsafe { &mut *(ctx as *mut &mut dyn Target) };
    catch_unwind(AssertUnwindSafe(|| target.returns(addr))).map_or(1, c_int::from)
}

unsafe extern "C" fn named_in_c_target(ctx: *mut c_void, addr: u64) -> c_int {
    // SAFETY: as in `read_target`.
    let target = unsafe { &mut *(ctx as *mut &mut dyn Target) };
    catch_unwind(AssertUnwindSafe(|| target.named_in_c(addr))).map_or(0, c_int::from)
}

unsafe extern "C" fn starts_target(ctx: *mut c_void, addr: u64) -> c_int {
    // SAFETY: as in `read_target`.
    let target = unsafe { &mut *(ctx as *mut &mut dyn Target) };
    catch_unwind(AssertUnwindSafe(|| target.starts(addr))).map_or(0, c_int::from)
}

/// The decompiler keeps state of its own between calls.
static ENGINE: Mutex<()> = Mutex::new(());

/// How long the decompiler is given for one function: what Ghidra gives it.
const LIMIT: Duration = Duration::from_secs(30);

/// Decompiles the function that starts at `entry` and returns it as C.
///
/// `spec` is a directory holding the processor descriptions, as [`spec_dir`]
/// returns.
///
/// The work is done in a process of its own, a copy of this one that ends
/// with it: there are functions the decompiler never finishes with and code
/// it fails on outright, and neither may take the caller along. What
/// `target` is asked there changes nothing in the caller's copy of it.
pub fn decompile(
    spec: &Path,
    arch: Arch,
    entry: u64,
    target: &mut dyn Target,
) -> Result<String, String> {
    let spec = CString::new(spec.as_os_str().as_encoded_bytes())
        .map_err(|_| "the path of the processor descriptions holds a NUL".to_string())?;
    let _one_at_a_time = ENGINE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    apart(LIMIT, || in_this_process(&spec, arch, entry, target))
}

/// Held while a copy of this process is made, and while an instruction is
/// read: a copy made in the middle of that would take half-changed state
/// of the reader along.
static COPYING: Mutex<()> = Mutex::new(());

/// The instruction at the start of `code`, which sits at `addr`, as text,
/// and how many bytes long it is; `None` where the bytes are none the
/// processor description knows. The description covers what a processor
/// had added to it over the years, vector and floating-point instructions
/// among it. `spec` is as for [`decompile`].
pub fn disassemble(spec: &Path, arch: Arch, addr: u64, code: &[u8]) -> Option<(String, usize)> {
    let spec = CString::new(spec.as_os_str().as_encoded_bytes()).ok()?;
    let _alone = COPYING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut out: *mut c_char = std::ptr::null_mut();
    // SAFETY: the strings and `code` outlive the call, which is alone in
    // the reader, and `out` receives a string to free where it returns
    // more than 0.
    let len = unsafe {
        ddbg_disassemble(
            spec.as_ptr(),
            arch.instructions().as_ptr(),
            c_int::from(arch == Arch::Arm { thumb: true }),
            addr,
            code.as_ptr(),
            code.len().min(16) as c_int,
            &mut out,
        )
    };
    if len <= 0 || out.is_null() {
        return None;
    }
    // SAFETY: `out` is a NUL-terminated string from `ddbg_disassemble`,
    // freed once by the side that allocated it.
    let text = unsafe {
        let text = CStr::from_ptr(out).to_string_lossy().into_owned();
        ddbg_free(out);
        text
    };
    Some((text, len as usize))
}

/// Runs `work` in a copy of this process and returns what it comes to, or
/// an error where it is not done within `limit` or the copy dies of it.
fn apart(limit: Duration, work: impl FnOnce() -> Result<String, String>) -> Result<String, String> {
    let failed = |what: &str| format!("{what}: {}", io::Error::last_os_error());
    let mut ends = [0 as c_int; 2];
    // SAFETY: `ends` holds the two descriptors the call writes.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(failed("cannot make a pipe for the decompiler"));
    }
    let [from, to] = ends;
    // SAFETY: the copy runs `work`, which reads memory and computes, writes
    // to a pipe that is its own, and ends without returning into the
    // caller's code or running what the caller left to run at exit.
    let copy = {
        let _alone = COPYING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        unsafe { libc::fork() }
    };
    if copy < 0 {
        let error = failed("cannot start a process for the decompiler");
        // SAFETY: both are open and this function's own.
        unsafe { (libc::close(from), libc::close(to)) };
        return Err(error);
    }
    if copy == 0 {
        // A leading byte tells an answer from an account of what went wrong.
        let (kind, text) = match catch_unwind(AssertUnwindSafe(work)) {
            Ok(Ok(text)) => (0u8, text),
            Ok(Err(text)) => (1u8, text),
            Err(_) => (1u8, "the decompiler failed".to_string()),
        };
        let mut bytes = vec![kind];
        bytes.extend_from_slice(text.as_bytes());
        let mut left = bytes.as_slice();
        while !left.is_empty() {
            // SAFETY: `left` is readable for its length.
            let wrote = unsafe { libc::write(to, left.as_ptr().cast(), left.len()) };
            if wrote <= 0 {
                break;
            }
            left = &left[wrote as usize..];
        }
        // SAFETY: ends this copy at once.
        unsafe { libc::_exit(0) };
    }
    // SAFETY: the copy holds its own; with this one open, the end of what
    // it writes would never show.
    unsafe { libc::close(to) };
    let deadline = Instant::now() + limit;
    let mut bytes = Vec::new();
    let mut late = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut wait = libc::pollfd {
            fd: from,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one descriptor to wait on, for as long as is left.
        let ready = unsafe { libc::poll(&mut wait, 1, left.as_millis().min(60_000) as c_int) };
        if ready == 0 && left.is_zero() {
            late = true;
            break;
        }
        if ready <= 0 {
            continue;
        }
        let mut chunk = [0u8; 16 * 1024];
        // SAFETY: `chunk` is writable for its length.
        let got = unsafe { libc::read(from, chunk.as_mut_ptr().cast(), chunk.len()) };
        if got <= 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..got as usize]);
    }
    // SAFETY: `from` is open, and `copy` is this function's child, ended
    // here if it has not ended itself and then waited for.
    unsafe {
        libc::close(from);
        if late {
            libc::kill(copy, libc::SIGKILL);
        }
        libc::waitpid(copy, std::ptr::null_mut(), 0);
    }
    if late {
        return Err(format!(
            "the decompiler did not finish with this function in {} seconds",
            limit.as_secs()
        ));
    }
    let Some((kind, text)) = bytes.split_first() else {
        return Err("the decompiler failed on this function".into());
    };
    let text = String::from_utf8_lossy(text).into_owned();
    match kind {
        0 => Ok(text),
        _ => Err(text),
    }
}

fn in_this_process(
    spec: &CStr,
    arch: Arch,
    entry: u64,
    target: &mut dyn Target,
) -> Result<String, String> {
    let mut target = target;
    let constant: Vec<u64> = target
        .constant()
        .into_iter()
        .filter(|(first, last)| first <= last)
        .flat_map(|(first, last)| [first, last])
        .collect();
    // One register to a line: its name, and its value in hexadecimal.
    let held: String = target
        .held()
        .into_iter()
        .map(|(register, value)| format!("{register} {value:x}\n"))
        .collect();
    let held = CString::new(held).expect("register names hold no NUL");
    let mut out: *mut c_char = std::ptr::null_mut();
    // SAFETY: the strings and `target` outlive the call, the callbacks match
    // what the C side declares, and `out` receives a string to free.
    let failed = unsafe {
        ddbg_decompile(
            spec.as_ptr(),
            arch.language().as_ptr(),
            c_int::from(arch == Arch::Arm { thumb: true }),
            entry,
            constant.as_ptr(),
            (constant.len() / 2) as c_int,
            DECLARATIONS.as_ptr().cast(),
            held.as_ptr(),
            arch.syscalls(),
            read_target,
            name_target,
            returns_target,
            starts_target,
            named_in_c_target,
            &mut target as *mut &mut dyn Target as *mut c_void,
            &mut out,
        )
    };
    if out.is_null() {
        return Err("out of memory".into());
    }
    // SAFETY: `out` is a NUL-terminated string from `ddbg_decompile`.
    let text = unsafe { CStr::from_ptr(out) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: freed once, by the side that allocated it.
    unsafe { ddbg_free(out) };
    if failed == 0 {
        Ok(text)
    } else {
        Err(text)
    }
}

macro_rules! spec_files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_bytes!(concat!("../../../third_party/ghidra/spec/", $name)))),*]
    };
}

/// The descriptions of the processor this program runs on.
#[cfg(target_arch = "x86_64")]
const SPEC: &[(&str, &[u8])] = spec_files![
    "x86.ldefs",
    "x86-64.pspec",
    "x86-64-gcc.cspec",
    "x86-64.sla",
    "ARM.ldefs",
    "ARMt.pspec",
    "ARM.cspec",
    "ARM8_le.sla"
];
/// And of the 32-bit processor a 64-bit ARM machine also runs programs of.
#[cfg(target_arch = "aarch64")]
const SPEC: &[(&str, &[u8])] = spec_files![
    "AARCH64.ldefs",
    "AARCH64.pspec",
    "AARCH64.cspec",
    "AARCH64.sla",
    "ARM.ldefs",
    "ARMt.pspec",
    "ARM.cspec",
    "ARM8_le.sla"
];
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SPEC: &[(&str, &[u8])] = &[];

/// Writes the bundled descriptions of this machine's processor to a
/// directory under `parent` and returns it. Files already there are kept.
pub fn spec_dir(parent: &Path) -> io::Result<PathBuf> {
    let dir = parent.join(concat!("droiddbg-spec-", env!("CARGO_PKG_VERSION")));
    fs::create_dir_all(&dir)?;
    for (name, bytes) in SPEC {
        let path = dir.join(name);
        let present = fs::metadata(&path).is_ok_and(|meta| meta.len() == bytes.len() as u64);
        if !present {
            // Written aside and renamed, so a reader never sees half a file.
            let partial = dir.join(format!("{name}.{}", std::process::id()));
            fs::write(&partial, bytes)?;
            fs::rename(&partial, &path)?;
        }
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundled() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/ghidra/spec")
    }

    /// Code at a fixed address, as if loaded there.
    struct Image {
        base: u64,
        code: &'static [u8],
        names: &'static [(u64, &'static str)],
        /// The address of a function that never returns, if any.
        aborts: Option<u64>,
    }

    impl Target for Image {
        fn read(&mut self, addr: u64, buf: &mut [u8]) -> usize {
            let Some(start) = addr.checked_sub(self.base).map(|offset| offset as usize) else {
                return 0;
            };
            let Some(code) = self.code.get(start..) else {
                return 0;
            };
            let len = code.len().min(buf.len());
            buf[..len].copy_from_slice(&code[..len]);
            len
        }

        fn name(&mut self, addr: u64) -> Option<String> {
            // What opens a file, by the number each processor gives it.
            if let Some(56 | 257) = syscall_number(addr) {
                return Some("openat".into());
            }
            // What copies a file descriptor on x86-64, an `int` in C.
            if let Some(32) = syscall_number(addr) {
                return Some("dup".into());
            }
            // What ends a program, by its number on 32-bit ARM.
            if let (Some(248), true) = (syscall_number(addr), addr < 0x1_0000) {
                return Some("exit_group".into());
            }
            // And one the decompiler is told nothing about.
            if let Some(999) = syscall_number(addr) {
                return Some("made_up".into());
            }
            self.names
                .iter()
                .find(|(at, _)| *at == addr)
                .map(|(_, name)| name.to_string())
        }

        fn returns(&mut self, addr: u64) -> bool {
            self.aborts != Some(addr)
        }
    }

    // What clang -O1 makes, for each processor, of
    //
    //   int count_spaces(const char *text) {
    //     int n = 0;
    //     for (; *text; ++text) if (*text == ' ') n++;
    //     return n;
    //   }
    //
    //   int longest(const char **words, int count) {
    //     int best = 0;
    //     for (int i = 0; i < count; ++i) {
    //       int n = count_spaces(words[i]);
    //       if (n > best) best = n;
    //     }
    //     return best;
    //   }
    //
    // with `longest` at 0x30 on x86-64 and at 0x28 on AArch64.
    #[rustfmt::skip]
    const SAMPLE_X86: &[u8] = &[
        0x31, 0xc0, 0xeb, 0x11, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xc0, 0x48, 0xff, 0xc7, 0x0f, 0xb6, 0x0f, 0x83, 0xf9, 0x20, 0x74, 0xf3, 0x85, 0xc9, 0x75,
        0xf1, 0xc3, 0x66, 0x66, 0x66, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x55, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x85, 0xf6, 0x7e, 0x2d, 0x48, 0x89, 0xfb, 0x41, 0x89,
        0xf6, 0x45, 0x31, 0xff, 0x31, 0xed, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x4a, 0x8b, 0x3c, 0xfb, 0xe8, 0xa7, 0xff, 0xff, 0xff, 0x39, 0xe8, 0x0f, 0x4f, 0xe8, 0x49, 0xff,
        0xc7, 0x4d, 0x39, 0xfe, 0x75, 0xea, 0xeb, 0x02, 0x31, 0xed, 0x89, 0xe8, 0x48, 0x83, 0xc4, 0x08,
        0x5b, 0x41, 0x5e, 0x41, 0x5f, 0x5d, 0xc3,
    ];
    #[rustfmt::skip]
    const SAMPLE_A64: &[u8] = &[
        0xe8, 0x03, 0x1f, 0x2a, 0x03, 0x00, 0x00, 0x14, 0x08, 0x05, 0x00, 0x11, 0x00, 0x04, 0x00, 0x91,
        0x09, 0x00, 0x40, 0x39, 0x3f, 0x81, 0x00, 0x71, 0x80, 0xff, 0xff, 0x54, 0x89, 0xff, 0xff, 0x35,
        0xe0, 0x03, 0x08, 0x2a, 0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b, 0xbd, 0xa9, 0xf5, 0x0b, 0x00, 0xf9,
        0xf4, 0x4f, 0x02, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0x3f, 0x04, 0x00, 0x71, 0x6b, 0x01, 0x00, 0x54,
        0xf4, 0x03, 0x00, 0xaa, 0xf3, 0x03, 0x1f, 0x2a, 0xf5, 0x03, 0x01, 0x2a, 0x80, 0x86, 0x40, 0xf8,
        0xec, 0xff, 0xff, 0x97, 0x1f, 0x00, 0x13, 0x6b, 0x13, 0xc0, 0x93, 0x1a, 0xb5, 0x06, 0x00, 0xf1,
        0x61, 0xff, 0xff, 0x54, 0x02, 0x00, 0x00, 0x14, 0xf3, 0x03, 0x1f, 0x2a, 0xe0, 0x03, 0x13, 0x2a,
        0xf4, 0x4f, 0x42, 0xa9, 0xf5, 0x0b, 0x40, 0xf9, 0xfd, 0x7b, 0xc3, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
    ];

    const BASE: u64 = 0x40_1000;

    fn sample(arch: Arch, function: &str) -> String {
        let (code, longest) = match arch {
            Arch::X86_64 => (SAMPLE_X86, 0x30),
            Arch::Aarch64 => (SAMPLE_A64, 0x28),
            Arch::Arm { .. } => unreachable!("the sample is not built for it"),
        };
        let names: &'static [(u64, &'static str)] = match arch {
            Arch::X86_64 => &[(BASE, "count_spaces"), (BASE + 0x30, "longest")],
            Arch::Aarch64 | Arch::Arm { .. } => &[(BASE, "count_spaces"), (BASE + 0x28, "longest")],
        };
        let entry = if function == "longest" {
            BASE + longest
        } else {
            BASE
        };
        let mut image = Image {
            base: BASE,
            code,
            names,
            aborts: None,
        };
        let c = decompile(&bundled(), arch, entry, &mut image).unwrap();
        println!("{c}");
        c
    }

    #[test]
    fn a_loop_comes_back_as_a_loop() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let c = sample(arch, "count_spaces");
            assert!(c.contains("count_spaces(char *param_1)"), "{arch:?}: {c}");
            assert!(c.contains("== ' '"), "{arch:?}: {c}");
            assert!(c.contains("while") || c.contains("for"), "{arch:?}: {c}");
            assert!(c.contains("return"), "{arch:?}: {c}");
        }
    }

    #[test]
    fn what_it_calls_goes_by_name() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let c = sample(arch, "longest");
            assert!(c.contains("longest("), "{arch:?}: {c}");
            assert!(c.contains("= count_spaces("), "{arch:?}: {c}");
        }
    }

    /// `longest`, with the function it calls taken for something else.
    fn longest_calling(arch: Arch, callee: &'static str, aborts: bool) -> String {
        let (code, entry) = match arch {
            Arch::X86_64 => (SAMPLE_X86, BASE + 0x30),
            Arch::Aarch64 => (SAMPLE_A64, BASE + 0x28),
            Arch::Arm { .. } => unreachable!("the sample is not built for it"),
        };
        let names: &'static [(u64, &'static str)] = match callee {
            "strlen" => &[(BASE, "strlen")],
            _ => &[],
        };
        let mut image = Image {
            base: BASE,
            code,
            names,
            aborts: aborts.then_some(BASE),
        };
        decompile(&bundled(), arch, entry, &mut image).unwrap()
    }

    #[test]
    fn a_known_function_is_called_as_it_is_declared() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            // Taken for strlen, the callee takes a text and gives a size.
            let c = longest_calling(arch, "strlen", false);
            assert!(c.contains("size_t "), "{arch:?}: {c}");
            assert!(c.contains("= strlen("), "{arch:?}: {c}");
            assert!(c.contains("char *"), "{arch:?}: {c}");
        }
    }

    #[test]
    fn nothing_follows_a_call_that_never_returns() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            // One without a name goes by its address, as in Ghidra.
            let returning = longest_calling(arch, "", false);
            assert!(returning.contains("= FUN_401000("), "{arch:?}: {returning}");
            assert!(returning.contains("return "), "{arch:?}: {returning}");

            let aborting = longest_calling(arch, "", true);
            assert!(aborting.contains("does not return"), "{arch:?}: {aborting}");
            assert!(aborting.contains("FUN_401000("), "{arch:?}: {aborting}");
            assert!(!aborting.contains("= FUN_401000("), "{arch:?}: {aborting}");
        }
    }

    /// A function that asks the kernel for something and returns one more
    /// than the answer. The number of the system call is written into it,
    /// or with `None` taken from its caller.
    fn asking_the_kernel(arch: Arch, number: Option<u32>) -> String {
        #[rustfmt::skip]
        let code: &'static [u8] = match (arch, number) {
            // mov eax, 257; syscall; add eax, 1; ret
            (Arch::X86_64, Some(257)) => &[0xb8, 0x01, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x83, 0xc0, 0x01, 0xc3],
            // mov eax, 999; syscall; add eax, 1; ret
            (Arch::X86_64, Some(999)) => &[0xb8, 0xe7, 0x03, 0x00, 0x00, 0x0f, 0x05, 0x83, 0xc0, 0x01, 0xc3],
            // mov eax, edi; syscall; add eax, 1; ret
            (Arch::X86_64, None) => &[0x89, 0xf8, 0x0f, 0x05, 0x83, 0xc0, 0x01, 0xc3],
            // mov x8, #56; svc #0; add w0, w0, #1; ret
            (Arch::Aarch64, Some(56)) => &[
                0x08, 0x07, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x04, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6,
            ],
            // mov x8, #999; svc #0; add w0, w0, #1; ret
            (Arch::Aarch64, Some(999)) => &[
                0xe8, 0x7c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x04, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6,
            ],
            // mov x8, x0; svc #0; add w0, w0, #1; ret
            (Arch::Aarch64, None) => &[
                0xe8, 0x03, 0x00, 0xaa, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x04, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6,
            ],
            other => panic!("no code for {other:?}"),
        };
        let mut image = Image {
            base: BASE,
            code,
            names: &[],
            aborts: None,
        };
        decompile(&bundled(), arch, BASE, &mut image).unwrap()
    }

    #[test]
    fn a_system_call_is_a_call_by_name() {
        for (arch, opens) in [(Arch::Aarch64, 56), (Arch::X86_64, 257)] {
            // One the decompiler knows the arguments of.
            let c = asking_the_kernel(arch, Some(opens));
            println!("{c}");
            assert!(
                c.contains("= sys_openat(param_1,param_2,param_3,"),
                "{arch:?}: {c}"
            );
            assert!(c.contains("char *param_2"), "{arch:?}: {c}");
            assert!(c.contains("+ 1"), "{arch:?}: {c}");
            assert!(
                !c.contains("CallSupervisor") && !c.contains("syscall"),
                "{arch:?}: {c}"
            );

            // One it does not: the number is no argument of it.
            let c = asking_the_kernel(arch, Some(999));
            println!("{c}");
            assert!(c.contains("= sys_made_up()"), "{arch:?}: {c}");
            assert!(c.contains("+ 1"), "{arch:?}: {c}");
        }
    }

    /// `asctime_r` as Android's C library has it, compiled for AArch64 by
    /// clang -O2 with a stack protector, followed by empty stand-ins for
    /// what it calls. It ends, on two of its paths, by jumping to
    /// `__strcpy_chk`, and the stand-ins lie right behind the call to
    /// `__stack_chk_fail` that is its last instruction.
    const ASCTIME: &[u8] = include_bytes!("../tests/data/asctime.bin");

    #[test]
    fn a_jump_to_another_function_hands_on_to_it() {
        let mut image = Image {
            base: BASE,
            code: ASCTIME,
            names: &[
                (0x40_1000, "asctime_r"),
                (0x40_1188, "strftime"),
                (0x40_11a8, "snprintf"),
                (0x40_11f8, "__strlen_chk"),
                (0x40_1210, "__strcpy_chk"),
                (0x40_122c, "__errno"),
                (0x40_1234, "__stack_chk_fail"),
            ],
            aborts: Some(0x40_1234),
        };
        let c = decompile(&bundled(), Arch::Aarch64, BASE, &mut image).unwrap();
        println!("{c}");
        // The other function is called, not read as more of this one.
        assert!(c.contains("= __strcpy_chk(param_2,acStack_a3,"), "{c}");
        assert!(!c.contains("register_sp"), "{c}");
        // Until the last call is known never to return, what lies behind
        // it passes for this function's own code, and calls into it are
        // none: they are named once it is known, on a further reading.
        assert!(c.contains("strftime(acStack_55,0xd,"), "{c}");
        assert!(c.contains("snprintf(acStack_a3,0x4e,"), "{c}");
        assert!(!c.contains("func_0x"), "{c}");
    }

    /// What clang -O2 makes for 32-bit ARM, once in each of its two
    /// instruction sets, of
    ///
    ///   static int scale(int x) { return x * 3 + 1; }
    ///   int total(const int *values, int count) {
    ///     int sum = 0;
    ///     for (int i = 0; i < count; i++) sum += scale(values[i]);
    ///     return sum;
    ///   }
    ///
    /// followed by `leave`, which asks the kernel for call 248 with what
    /// it was handed. The code is loaded at 0x10000.
    const TOTAL_THUMB: &[u8] = include_bytes!("../tests/data/total.thumb.bin");
    const TOTAL_ARM: &[u8] = include_bytes!("../tests/data/total.arm.bin");

    #[test]
    fn code_of_a_32_bit_arm_program_is_read_in_either_instruction_set() {
        type Names = &'static [(u64, &'static str)];
        let sets: [(bool, &'static [u8], Names); 2] = [
            (
                true,
                TOTAL_THUMB,
                &[
                    (0x1_0000, "total"),
                    (0x1_002c, "scale"),
                    (0x1_0034, "leave"),
                ],
            ),
            (
                false,
                TOTAL_ARM,
                &[
                    (0x1_0000, "total"),
                    (0x1_0044, "scale"),
                    (0x1_0050, "leave"),
                ],
            ),
        ];
        for (thumb, code, names) in sets {
            let mut image = Image {
                base: 0x1_0000,
                code,
                names,
                aborts: None,
            };
            let arch = Arch::Arm { thumb };
            let c = decompile(&bundled(), arch, 0x1_0000, &mut image).unwrap();
            println!("{c}");
            assert!(c.contains("int total("), "{arch:?}: {c}");
            assert!(c.contains("*param_1,int param_2)"), "{arch:?}: {c}");
            assert!(c.contains("scale(*"), "{arch:?}: {c}");
            assert!(c.contains("do {") || c.contains("for ("), "{arch:?}: {c}");
            assert!(!c.contains("halt_baddata"), "{arch:?}: {c}");

            // The kernel is asked by a number in r7.
            let c = decompile(&bundled(), arch, names[2].0, &mut image).unwrap();
            println!("{c}");
            assert!(c.contains("sys_exit_group(param_1)"), "{arch:?}: {c}");
            assert!(!c.contains("software_interrupt"), "{arch:?}: {c}");
        }
    }

    /// `halves` as the bytes of Thumb code.
    fn thumb_code(halves: &[u16]) -> Vec<u8> {
        halves.iter().flat_map(|half| half.to_le_bytes()).collect()
    }

    #[test]
    fn memory_cleared_through_a_vector_register_reads_as_zeros() {
        // What a compiler makes of clearing a structure: a vector register
        // set to zero and stored twice, 32 bytes in all.
        //   push {r4, r5, r7, lr}; add r7, sp, #8; vmov.i32 q8, #0
        //   mov r5, r0; mov r4, r1; asrs r1, r1, #31; str r1, [r5, #36]
        //   vst1.32 {d16, d17}, [r0]!; vst1.32 {d16, d17}, [r0]!
        //   str r4, [r0]; ldr r0, [r5]; add r0, r4; pop {r4, r5, r7, pc}
        let code = thumb_code(&[
            0xb5b0, 0xaf02, 0xefc0, 0x0050, 0x4605, 0x460c, 0x17c9, 0x6269, 0xf940, 0x0a8d, 0xf940,
            0x0a8d, 0x6004, 0x6828, 0x4420, 0xbdb0,
        ]);
        let mut image = Image {
            base: 0x1_0000,
            code: code.leak(),
            names: &[(0x1_0000, "clear")],
            aborts: None,
        };
        let arch = Arch::Arm { thumb: true };
        let c = decompile(&bundled(), arch, 0x1_0000, &mut image).unwrap();
        println!("{c}");
        for word in 0..8 {
            assert!(c.contains(&format!("param_1[{word}] = 0;")), "{c}");
        }
        assert!(c.contains("param_1[8] = param_2;"), "{c}");
        assert!(!c.contains("undefined  [16]"), "{c}");
    }

    #[test]
    fn what_a_compiler_calls_to_divide_is_shown_with_what_it_divides() {
        // A division of numbers the processor cannot divide itself:
        //   push {r7, lr}; bl 0x10008; pop {r7, pc}
        // and what is called to do it, which takes the two numbers where
        // the function got them, so that nothing in the code hands them on.
        let code = thumb_code(&[0xb580, 0xf000, 0xf801, 0xbd80, 0x4770]);
        let mut image = Image {
            base: 0x1_0000,
            code: code.leak(),
            names: &[(0x1_0000, "divide"), (0x1_0008, "__aeabi_ldivmod")],
            aborts: None,
        };
        let arch = Arch::Arm { thumb: true };
        let c = decompile(&bundled(), arch, 0x1_0000, &mut image).unwrap();
        println!("{c}");
        assert!(c.contains("__aeabi_ldivmod(CONCAT44(param_2,param_1),CONCAT44(param_4,param_3))"));
        assert!(c.contains("longlong divide("), "{c}");
    }

    #[test]
    fn instructions_the_disassembler_does_not_know_are_read() {
        let spec = bundled();
        let thumb = |halves: &[u16]| {
            disassemble(
                &spec,
                Arch::Arm { thumb: true },
                0x1000,
                &thumb_code(halves),
            )
        };
        let arm = |word: u32| {
            disassemble(
                &spec,
                Arch::Arm { thumb: false },
                0x1000,
                &word.to_le_bytes(),
            )
        };
        let read = |text: &str, len| Some((text.to_string(), len));
        assert_eq!(thumb(&[0xefc0, 0x0050]), read("vmov.i32 q8,#0x0", 4));
        // The same address again, with other code at it and in the other
        // instruction set: nothing of the time before is left.
        assert_eq!(arm(0xf442_0acd), read("vst1.64 {d16,d17},[r2]!", 4));
        assert_eq!(arm(0xe180_3e92), read("stlex r3,r2,[r0]", 4));
        assert_eq!(thumb(&[0xe8c0, 0x2fe3]), read("stlex r3,r2,[r0]", 4));
        assert_eq!(thumb(&[0xed90, 0x0b02]), read("vldr.64 d0,[r0,#0x8]", 4));
        assert_eq!(thumb(&[0xbf00]), read("nop", 2));
        // No instruction, and one cut off.
        assert_eq!(arm(0xffff_ffff), None);
        assert_eq!(thumb(&[0xefc0]), None);
        // And the decompiler still works after it, in a copy of a process
        // that has read instructions.
        let mut image = Image {
            base: 0x1_0000,
            code: TOTAL_THUMB,
            names: &[(0x1_0000, "total")],
            aborts: None,
        };
        let c = decompile(&spec, Arch::Arm { thumb: true }, 0x1_0000, &mut image).unwrap();
        assert!(c.contains("int total("), "{c}");
        assert_eq!(thumb(&[0xbf00]), read("nop", 2));
    }

    #[test]
    fn work_that_does_not_end_or_dies_is_an_error() {
        // Work that ends is given long: a copy that dies leaves a record
        // of its memory behind first, which takes the longer the more
        // the tests beside this one have had the process load.
        let limit = Duration::from_secs(20);
        assert_eq!(apart(limit, || Ok("done".into())), Ok("done".into()));
        assert_eq!(apart(limit, || Err("no".into())), Err("no".into()));
        // More than a pipe holds at once.
        let long = "x".repeat(1 << 20);
        assert_eq!(apart(limit, || Ok(long.clone())), Ok(long.clone()));
        let late = apart(Duration::from_millis(200), || loop {
            std::thread::sleep(Duration::from_secs(1));
        });
        assert!(late.unwrap_err().contains("did not finish"));
        let died = apart(limit, || std::process::abort());
        assert!(died.unwrap_err().contains("failed"));
        let panicked = apart(limit, || panic!("on purpose"));
        assert!(panicked.unwrap_err().contains("failed"));
    }

    #[test]
    fn the_kernel_answers_in_a_whole_register() {
        // mov eax, 32; syscall; cmp rax, -4095; jae +1; ret; or rax, -1; ret:
        // how a C library tells an error from an answer.
        #[rustfmt::skip]
        let code: &'static [u8] = &[
            0xb8, 0x20, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x3d, 0x01, 0xf0, 0xff, 0xff,
            0x73, 0x01, 0xc3, 0x48, 0x83, 0xc8, 0xff, 0xc3,
        ];
        let mut image = Image {
            base: BASE,
            code,
            names: &[],
            aborts: None,
        };
        let c = decompile(&bundled(), Arch::X86_64, BASE, &mut image).unwrap();
        println!("{c}");
        assert!(c.contains("= sys_dup(param_1)"), "{c}");
        // Taken for the 32 bits of an int, the answer could never be one
        // of the errors it is compared with.
        assert!(c.contains("ulong uVar1"), "{c}");
        assert!(c.contains("uVar1 < 0xfffffffffffff001"), "{c}");
    }

    #[test]
    fn a_system_call_without_a_number_stays_what_the_processor_does() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let c = asking_the_kernel(arch, None);
            println!("{c}");
            let plain = match arch {
                Arch::X86_64 => "syscall()",
                Arch::Aarch64 => "CallSupervisor(0)",
                Arch::Arm { .. } => "software_interrupt(0)",
            };
            assert!(c.contains(plain), "{arch:?}: {c}");
            assert!(!c.contains("0xffffffff"), "{arch:?}: {c}");
        }
    }

    // What clang -O1 makes of
    //
    //   jint Java_demo_Main_count(JNIEnv *env, jobject thiz, jarray items) {
    //     return (*env)->GetArrayLength(env, items) + 1;
    //   }
    #[test]
    fn a_function_java_calls_is_handed_the_environment() {
        #[rustfmt::skip]
        let code: [(Arch, &'static [u8]); 2] = [
            (Arch::X86_64, &[
                0x50, 0x48, 0x8b, 0x07, 0x48, 0x89, 0xd6, 0xff, 0x90, 0x58, 0x05, 0x00, 0x00, 0xff, 0xc0, 0x59,
                0xc3,
            ]),
            (Arch::Aarch64, &[
                0xfe, 0x0f, 0x1f, 0xf8, 0x08, 0x00, 0x40, 0xf9, 0xe1, 0x03, 0x02, 0xaa, 0x08, 0xad, 0x42, 0xf9,
                0x00, 0x01, 0x3f, 0xd6, 0x00, 0x04, 0x00, 0x11, 0xfe, 0x07, 0x41, 0xf8, 0xc0, 0x03, 0x5f, 0xd6,
            ]),
        ];
        for (arch, code) in code {
            let mut image = Image {
                base: BASE,
                code,
                names: &[(BASE, "Java_demo_Main_count")],
                aborts: None,
            };
            let c = decompile(&bundled(), arch, BASE, &mut image).unwrap();
            assert!(
                c.contains("Java_demo_Main_count(JNIEnv *env,"),
                "{arch:?}: {c}"
            );
            assert!(c.contains("(*env)->GetArrayLength)(env,"), "{arch:?}: {c}");
            assert!(c.contains("jarray param_3"), "{arch:?}: {c}");

            // By any other name it is a function like any other.
            image.names = &[(BASE, "count")];
            let c = decompile(&bundled(), arch, BASE, &mut image).unwrap();
            assert!(!c.contains("GetArrayLength"), "{arch:?}: {c}");
            assert!(c.contains("+ 0x558)"), "{arch:?}: {c}");
        }
    }

    // What clang -O1 makes of
    //
    //   jint count(jarray items) {
    //     JNIEnv *env = current();
    //     return (*env)->GetArrayLength(env, items) + 1;
    //   }
    //
    // with a `current` that answers nothing right after it.
    #[test]
    fn the_environment_is_known_from_the_function_that_gives_it() {
        #[rustfmt::skip]
        let code: [(Arch, u64, &'static [u8]); 2] = [
            (Arch::X86_64, 0x1c, &[
                0x53, 0x48, 0x89, 0xfb, 0xe8, 0x13, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x08, 0x48, 0x89, 0xc7, 0x48,
                0x89, 0xde, 0xff, 0x91, 0x58, 0x05, 0x00, 0x00, 0xff, 0xc0, 0x5b, 0xc3, 0x31, 0xc0, 0xc3,
            ]),
            (Arch::Aarch64, 0x28, &[
                0xfe, 0x4f, 0xbf, 0xa9, 0xf3, 0x03, 0x00, 0xaa, 0x08, 0x00, 0x00, 0x94, 0x08, 0x00, 0x40, 0xf9,
                0xe1, 0x03, 0x13, 0xaa, 0x08, 0xad, 0x42, 0xf9, 0x00, 0x01, 0x3f, 0xd6, 0x00, 0x04, 0x00, 0x11,
                0xfe, 0x4f, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6, 0xe0, 0x03, 0x1f, 0xaa, 0xc0, 0x03, 0x5f, 0xd6,
            ]),
        ];
        for (arch, current, code) in code {
            let names: &'static [(u64, &'static str)] = match arch {
                Arch::X86_64 => &[(BASE + 0x1c, "facebook::jni::Environment::current")],
                Arch::Aarch64 => &[(BASE + 0x28, "facebook::jni::Environment::current")],
                Arch::Arm { .. } => unreachable!("the sample is not built for it"),
            };
            assert_eq!(names[0].0, BASE + current);
            let mut image = Image {
                base: BASE,
                code,
                names,
                aborts: None,
            };
            let c = decompile(&bundled(), arch, BASE, &mut image).unwrap();
            assert!(
                c.contains("= facebook::jni::Environment::current();"),
                "{arch:?}: {c}"
            );
            assert!(c.contains(")->GetArrayLength)("), "{arch:?}: {c}");
        }
    }

    #[test]
    fn unreadable_code_is_an_error() {
        let mut image = Image {
            base: BASE,
            code: SAMPLE_X86,
            names: &[],
            aborts: None,
        };
        let failed = decompile(&bundled(), Arch::X86_64, 0x90_0000, &mut image).unwrap_err();
        assert!(failed.contains("0x900000"), "{failed}");
    }

    #[test]
    fn bundled_descriptions_are_written_once() {
        let parent = std::env::temp_dir().join(format!("droiddbg-decomp-{}", std::process::id()));
        let dir = spec_dir(&parent).unwrap();
        let written: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(written.len(), SPEC.len());
        assert_eq!(spec_dir(&parent).unwrap(), dir);
        fs::remove_dir_all(parent).unwrap();
    }
}
