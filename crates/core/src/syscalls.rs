//! System call names and where the calls keep their arguments.
//!
//! The numbers come from the `libc` crate's constants for the architecture
//! being built, so a name cannot be attached to the wrong number.

use crate::regs;

/// Calls every 64-bit Linux has.
const COMMON: &[(u64, &str)] = &[
    (libc::SYS_read as u64, "read"),
    (libc::SYS_write as u64, "write"),
    (libc::SYS_close as u64, "close"),
    (libc::SYS_lseek as u64, "lseek"),
    (libc::SYS_mmap as u64, "mmap"),
    (libc::SYS_mprotect as u64, "mprotect"),
    (libc::SYS_munmap as u64, "munmap"),
    (libc::SYS_brk as u64, "brk"),
    (libc::SYS_rt_sigaction as u64, "rt_sigaction"),
    (libc::SYS_rt_sigprocmask as u64, "rt_sigprocmask"),
    (libc::SYS_rt_sigreturn as u64, "rt_sigreturn"),
    (libc::SYS_rt_sigsuspend as u64, "rt_sigsuspend"),
    (libc::SYS_rt_sigtimedwait as u64, "rt_sigtimedwait"),
    (libc::SYS_rt_sigqueueinfo as u64, "rt_sigqueueinfo"),
    (libc::SYS_sigaltstack as u64, "sigaltstack"),
    (libc::SYS_ioctl as u64, "ioctl"),
    (libc::SYS_pread64 as u64, "pread64"),
    (libc::SYS_pwrite64 as u64, "pwrite64"),
    (libc::SYS_readv as u64, "readv"),
    (libc::SYS_writev as u64, "writev"),
    (libc::SYS_preadv as u64, "preadv"),
    (libc::SYS_pwritev as u64, "pwritev"),
    (libc::SYS_sched_yield as u64, "sched_yield"),
    (libc::SYS_mremap as u64, "mremap"),
    (libc::SYS_msync as u64, "msync"),
    (libc::SYS_mincore as u64, "mincore"),
    (libc::SYS_madvise as u64, "madvise"),
    (libc::SYS_mlock as u64, "mlock"),
    (libc::SYS_munlock as u64, "munlock"),
    (libc::SYS_dup as u64, "dup"),
    (libc::SYS_dup3 as u64, "dup3"),
    (libc::SYS_nanosleep as u64, "nanosleep"),
    (libc::SYS_clock_nanosleep as u64, "clock_nanosleep"),
    (libc::SYS_clock_gettime as u64, "clock_gettime"),
    (libc::SYS_clock_getres as u64, "clock_getres"),
    (libc::SYS_gettimeofday as u64, "gettimeofday"),
    (libc::SYS_getitimer as u64, "getitimer"),
    (libc::SYS_setitimer as u64, "setitimer"),
    (libc::SYS_timer_create as u64, "timer_create"),
    (libc::SYS_timer_settime as u64, "timer_settime"),
    (libc::SYS_timer_delete as u64, "timer_delete"),
    (libc::SYS_timerfd_create as u64, "timerfd_create"),
    (libc::SYS_timerfd_settime as u64, "timerfd_settime"),
    (libc::SYS_getpid as u64, "getpid"),
    (libc::SYS_getppid as u64, "getppid"),
    (libc::SYS_gettid as u64, "gettid"),
    (libc::SYS_getuid as u64, "getuid"),
    (libc::SYS_geteuid as u64, "geteuid"),
    (libc::SYS_getgid as u64, "getgid"),
    (libc::SYS_getegid as u64, "getegid"),
    (libc::SYS_setuid as u64, "setuid"),
    (libc::SYS_setgid as u64, "setgid"),
    (libc::SYS_setresuid as u64, "setresuid"),
    (libc::SYS_setresgid as u64, "setresgid"),
    (libc::SYS_getgroups as u64, "getgroups"),
    (libc::SYS_setgroups as u64, "setgroups"),
    (libc::SYS_setsid as u64, "setsid"),
    (libc::SYS_setpgid as u64, "setpgid"),
    (libc::SYS_getpgid as u64, "getpgid"),
    (libc::SYS_socket as u64, "socket"),
    (libc::SYS_socketpair as u64, "socketpair"),
    (libc::SYS_connect as u64, "connect"),
    (libc::SYS_accept as u64, "accept"),
    (libc::SYS_accept4 as u64, "accept4"),
    (libc::SYS_bind as u64, "bind"),
    (libc::SYS_listen as u64, "listen"),
    (libc::SYS_sendto as u64, "sendto"),
    (libc::SYS_recvfrom as u64, "recvfrom"),
    (libc::SYS_sendmsg as u64, "sendmsg"),
    (libc::SYS_recvmsg as u64, "recvmsg"),
    (libc::SYS_sendmmsg as u64, "sendmmsg"),
    (libc::SYS_recvmmsg as u64, "recvmmsg"),
    (libc::SYS_shutdown as u64, "shutdown"),
    (libc::SYS_getsockname as u64, "getsockname"),
    (libc::SYS_getpeername as u64, "getpeername"),
    (libc::SYS_setsockopt as u64, "setsockopt"),
    (libc::SYS_getsockopt as u64, "getsockopt"),
    (libc::SYS_clone as u64, "clone"),
    (libc::SYS_execve as u64, "execve"),
    (libc::SYS_execveat as u64, "execveat"),
    (libc::SYS_exit as u64, "exit"),
    (libc::SYS_exit_group as u64, "exit_group"),
    (libc::SYS_wait4 as u64, "wait4"),
    (libc::SYS_waitid as u64, "waitid"),
    (libc::SYS_kill as u64, "kill"),
    (libc::SYS_tkill as u64, "tkill"),
    (libc::SYS_tgkill as u64, "tgkill"),
    (libc::SYS_uname as u64, "uname"),
    (libc::SYS_fcntl as u64, "fcntl"),
    (libc::SYS_flock as u64, "flock"),
    (libc::SYS_fsync as u64, "fsync"),
    (libc::SYS_fdatasync as u64, "fdatasync"),
    (libc::SYS_fallocate as u64, "fallocate"),
    (libc::SYS_getdents64 as u64, "getdents64"),
    (libc::SYS_getcwd as u64, "getcwd"),
    (libc::SYS_chdir as u64, "chdir"),
    (libc::SYS_fchdir as u64, "fchdir"),
    (libc::SYS_fchmod as u64, "fchmod"),
    (libc::SYS_fchown as u64, "fchown"),
    (libc::SYS_umask as u64, "umask"),
    (libc::SYS_openat as u64, "openat"),
    (libc::SYS_mkdirat as u64, "mkdirat"),
    (libc::SYS_mknodat as u64, "mknodat"),
    (libc::SYS_fchownat as u64, "fchownat"),
    (libc::SYS_unlinkat as u64, "unlinkat"),
    (libc::SYS_renameat as u64, "renameat"),
    (libc::SYS_renameat2 as u64, "renameat2"),
    (libc::SYS_linkat as u64, "linkat"),
    (libc::SYS_symlinkat as u64, "symlinkat"),
    (libc::SYS_readlinkat as u64, "readlinkat"),
    (libc::SYS_fchmodat as u64, "fchmodat"),
    (libc::SYS_faccessat as u64, "faccessat"),
    (libc::SYS_utimensat as u64, "utimensat"),
    (libc::SYS_statx as u64, "statx"),
    (libc::SYS_pipe2 as u64, "pipe2"),
    (libc::SYS_ppoll as u64, "ppoll"),
    (libc::SYS_pselect6 as u64, "pselect6"),
    (libc::SYS_epoll_create1 as u64, "epoll_create1"),
    (libc::SYS_epoll_ctl as u64, "epoll_ctl"),
    (libc::SYS_epoll_pwait as u64, "epoll_pwait"),
    (libc::SYS_eventfd2 as u64, "eventfd2"),
    (libc::SYS_signalfd4 as u64, "signalfd4"),
    (libc::SYS_inotify_init1 as u64, "inotify_init1"),
    (libc::SYS_inotify_add_watch as u64, "inotify_add_watch"),
    (libc::SYS_inotify_rm_watch as u64, "inotify_rm_watch"),
    (libc::SYS_futex as u64, "futex"),
    (libc::SYS_set_tid_address as u64, "set_tid_address"),
    (libc::SYS_set_robust_list as u64, "set_robust_list"),
    (libc::SYS_get_robust_list as u64, "get_robust_list"),
    (libc::SYS_sched_setaffinity as u64, "sched_setaffinity"),
    (libc::SYS_sched_getaffinity as u64, "sched_getaffinity"),
    (libc::SYS_sched_setscheduler as u64, "sched_setscheduler"),
    (libc::SYS_sched_getscheduler as u64, "sched_getscheduler"),
    (libc::SYS_sched_getparam as u64, "sched_getparam"),
    (libc::SYS_setpriority as u64, "setpriority"),
    (libc::SYS_getpriority as u64, "getpriority"),
    (libc::SYS_prctl as u64, "prctl"),
    (libc::SYS_ptrace as u64, "ptrace"),
    (libc::SYS_capget as u64, "capget"),
    (libc::SYS_capset as u64, "capset"),
    (libc::SYS_getrlimit as u64, "getrlimit"),
    (libc::SYS_setrlimit as u64, "setrlimit"),
    (libc::SYS_prlimit64 as u64, "prlimit64"),
    (libc::SYS_getrusage as u64, "getrusage"),
    (libc::SYS_sysinfo as u64, "sysinfo"),
    (libc::SYS_times as u64, "times"),
    (libc::SYS_getrandom as u64, "getrandom"),
    (libc::SYS_memfd_create as u64, "memfd_create"),
    (libc::SYS_process_vm_readv as u64, "process_vm_readv"),
    (libc::SYS_process_vm_writev as u64, "process_vm_writev"),
    (libc::SYS_seccomp as u64, "seccomp"),
    (libc::SYS_bpf as u64, "bpf"),
    (libc::SYS_perf_event_open as u64, "perf_event_open"),
    (libc::SYS_mount as u64, "mount"),
    (libc::SYS_umount2 as u64, "umount2"),
    (libc::SYS_unshare as u64, "unshare"),
    (libc::SYS_setns as u64, "setns"),
    (libc::SYS_splice as u64, "splice"),
    (libc::SYS_getxattr as u64, "getxattr"),
    (libc::SYS_setxattr as u64, "setxattr"),
    (libc::SYS_fgetxattr as u64, "fgetxattr"),
    (libc::SYS_restart_syscall as u64, "restart_syscall"),
    (libc::SYS_membarrier as u64, "membarrier"),
];

/// Calls only x86_64 still has; arm64 was given the `at` forms alone.
#[cfg(target_arch = "x86_64")]
const OWN: &[(u64, &str)] = &[
    (libc::SYS_fstat as u64, "fstat"),
    (libc::SYS_truncate as u64, "truncate"),
    (libc::SYS_ftruncate as u64, "ftruncate"),
    (libc::SYS_newfstatat as u64, "newfstatat"),
    (libc::SYS_statfs as u64, "statfs"),
    (libc::SYS_fstatfs as u64, "fstatfs"),
    (libc::SYS_sendfile as u64, "sendfile"),
    (334, "rseq"),
    (libc::SYS_open as u64, "open"),
    (libc::SYS_stat as u64, "stat"),
    (libc::SYS_lstat as u64, "lstat"),
    (libc::SYS_access as u64, "access"),
    (libc::SYS_poll as u64, "poll"),
    (libc::SYS_select as u64, "select"),
    (libc::SYS_pipe as u64, "pipe"),
    (libc::SYS_dup2 as u64, "dup2"),
    (libc::SYS_fork as u64, "fork"),
    (libc::SYS_vfork as u64, "vfork"),
    (libc::SYS_readlink as u64, "readlink"),
    (libc::SYS_unlink as u64, "unlink"),
    (libc::SYS_rename as u64, "rename"),
    (libc::SYS_mkdir as u64, "mkdir"),
    (libc::SYS_rmdir as u64, "rmdir"),
    (libc::SYS_chmod as u64, "chmod"),
    (libc::SYS_chown as u64, "chown"),
    (libc::SYS_getdents as u64, "getdents"),
    (libc::SYS_epoll_wait as u64, "epoll_wait"),
    (libc::SYS_arch_prctl as u64, "arch_prctl"),
    (libc::SYS_time as u64, "time"),
    (libc::SYS_alarm as u64, "alarm"),
    (libc::SYS_pause as u64, "pause"),
    (libc::SYS_getpgrp as u64, "getpgrp"),
];

/// Calls whose arm64 numbers the `libc` crate does not name on Android,
/// from the kernel's generic table.
#[cfg(target_arch = "aarch64")]
const OWN: &[(u64, &str)] = &[
    (43, "statfs"),
    (44, "fstatfs"),
    (45, "truncate"),
    (46, "ftruncate"),
    (71, "sendfile"),
    (79, "newfstatat"),
    (80, "fstat"),
    (293, "rseq"),
];

pub fn name(nr: u64) -> String {
    COMMON
        .iter()
        .chain(OWN)
        .find(|(n, _)| *n == nr)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| format!("syscall_{nr}"))
}

pub fn number(name: &str) -> Option<u64> {
    COMMON
        .iter()
        .chain(OWN)
        .find(|(_, n)| *n == name)
        .map(|(nr, _)| *nr)
}

/// Which argument of the call named `name` is a path, if one is.
pub fn path_argument(name: &str) -> Option<usize> {
    Some(match name {
        "open" | "stat" | "lstat" | "access" | "readlink" | "unlink" | "rename" | "mkdir"
        | "rmdir" | "chmod" | "chown" | "execve" | "chdir" | "truncate" | "statfs" | "getxattr"
        | "setxattr" | "umount2" | "stat64" | "lstat64" | "statfs64" | "truncate64" | "chown32"
        | "lchown32" => 0,
        "openat" | "mkdirat" | "mknodat" | "fchownat" | "newfstatat" | "fstatat64" | "unlinkat"
        | "renameat" | "renameat2" | "linkat" | "readlinkat" | "fchmodat" | "faccessat"
        | "utimensat" | "statx" | "execveat" | "inotify_add_watch" | "mount" => 1,
        "symlinkat" => 2,
        _ => return None,
    })
}

/// Calls that end the thread and so are reported when made.
/// How many arguments a call takes, for the calls seen most. The registers
/// past them hold whatever was left there, which says nothing about the call.
pub fn arity(name: &str) -> Option<usize> {
    Some(match name {
        "getpid" | "gettid" | "getppid" | "getuid" | "geteuid" | "getgid" | "getegid" | "fork"
        | "vfork" | "pause" | "sched_yield" | "setsid" | "rt_sigreturn" | "restart_syscall"
        | "sync" | "munlockall" | "inotify_init" => 0,
        "close" | "brk" | "dup" | "exit" | "exit_group" | "unlink" | "rmdir" | "chdir"
        | "fchdir" | "fsync" | "fdatasync" | "umask" | "uname" | "sysinfo" | "pipe"
        | "set_tid_address" | "epoll_create" | "epoll_create1" | "inotify_init1" | "getpgid"
        | "getsid" | "setuid" | "setgid" | "alarm" | "times" | "syncfs" | "chroot" => 1,
        "fstat" | "stat" | "lstat" | "munmap" | "access" | "dup2" | "nanosleep" | "kill"
        | "listen" | "shutdown" | "mkdir" | "chmod" | "fchmod" | "rename" | "link" | "symlink"
        | "truncate" | "ftruncate" | "statfs" | "fstatfs" | "getcwd" | "flock" | "pipe2"
        | "clock_gettime" | "clock_getres" | "gettimeofday" | "getrlimit" | "setrlimit"
        | "set_robust_list" | "sigaltstack" | "tkill" | "setpgid" | "eventfd2" | "memfd_create"
        | "timerfd_create" | "clone3" | "capget" | "capset" | "getrusage" | "mlock" | "munlock"
        | "creat" | "utime" | "setns" | "umount2" => 2,
        "read" | "write" | "open" | "lseek" | "mprotect" | "ioctl" | "readv" | "writev"
        | "madvise" | "msync" | "socket" | "connect" | "accept" | "bind" | "sendmsg"
        | "recvmsg" | "getsockname" | "getpeername" | "execve" | "fcntl" | "getdents64"
        | "getdents" | "readlink" | "chown" | "fchown" | "lchown" | "poll" | "dup3" | "tgkill"
        | "getrandom" | "unlinkat" | "mkdirat" | "symlinkat" | "fchmodat" | "faccessat"
        | "sched_setaffinity" | "sched_getaffinity" | "inotify_add_watch" | "close_range"
        | "bpf" | "mincore" | "setresuid" | "setresgid" | "getresuid" | "getresgid"
        | "timer_create" | "listxattr" | "flistxattr" | "setitimer" | "signalfd4"
        | "membarrier" | "mknod" => 3,
        "openat" | "newfstatat" | "pread64" | "pwrite64" | "wait4" | "rt_sigaction"
        | "rt_sigprocmask" | "epoll_ctl" | "epoll_wait" | "readlinkat" | "renameat"
        | "clock_nanosleep" | "accept4" | "prlimit64" | "rseq" | "ptrace" | "sendfile"
        | "utimensat" | "fallocate" | "timerfd_settime" | "socketpair" | "openat2"
        | "faccessat2" | "rt_sigtimedwait" | "getxattr" | "fgetxattr" | "lgetxattr" | "mknodat"
        | "timer_settime" | "fadvise64" | "sync_file_range" | "tee" | "quotactl"
        | "rt_tgsigqueueinfo" | "pidfd_send_signal" => 4,
        "clone" | "statx" | "prctl" | "ppoll" | "select" | "setsockopt" | "getsockopt"
        | "mremap" | "fchownat" | "linkat" | "renameat2" | "mount" | "perf_event_open"
        | "waitid" | "setxattr" | "fsetxattr" | "lsetxattr" | "preadv" | "pwritev" | "execveat"
        | "name_to_handle_at" | "kcmp" | "add_key" | "keyctl" => 5,
        "mmap" | "futex" | "sendto" | "recvfrom" | "pselect6" | "epoll_pwait" | "splice"
        | "copy_file_range" | "process_vm_readv" | "process_vm_writev" | "io_uring_enter"
        | "preadv2" | "pwritev2" | "move_pages" | "mbind" => 6,
        _ => return None,
    })
}

pub fn never_returns(name: &str) -> bool {
    matches!(name, "exit" | "exit_group" | "rt_sigreturn" | "sigreturn")
}

/// Where a thread stopped at a system call keeps what the call is about.
pub struct Frame {
    pub nr: u64,
    pub args: [u64; 6],
    pub ret: i64,
    /// Whether the stop is on the way into the kernel, where that can be
    /// read off the registers.
    pub entering: Option<bool>,
}

/// The calls of a 32-bit ARM thread, which the kernel numbers differently
/// and some of which it names differently: `mmap2`, `fstat64`, `getuid32`.
pub mod narrow {
    use ::syscalls::arm::Sysno;

    use super::Frame;
    use crate::regs;

    /// Calls only this processor has, numbered apart from the rest.
    const OWN: &[(u64, &str)] = &[
        (0xf0001, "breakpoint"),
        (0xf0002, "cacheflush"),
        (0xf0003, "usr26"),
        (0xf0004, "usr32"),
        (0xf0005, "set_tls"),
        (0xf0006, "get_tls"),
    ];

    pub fn name(nr: u64) -> String {
        let own = OWN.iter().find(|(n, _)| *n == nr).map(|(_, name)| *name);
        let known = usize::try_from(nr).ok().and_then(Sysno::new);
        match own.or(known.map(|known| known.name())) {
            Some(name) => name.to_string(),
            None => format!("syscall_{nr}"),
        }
    }

    pub fn number(name: &str) -> Option<u64> {
        let own = OWN.iter().find(|(_, n)| *n == name).map(|(nr, _)| *nr);
        own.or_else(|| name.parse::<Sysno>().ok().map(|known| known.id() as u64))
    }

    /// As [`super::arity`]. A 64-bit argument takes two registers here and
    /// may leave one before it unused, so a call that has one is shown
    /// with all six.
    pub fn arity(name: &str) -> Option<usize> {
        Some(match name {
            "pread64"
            | "pwrite64"
            | "truncate64"
            | "ftruncate64"
            | "fallocate"
            | "sync_file_range"
            | "arm_sync_file_range"
            | "fadvise64_64"
            | "arm_fadvise64_64"
            | "readahead"
            | "preadv"
            | "pwritev"
            | "preadv2"
            | "pwritev2" => return None,
            "getuid32" | "geteuid32" | "getgid32" | "getegid32" => 0,
            "setuid32" | "setgid32" | "set_tls" | "setfsuid32" | "setfsgid32" => 1,
            "fstat64"
            | "stat64"
            | "lstat64"
            | "ugetrlimit"
            | "clock_gettime64"
            | "clock_getres_time64"
            | "setreuid32"
            | "setregid32"
            | "getgroups32"
            | "setgroups32" => 2,
            "fcntl64" | "setresuid32" | "setresgid32" | "getresuid32" | "getresgid32"
            | "chown32" | "fchown32" | "lchown32" | "statfs64" | "fstatfs64" | "cacheflush" => 3,
            "fstatat64"
            | "rt_sigtimedwait_time64"
            | "clock_nanosleep_time64"
            | "utimensat_time64"
            | "timerfd_settime64"
            | "timer_settime64"
            | "sendfile64" => 4,
            "_llseek" | "ppoll_time64" | "_newselect" => 5,
            "mmap2" | "futex_time64" | "pselect6_time64" => 6,
            other => return super::arity(other),
        })
    }

    /// Where a 32-bit thread stopped at a system call keeps what the call
    /// is about: the number in `r7`, what it was handed in `r0` to `r5`.
    pub fn frame(raw: &[u64; regs::WORDS]) -> Frame {
        Frame {
            nr: raw[7],
            args: [raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]],
            // Half a word, with its sign.
            ret: raw[0] as u32 as i32 as i64,
            // The kernel marks the stop in r12: 0 going in, 1 coming out.
            entering: match raw[12] {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            },
        }
    }
}

#[cfg(target_arch = "aarch64")]
pub fn frame(raw: &[u64; regs::WORDS]) -> Frame {
    Frame {
        nr: raw[8],
        args: [raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]],
        ret: raw[0] as i64,
        // The kernel marks the stop in x7: 0 going in, 1 coming out.
        entering: match raw[7] {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        },
    }
}

#[cfg(target_arch = "x86_64")]
pub fn frame(raw: &[u64; regs::WORDS]) -> Frame {
    // r10, r9, r8 at 7, 8, 9; rax 10; rdx 12, rsi 13, rdi 14; orig_rax 15.
    Frame {
        nr: raw[15],
        args: [raw[14], raw[13], raw[12], raw[7], raw[9], raw[8]],
        ret: raw[10] as i64,
        // On the way in rax holds -ENOSYS; a call can also return that,
        // so this only says which way when it does not.
        entering: (raw[10] as i64 != -(libc::ENOSYS as i64)).then_some(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_numbers_agree() {
        assert_eq!(name(libc::SYS_openat as u64), "openat");
        assert_eq!(number("openat"), Some(libc::SYS_openat as u64));
        assert_eq!(name(99_999), "syscall_99999");
        assert_eq!(number("no_such_call"), None);
        // No number is listed twice, which a copied line would do.
        let mut numbers: Vec<u64> = COMMON.iter().chain(OWN).map(|(n, _)| *n).collect();
        numbers.sort_unstable();
        let before = numbers.len();
        numbers.dedup();
        assert_eq!(numbers.len(), before);
        assert_eq!(path_argument("openat"), Some(1));
        assert_eq!(path_argument("read"), None);
    }

    #[test]
    fn a_32_bit_thread_has_calls_and_numbers_of_its_own() {
        assert_eq!(narrow::name(322), "openat");
        assert_eq!(narrow::name(192), "mmap2");
        assert_eq!(narrow::number("mmap2"), Some(192));
        assert_eq!(narrow::name(0xf0005), "set_tls");
        assert_eq!(narrow::number("set_tls"), Some(0xf0005));
        assert_eq!(narrow::name(99_999), "syscall_99999");
        assert_eq!(narrow::number("no_such_call"), None);
        assert_eq!(narrow::arity("mmap2"), Some(6));
        assert_eq!(narrow::arity("openat"), Some(4));
        // Its place in the file takes two registers after one left unused.
        assert_eq!(narrow::arity("pread64"), None);

        let mut raw = [0u64; regs::WORDS];
        raw[..8].copy_from_slice(&[0xffff_fff3, 2, 3, 4, 5, 6, 0, 322]);
        let frame = narrow::frame(&raw);
        assert_eq!((frame.nr, frame.args[1], frame.ret), (322, 2, -13));
        assert_eq!(frame.entering, Some(true));
        raw[12] = 1;
        assert_eq!(narrow::frame(&raw).entering, Some(false));
    }
}
