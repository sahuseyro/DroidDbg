//! Readers for the parts of `/proc` the debugger needs.

use std::fs;

use droiddbg_proto::{MapRegion, ProcessInfo};

use crate::{Error, Result};

/// Lists every process visible in `/proc`. Processes that vanish while
/// being read are skipped.
pub fn list_processes() -> Result<Vec<ProcessInfo>> {
    let dir = fs::read_dir("/proc").map_err(|e| Error::Os {
        op: "read /proc",
        source: e,
    })?;
    let mut out: Vec<ProcessInfo> = dir
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| process_info(pid).ok())
        .collect();
    out.sort_by_key(|p| p.pid);
    Ok(out)
}

pub fn process_info(pid: i32) -> Result<ProcessInfo> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| Error::from_io("read status", pid, e))?;
    let mut info = parse_status(pid, &status);
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let first = cmdline.split(|&b| b == 0).next().unwrap_or_default();
    info.cmdline = String::from_utf8_lossy(first).into_owned();
    info.rss_kb = fs::read_to_string(format!("/proc/{pid}/statm"))
        .ok()
        .and_then(|statm| parse_statm_rss_kb(&statm, page_size()))
        .unwrap_or(0);
    info.frozen = frozen(pid);
    Ok(info)
}

/// Whether `pid` runs a 32-bit program, as an app built only for older
/// phones does on a 64-bit Android: its registers, its instructions and
/// the size of its pointers then differ from this debugger's own.
pub fn is_32bit(pid: i32) -> bool {
    use std::io::Read;
    const CLASS: usize = 4;
    const CLASS_32: u8 = 1;
    let mut header = [0u8; CLASS + 1];
    fs::File::open(format!("/proc/{pid}/exe"))
        .and_then(|mut exe| exe.read_exact(&mut header))
        .is_ok_and(|()| header.starts_with(b"\x7fELF") && header[CLASS] == CLASS_32)
}

/// The group a process is in, from `/proc/pid/cgroup`: the line of the one
/// hierarchy that can freeze reads `0::/uid_10123/pid_4567`.
fn group(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| line.strip_prefix("0::"))
}

/// Whether a group's `cgroup.events` says it is frozen.
fn says_frozen(events: &str) -> bool {
    events.lines().any(|line| line.trim() == "frozen 1")
}

/// Whether the system has frozen `pid`. Android freezes the apps it keeps
/// in the background; a frozen process runs nothing until it is thawed.
pub fn frozen(pid: i32) -> bool {
    let Ok(cgroup) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return false;
    };
    group(&cgroup)
        .and_then(|group| fs::read_to_string(format!("/sys/fs/cgroup{group}/cgroup.events")).ok())
        .is_some_and(|events| says_frozen(&events))
}

/// `/proc/pid/statm` is `size resident shared ...`, counted in pages.
fn parse_statm_rss_kb(statm: &str, page_size: u64) -> Option<u64> {
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * page_size / 1024)
}

fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
        n if n > 0 => n as u64,
        _ => 4096,
    }
}

/// Kernel release, e.g. `6.1.75-android14-11`.
pub fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// SELinux mode: `enforcing`, `permissive` or `disabled`.
pub fn selinux_mode() -> String {
    match fs::read_to_string("/sys/fs/selinux/enforce").map(|s| s.trim().to_string()) {
        Ok(v) if v == "1" => "enforcing".into(),
        Ok(v) if v == "0" => "permissive".into(),
        _ => "disabled".into(),
    }
}

fn parse_status(pid: i32, status: &str) -> ProcessInfo {
    let mut info = ProcessInfo {
        pid,
        ppid: 0,
        uid: 0,
        name: String::new(),
        cmdline: String::new(),
        rss_kb: 0,
        frozen: false,
    };
    for line in status.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Name" => info.name = value.to_string(),
            "PPid" => info.ppid = value.parse().unwrap_or(0),
            // "Uid: real effective saved fs"
            "Uid" => {
                info.uid = value
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0)
            }
            _ => {}
        }
    }
    info
}

/// Thread ids of a process, sorted.
pub fn thread_ids(pid: i32) -> Result<Vec<i32>> {
    let dir = fs::read_dir(format!("/proc/{pid}/task"))
        .map_err(|e| Error::from_io("read task list", pid, e))?;
    let mut tids: Vec<i32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    tids.sort_unstable();
    Ok(tids)
}

pub fn thread_name(pid: i32, tid: i32) -> String {
    fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm"))
        .map(|s| s.trim_end().to_string())
        .unwrap_or_default()
}

/// Memory map of a process, in address order.
pub fn maps(pid: i32) -> Result<Vec<MapRegion>> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps"))
        .map_err(|e| Error::from_io("read maps", pid, e))?;
    Ok(text.lines().filter_map(parse_maps_line).collect())
}

/// Parses one `/proc/pid/maps` line:
/// `start-end perms offset dev inode   path`
pub fn parse_maps_line(line: &str) -> Option<MapRegion> {
    let mut fields = line.splitn(6, ' ');
    let (start, end) = fields.next()?.split_once('-')?;
    let perms = fields.next()?;
    let offset = fields.next()?;
    let _dev = fields.next()?;
    let _inode = fields.next()?;
    let path = fields.next().unwrap_or("").trim();
    Some(MapRegion {
        start: u64::from_str_radix(start, 16).ok()?,
        end: u64::from_str_radix(end, 16).ok()?,
        perms: perms.to_string(),
        offset: u64::from_str_radix(offset, 16).ok()?,
        path: path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frozen_group_is_told_from_one_that_runs() {
        let cgroup = "1:cpuset:/top-app\n0::/uid_10123/pid_4567\n";
        assert_eq!(group(cgroup), Some("/uid_10123/pid_4567"));
        assert_eq!(group("1:cpuset:/top-app\n"), None);
        assert!(says_frozen("populated 1\nfrozen 1\n"));
        assert!(!says_frozen("populated 1\nfrozen 0\n"));
        // This test itself runs, so it is not frozen.
        assert!(!frozen(std::process::id() as i32));
    }

    #[test]
    fn parses_file_backed_region() {
        let r = parse_maps_line(
            "7b2c4d1000-7b2c4f3000 r-xp 0001a000 fd:05 4242                           /apex/com.android.runtime/lib64/bionic/libc.so",
        )
        .unwrap();
        assert_eq!(r.start, 0x7b2c4d1000);
        assert_eq!(r.end, 0x7b2c4f3000);
        assert_eq!(r.offset, 0x1a000);
        assert_eq!(r.path, "/apex/com.android.runtime/lib64/bionic/libc.so");
        assert!(r.readable() && r.executable() && !r.writable());
    }

    #[test]
    fn parses_anonymous_and_spaced_paths() {
        let anon = parse_maps_line("7ffc0000-7ffc1000 rw-p 00000000 00:00 0").unwrap();
        assert_eq!(anon.path, "");
        assert!(anon.writable());
        let named = parse_maps_line(
            "12c00000-52c00000 rw-p 00000000 00:00 0    [anon:dalvik-main space (region space)]",
        )
        .unwrap();
        assert_eq!(named.path, "[anon:dalvik-main space (region space)]");
        assert_eq!(named.len(), 0x4000_0000);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_maps_line("not a maps line").is_none());
        assert!(parse_maps_line("").is_none());
    }

    #[test]
    fn parses_statm() {
        assert_eq!(
            parse_statm_rss_kb("5120 300 120 10 0 400 0\n", 4096),
            Some(1200)
        );
        assert_eq!(parse_statm_rss_kb("5120 300", 16384), Some(4800));
        assert_eq!(parse_statm_rss_kb("garbage", 4096), None);
    }

    #[test]
    fn reports_own_rss_and_system_info() {
        let me = process_info(std::process::id() as i32).unwrap();
        assert!(me.rss_kb > 0);
        assert!(!kernel_release().is_empty());
        assert!(["enforcing", "permissive", "disabled"].contains(&selinux_mode().as_str()));
    }

    #[test]
    fn parses_status() {
        let info = parse_status(
            77,
            "Name:\tzygote64\nUmask:\t0077\nPPid:\t1\nUid:\t10123\t10123\t10123\t10123\n",
        );
        assert_eq!(
            (info.name.as_str(), info.ppid, info.uid),
            ("zygote64", 1, 10123)
        );
    }

    #[test]
    fn sees_own_process() {
        let me = std::process::id() as i32;
        let procs = list_processes().unwrap();
        assert!(procs.iter().any(|p| p.pid == me));
        assert!(thread_ids(me).unwrap().contains(&me));
        assert!(maps(me).unwrap().iter().any(|r| r.path == "[stack]"));
        assert!(matches!(maps(i32::MAX), Err(Error::NoSuchProcess(_))));
    }
}
