//! What is not for an assistant, or anyone at a distance, to stop or
//! change: the processes a device depends on.
//!
//! The daemon applies this to remote connections and the MCP server to
//! every assistant, so the rule lives here, where both can reach it.

use crate::ProcessInfo;

/// Apps whose restart or freeze takes the device, or the way back, with it.
pub const KEPT_PACKAGES: &[&str] = &[
    "android",
    "com.android.systemui",
    "com.android.phone",
    "io.github.sahuseyro.droiddbg",
    "com.topjohnwu.magisk",
    "me.weishu.kernelsu",
    "me.bmax.apatch",
];

/// The first uid Android gives to an installed app, within each user.
const FIRST_APP_ID: u32 = 10_000;
const IDS_PER_USER: u32 = 100_000;

/// Why `pid` should be left alone, if it should.
pub fn kept(processes: &[ProcessInfo], pid: i32) -> Option<&'static str> {
    if pid == 1 {
        return Some("it is init, the first process of the system");
    }
    let process = processes.iter().find(|p| p.pid == pid)?;
    let program = process.cmdline.rsplit('/').next().unwrap_or("");
    if process.name.starts_with("droiddbg") || program.starts_with("droiddbg") {
        return Some("it is part of DroidDbg itself");
    }
    let android = processes
        .iter()
        .any(|p| p.name == "system_server" || p.name.starts_with("zygote"));
    if !android {
        return None;
    }
    if process.uid % IDS_PER_USER < FIRST_APP_ID {
        return Some("it is a system process, not an app");
    }
    let package = process.cmdline.split(':').next().unwrap_or("");
    if KEPT_PACKAGES.contains(&package) {
        return Some("the device, or access to it, depends on this app");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: i32, uid: u32, name: &str, cmdline: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: 1,
            uid,
            name: name.into(),
            cmdline: cmdline.into(),
            rss_kb: 1,
            frozen: false,
        }
    }

    #[test]
    fn what_a_phone_depends_on_is_kept() {
        let phone = [
            process(1, 0, "init", "/system/bin/init"),
            process(600, 0, "zygote64", "zygote64"),
            process(900, 1000, "system_server", "system_server"),
            process(950, 1000, "surfaceflinger", "/system/bin/surfaceflinger"),
            process(1200, 10_150, "com.example.app", "com.example.app"),
            process(1300, 1_010_150, "com.example.app", "com.example.app:remote"),
            process(1400, 10_090, "ndroid.systemui", "com.android.systemui"),
            process(1500, 10_200, "pjohnwu.magisk", "com.topjohnwu.magisk:root"),
            process(
                1600,
                10_210,
                "useyro.droiddbg",
                "io.github.sahuseyro.droiddbg",
            ),
            process(1700, 0, "droiddbgd", "/data/local/tmp/droiddbgd"),
            process(
                1800,
                99_010,
                "ocessService0",
                "com.android.chrome:sandboxed_process0",
            ),
        ];
        for pid in [1, 600, 900, 950, 1400, 1500, 1600, 1700] {
            assert!(kept(&phone, pid).is_some(), "{pid}");
        }
        // Apps, in any user and isolated or not, are what there is to debug.
        for pid in [1200, 1300, 1800] {
            assert_eq!(kept(&phone, pid), None, "{pid}");
        }
        // A process that is not there is the daemon's to refuse.
        assert_eq!(kept(&phone, 4242), None);
    }

    #[test]
    fn a_desktop_keeps_only_init_and_the_debugger() {
        let desktop = [
            process(1, 0, "systemd", "/sbin/init"),
            process(300, 0, "sshd", "/usr/sbin/sshd"),
            process(400, 1000, "sh", "sh"),
            process(500, 1000, "droiddbg-mcp", "target/debug/droiddbg-mcp"),
        ];
        assert!(kept(&desktop, 1).is_some());
        assert!(kept(&desktop, 500).is_some());
        assert_eq!(kept(&desktop, 300), None);
        assert_eq!(kept(&desktop, 400), None);
    }
}
