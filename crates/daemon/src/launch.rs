//! Starting an Android app with the debugger already on it.
//!
//! Android starts an app by having the zygote, a process that waits with
//! the runtime loaded, make a copy of itself; the copy takes the app's user
//! id and then loads the app. The app is asked for through the system's own
//! `am` while the zygote is watched, and the copy that takes the app's user
//! id is kept stopped at the system call that gave it: nothing of the app
//! has been loaded then, let alone run.

use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use droiddbg_core::debug::{EventSink, Session, Told};
use droiddbg_core::procfs;
use droiddbg_proto::ProcessInfo;

/// How long the app is waited for once it has been asked for.
const WAIT: Duration = Duration::from_secs(20);

const AM: &str = "/system/bin/am";
pub(crate) const CMD: &str = "/system/bin/cmd";

/// Whether `package` can be the name of an app: words of letters, digits
/// and underscores with dots between, as Android requires, which also
/// keeps anything else out of the commands it is handed to.
fn is_package(package: &str) -> bool {
    package.contains('.')
        && package.split('.').all(|word| {
            !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// The screen an app opens with, `package/class`, out of what the system
/// answers when asked which that is.
fn opening_screen<'a>(answer: &'a str, package: &str) -> Option<&'a str> {
    answer.lines().map(str::trim).rfind(|line| {
        line.strip_prefix(package)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Whether what the system says of a package makes it a 32-bit app: one
/// whose own libraries are built for 32-bit ARM only. An app without
/// libraries of its own runs as whatever the device prefers.
fn is_narrow(dump: &str) -> bool {
    dump.lines()
        .filter_map(|line| line.trim().strip_prefix("primaryCpuAbi="))
        .next()
        .is_some_and(|abi| abi.starts_with("armeabi"))
}

/// The process apps are started from: the one for 64-bit apps, or with
/// `narrow` the one for 32-bit apps.
fn zygote(narrow: bool) -> Option<ProcessInfo> {
    let all = procfs::list_processes().ok()?;
    let named = |name: &str| {
        all.iter()
            .find(|process| process.ppid == 1 && process.cmdline == name)
            .cloned()
    };
    let is_64 = |process: &ProcessInfo| {
        std::fs::read_link(format!("/proc/{}/exe", process.pid))
            .is_ok_and(|program| program.to_string_lossy().ends_with("64"))
    };
    if narrow {
        // Beside one for 64-bit apps it is plainly called zygote.
        return named("zygote").filter(|process| !is_64(process));
    }
    // A system that runs apps of one word size only has but one.
    named("zygote64").or_else(|| named("zygote").filter(is_64))
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let done = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

/// Stops `package` if it runs, starts it again and returns a session on it
/// from before its first instruction.
pub fn launch(package: &str, sink: EventSink) -> Result<Session, String> {
    if !is_package(package) {
        return Err(format!("{package:?} is not the name of an app"));
    }
    let uid = std::fs::metadata(format!("/data/data/{package}"))
        .map(|data| data.uid())
        .map_err(|_| format!("no app called {package} is installed"))?;
    let narrow = is_narrow(&run(CMD, &["package", "dump", package]).unwrap_or_default());
    let zygote = zygote(narrow).ok_or(if narrow {
        "this is a 32-bit app, and no process that starts those was found"
    } else {
        "no process that starts 64-bit apps was found: is this Android?"
    })?;
    let asked = run(
        CMD,
        &[
            "package",
            "resolve-activity",
            "--brief",
            "-c",
            "android.intent.category.LAUNCHER",
            package,
        ],
    )?;
    let screen = opening_screen(&asked, package)
        .ok_or_else(|| format!("{package} has no screen to open it with"))?
        .to_string();
    // Only a process started now is one from before its first instruction.
    run(AM, &["force-stop", package])?;

    let start = Box::new(move || {
        let _ = run(AM, &["start", "-n", &screen]);
    });
    let unchanged = zygote.uid;
    let tell = Box::new(move |pid: i32| match procfs::process_info(pid) {
        Ok(process) if process.uid == uid => Told::Wanted,
        Ok(process) if process.uid != unchanged => Told::Other,
        _ => Told::NotYet,
    });
    Session::catch(zygote.pid, WAIT, start, tell, sink).map_err(|e| match e {
        droiddbg_core::Error::BadRequest(_) => {
            format!("{package} did not start within {} seconds", WAIT.as_secs())
        }
        other => format!("cannot watch for {package} to start: {other}"),
    })
}

#[cfg(test)]
mod tests {
    use super::{is_narrow, is_package, opening_screen};

    #[test]
    fn an_app_with_32_bit_libraries_only_is_a_32_bit_app() {
        let dump = "  Package [com.example.game] (1a2b3c):\n    userId=10234\n    \
                    primaryCpuAbi=armeabi-v7a\n    secondaryCpuAbi=null\n";
        assert!(is_narrow(dump));
        assert!(!is_narrow("    primaryCpuAbi=arm64-v8a\n"));
        // No libraries of its own, or nothing known: the usual kind.
        assert!(!is_narrow("    primaryCpuAbi=null\n"));
        assert!(!is_narrow(""));
    }

    #[test]
    fn only_the_name_of_an_app_is_taken() {
        assert!(is_package("com.example.app"));
        assert!(is_package("org.mozilla.fenix_beta2"));
        for bad in [
            "",
            "app",
            "com..app",
            ".com.app",
            "com.app;reboot",
            "com.a b",
            "com.app/x",
        ] {
            assert!(!is_package(bad), "{bad}");
        }
    }

    #[test]
    fn the_opening_screen_is_read_from_the_systems_answer() {
        let answer = "priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n\
                      com.example.app/.MainActivity\n";
        assert_eq!(
            opening_screen(answer, "com.example.app"),
            Some("com.example.app/.MainActivity")
        );
        assert_eq!(
            opening_screen("No activity found\n", "com.example.app"),
            None
        );
        // Another app's screen is not this one's.
        assert_eq!(
            opening_screen("com.example.apple/.Main\n", "com.example.app"),
            None
        );
    }
}
