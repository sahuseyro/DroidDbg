//! The names signals go by on Android, which numbers them the same on
//! every processor this debugger runs on.

const NAMES: [&str; 31] = [
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGBUS",
    "SIGFPE",
    "SIGKILL",
    "SIGUSR1",
    "SIGSEGV",
    "SIGUSR2",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGSTKFLT",
    "SIGCHLD",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGIO",
    "SIGPWR",
    "SIGSYS",
];

/// The highest signal number there is.
pub const LAST: i32 = 64;

/// The signals a debugger never gets to hold back, or cannot tell from
/// its own doing: the two the kernel acts on itself, and the trap that
/// breakpoints and steps are made of.
pub const NOT_TO_STOP_ON: [i32; 3] = [5, 9, 19];

/// The signals a target is stopped for until somebody chooses others:
/// SIGILL, SIGABRT, SIGBUS and SIGFPE. Not SIGSEGV or the real-time ones,
/// which Android's runtimes raise and handle themselves all the time.
pub const STOPPED_ON: [i32; 4] = [4, 6, 7, 8];

/// What signal `number` is called, if it has a name: the real-time ones
/// above the thirty-first have none.
pub fn name(number: i32) -> Option<&'static str> {
    let index = usize::try_from(number).ok()?.checked_sub(1)?;
    NAMES.get(index).copied()
}

/// The number of the signal written as `text`: its name, with or without
/// the `SIG` and in either case, or the number itself.
pub fn number(text: &str) -> Option<i32> {
    let text = text.trim();
    if let Ok(number) = text.parse::<i32>() {
        return (1..=LAST).contains(&number).then_some(number);
    }
    let upper = text.to_ascii_uppercase();
    let full = match upper.strip_prefix("SIG") {
        Some(_) => upper,
        None => format!("SIG{upper}"),
    };
    NAMES
        .iter()
        .position(|name| *name == full)
        .map(|index| index as i32 + 1)
}

/// A signal for a person to read: `SIGSEGV (11)`, or for one without a
/// name `signal 40`.
pub fn label(number: i32) -> String {
    match name(number) {
        Some(name) => format!("{name} ({number})"),
        None => format!("signal {number}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_are_known_by_name_and_by_number() {
        assert_eq!(name(11), Some("SIGSEGV"));
        assert_eq!(name(6), Some("SIGABRT"));
        assert_eq!(name(31), Some("SIGSYS"));
        assert_eq!(name(0), None);
        assert_eq!(name(32), None);
        assert_eq!(name(-3), None);

        assert_eq!(number("SIGSEGV"), Some(11));
        assert_eq!(number("segv"), Some(11));
        assert_eq!(number(" Abrt "), Some(6));
        assert_eq!(number("40"), Some(40));
        assert_eq!(number("0"), None);
        assert_eq!(number("65"), None);
        assert_eq!(number("SIGNOPE"), None);

        assert_eq!(number("SIGUSR1"), Some(10));

        assert_eq!(label(7), "SIGBUS (7)");
        assert_eq!(label(40), "signal 40");
    }
}
