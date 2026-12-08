use std::process::ExitCode;

use droiddbg_proto::DEFAULT_SOCKET;
use droiddbgd::{bind, serve, serve_stdio, Config};

const USAGE: &str = "\
droiddbgd - DroidDbg root daemon

USAGE:
    droiddbgd [OPTIONS]

OPTIONS:
    --socket <ADDR>     Listening address. A leading '@' selects the abstract
                        namespace. [default: @droiddbg]
    --allow-uid <UID>   Allow this uid to connect, in addition to root.
                        May be given more than once.
    --stdio             Serve one client on stdin/stdout instead of a socket
                        and exit when stdin closes.
    -V, --version       Print version
    -h, --help          Print help
";

fn main() -> ExitCode {
    let mut socket = DEFAULT_SOCKET.to_string();
    let mut config = Config::default();
    let mut stdio = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("droiddbgd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--stdio" => stdio = true,
            "--socket" => match args.next() {
                Some(value) => socket = value,
                None => return usage_error("--socket needs a value"),
            },
            "--allow-uid" => match args.next().and_then(|v| v.parse().ok()) {
                Some(uid) => config.allowed_uids.push(uid),
                None => return usage_error("--allow-uid needs a numeric uid"),
            },
            other => return usage_error(&format!("unknown argument '{other}'")),
        }
    }

    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("droiddbgd: warning: not running as root, most targets will be inaccessible");
    }

    if stdio {
        serve_stdio();
        return ExitCode::SUCCESS;
    }

    let listener = match bind(&socket) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("droiddbgd: cannot listen on {socket}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "droiddbgd {} listening on {socket}",
        env!("CARGO_PKG_VERSION")
    );
    match serve(listener, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("droiddbgd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("droiddbgd: {message}\n\n{USAGE}");
    ExitCode::from(2)
}
