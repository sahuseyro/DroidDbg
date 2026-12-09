use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use droiddbg_proto::secure::Pairing;
use droiddbg_proto::DEFAULT_SOCKET;
use droiddbgd::{bind, serve, serve_remote, serve_stdio, Config, Policy, RemoteStop};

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
    --connect <LINE>    Serve one client on another machine instead: connect
                        out to it. LINE is host:port#key, as that client
                        prints it; the key encrypts the connection. With
                        '-' the line is read from stdin, and the daemon
                        exits when stdin closes.
    --allow-write       With --connect: let that client change memory and
                        registers. Without it, it can only look.
    --allow-system      With --connect: let that client stop, change and
                        restart the processes the device depends on.
    -V, --version       Print version
    -h, --help          Print help
";

/// Serves a client on another machine, until stdin closes if the line
/// naming it came from there, or else until this process is killed.
fn remote(line: &str, policy: Policy) -> ExitCode {
    let stop = Arc::new(RemoteStop::default());
    let line = if line == "-" {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return usage_error("cannot read the address from stdin");
        }
        let stop = stop.clone();
        thread::spawn(move || {
            let mut rest = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut rest);
            stop.stop();
        });
        line
    } else {
        line.to_string()
    };
    let pairing = match Pairing::parse(&line) {
        Ok(pairing) => pairing,
        Err(why) => {
            eprintln!("droiddbgd: remote: refused: {why}");
            return ExitCode::from(2);
        }
    };
    match serve_remote(&pairing, policy, &stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn main() -> ExitCode {
    let mut socket = DEFAULT_SOCKET.to_string();
    let mut config = Config::default();
    let mut stdio = false;
    let mut connect: Option<String> = None;
    let mut policy = Policy::LOOK;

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
            "--connect" => match args.next() {
                Some(value) => connect = Some(value),
                None => return usage_error("--connect needs host:port#key, or -"),
            },
            "--allow-write" => policy.write = true,
            "--allow-system" => policy.system = true,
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

    if let Some(line) = connect {
        return remote(&line, policy);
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
