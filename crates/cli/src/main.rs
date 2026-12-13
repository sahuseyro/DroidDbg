//! `droiddbg`: command-line client for the DroidDbg daemon.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use droiddbg_proto::dump::{self, read_stretch};
use droiddbg_proto::signature::Signature;
use droiddbg_proto::{Client, Command, ProtoError, Reply, DEFAULT_SOCKET};

#[derive(Parser)]
#[command(
    name = "droiddbg",
    version,
    about = "Command-line client for the DroidDbg daemon"
)]
struct Cli {
    /// Daemon address; a leading '@' selects the abstract namespace
    #[arg(long, global = true, default_value = DEFAULT_SOCKET)]
    socket: String,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Show daemon version and architecture
    Info,
    /// List processes
    Ps {
        /// Only show processes whose name or command line contains this text
        filter: Option<String>,
    },
    /// Show the memory map of a process
    Maps { pid: i32 },
    /// Hex-dump memory
    Read {
        pid: i32,
        #[arg(value_parser = parse_u64)]
        addr: u64,
        #[arg(value_parser = parse_u64, default_value = "256")]
        len: u64,
    },
    /// Write bytes, given as hex, to memory
    Write {
        pid: i32,
        #[arg(value_parser = parse_u64)]
        addr: u64,
        /// Bytes as hex, for example "de ad be ef" or deadbeef
        #[arg(value_parser = parse_hex)]
        bytes: Vec<u8>,
    },
    /// Search memory for a byte pattern
    Scan {
        pid: i32,
        /// Pattern as hex bytes; ?? leaves a byte open, as in "fd 7b ?? a9"
        #[arg(long, value_parser = Signature::parse, conflicts_with = "text", required_unless_present = "text")]
        hex: Option<Signature>,
        /// Pattern as UTF-8 text
        #[arg(long)]
        text: Option<String>,
        /// Only search writable memory
        #[arg(long)]
        writable: bool,
        /// Only search from this address on
        #[arg(long, value_parser = parse_u64)]
        from: Option<u64>,
        /// Only search up to this address
        #[arg(long, value_parser = parse_u64)]
        to: Option<u64>,
        #[arg(long, default_value_t = 1000)]
        max: u32,
    },
    /// Save memory to a file; what cannot be read is saved as zeros
    Dump {
        pid: i32,
        #[arg(value_parser = parse_u64)]
        addr: u64,
        #[arg(value_parser = parse_u64)]
        len: u64,
        /// The file to write
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Save a loaded library as an ELF file again, built from memory, as it
    /// is after it unpacked or patched itself
    DumpModule {
        pid: i32,
        /// Any address inside the library
        #[arg(value_parser = parse_u64)]
        addr: u64,
        /// The file to write
        #[arg(short, long)]
        out: PathBuf,
    },
    /// List the dex files of Java code in memory, and save them with --out
    Dex {
        pid: i32,
        /// A directory to save every one found into
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Disassemble code
    Disasm {
        pid: i32,
        #[arg(value_parser = parse_u64)]
        addr: u64,
        /// Number of instructions
        #[arg(default_value_t = 24)]
        count: u32,
    },
    /// Read the function an address lies in back as C
    Decompile {
        pid: i32,
        #[arg(value_parser = parse_u64)]
        addr: u64,
    },
    /// Find symbols by name
    Symbols {
        pid: i32,
        /// Part of the name; `Class::method` finds C++ members
        query: String,
        #[arg(long, default_value_t = 100)]
        max: u32,
    },
    /// Attach, print threads and registers, then detach
    Regs {
        pid: i32,
        /// Thread to show; defaults to the main thread
        #[arg(long)]
        tid: Option<i32>,
    },
    /// Start an Android app stopped before its first instruction, and let
    /// it run when Enter is pressed
    Launch {
        /// The app's package name, such as com.example.app
        package: String,
    },
}

fn parse_u64(text: &str) -> Result<u64, String> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.map_err(|e| format!("'{text}' is not a number: {e}"))
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.is_empty() || digits.len() % 2 != 0 {
        return Err("expected an even number of hex digits".into());
    }
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(pair, 16).map_err(|_| format!("'{pair}' is not a hex byte"))
        })
        .collect()
}

fn hexdump(base: u64, data: &[u8]) {
    for (row, chunk) in data.chunks(16).enumerate() {
        let hex: String = (0..16)
            .map(|i| match chunk.get(i) {
                Some(b) => format!("{b:02x} "),
                None => "   ".to_string(),
            })
            .collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{:016x}  {hex} {ascii}", base + (row * 16) as u64);
    }
}

fn failed(message: String) -> ProtoError {
    ProtoError::Io(std::io::Error::other(message))
}

/// Reads up to `len` bytes of `pid`'s memory from `addr`; nothing where it
/// cannot be read.
fn read_some(client: &mut Client, pid: i32, addr: u64, len: usize) -> Vec<u8> {
    let cmd = Command::ReadMem {
        pid,
        addr,
        len: len as u32,
    };
    client
        .call(cmd, &[])
        .map(|frame| frame.payload)
        .unwrap_or_default()
}

/// Where the ELF header of the library `addr` lies in is: at the start of
/// its region, or of one of the same file before it.
fn image_start(client: &mut Client, pid: i32, addr: u64) -> Result<u64, ProtoError> {
    let Reply::Maps { regions } = client.call(Command::Maps { pid }, &[])?.msg else {
        return Err(ProtoError::UnexpectedReply);
    };
    let region = regions
        .iter()
        .find(|r| r.start <= addr && addr < r.end)
        .ok_or_else(|| failed(format!("nothing is mapped at {addr:#x}")))?;
    let mut before: Vec<_> = regions
        .iter()
        .filter(|r| r.path == region.path && r.start <= region.start && r.readable())
        .filter(|r| !region.path.is_empty() || r.start == region.start)
        .collect();
    before.sort_by_key(|r| std::cmp::Reverse(r.start));
    before
        .into_iter()
        .map(|r| r.start)
        .find(|&start| read_some(client, pid, start, 4) == b"\x7fELF")
        .ok_or_else(|| failed(format!("no ELF header is mapped at or before {addr:#x}")))
}

fn run(cli: Cli) -> Result<(), ProtoError> {
    let mut client = Client::connect(&cli.socket)?;
    match cli.action {
        Action::Info => {
            if let Reply::Hello {
                protocol,
                daemon_version,
                arch,
                pid,
                uid,
                kernel,
                selinux,
            } = client.call(Command::Hello {}, &[])?.msg
            {
                println!(
                    "daemon {daemon_version}, protocol {protocol}, {arch}, pid {pid}, uid {uid}"
                );
                println!("kernel {kernel}, selinux {selinux}");
            }
        }
        Action::Ps { filter } => {
            if let Reply::Processes { processes } = client.call(Command::ListProcesses {}, &[])?.msg
            {
                println!(
                    "{:>7} {:>7} {:>6}  {:<16} CMDLINE",
                    "PID", "PPID", "UID", "NAME"
                );
                for p in processes {
                    let shown = match &filter {
                        Some(f) => p.name.contains(f.as_str()) || p.cmdline.contains(f.as_str()),
                        None => true,
                    };
                    if shown {
                        println!(
                            "{:>7} {:>7} {:>6}  {:<16} {}",
                            p.pid, p.ppid, p.uid, p.name, p.cmdline
                        );
                    }
                }
            }
        }
        Action::Maps { pid } => {
            if let Reply::Maps { regions } = client.call(Command::Maps { pid }, &[])?.msg {
                for r in regions {
                    println!(
                        "{:016x}-{:016x} {} {:>10x} {}",
                        r.start, r.end, r.perms, r.offset, r.path
                    );
                }
            }
        }
        Action::Read { pid, addr, len } => {
            let frame = client.call(
                Command::ReadMem {
                    pid,
                    addr,
                    len: len as u32,
                },
                &[],
            )?;
            hexdump(addr, &frame.payload);
            if (frame.payload.len() as u64) < len {
                eprintln!("only {} of {len} bytes are readable", frame.payload.len());
            }
        }
        Action::Write { pid, addr, bytes } => {
            if let Reply::Written { len } =
                client.call(Command::WriteMem { pid, addr }, &bytes)?.msg
            {
                println!("wrote {len} of {} bytes at {addr:#x}", bytes.len());
            }
        }
        Action::Scan {
            pid,
            hex,
            text,
            writable,
            from,
            to,
            max,
        } => {
            let signature = hex
                .or(text.map(|text| Signature::exact(text.as_bytes())))
                .unwrap_or_else(|| Signature::exact(&[]));
            // Plain bytes anywhere are asked for the way every daemon knows.
            let found = if signature.is_exact() && from.is_none() && to.is_none() {
                let cmd = Command::Scan {
                    pid,
                    writable_only: writable,
                    max_matches: max,
                };
                client.call(cmd, &signature.pattern)?
            } else {
                let cmd = Command::FindSignature {
                    pid,
                    start: from,
                    end: to,
                    writable_only: writable,
                    max_matches: max,
                };
                client.call(cmd, &signature.payload())?
            };
            if let Reply::Matches { addrs, truncated } = found.msg {
                for addr in &addrs {
                    println!("{addr:#018x}");
                }
                let more = if truncated { " (stopped at --max)" } else { "" };
                eprintln!("{} match(es){more}", addrs.len());
            }
        }
        Action::Dump {
            pid,
            addr,
            len,
            out,
        } => {
            if len == 0 || len > dump::MAX_FILE {
                return Err(failed(format!("length must be 1..={}", dump::MAX_FILE)));
            }
            let mut read = |at, n| read_some(&mut client, pid, at, n);
            let bytes = read_stretch(&mut read, addr, len);
            if bytes.missing == len {
                return Err(failed(format!("nothing from {addr:#x} on can be read")));
            }
            std::fs::write(&out, &bytes.data)?;
            println!("saved {len} bytes from {addr:#x} to {}", out.display());
            if bytes.missing > 0 {
                eprintln!("{} bytes could not be read and are zeros", bytes.missing);
            }
        }
        Action::DumpModule { pid, addr, out } => {
            let base = image_start(&mut client, pid, addr)?;
            let mut read = |at, n| read_some(&mut client, pid, at, n);
            let image = dump::rebuild_elf(&mut read, base).map_err(failed)?;
            std::fs::write(&out, &image.data)?;
            println!(
                "saved the {}-bit library at {base:#x}, {} bytes in {} parts, to {}",
                image.bits,
                image.data.len(),
                image.segments,
                out.display()
            );
            println!(
                "it has no section headers; set the image base to {:#x} for its filled-in \
                 pointers to line up",
                image.bias
            );
            if image.missing > 0 {
                eprintln!("{} bytes could not be read and are zeros", image.missing);
            }
        }
        Action::Dex { pid, out } => {
            let mut starts = Vec::new();
            for magic in [&b"dex\n0"[..], b"cdex0"] {
                let cmd = Command::Scan {
                    pid,
                    writable_only: false,
                    max_matches: 10_000,
                };
                if let Reply::Matches { addrs, .. } = client.call(cmd, magic)?.msg {
                    starts.extend(addrs);
                }
            }
            starts.sort_unstable();
            starts.dedup();
            if let Some(dir) = &out {
                std::fs::create_dir_all(dir)?;
            }
            let mut count = 0;
            for start in starts {
                let head = read_some(&mut client, pid, start, dump::DEX_HEADER);
                let Some(dex) = dump::dex_header(&head) else {
                    continue;
                };
                count += 1;
                let kind = if dex.compact { "cdex" } else { "dex" };
                println!("{start:#018x} {:>10} {kind} {}", dex.size, dex.version);
                if let Some(dir) = &out {
                    let mut read = |at, n| read_some(&mut client, pid, at, n);
                    let bytes = read_stretch(&mut read, start, dex.size as u64);
                    std::fs::write(dir.join(format!("{pid}-{start:x}.{kind}")), &bytes.data)?;
                }
            }
            eprintln!("{count} dex file(s)");
        }
        Action::Disasm { pid, addr, count } => {
            let cmd = Command::Disasm {
                pid,
                addr,
                before: 0,
                count,
                mode: None,
            };
            let frame = client.call(cmd, &[])?;
            if let Reply::Instructions { instructions, .. } = frame.msg {
                let mut bytes = frame.payload.as_slice();
                for insn in instructions {
                    if let Some(symbol) = insn.symbol.as_ref().filter(|s| s.offset == 0) {
                        println!("{}!{}:", symbol.module, symbol.name);
                    }
                    let (own, rest) = bytes.split_at((insn.len as usize).min(bytes.len()));
                    bytes = rest;
                    let hex: String = own.iter().map(|b| format!("{b:02x}")).collect();
                    let target = match &insn.target_symbol {
                        Some(s) if s.offset == 0 => format!("  ; {}", s.name),
                        Some(s) => format!("  ; {}+{:#x}", s.name, s.offset),
                        None => String::new(),
                    };
                    println!("{:016x}  {hex:<22} {}{target}", insn.addr, insn.text);
                }
            }
        }
        Action::Decompile { pid, addr } => {
            let cmd = Command::Decompile {
                pid,
                addr,
                mode: None,
            };
            if let Reply::Pseudocode {
                entry,
                symbol,
                text,
            } = client.call(cmd, &[])?.msg
            {
                match symbol {
                    Some(symbol) => println!("// {}!{} at {entry:#x}", symbol.module, symbol.name),
                    None => println!("// at {entry:#x}"),
                }
                println!("{text}");
            }
        }
        Action::Symbols { pid, query, max } => {
            let cmd = Command::FindSymbols {
                pid,
                query,
                max,
                only: None,
            };
            if let Reply::Symbols { symbols, truncated } = client.call(cmd, &[])?.msg {
                for s in &symbols {
                    println!("{:016x} {:>8x}  {}!{}", s.addr, s.size, s.module, s.name);
                }
                let more = if truncated { " (stopped at --max)" } else { "" };
                eprintln!("{} symbol(s){more}", symbols.len());
            }
        }
        Action::Launch { package } => {
            let pid = match client.call(Command::Launch { package }, &[])?.msg {
                Reply::Launched { pid, .. } => pid,
                _ => return Err(ProtoError::UnexpectedReply),
            };
            if let Reply::Regs { regs } = client.call(Command::Regs { pid, tid: pid }, &[])?.msg {
                println!("process {pid} ({}) is stopped at {:#x}", regs.arch, regs.pc);
            }
            println!("press Enter to let it run");
            let _ = std::io::stdin().read_line(&mut String::new());
            client.call(Command::Detach { pid }, &[])?;
        }
        Action::Regs { pid, tid } => {
            let threads = match client.call(Command::Attach { pid }, &[])?.msg {
                Reply::Threads { threads } => threads,
                _ => return Err(ProtoError::UnexpectedReply),
            };
            let shown = client.call(
                Command::Regs {
                    pid,
                    tid: tid.unwrap_or(pid),
                },
                &[],
            );
            // Always release the target, even if reading registers failed.
            client.call(Command::Detach { pid }, &[])?;
            println!("threads:");
            for t in threads {
                println!("  {:>7}  {}", t.tid, t.name);
            }
            if let Reply::Regs { regs } = shown?.msg {
                println!(
                    "registers of thread {} ({}):",
                    tid.unwrap_or(pid),
                    regs.arch
                );
                for pair in regs.values.chunks(2) {
                    let row: Vec<String> = pair
                        .iter()
                        .map(|r| format!("{:>8} = {:#018x}", r.name, r.value))
                        .collect();
                    println!("  {}", row.join("   "));
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    // Rust ignores SIGPIPE by default, which turns `droiddbg ps | head` into
    // a panic. Restore the usual behaviour of dying quietly.
    // SAFETY: called before any other thread exists.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("droiddbg: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numbers() {
        assert_eq!(parse_u64("0x7f00"), Ok(0x7f00));
        assert_eq!(parse_u64("4096"), Ok(4096));
        assert!(parse_u64("zz").is_err());
    }

    #[test]
    fn parses_hex_bytes() {
        assert_eq!(parse_hex("de ad BE ef"), Ok(vec![0xde, 0xad, 0xbe, 0xef]));
        assert!(parse_hex("abc").is_err());
        assert!(parse_hex("zz").is_err());
        assert!(parse_hex("").is_err());
    }
}
