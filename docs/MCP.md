# Using DroidDbg from an AI assistant

`droiddbg-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server. An assistant that supports MCP starts it, sees the debugger as a set
of tools, and can then answer questions such as "what calls this function"
or "who writes to this address" by debugging the process itself.

It speaks MCP over its standard streams and talks to `droiddbgd` in the
[same protocol](PROTOCOL.md) the app uses. It adds nothing to the daemon:
whatever a tool can do, the app and the command-line client can do too.

## Setting it up

An assistant can do the setup for a phone by itself: [AI.md](../AI.md) is
written for it to follow.

### On the machine the assistant runs on

Build it, and the daemon beside it:

```sh
cargo build --release -p droiddbgd -p droiddbg-mcp
```

Then register `target/release/droiddbg-mcp` with the assistant. For clients
that read `.mcp.json`, this repository already carries one, so an assistant
opened in a checkout has the tools without further setup:

```json
{
  "mcpServers": {
    "droiddbg": {
      "command": "cargo",
      "args": ["run", "--quiet", "--release", "-p", "droiddbg-mcp"]
    }
  }
}
```

With no options the server starts the `droiddbgd` next to it. That daemon
runs as whoever started the assistant, so it can debug that user's own
processes, subject to the kernel's `ptrace_scope` setting. Run the assistant
as root, or lower `ptrace_scope`, to reach others.

### Against a phone, from anywhere

The assistant runs on a computer or a server, and the phone connects to it:

```sh
# On the assistant's machine. ADDRESS is that machine as the phone sees it.
droiddbg-mcp --pair ADDRESS:7333      # prints one line: ADDRESS:7333#key
droiddbg-mcp --listen 7333            # the server the assistant starts
```

In the app, the remote-control button on the process list opens **Remote
assistant**: paste the line, choose whether the assistant may only look or
also change memory, and connect. The phone dials out, so it needs no open
port and no Termux; the machine with the assistant needs the port open for
incoming TCP.

The key at the end of the line encrypts and authenticates the connection
([how](PROTOCOL.md#remote-clients)); it is kept in `~/.droiddbg/remote.key`
on the assistant's machine, so the line stays the same. What the assistant
may do is enforced on the phone, by the daemon the app starts for it: a
server started with `--allow-write` still cannot write if the app says
"Look only". The daemon ends when the app does.

### Against a phone, on it or by cable

The server has to reach a daemon running as root on the device. The safer
way keeps root away from the assistant: you start the daemon yourself, tell
it which user may connect, and the server only connects.

```sh
# Once after each boot, typed by you. UID is what `id -u` prints in the
# terminal the assistant runs in (2000 for adb).
su -c 'setsid /data/local/tmp/droiddbgd --allow-uid UID >/dev/null 2>&1 &'

# The assistant's server:
droiddbg-mcp --socket @droiddbg
```

Allow the root request once, not permanently, and the assistant never holds
root: it can do what the tools below do and nothing else. From a computer,
`adb forward localabstract:droiddbg-host localabstract:droiddbg` brings the
socket over, and the server connects to `@droiddbg-host`.

The other way lets the server start the daemon. It is simpler, but the
terminal the assistant runs in then holds root, and an assistant that can
run commands there can run any command as root:

```sh
# The assistant runs on the phone itself, for example in Termux.
droiddbg-mcp --spawn su -c '/data/local/tmp/droiddbgd --stdio'

# The assistant runs on a computer with the phone on adb.
droiddbg-mcp --spawn adb shell su -c '/data/local/tmp/droiddbgd --stdio'
```

Everything after `--spawn` is the command that starts the daemon; the server
talks to it over that command's standard streams. `--socket @droiddbg`
connects to a daemon that is already running instead.

> The server is developed and tested against processes on Linux. The two
> phone setups above use nothing the app does not already use, but they have
> not been tried on a device yet.

## What the assistant is kept from

An assistant can be wrong, so by default the server lets it look but not
break:

| Default | To change it |
| --- | --- |
| `write_memory`, `set_register` and `drop_signal` are neither offered nor carried out | `--allow-write` |
| It cannot attach to, write to or restart what the device depends on: `init`, Android's system processes (every process that is not an app), the root manager, the system UI, DroidDbg itself | `--allow-system` |
| A process left stopped for 60 seconds with no tool called is detached and runs on; the next answer says so | `--hold-seconds N`, 0 for never |

The dump tools write files on the machine the server runs on, never on the
phone, and only into one directory: `~/.droiddbg/dumps`, or the one given
with `--dump-dir DIR`. The server names the files itself; the assistant
cannot choose a path.

These options go before `--socket` or `--spawn`. They limit the tools of
this server and nothing else: an assistant whose terminal holds root does
not need DroidDbg to do damage, which is why the setup above keeps root
away from it.

## Tools

Addresses are hexadecimal. Wherever a tool takes an address it also takes a
function name, optionally with an offset, as in `malloc` or `open+0x1c`.

An address no symbol covers is printed as the file it lies in and the
address the file itself gives the place, as in `libgame.so+0x2010`: what a
disassembler opened on the file shows, counted from the one base for every
part of the library. A library loaded from inside an APK goes by the APK's
name and where in it the library starts, as in `base.apk@0x4000+0x2010`.
Such a label is taken wherever an address is, and unlike the address it
stays right when the program is started again.

| Tool | What it does |
| --- | --- |
| `list_processes` | Running processes, optionally filtered by name |
| `memory_map` | The regions of a process, optionally filtered |
| `read_memory` | A hex dump of any readable address |
| `write_memory` | Writes bytes, read-only code included (with `--allow-write`) |
| `search_memory` | Finds bytes or a text, in all of memory or in one file; with `??` for the bytes that may differ it is a signature that finds the same code in another build |
| `dump_memory` | Saves a stretch of memory to a file; what cannot be read is saved as zeros |
| `dump_module` | Saves a loaded library as an ELF file again, built from memory: as it is after it unpacked, decrypted or patched itself, for Ghidra, IDA or radare2 |
| `changed_code` | Compares every loaded library's code with its file on the device: lists inline hooks and patches with the bytes before and after, what the new code does and where it leads; names libraries whose code was unpacked in memory; lists executable memory that is no file |
| `jni_methods` | Which native function carries out which Java `native` method: from the tables handed to `RegisterNatives`, found by their look even in a library that names nothing, and from `Java_` functions |
| `functions` | Every function of a library, named or not: a stripped library's still come from its unwind table; by address or by size, the largest first |
| `calls` | What a function calls: each function called directly, how often and from where, jumps that leave it, and calls through a register |
| `imports` | What a library takes from other files (its GOT) and where each slot leads now; flags slots sent somewhere other than their name says, as hooks on imports do |
| `find_dex` | Lists the dex files of Java code in memory, also ones an app unpacked at run time and never wrote to disk, and saves them for jadx; a dex whose checksum no longer holds was changed after it was made |
| `disassemble` | Instructions at an address or function; in a 32-bit process as ARM or Thumb, by the address, the symbol or `mode` |
| `decompile` | A whole function read back as C, with its calls named and strings shown |
| `find_symbols` | Functions and variables whose name contains some text, each marked `func` or `data`; `kind` lists only one of the two |
| `attach`, `detach` | Starts and ends a debug session; attaching stops the process |
| `launch` | Restarts an Android app and holds it before any of its own code runs |
| `status` | Whether the process is stopped, where and why |
| `registers`, `set_register` | Reads the registers of a thread, changes one (with `--allow-write`) |
| `backtrace` | The chain of calls that led to the current instruction |
| `stack` | The words on the stack, with pointers and return addresses named |
| `step` | Steps into, over or out, once or several times |
| `resume` | Lets the process run, optionally waiting for the next stop |
| `pause` | Stops a running process |
| `run_to` | Runs until an address is reached |
| `wait_for_stop` | Waits for a breakpoint, watchpoint or signal |
| `set_breakpoint`, `remove_breakpoint` | Stops when an instruction is reached: every time, or only when a `condition` holds. With `log` it does not stop but notes each arrival with the values named in `capture`, and with `returns` what the function returned. As a hook (with `--allow-write`) it changes the call: `set` changes arguments and registers on arrival, `set_on_return` what the call returns, and `return_at_once` returns without running the function |
| `breakpoint_log` | Reads what such breakpoints have noted |
| `set_watchpoint`, `remove_watchpoint` | Stops when memory is written or read |
| `signals` | Shows or chooses the signals the process is stopped for; a stop for one says the address of the fault or who sent it |
| `drop_signal` | Forgets the signal the process was stopped for, so that the program never gets it (with `--allow-write`) |
| `strings` | The text in a module or in all of memory, optionally filtered |
| `find_references` | The calls, jumps, code and pointers that lead to an address |
| `patches`, `revert_patch` | What `write_memory` changed, and the way back |
| `diagnostics` | The debugger about itself, for reporting a fault in it: when each session began and ended and why (kept across a restart of the daemon), what Android asked about apps that do not respond and what it was answered, and the way the latest step out went |
| `value_search`, `value_refine` | Finds a number, then keeps the places that changed, stayed, rose or fell |
| `trace_syscalls`, `syscall_log` | Logs the system calls the process makes, and reads the log |

A session looks like this:

1. `list_processes` to find the pid.
2. `find_symbols`, `decompile`, `disassemble`, `read_memory` to look
   around. None of these stop the process.
3. `attach`, then `set_breakpoint` on a function and `resume` with a wait.
4. When it stops: `backtrace`, `registers`, `stack`, `step`.
5. `detach`. The process continues as if nothing had happened.

To watch a function without stopping the app, a breakpoint notes its calls:

```
set_breakpoint  address=libgame.so!decrypt  log=true  returns=true
                capture="arg0, arg1, str(arg2), caller"
                condition="arg1 > 16"
breakpoint_log

[4711] libgame.so!decrypt #1: arg0 = 0x7b2c4d1000, arg1 = 64, str(arg2) = "cfg/a.json", caller = 0x7b3c001234 (libgame.so!load+0x44)
[4711] libgame.so!decrypt #1 returned 1
```

A condition and each captured value is an expression over the thread that
arrived: registers, `arg0` to `arg15`, `ret`, `caller`, `tid`, memory as
`[address]` or `u32[address]`, texts as `str(address)`, and the usual
operators. [PROTOCOL.md](PROTOCOL.md#breakpoints-with-a-rule) has all of it.

A hook changes the calls instead of only noting them. With `--allow-write`,
and the device allowing writing too:

```
set_breakpoint  address=libapp.so!is_debug_build  set_on_return="ret = 1"
set_breakpoint  address=libapp.so!send_report  return_at_once=true  set_on_return="ret = 0"
set_breakpoint  address=libc.so!open  set="arg1 = 0"  condition="str(arg0) endswith \".cfg\""
```

The first makes a function return 1 whatever it worked out, the second
returns 0 without running the function at all, and the third opens those
files read-only whatever flags the caller passed.

## What to keep in mind

- An attached process is stopped until it is resumed. An assistant that
  attaches to an app and then thinks for a minute leaves that app frozen.
  The daemon tells Android to keep waiting for it rather than offer to
  close it, but the app on screen still does not react, and what it
  missed meanwhile (a network reply, a frame, a timer) it has missed.
- `write_memory` and `set_register` change the running program. Memory
  written through the server can be put back with `revert_patch` for as long
  as the server runs; a register cannot.
- A process whose system calls are logged runs much slower. Turn the log
  off when the question is answered.
- A breakpoint with a condition or a log stops every thread for a moment
  each time it is reached, a millisecond or two in an app with a hundred
  threads. On code that runs a few times a second nobody notices; on code
  that runs thousands of times a second the app crawls. Give it a `limit`,
  or put it where less passes.
- The server gives the assistant exactly the reach of the daemon it is
  connected to. With a root daemon that is every process on the device, so
  connect it only to assistants you would hand a root shell.
