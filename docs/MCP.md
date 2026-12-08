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

### Against a phone

The server has to reach a daemon running as root on the device. Two ways:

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

## Tools

Addresses are hexadecimal. Wherever a tool takes an address it also takes a
function name, optionally with an offset, as in `malloc` or `open+0x1c`.

| Tool | What it does |
| --- | --- |
| `list_processes` | Running processes, optionally filtered by name |
| `memory_map` | The regions of a process, optionally filtered |
| `read_memory` | A hex dump of any readable address |
| `write_memory` | Writes bytes, read-only code included |
| `search_memory` | Finds bytes, text or a number |
| `disassemble` | Instructions at an address or function |
| `decompile` | A whole function read back as C, with its calls named and strings shown |
| `find_symbols` | Functions whose name contains some text |
| `attach`, `detach` | Starts and ends a debug session; attaching stops the process |
| `launch` | Restarts an Android app and holds it before any of its own code runs |
| `status` | Whether the process is stopped, where and why |
| `registers`, `set_register` | Reads the registers of a thread, changes one |
| `backtrace` | The chain of calls that led to the current instruction |
| `stack` | The words on the stack, with pointers and return addresses named |
| `step` | Steps into, over or out, once or several times |
| `resume` | Lets the process run, optionally waiting for the next stop |
| `pause` | Stops a running process |
| `run_to` | Runs until an address is reached |
| `wait_for_stop` | Waits for a breakpoint, watchpoint or signal |
| `set_breakpoint`, `remove_breakpoint` | Stops when an instruction is reached |
| `set_watchpoint`, `remove_watchpoint` | Stops when memory is written or read |
| `strings` | The text in a module or in all of memory, optionally filtered |
| `find_references` | The calls, jumps, code and pointers that lead to an address |
| `patches`, `revert_patch` | What `write_memory` changed, and the way back |
| `value_search`, `value_refine` | Finds a number, then keeps the places that changed, stayed, rose or fell |
| `trace_syscalls`, `syscall_log` | Logs the system calls the process makes, and reads the log |

A session looks like this:

1. `list_processes` to find the pid.
2. `find_symbols`, `decompile`, `disassemble`, `read_memory` to look
   around. None of these stop the process.
3. `attach`, then `set_breakpoint` on a function and `resume` with a wait.
4. When it stops: `backtrace`, `registers`, `stack`, `step`.
5. `detach`. The process continues as if nothing had happened.

## What to keep in mind

- An attached process is stopped until it is resumed. An assistant that
  attaches to an app and then thinks for a minute leaves that app frozen,
  and Android may decide it is not responding.
- `write_memory` and `set_register` change the running program. Memory
  written through the server can be put back with `revert_patch` for as long
  as the server runs; a register cannot.
- A process whose system calls are logged runs much slower. Turn the log
  off when the question is answered.
- The server gives the assistant exactly the reach of the daemon it is
  connected to. With a root daemon that is every process on the device, so
  connect it only to assistants you would hand a root shell.
