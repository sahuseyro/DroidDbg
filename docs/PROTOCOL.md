# DroidDbg wire protocol

Version 3. The Rust definitions in `crates/proto` are the source of truth;
this document describes them for people writing other clients.

## Transport

Two transports carry the same frames:

- **Unix stream socket** (default). The address defaults to the abstract
  socket `@droiddbg`. The daemon checks the peer's uid with `SO_PEERCRED`
  when the connection is accepted and closes it unless the uid is root or
  was allowed with `--allow-uid`.
- **Standard streams**, with `droiddbgd --stdio`. The daemon serves exactly
  one client on its stdin and stdout and exits when stdin closes. Whoever
  started the process owns the pipes, so no further authentication applies.
  Logs go to stderr. This is what the Android app uses.

## Framing

Every message, in both directions, is one frame:

| Bytes | Content |
| --- | --- |
| 4 | `json_len`, unsigned little-endian |
| 4 | `payload_len`, unsigned little-endian |
| `json_len` | UTF-8 JSON message |
| `payload_len` | raw bytes belonging to the message |

Limits: 4 MiB of JSON, 64 MiB of payload. Memory contents and search
patterns travel in the payload, never inside the JSON.

## Requests

```json
{"id": 7, "method": "read_mem", "pid": 1234, "addr": 523986010112, "len": 64}
```

`id` is chosen by the client and echoed in the response. Parameters sit
next to `method`. Addresses are plain JSON numbers (unsigned 64-bit).

| Method | Parameters | Payload | Reply |
| --- | --- | --- | --- |
| `hello` | | | `hello` |
| `list_processes` | | | `processes` |
| `maps` | `pid` | | `maps` |
| `read_mem` | `pid`, `addr`, `len` (1 to 16 MiB) | | `data`, bytes in payload |
| `write_mem` | `pid`, `addr` | bytes to write | `written` |
| `scan` | `pid`, `writable_only` (false), `max_matches` (1000) | pattern | `matches` |
| `attach` | `pid` | | `threads` |
| `detach` | `pid` | | `done` |
| `threads` | `pid` | | `threads` |
| `regs` | `pid`, `tid` | | `regs` |
| `set_reg` | `pid`, `tid`, `name`, `value` | | `regs` |
| `backtrace` | `pid`, `tid`, `max` (64, at most 256) | | `frames` |
| `interrupt` | `pid` | | `done` |
| `continue` | `pid` | | `done` |
| `step` | `pid`, `tid` | | `stopped` |
| `step_over` | `pid`, `tid` | | `stopped`, or `done` when a call was entered |
| `step_out` | `pid`, `tid` | | `done` |
| `run_to` | `pid`, `tid`, `addr` | | `done` |
| `set_breakpoint` | `pid`, `addr` | | `breakpoints` |
| `remove_breakpoint` | `pid`, `addr` | | `breakpoints` |
| `breakpoints` | `pid` | | `breakpoints` |
| `set_watchpoint` | `pid`, `addr`, `len` (1, 2, 4 or 8), `access` (`write`) | | `watchpoints` |
| `remove_watchpoint` | `pid`, `addr` | | `watchpoints` |
| `watchpoints` | `pid` | | `watchpoints` |
| `disasm` | `pid`, `addr`, `before` (0), `count` (1 to 1024) | | `instructions`, their bytes in payload |
| `symbolize` | `pid`, `addrs` (up to 4096) | | `names` |
| `find_symbols` | `pid`, `query`, `max` (200) | | `symbols` |

`read_mem` returns fewer bytes than asked when the range runs into unmapped
memory, and fails with `memory_fault` only if the first byte is unreadable.
`read_mem`, `write_mem`, `scan`, `maps`, `disasm`, `symbolize` and
`find_symbols` do not need an attached session.

## Code

`disasm` decodes `count` instructions starting at `addr`, preceded by up to
`before` instructions that end exactly at `addr`. The payload holds the
bytes of all of them, back to back, in order.

```json
{"addr": 4198740, "len": 5, "text": "call 0x401a30", "kind": "call",
 "target": 4201008,
 "symbol": {"module": "libc.so", "name": "malloc", "offset": 27},
 "target_symbol": {"module": "libc.so", "name": "free", "offset": 0}}
```

`kind` is one of `other`, `call`, `jump`, `branch` (conditional), `return`
and `invalid`. `target` is present when the destination is known without
running the code. `symbol` names the instruction's own address and
`target_symbol` its destination; both are left out when the module has no
symbol covering the address. Memory is shown as the program has it:
breakpoints never appear in `disasm` or `read_mem` output.

Symbols come from the `.symtab` and `.dynsym` of the mapped ELF files,
including libraries mapped straight out of an APK. C++ and Rust names are
demangled. `find_symbols` matches `query` anywhere in the name, ignoring
case, and sets `truncated` when more than `max` matched.

## Responses

Success carries `result`, tagged by `type`:

```json
{"id": 7, "result": {"type": "data", "addr": 523986010112}}
```

Failure carries `error`:

```json
{"id": 7, "error": {"code": "memory_fault", "message": "cannot access memory at 0x10"}}
```

Error codes: `bad_request`, `no_such_process`, `permission_denied`,
`not_attached`, `already_attached`, `not_stopped`, `memory_fault`,
`internal`.

## Events

Events have no `id` and can arrive at any time once a session is attached:

```json
{"event": "stopped", "pid": 1234, "stop": {"tid": 1240, "reason": "signal", "signal": 6, "pc": 523986010112}}
{"event": "exited", "pid": 1234, "status": {"kind": "signal", "value": 9}}
```

A client must be ready to receive events between sending a request and
reading its response.

## Debug sessions

- `attach` traces every thread of the process and stops it. Threads created
  later are traced automatically.
- The engine is all-stop: `interrupt` stops every thread and replies when
  all are stopped, `continue` resumes them all, and when one thread stops on
  its own the others are stopped before the `stopped` event is sent.
- `step` runs one instruction on one thread while the rest stay stopped. A
  step that lands in a blocking system call is interrupted after two
  seconds and reported with reason `interrupt`.
- Breakpoints are software breakpoints and belong to the whole process.
  They are written into memory only while the target runs. A thread that
  reaches one stops with reason `breakpoint` and `pc` at the breakpoint.
- `set_breakpoint` fails with `memory_fault` when the code cannot be
  written, as in a shared mapping.
- `step` treats an aarch64 load-exclusive / store-exclusive sequence as one
  instruction, because single-stepping through one never completes.
- `step_over` is `step`, except that a call runs until it returns and a
  system call runs with the other threads resumed, since it may be waiting
  for one of them. For any other instruction the reply is `stopped`; for
  these two it is `done` and a `stopped` event follows. `run_to` runs until the given thread
  reaches `addr`. `step_out` runs until the current function returns, by
  stepping over everything up to and including its return instruction.
  All three end early, with the usual event, if a breakpoint or a signal
  stops the target first, and `interrupt` cancels them.
- Watchpoints use the processor's debug registers, so there are at most
  four (fewer on some arm64 chips) and each covers 1, 2, 4 or 8 bytes at an
  address that is a multiple of its length. `access` is `write` or
  `read_write`. They belong to the whole process and cost nothing while the
  target runs. The thread that touches the bytes stops with reason
  `watchpoint`, `addr` set to the watchpoint's address and `pc` after the
  instruction that made the access; a repeated string instruction stops
  between repetitions, with `pc` still on it.
- `set_reg` changes one register of a stopped thread, named as `regs`
  names it, and replies with all of them. Setting `pc` moves execution.
- `backtrace` walks the frame-pointer chain of a stopped thread. Each
  frame has `pc` (the program counter for the first, the return address
  for the others), `sp` and, where known, `symbol`. Code built without
  frame pointers cuts the walk short or skips callers; on arm64, pointer
  authentication bits are removed from return addresses.
- Stop reasons: `interrupt` (requested), `trap` (step finished or trap
  instruction), `breakpoint`, `watchpoint`, `signal` (a signal is pending
  and is delivered on resume).
- Only `SIGILL`, `SIGABRT`, `SIGBUS` and `SIGFPE` stop the target. Other
  signals are passed through, because Android runtimes use `SIGSEGV` and the
  real-time signals internally.
- Sessions belong to the connection. When the client disconnects, the
  daemon detaches and the target keeps running.
