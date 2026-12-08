# DroidDbg wire protocol

Version 1. The Rust definitions in `crates/proto` are the source of truth;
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
| `interrupt` | `pid` | | `done` |
| `continue` | `pid` | | `done` |
| `step` | `pid`, `tid` | | `stopped` |

`read_mem` returns fewer bytes than asked when the range runs into unmapped
memory, and fails with `memory_fault` only if the first byte is unreadable.
`read_mem`, `write_mem`, `scan` and `maps` do not need an attached session.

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
- Stop reasons: `interrupt` (requested), `trap` (step finished or trap
  instruction), `signal` (a signal is pending and is delivered on resume).
- Only `SIGILL`, `SIGABRT`, `SIGBUS` and `SIGFPE` stop the target. Other
  signals are passed through, because Android runtimes use `SIGSEGV` and the
  real-time signals internally.
- Sessions belong to the connection. When the client disconnects, the
  daemon detaches and the target keeps running.
