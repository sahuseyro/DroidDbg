# DroidDbg wire protocol

Version 4. The Rust definitions in `crates/proto` are the source of truth;
this document describes them for people writing other clients.

## Transport

Three transports carry the same frames:

- **Unix stream socket** (default). The address defaults to the abstract
  socket `@droiddbg`. The daemon checks the peer's uid with `SO_PEERCRED`
  when the connection is accepted and closes it unless the uid is root or
  was allowed with `--allow-uid`.
- **Standard streams**, with `droiddbgd --stdio`. The daemon serves exactly
  one client on its stdin and stdout and exits when stdin closes. Whoever
  started the process owns the pipes, so no further authentication applies.
  Logs go to stderr. This is what the Android app uses.
- **Encrypted TCP**, with `droiddbgd --connect host:port#key`, for a client
  on another machine. The daemon connects out to the client, which
  listens; a phone is seldom reachable from outside, and this way it speaks
  only to the one place its owner named. See [Remote clients](#remote-clients).

## 32-bit processes

A 64-bit Android runs apps built only for older phones as 32-bit ARM
processes. The daemon debugs those too, and the differences show in a few
places:

- `regs` answers with `arch` `arm` and the registers `r0` to `r12`, `sp`,
  `lr`, `pc` and `cpsr`. `set_reg` takes those names, and `r13` to `r15`.
  Setting `pc` to an odd address enters Thumb code, as a jump there would.
- Code is ARM or Thumb, and nothing in the bytes says which. An address
  given to `set_breakpoint` or `run_to` means Thumb when it is odd;
  an even one is decided as for `disasm`. Breakpoints are listed by the
  even address the code is at.
- `backtrace` follows the tables each library carries for unwinding
  (`.ARM.exidx`), and near the start of the innermost function reads its
  instructions for what it has saved so far. Where there is no table, as in code compiled from Java, it
  gives up to eight more frames from the words on the stack that point to
  just after a call, each with `guessed` set: a word left from an earlier
  call can appear as a frame too many.
- `decompile` reads ARM and Thumb code alike. Which of the two a function
  is in is as `mode` says (`arm` or `thumb`); left out, it is taken from
  the function's symbol, and where it has none an odd `addr` means Thumb,
  and failing that the look of its first bytes decides. An odd `addr` is
  read as the even one below it. What
  the runtime keeps for code compiled from Java is not used, so such code
  is read without the names of the methods it calls. Asked for a stub a
  linker made for calling a function of another file, which has no symbol
  of its own, it says so and names the function the stub jumps on to, with
  `symbol` that name and `@plt`.
- `disasm` reads on in the other instruction set where a function starts
  that its symbol says is in it, unless `mode` was given; `mode` in the
  answer is that of the code at `addr`. Vector, floating-point and other
  instructions the disassembler does not know are read by the
  decompiler's description of the processor, which writes some things its
  own way (`#0x8` for a number). A call or jump to a linker's stub has the
  function the stub leads to as `target_symbol`, marked `@plt`.
- `trace_syscalls` logs the calls by the names and numbers 32-bit ARM has
  for them, some of which differ: `mmap2`, `fstat64`, `getuid32`. A call
  handed a number of eight bytes is logged with all six of its registers,
  since such a number takes two of them and may leave one before it unused.
- `find_refs` reads all code both as ARM and as Thumb, and keeps what it
  finds where the code is in the encoding it was read as, by the
  function's symbol or else the look of the bytes. It finds calls, jumps
  and branches, an address made from where the instruction is, a word
  loaded from near the code that is the address or becomes it once the
  place of an `add` a few instructions on is added, and a `movw` and `movt`
  pair. An address in code is also looked for as a pointer with its lowest
  bit set. Without a symbol for the code a reference can be missed, or a
  wrong one shown, where the bytes look like the other encoding.

## Remote clients

The client and the daemon share a 32-byte key, written as 64 hexadecimal
digits after the `#` of the address line. Nothing else authenticates them,
so the line is to be handled like a password.

1. Each side sends 16 random bytes in the clear, the listener's `L` and the
   dialer's `D`.
2. Two ChaCha20-Poly1305 keys are derived, one per direction:
   `SHA-256("droiddbg remote 1" ‖ key ‖ L ‖ D ‖ side)`, where `side` is the
   byte `L` for what the listener sends and `D` for what the dialer sends.
3. From then on each direction is a sequence of records: a 4-byte
   little-endian length, then that many bytes of ciphertext with its
   16-byte tag. A record holds at most 48 KiB of plaintext. The nonce is
   the record's number in its direction, from 0, as 8 little-endian bytes
   followed by four zero bytes.
4. Each side's first record is the text `droiddbg remote 1`. A side that
   cannot decrypt the other's, or reads something else, closes the
   connection: the keys differ.

The decrypted records, joined, are the ordinary stream of frames.

A remote client is held back by the daemon itself, whatever it sends:
`write_mem` and `set_reg` fail with `permission_denied` unless the daemon
was started with `--allow-write`, and `attach`, `write_mem`, `set_reg` and
`launch` fail with it for the processes the device depends on (`init`,
every Android process that does not belong to an app, the system UI, the
root managers, DroidDbg itself) unless it was started with
`--allow-system`. The daemon reconnects when the connection is lost, and
with `--connect -` reads the address line from stdin and ends when stdin
closes.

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
| `find_signature` | `pid`, `start`, `end` (all memory when left out), `writable_only` (false), `max_matches` (1000, at most 10000) | pattern, then its mask | `matches` |
| `attach` | `pid` | | `threads` |
| `launch` | `package` | | `launched`: `pid`, `threads` |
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
| `set_breakpoint` | `pid`, `addr`, `rule` (none: it stops every time) | | `breakpoints` |
| `remove_breakpoint` | `pid`, `addr` | | `breakpoints` |
| `breakpoints` | `pid` | | `breakpoints`: `addrs`, and `details` with what there is to say of each |
| `signals` | `pid`, `stop` (left out to only ask) | | `signals`: `stop`, the signals the target is stopped for |
| `drop_signal` | `pid` | | `done` |
| `set_watchpoint` | `pid`, `addr`, `len` (1, 2, 4 or 8), `access` (`write`) | | `watchpoints` |
| `remove_watchpoint` | `pid`, `addr` | | `watchpoints` |
| `watchpoints` | `pid` | | `watchpoints` |
| `disasm` | `pid`, `addr`, `before` (0), `count` (1 to 1024), `mode` (`arm` or `thumb`, for a 32-bit process; by default an odd `addr` means Thumb, else what a thread stopped there runs, the function's symbol or the look of the bytes decides) | | `instructions`, their bytes in payload; `mode` as read, for a 32-bit process |
| `symbolize` | `pid`, `addrs` (up to 4096) | | `names`, the symbol of each, and `images`, the file each lies in with the address the file itself gives the place (`module`, `addr`); a library loaded from inside an APK goes by the APK's name, `@` and where in it the library starts |
| `find_symbols` | `pid`, `query`, `max` (200), `only` (`function` or `data`; both by default) | | `symbols`, each with its `kind` |
| `strings` | `pid`, `addr`, `len`, `min_len` (4), `query` (""), `max` (1000) | | `strings` |
| `find_refs` | `pid`, `addr`, `max` (500) | | `refs` |
| `patches` | `pid` | | `patches`, bytes in payload |
| `revert_patch` | `pid`, `addr` (all when left out) | | `patches`, bytes in payload |
| `functions` | `pid`, `module` (part of a path, naming one file), `max` | | `functions`: `path`, `total`, and the first `max` of the file's functions, lowest first, each `addr`, `len` (0 where nothing says) and `name` where a symbol gives one; those only the unwind table knows have none |
| `imports` | `pid`, `module` (part of a path, naming one file) | | `imports`: `path`, and for each slot the loader filled with another file's address: `slot`, `name`, `value` (what it holds now), `target` (symbol there), `target_path`, `defined_there` (the file there gives `name` to that address) |
| `native_methods` | `pid`, `module` (part of a path; the app's own libraries when left out), `max` (1000) | | `native_methods`: `methods` (`entry`, `name`, `signature`, `function`, `symbol`, `path` of each entry of a `JNINativeMethod` table, found by its look), `truncated` |
| `changed_code` | `pid`, `module` (part of a path; all files when left out), `max` (1000) | | `changed_code`: `compared` (each executable mapping of a file: `path`, `start`, `compared`, `differing` bytes), `changes` (`addr`, `len`, `path`, `file_offset`, `ours`), `unfiled` (executable regions that are no readable file), `unreadable` (paths), `truncated`; payload: each change's bytes as in the file, then as in memory |
| `scan_new` | `pid`, `kind` (`int`), `writable_only` (true), `max` (200) | the value | `scan_set`, values in payload |
| `scan_refine` | `pid`, `filter`, `max` (200) | the value, for `equal` | `scan_set`, values in payload |
| `scan_clear` | `pid` | | `done` |
| `trace_syscalls` | `pid`, `enabled`, `only` ([]) | | `done` |
| `diagnostics` | `pid` (none) | | `diagnostics`: `patience`, the daemon's notes: sessions begun and ended and why, how Android's services are reached, and what passed between the daemon and Android about apps that do not respond; `followed`, the addresses of the last instructions the latest `step_out` of `pid` went through |

`read_mem` returns fewer bytes than asked when the range runs into unmapped
memory, and fails with `memory_fault` only if the first byte is unreadable.
Only the debug session commands, from `attach` to `watchpoints`, and
`trace_syscalls` need an attached session; everything else reads and writes
memory without stopping the process.

## Signatures

`find_signature` is `scan` for bytes of which some are left open, so that
code is found again in another build of a program, where the addresses and
offsets inside its instructions have changed and the instructions have
not. The payload is the pattern followed by a mask of the same length; a
byte of memory fits where it agrees with the pattern in every bit the mask
has set. `ff` asks for the whole byte, `00` for none of it, `f0` for its
high half. At least one byte of the mask must be `ff`: the daemon searches
for the longest run of such bytes and compares the rest only where that
run is found.

`start` and `end` keep the search to a range of addresses, one library for
instance; only matches that lie wholly inside it are reported. Written the
way people write signatures, `fd 7b ?? a9 4? ?f` is the pattern
`fd 7b 00 a9 40 0f` with the mask `ff ff 00 ff f0 0f`.

## Strings and references

`strings` lists the printable text in `len` bytes at `addr`: runs of at
least `min_len` characters, as UTF-8 and as UTF-16 (`"wide": true`).
`query` keeps only the strings that contain it, ignoring case.

`find_refs` reads the code of every mapped file and the process's data for
what leads to `addr`. Each reference has the `addr` it is at, a `symbol`
when one covers it, and a `kind`: `call`, `jump`, `branch`, `address` for
code that computes the address or reads what is stored there, and `pointer`
for memory that holds it as a 64-bit value.

## Patches

The daemon remembers what every `write_mem` on a connection replaced.
`patches` lists the changes still in place as `{"addr", "len"}`, bytes that
touch merged into one; the payload holds, for each in turn, its original
bytes and then its current ones. `revert_patch` writes the original bytes
back over the patch containing `addr`, or over all of them, and replies
with what is left. A patch written back to its original bytes by hand is
dropped from the list.

## Value search

`scan_new` remembers every place where the value in the payload is stored,
aligned to its width; the payload's length (1, 2, 4 or 8) is the width, and
`kind` says whether to compare as `int` or `float`. `scan_refine` then
keeps the places whose value now passes `filter`: `changed`, `unchanged`,
`increased`, `decreased` (all against the last look), `equal` (against the
payload) or `any`, which only reads the values again.

Both reply with `scan_set`: `count` places held, the first `max` of them in
`addrs`, and their current values in the payload, `width` bytes each.
`truncated` says the first search found more than the daemon keeps.

## System calls

`trace_syscalls` with `enabled` makes the session report every system call
its threads make, or only those named in `only`. They arrive in `syscalls`
events, batched:

```json
{"event": "syscalls", "pid": 1234, "calls": [
  {"tid": 1234, "nr": 257, "name": "openat", "args": [4294967196, 140213, 0, 0],
   "ret": 3, "path": "/proc/version"}]}
```

A call is reported when it returns. `ret` is what it returned, negative for
an error number, and is left out for calls that never return. `path` is the
file name the call was given, when it takes one. `args` holds as many
arguments as the call takes, or six when the daemon does not know the call.
A traced program runs noticeably slower; turn the log off to get the speed
back.

## Breakpoints with a rule

`set_breakpoint` takes a `rule` that says what the breakpoint makes of a
thread arriving at it. Every part of it can be left out, and a breakpoint
with none stops the target every time, as before there were rules:

```json
{"id": 9, "method": "set_breakpoint", "pid": 1234, "addr": 523986010112,
 "rule": {"condition": "str(arg1) endswith \".json\"", "log": true,
          "capture": ["arg0", "str(arg1)", "caller"], "returns": true,
          "skip": 0, "limit": 100}}
```

| Part | Meaning |
| --- | --- |
| `condition` | An expression. Only the arrivals for which it holds count; the others are let by as if there were no breakpoint |
| `skip` | So many of the arrivals that count are let by first |
| `limit` | After so many arrivals that were stopped for or noted, the breakpoint removes itself; 0 for no limit |
| `log` | The arrival is noted and the target runs on, instead of being stopped |
| `capture` | Up to 16 expressions, worked out at each arrival that is stopped for or noted |
| `returns` | With `log`, on the first instruction of a function: what the function returns is noted as well |
| `set` | A hook: up to 16 changes to registers, made at each arrival that is stopped for or noted, each written `register = value`, as in `"arg1 = 0"` or `"x2 = arg0 + 16"` |
| `on_return` | A hook, on the first instruction of a function: changes made where each such call returns, as in `"ret = 1"`; there, `ret` is what the function returned |
| `return_at_once` | A hook, with `log`, on the first instruction of a function: the function is not run, and the call returns to its caller at once, with what `on_return` gives |

A rule with `set`, `on_return` or `return_at_once` changes what the
program does, so a connection that may not write is refused it with
`permission_denied`. The register to set is named as an expression would
name it: a register, `arg0` and on while the argument is in a register, or
`ret`. All the values of `set` are worked out from the registers as the
thread came, so `"arg0 = arg1", "arg1 = arg0"` swaps the two. A hook that
cannot be worked out for an arrival changes nothing of that call, and is
counted in `failed` with the reason in `failure`. `return_at_once` is not
offered for 32-bit processes; `on_return` is. A daemon older than these
parts ignores them: a client that sends one checks that the rule in the
reply has it.

Setting a breakpoint where there is one replaces its rule and starts its
count again. A rule that cannot be read fails with `bad_request` and a
message that says what is wrong with it, and nothing is set.

What a breakpoint with a rule notes arrives in `hits` events, batched like
system calls, and always ahead of the `stopped` event of the arrival they
belong to:

```json
{"event": "hits", "pid": 1234, "hits": [
  {"addr": 523986010112, "tid": 1240, "count": 3,
   "values": [{"value": 3}, {"value": 518979584, "text": "cfg/a.json"},
              {"value": 523986127300}]},
  {"addr": 523986010112, "tid": 1240, "count": 3, "ret": 1}]}
```

`count` is which of the arrivals that count this one is. `values` holds
one entry for each expression in `capture`: its `value`, for a text the
address the text is at and the `text` itself, or the `error` that kept it
from being worked out. A record with `ret` is the return of the call that
was noted under the same `count`, with what the function returned, before
any `on_return` changed it (or, with `return_at_once`, what it was made
to return); it has no `values`. `last` marks the arrival after which the
breakpoint removed itself. A breakpoint without a rule sends none of this,
so a client that never sets a rule never sees a `hits` event.

`breakpoints` replies carry `details` beside `addrs`: for each breakpoint
its `addr`, its `rule`, `hits` (the arrivals that counted so far), and,
when its condition could not be worked out for some arrivals, how many in
`failed` and why the last time in `failure`. Such an arrival is let by: a
condition that reads through a null pointer must not stop the program.

An expression is worked out against the thread that arrived:

- Numbers, decimal or `0x` hexadecimal, and texts in double quotes, with
  `\n`, `\t`, `\0`, `\"` and `\\`.
- Registers by the names `regs` gives them; on arm64 also `w0` to `w30`
  for the low halves, `lr` and `fp`. `pc` and `sp` work everywhere.
- `arg0` to `arg15`, the arguments of the function whose first instruction
  the thread stands on, from the registers and then the stack as the
  platform's calling convention has them; `ret`, the register a function
  returns its value in; `caller`, the address it returns to; `tid`.
- Memory: `[e]` is the pointer-sized word at address `e`, and `u8[e]`,
  `u16[e]`, `u32[e]`, `u64[e]`, `i8[e]`, `i16[e]`, `i32[e]`, `i64[e]` read
  that width, the `i` ones with their sign. `str(e)` is the zero-terminated
  text at `e` (at most 256 bytes) and `wstr(e)` the UTF-16 one.
- `u8(e)` to `i64(e)` cut a value down to that width.
- From what binds loosest: `||`, `&&`, the comparisons `==` `!=` `<` `<=`
  `>` `>=` (of numbers as signed 64-bit, and not chained), `|`, `^`, `&`,
  `<<` `>>`, `+` `-`, `*` `/` `%`, and the unary `!` `-` `~`. Texts are
  compared with `==`, `!=`, `contains`, `startswith` and `endswith`.

Every arrival that is looked at stops all threads of the target for the
moment it takes, which grows with their number: about two milliseconds
for a process with a hundred threads, and as much again where a noted
call returns. A rule on code that runs thousands of times a second
therefore slows the target a great deal.

## Signals

`signals` replies with the signals the target is stopped for, after
setting them to `stop` if that is given: a list of signal numbers, which
may be empty. A signal that is not in it goes straight to the program.
A new session stops for `SIGILL`, `SIGABRT`, `SIGBUS` and `SIGFPE`.
`SIGTRAP`, `SIGKILL` and `SIGSTOP` cannot be chosen.

A stop for a signal says what the signal was over: `addr` is the address
of a fault (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGSYS` raised by
the kernel), and `sender` the process that sent one with `kill`:

```json
{"event": "stopped", "pid": 1234, "stop": {"tid": 1240, "reason": "signal",
 "signal": 11, "pc": 523986010112, "addr": 16}}
```

The program has not been given the signal at that point; it is when the
thread next runs. `drop_signal` forgets it instead, so that the thread goes
on as if the signal had not been raised. It fails with `bad_request` when
the target is not stopped for a signal that is still to be handed over,
and a connection that may not write is refused it.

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

`refers`, when present, says what the memory at `target` holds:

```json
{"text": "lea rdi, qword [rip + 0xca62]", "target": 94461014,
 "refers": {"type": "string", "text": "Bad substitution"}}
{"text": "call qword [rip + 0x2f52]", "kind": "call", "target": 94470000,
 "refers": {"type": "pointer", "addr": 140213001,
            "symbol": {"module": "libc.so", "name": "malloc", "offset": 0}}}
```

A `string` is the zero-terminated text at an address the instruction
computes (`"wide": true` for UTF-16, `"cut": true` when it goes on past
what is given), with line breaks written as `\n`. A `pointer` is the
address stored at `target` when the instruction loads it, or calls or jumps
through it, which is how calls into other libraries are made. On aarch64
an address is built by two instructions, `adrp` and an `add` or a load;
the second of the pair carries the `target` and `refers` of both.

`kind` is one of `other`, `call`, `jump`, `branch` (conditional), `return`
and `invalid`. `target` is present when the destination is known without
running the code. `symbol` names the instruction's own address and
`target_symbol` its destination; both are left out when the module has no
symbol covering the address. Memory is shown as the program has it:
breakpoints never appear in `disasm` or `read_mem` output.

`decompile` reads the function `addr` lies in back as C:

```json
{"type": "decompile", "pid": 4242, "addr": 94461014}
{"type": "pseudocode", "entry": 94460928,
 "symbol": {"module": "libapp.so", "name": "check_license", "offset": 0},
 "text": "int check_license(char *param_1)\n\n{\n  ...\n}"}
```

The function starts where a symbol or the file's unwind table
(`.eh_frame_hdr`) says it does, whichever is nearer below `addr`; where
neither covers `addr`, it is taken for the first instruction. `symbol` is
left out when no symbol starts at `entry`. The text is the Ghidra
decompiler's reading of the machine code: variable names and types are its
guesses. Functions it calls are named where a symbol starts at their
address, and by the name the file imports them under, also through the
stubs and address tables calls into other libraries go by; the rest are
`FUN_` and their address. Well-known functions of the C library are called
as they are declared, and nothing follows a call to a function that never
returns: one known for it, such as `abort`, or one whose code has no way
back. A system call whose number the code gives is a call to `sys_` and
the kernel's name for it, with the arguments and the answer the kernel's
calling convention gives it; one whose number comes from elsewhere stays
the processor's operation, `CallSupervisor` or `syscall`. An address that
holds a text in memory that cannot be written is written as that text; any
other address without a name as `&DAT_` and itself, or `&LAB_` for one in
code. A global
variable by its symbol or as `DAT_` and its address.
A function that ends by jumping to the start of another calls it and
returns what it answers.

A call into the Java runtime through its table of functions is written
with the function's name, `(*env)->FindClass(env,name)`, wherever the
decompiler knows a value for the Java environment: the first thing handed
to a function named `Java_...`, what `JNI_OnLoad` gets from the machine it
is handed, and the answer of a function known for it, such as fbjni's
`facebook::jni::Environment::current`. A C++ name is written without the
type its function answers with, and a variable a function keeps for itself
by its own name alone, `count` for `f(int)::count`.

In code the Android runtime compiled from Java (a file ending in `.odex`
or `.oat`), what the runtime has already looked up is read as what it is:
a call through a method's description is a call of
`java.lang.StringBuilder.append`, the address of a class is `Foo.class`,
of a Java string its text, of a method `&` and its name. Calls into the
runtime go by its name for them (`art_quick_alloc_object_initialized_tlab`)
and what else the code reads of its thread is `thread_` and how far into
the thread's description it lies. A method or class the process has not
used yet has not been looked up and stays an address. The runtime's own
functions are named once a thread's description is found: on arm64 from
the registers of a stopped thread or, without attach, from the threads'
stacks; on x86-64 only from a stopped thread of an attached session.

It needs no attach, and fails with `internal`
where the code cannot be made sense of or the decompiler is not done with
it in 30 seconds; the work is done in a process of its own, so that neither
that nor a failure of the decompiler itself touches the daemon.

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
reading its response. `syscalls` and `hits` events are described with what
turns them on; a client that asks for neither gets neither. A client
should pass over an event it does not know, so that a newer daemon can
say more.

## Debug sessions

- `attach` traces every thread of the process and stops it. Threads created
  later are traced automatically.
- `launch` closes an Android app, starts it again from its launcher entry
  and replies with a session on the new process, stopped. The daemon traces
  the 64-bit zygote while the app starts and keeps the first process that
  takes the app's user id, at the moment it does so: the Java runtime it
  inherited is there, but none of the app's own code or libraries has been
  loaded. The zygote and every other process it starts meanwhile are
  released again. It fails with `bad_request` when the package is not
  installed, has no launcher entry, or no process appears within 20
  seconds. An app whose libraries are 32-bit is caught from the process
  that starts those. From here
  the session behaves like an attached one, and `detach` lets the app run.
  Android itself kills a new app process that has not reported in after
  about ten seconds, so the time to look around before the first `continue`
  is short.
- The engine is all-stop: `interrupt` stops every thread and replies when
  all are stopped, `continue` resumes them all, and when one thread stops on
  its own the others are stopped before the `stopped` event is sent.
- `step` runs one instruction on one thread while the rest stay stopped. A
  step that lands in a blocking system call is interrupted after two
  seconds and reported with reason `interrupt`.
- A signal the program handles itself is not reported as a stop; it is
  given to the thread when that next runs. If that happens during a step,
  the step ends on the first instruction of the handler, and the stop
  that ends it lists the signal in `delivered`, as `signal` and `sender`
  (the sending process, 0 for the kernel).
- A request from another process for a dump of the target's stacks
  (signal 35, as Android sends an app that does not answer) is dropped
  while the daemon is attached: the helper that would make the dump
  cannot attach beside a debugger.
- While any session is open the daemon runs `cmd activity monitor` and
  answers it, so that Android keeps waiting for a debugged app that does
  not answer instead of offering to close it. Android asks late, after
  trying to have the app's threads report, so this goes on for three
  minutes after an app was last held. Other apps are answered as
  Android would have done by itself. Only one program can have that
  role, so another `am monitor` started meanwhile takes it away.
- `cmd` run by the daemon itself does not reach the system's services on
  every device. The first time it is needed the daemon tries it by
  itself, then through `su -c`, `su -M -c`, `nsenter -t 1 -m` and
  `runcon`, and keeps the first way that answers `cmd activity
  get-current-user`. `launch` runs its commands the same way.
- The daemon notes what it does to sessions (attached, detached and why,
  process gone, client gone), which way of running `cmd` worked, and what
  Android asked. `diagnostics` returns these notes. They are also kept in
  `/data/local/tmp/droiddbgd-record.txt`, so that a daemon started after
  another ended can still tell what the earlier one did.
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
  stepping over everything up to and including its return instruction;
  a function that has not returned after 200000 instructions is given
  up on, with a stop of reason `interrupt`.
  While a call is run to its return, other threads that pass the place
  the stepped thread is waited for at are let by one at a time, without
  the rest of the target being stopped, and the daemon goes on answering.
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
- Unless `signals` chose others, only `SIGILL`, `SIGABRT`, `SIGBUS` and
  `SIGFPE` stop the target. Other signals are passed through, because
  Android runtimes use `SIGSEGV` and the real-time signals internally.
- Sessions belong to the connection. When the client disconnects, the
  daemon detaches and the target keeps running.
