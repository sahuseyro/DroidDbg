# DroidDbg

An open-source, on-device debugger and runtime analysis tool for rooted
Android. No PC, no USB cable: attach to a process, read and patch its
memory, search it, read its code, set breakpoints and step through it, all
from the phone itself. A function can be read back as C: the Ghidra
decompiler is built in and runs on the device.

**[Download the latest APK](https://github.com/sahuseyro/DroidDbg/releases/latest)**
· Android 8.0+, arm64 or x86_64, root required · GPL-3.0

> **Status: early development.** The debug engine, daemon, command-line
> client and the Android app exist and are tested on Linux, and the app
> runs on rooted devices. Expect rough edges, and expect the protocol to
> change before 1.0.

| Code at a breakpoint | A named function | Finding functions | Registers |
| --- | --- | --- | --- |
| ![Code at a breakpoint](docs/screenshots/session-code.png) | ![A named function](docs/screenshots/session-function.png) | ![Finding functions](docs/screenshots/session-symbols.png) | ![Registers](docs/screenshots/session-threads.png) |
| **Processes** | **Memory map** | **Hex editor** | **Editing bytes** |
| ![Process list](docs/screenshots/process-list.png) | ![Memory map](docs/screenshots/session-maps.png) | ![Hex editor](docs/screenshots/session-memory.png) | ![Hex keypad](docs/screenshots/session-memory-edit.png) |
| **Call stack** | **Stack** | **Editing a register** | **Stopped by a watchpoint** |
| ![Call stack](docs/screenshots/session-calls.png) | ![Stack](docs/screenshots/session-stack.png) | ![Editing a register](docs/screenshots/session-register-edit.png) | ![Stopped by a watchpoint](docs/screenshots/session-watchpoint.png) |
| **Watched memory** | **Search** | **Starting an app suspended** | **Letting an assistant in** |
| ![Watched memory](docs/screenshots/session-watch-memory.png) | ![Search](docs/screenshots/session-search.png) | ![Starting an app suspended](docs/screenshots/start-suspended.png) | ![Letting an assistant in](docs/screenshots/remote-assistant.png) |
| **Narrowing a number down** | **Strings** | **What refers to a string** | **Labels and comments** |
| ![Narrowing a number down](docs/screenshots/session-search-number.png) | ![Strings](docs/screenshots/session-strings.png) | ![References](docs/screenshots/session-references.png) | ![Labels and comments](docs/screenshots/session-notes.png) |
| **Patches** | **System calls** | **Code that names what it uses** | **A function read back as C** |
| ![Patches](docs/screenshots/session-patches.png) | ![System calls](docs/screenshots/session-syscalls.png) | ![Code that names what it uses](docs/screenshots/session-code-strings.png) | ![A function read back as C](docs/screenshots/session-code-pseudocode.png) |
| **A breakpoint's rule** | **A trace of calls** | **Signals to stop for** | **A signature search** |
| ![A breakpoint's rule](docs/screenshots/session-breakpoint-rule.png) | ![A trace of calls](docs/screenshots/session-trace.png) | ![Signals to stop for](docs/screenshots/session-signals.png) | ![A signature search](docs/screenshots/session-search-signature.png) |

The screenshots are rendered by the test suite from a real daemon
inspecting a real process on the build machine, which is why they show
x86_64 Linux rather than an Android device.

## Why

Runtime analysis on Android usually means a phone tethered to a computer
running Frida, lldb or gdb. The tools that do run on the device are either
closed source or a terminal debugger squeezed onto a touch screen. DroidDbg
aims to be the missing piece: a real debugger designed for a phone, with
every line of source open.

## How it is built

```
┌──────────────────────┐   stdin/stdout pipes   ┌───────────────────────┐
│  App (Kotlin/Compose)│ ◄────────────────────► │  droiddbgd (Rust)     │
│  runs as normal user │   framed JSON + bytes  │  runs as root         │
└──────────────────────┘                        │  ptrace, /proc/pid/mem│
┌──────────────────────┐      Unix socket       └───────────────────────┘
│  droiddbg CLI (Rust) │ ◄──── same protocol ────────────┤
└──────────────────────┘                                 │
┌──────────────────────┐   pipes or Unix socket          │
│  droiddbg-mcp (Rust) │ ◄──── same protocol ────────────┘
│  tools for an AI     │
└──────────────────────┘
```

The app ships the daemon inside the APK and starts it with
`su -c droiddbgd --stdio`. It talks to it over the process's own pipes, so
there is no socket for other apps to reach, no SELinux rule to depend on,
and the daemon exits the moment the app does.

| Crate | What it is |
| --- | --- |
| `crates/proto` | Wire protocol: message types, framing, a blocking client |
| `crates/core` | `/proc` readers, memory access, pattern search, disassembly, ELF symbols, the ptrace engine |
| `crates/decomp` | Machine code to C, by the Ghidra decompiler in `third_party/ghidra` |
| `crates/daemon` | `droiddbgd`, the root daemon |
| `crates/cli` | `droiddbg`, a command-line client |
| `crates/mcp` | `droiddbg-mcp`, which lets an AI assistant drive the debugger ([docs/MCP.md](docs/MCP.md)) |
| `android/` | The app: Kotlin, Jetpack Compose, no native code of its own |

Only the daemon needs root. In socket mode it authenticates every
connection by the peer's uid and accepts root plus the uids passed with
`--allow-uid`, so other apps on the device cannot use it. The protocol is
documented in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## What works today

- Process list and memory maps
- Memory read and write through `/proc/pid/mem`, including read-only code pages
- Byte-pattern search across readable or writable memory
- Signatures: bytes with some left open (`fd 7b ?? a9 ?? ?? 00 9?`), which
  find the same function again in another build of a program, in all of
  memory or in one library
- Attach to all threads, all-stop interrupt and continue
- Start an app suspended: it is restarted and held as soon as its process
  exists, before any of its own code or libraries have run
- Registers (aarch64 and x86_64) and single-step
- Disassembly for aarch64 and x86_64, with branch and call targets resolved
- Operands resolved to what they lead to: the string a line uses, the
  function behind a pointer it calls through, and on aarch64 the address an
  `adrp` pair builds
- Function names from the ELF symbol tables of every mapped library,
  including ones loaded straight from an APK; C++ and Rust names demangled
- Software breakpoints, step over, step out and run to an address
- Breakpoints with a rule: stop only when a condition holds
  (`str(arg1) endswith ".json" && arg2 > 16`), after so many arrivals, or
  so many times and no more
- Breakpoints that note instead of stopping: every call of a function with
  the arguments, memory and texts you name, the caller, and what the call
  returned, while the app runs on
- Hardware watchpoints: stop when chosen bytes are written or read
- Call stack by frame pointers, and register editing
- Stop events for fatal signals, exit events, automatic tracking of new threads
- A choice of the signals to stop for, such as `SIGSEGV` to catch a crash
  where it happens: the stop says the address of the fault or the process
  that sent the signal, and the signal can be dropped instead of handed on
- Strings in memory (UTF-8 and UTF-16), and the code and pointers that
  refer to an address
- Number search that narrows down: keep the places whose value changed,
  stayed, rose or fell since the last look
- A list of every patch made to memory, with the original bytes to put back
- Code changed in memory (MCP): every library's code compared with its
  file, to find inline hooks and patches, with what the new code does and
  where it leads, libraries that unpacked themselves, and code made at run
  time; and every library's import table checked for slots sent somewhere
  other than their name says
- Java's native methods traced to their code (MCP): the tables a library
  hands to `RegisterNatives`, found by their look even when the library
  names nothing, and the `Java_` functions, each with its Java name and
  signature
- A library's functions listed (MCP), named or not: one stripped of its
  names still has them in its unwind table; sorted by size, the largest
  first, they show where most of its work is; and what one of them calls,
  directly or through a register
- Dumps to files (command line and MCP): any stretch of memory; a loaded
  library laid out again as an ELF file, as it is after it unpacked or
  decrypted itself, ready for Ghidra or IDA; and the dex files of Java code
  in memory, also ones an app unpacked at run time and never wrote to disk,
  ready for jadx
- System call log: each call a thread makes, the file it names and what
  the kernel answered, for all calls or the ones you name
- Pseudocode: a function read back as C by the Ghidra decompiler, which is
  built into the daemon, with the functions it calls named and its strings
  shown. Works on code stripped of its symbols, whose functions are found
  through the unwind tables. Library calls take their names from the import
  table and their arguments from the C library's declarations, and code is
  not read on past a call that never returns. A system call is shown as the
  call it is, `sys_openat(dirfd, pathname, flags, mode)`, with its arguments
  and its answer
- Calls a library makes of Java shown as what they are:
  `(*env)->GetObjectField(env, obj, field)` with its arguments and their
  types, in a function Java calls by name (`Java_...`), in `JNI_OnLoad`,
  and wherever the environment comes from a function known to give it
- Compiled Java read with its own names: in the code the Android runtime
  makes of an app's Java (`.odex`, `.oat`), a call is the method it calls,
  `java.lang.StringBuilder.append(...)`, a class is `Foo.class`, a Java
  string is its text, and calls into the runtime go by the runtime's name
  for them, such as `art_quick_alloc_object_initialized_tlab`. A method the
  app has not used yet has no name to show
- Symbols from everywhere a file keeps them: its symbol tables, the
  compressed table Android's system libraries set aside for debuggers
  (`.gnu_debugdata`), and imports listed in Android's packed relocations
- Clean detach when a client disconnects

In the app:

- Starts its daemon through `su` from whichever root manager you use, and
  shows where it is stuck if root is not granted
- Process picker with search, app names and icons, sorted by memory use
- Memory map drawn as an address strip, grouped by module; tap a region to
  open it
- Hex editor with paged loading, a value inspector (u8 to f64, and where a
  pointer leads) and a built-in hex keypad that writes as you type
- Search by hex bytes, text, 32/64-bit integers, floats and doubles; every
  hit is shown as module + offset. Hex bytes take `??` for a byte that may
  be anything, and a search can be kept to one file
- Code view: a listing that follows the program counter, with function
  names, coloured calls, jumps and returns, and named call targets. Tap the
  gutter to set a breakpoint, tap a line to run to it, follow its branch or
  open its bytes in the hex editor
- Lines written as what they mean: `lea rdi, "Bad substitution"` and
  `call → malloc` instead of offsets from the instruction pointer, a rule
  where one run of code ends, and the path of the selected jump drawn down
  the margin
- **As C** on any line or on the function in view: the whole function as
  coloured, numbered C, its local variables folded out of the way, ready to
  copy. It is the decompiler's reading of the machine code, so names and
  types are its guesses
- Go to any address or search every loaded library for a function by name
- Threads and registers, with pointers resolved to their module and the
  registers a step changed highlighted; tap a register to change it
- Call stack of the selected thread; tap a frame to read its code
- Stack view with return addresses marked and pointers named
- Watchpoints set from the hex editor's inspector; when one is hit the code
  view shows the instruction that touched the bytes
- Number search in rounds: search for a value, let it change in the
  program, then keep what changed, stayed the same, went higher or lower
- String list for a file or all of memory, each a tap from the code that
  uses it
- References to any instruction: the calls, jumps and pointers that lead
  to it
- Your own labels and comments in the listing, kept per app between runs
- Breakpoints with their rules, watchpoints and patches kept per app as
  well, by their place in their file: the next attach sets them again,
  those in a library as soon as it is loaded, and a patch only over the
  bytes it was made over
- **Trace** on a function's first line: every call is listed with the
  arguments, texts and memory you ask to be shown and with what it
  returned, while the app runs on
- A breakpoint can be told to stop only when a condition holds, to let the
  first arrivals by, or to remove itself after so many
- Hooks: a breakpoint on a function can change the arguments it is called
  with, change what it returns, or return at once without running it,
  while the app runs on
- A stop for a signal says what went wrong and where, and the signal can be
  dropped; which signals stop the app is yours to pick
- Patch list in the hex editor: what each change was and is, with revert
  for one or all
- System call log in the thread tab, live while the program runs
- Attach, pause, step into, over and out, run and detach from any tab
- In English, and in Turkish on a phone set to Turkish

## Installing

Download `DroidDbg-<version>.apk` from the
[Releases](https://github.com/sahuseyro/DroidDbg/releases) page and install
it on a rooted arm64 or x86_64 device running Android 8.0 or newer. The
daemon, the command-line client and the MCP server are attached to each
release as well.

Get the APK only from that page. If you got it anywhere else, check that it
is signed with the DroidDbg release key before you install it:

```
apksigner verify --print-certs DroidDbg-<version>.apk
```

It must print this certificate digest:

```
Signer #1 certificate SHA-256 digest: 6546512409eea390f82627c7af0b3536c827e850116f4d6aced7879b22e3d247
```

Any other digest means someone else built or changed the APK: do not
install it. Android also refuses to update an installed DroidDbg with an APK
signed by a different key.

## Building

You need a stable Rust toolchain (1.75 or newer) and a C++ compiler, which
builds the decompiler.

```sh
cargo test --workspace          # runs on any Linux machine
cargo build --release
```

For a device, install the Android NDK and [cargo-ndk](https://github.com/bbqsrc/cargo-ndk):

```sh
rustup target add aarch64-linux-android
cargo ndk -t arm64-v8a build --release -p droiddbgd -p droiddbg-cli
adb push target/aarch64-linux-android/release/droiddbgd /data/local/tmp/
adb push target/aarch64-linux-android/release/droiddbg /data/local/tmp/
```

### The app

With the Android SDK, NDK 27 and cargo-ndk installed:

```sh
cargo build -p droiddbgd        # host daemon, used by the app's tests
cd android
./gradlew testDebugUnitTest     # client and UI tests against the real daemon
./gradlew assembleDebug         # app/build/outputs/apk/debug/app-debug.apk
```

Gradle cross-compiles the daemon for arm64 and x86_64 and packages it into
the APK, so there is nothing to copy by hand. `./gradlew recordRoborazziDebug`
re-renders the screenshots into `app/build/screenshots`.

## Trying it

On the device, in a root shell:

```sh
cd /data/local/tmp
./droiddbgd &
./droiddbg ps com.example
./droiddbg maps 12345
./droiddbg read 12345 0x7b2c4d1000 64
./droiddbg scan 12345 --text "hello" --writable
./droiddbg scan 12345 --hex "fd 7b ?? a9 ?? ?? 00 9?"
./droiddbg write 12345 0x7b2c4d1000 "1f 20 03 d5"
./droiddbg regs 12345
./droiddbg symbols 12345 malloc
./droiddbg disasm 12345 0x7b2c4d1000 32
./droiddbg decompile 12345 0x7b2c4d1000
./droiddbg dump-module 12345 0x7b2c4d1000 -o libgame.so
./droiddbg dex 12345 --out dex/
./droiddbg launch com.example.app
```

The same commands work on a desktop Linux machine, which is how the engine
is developed and tested.

## With an AI assistant

`droiddbg-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server: an assistant that supports MCP can list processes, read memory, set
breakpoints and watchpoints, step and read the call stack through it. This
repository registers it in `.mcp.json`, so an assistant opened here can
debug processes on the same machine. [docs/MCP.md](docs/MCP.md) lists the
tools and shows how to point it at a phone.

The assistant does not have to be on the phone: it can run on any computer
or server, print one address line, and the app connects the phone to it
over an encrypted connection (**Remote assistant**, behind the
remote-control button on the process list).

An assistant can be wrong, so the server lets it look but not break: unless
you start it with more, it cannot change memory or registers, cannot stop
the processes the device depends on, and lets go of a process it left
stopped. The setup keeps root itself away from the assistant.

To have an assistant set it up by itself, tell it: "Read
https://github.com/sahuseyro/DroidDbg/blob/main/AI.md and follow it."

## Roadmap

- [x] Protocol, daemon, CLI
- [x] Memory read, write and search
- [x] Attach, registers, single-step, all-stop control
- [x] Android app: process picker, memory map, hex editor, search, registers
- [x] Disassembly and ELF symbol resolution
- [x] Software breakpoints, step over, step out, run to address
- [ ] Verification on more devices and root managers
- [x] Stack view, call stack, register editing, hardware watchpoints
- [x] MCP server for AI assistants
- [x] Strings and references, patch list, labels and comments
- [x] Search refinement (changed / unchanged / increased / decreased)
- [x] System call tracing
- [x] Listing that names strings, pointers and jump paths
- [x] Pseudocode view from the Ghidra decompiler
- [x] Start an app suspended, before its first instruction
- [x] Conditional breakpoints, and breakpoints that log calls and returns
- [x] Hooks: change a call's arguments or return value, or skip the call
- [x] Configurable signal handling
- [x] Names of Java methods, classes and strings in compiled Java code
- [ ] Java/ART layer: method signatures, Java call stack, breakpoints by
      method name
- [ ] Scripting

## Known limits

- Pseudocode sometimes shows a call with too few or too many arguments,
  where the decompiler could not tell how many the called function takes.
- An app started suspended has to be resumed within about ten seconds, or
  Android ends it for not coming up.
- 32-bit ARM apps can be debugged (breakpoints, stepping, registers,
  starting suspended, ARM and Thumb disassembly, the decompiler, the search
  for references, the system call log), with less than 64-bit ones get: no
  names for what code compiled from Java calls,
  and where a library has no unwinding table the call stack is guessed
  from the return addresses on the stack. This part has had the least testing on
  real devices.
- Java code is shown as the machine code it was compiled to, with method,
  class and string names; there is no Java-level stepping yet.
- A breakpoint that checks a condition or notes a call stops every thread
  for a moment each time it is reached. Where code runs thousands of times
  a second that slows the app a great deal.

## Requirements

A rooted device on a 64-bit kernel. Any root manager works, as long as it
provides an `su` that gives uid 0 (Magisk, KernelSU, APatch or your own):
DroidDbg tries the `su` on PATH first, then the usual install locations.
32-bit apps on such a device are supported too, with the limits above.

## Responsible use

DroidDbg is for debugging, reverse engineering and security research on
software you own or are authorised to analyse.

## License

[GPL-3.0-or-later](LICENSE). You may use, modify and redistribute DroidDbg,
and anything you distribute that is built on it must be released under the
same terms with its source code.

The app bundles the Geist and Geist Mono typefaces by Vercel, licensed under
the [SIL Open Font License 1.1](third_party/Geist/OFL.txt).

The daemon includes the decompiler of
[Ghidra](https://github.com/NationalSecurityAgency/ghidra), licensed under the
[Apache License 2.0](third_party/ghidra/LICENSE); what was taken from it is
described in [third_party/ghidra](third_party/ghidra/README.md).
