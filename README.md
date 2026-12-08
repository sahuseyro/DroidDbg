# DroidDbg

An open-source, on-device debugger and runtime analysis tool for rooted
Android. No PC, no USB cable: attach to a process, read and patch its
memory, search it, inspect registers and step through code, all from the
phone itself.

> **Status: early development.** The debug engine, daemon, command-line
> client and a first version of the Android app exist and are tested on
> Linux. The app has not been run on a real device yet. Expect the protocol
> to change before 1.0.

| Getting root | Processes | Memory map | Hex editor |
| --- | --- | --- | --- |
| ![Getting root](docs/screenshots/connect-starting.png) | ![Process list](docs/screenshots/process-list.png) | ![Memory map](docs/screenshots/session-maps.png) | ![Hex editor](docs/screenshots/session-memory.png) |
| **Editing bytes** | **Search** | **Registers** | **Root not granted** |
| ![Hex keypad](docs/screenshots/session-memory-edit.png) | ![Search](docs/screenshots/session-search.png) | ![Registers](docs/screenshots/session-threads.png) | ![Root not granted](docs/screenshots/connect-denied.png) |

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
│  droiddbg CLI (Rust) │ ◄──── same protocol ────────────┘
└──────────────────────┘
```

The app ships the daemon inside the APK and starts it with
`su -c droiddbgd --stdio`. It talks to it over the process's own pipes, so
there is no socket for other apps to reach, no SELinux rule to depend on,
and the daemon exits the moment the app does.

| Crate | What it is |
| --- | --- |
| `crates/proto` | Wire protocol: message types, framing, a blocking client |
| `crates/core` | `/proc` readers, memory access, pattern search, the ptrace engine |
| `crates/daemon` | `droiddbgd`, the root daemon |
| `crates/cli` | `droiddbg`, a command-line client |
| `android/` | The app: Kotlin, Jetpack Compose, no native code of its own |

Only the daemon needs root. In socket mode it authenticates every
connection by the peer's uid and accepts root plus the uids passed with
`--allow-uid`, so other apps on the device cannot use it. The protocol is
documented in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## What works today

- Process list and memory maps
- Memory read and write through `/proc/pid/mem`, including read-only code pages
- Byte-pattern search across readable or writable memory
- Attach to all threads, all-stop interrupt and continue
- Registers (aarch64 and x86_64) and single-step
- Stop events for fatal signals, exit events, automatic tracking of new threads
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
  hit is shown as module + offset
- Threads and registers, with pointers resolved to their module and the
  registers a step changed highlighted
- Attach, pause, step, run and detach from any tab

## Installing

Download `DroidDbg-<version>.apk` from the
[Releases](https://github.com/sahuseyro/DroidDbg/releases) page and install
it on a rooted arm64 or x86_64 device running Android 8.0 or newer. The
daemon and the command-line client are attached to each release as well.

## Building

You need a stable Rust toolchain (1.75 or newer).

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
./droiddbg write 12345 0x7b2c4d1000 "1f 20 03 d5"
./droiddbg regs 12345
```

The same commands work on a desktop Linux machine, which is how the engine
is developed and tested.

## Roadmap

- [x] Protocol, daemon, CLI
- [x] Memory read, write and search
- [x] Attach, registers, single-step, all-stop control
- [x] Android app: process picker, memory map, hex editor, search, registers
- [ ] Verification on real devices with different root managers
- [ ] Software breakpoints and hardware watchpoints
- [ ] Disassembly and ELF symbol resolution
- [ ] Register editing, search refinement (changed / unchanged / increased)
- [ ] Configurable signal handling
- [ ] System call tracing
- [ ] Java/ART layer
- [ ] Scripting

## Requirements

A rooted device on a 64-bit kernel. Any root manager works, as long as it
provides an `su` that gives uid 0 (Magisk, KernelSU, APatch or your own):
DroidDbg tries the `su` on PATH first, then the usual install locations.
32-bit targets are not supported.

## Responsible use

DroidDbg is for debugging, reverse engineering and security research on
software you own or are authorised to analyse.

## License

[GPL-3.0-or-later](LICENSE). You may use, modify and redistribute DroidDbg,
and anything you distribute that is built on it must be released under the
same terms with its source code.

The app bundles the Geist and Geist Mono typefaces by Vercel, licensed under
the [SIL Open Font License 1.1](third_party/Geist/OFL.txt).
