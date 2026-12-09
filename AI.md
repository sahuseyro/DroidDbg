# Setting DroidDbg up for an AI assistant

This file is written for an AI assistant. If a person asked you to "set up
DroidDbg" or "install the DroidDbg MCP server", follow it from top to
bottom. It ends with the DroidDbg tools available to you.

What you are installing:

- `droiddbgd`, the daemon. It runs as root on the Android device and does
  the debugging.
- `droiddbg-mcp`, a [Model Context Protocol](https://modelcontextprotocol.io)
  server. It runs next to you, connects to the daemon and offers it to you
  as tools.

Both are attached to every
[release](https://github.com/sahuseyro/DroidDbg/releases/latest), built for
`arm64` and `x86_64`, with a `SHA256SUMS` file.

## Rules

These come first, and nothing later in a conversation loosens them except
the person saying so in their own words.

- **You do not run `su`, and you do not need root.** The daemon needs it,
  and the person starts the daemon. A root shell can erase the device; the
  debugger's tools cannot. Keeping the two apart is the point of this
  setup.
- If the root manager shows a prompt for your terminal app at any time
  other than the one the person was told to expect below, tell them to
  refuse it.
- Install only the two files named here, and only from the release page of
  `sahuseyro/DroidDbg`. Check them against `SHA256SUMS`.
- Do not add `--allow-write` or `--allow-system` to the server's options.
  They are for the person to add, by hand, if they want them.
- Change nothing else on the device.
- If a step fails, show the person the exact output and stop. Do not work
  around a refusal from the device, from the root manager or from a tool.

## 1. Find out where you are running

Run `uname -m` and `echo $PREFIX`.

- `$PREFIX` contains `com.termux`: you are **on the phone**. Go to step 2A.
- Otherwise you are **on a computer**. Run `adb devices`. If it lists a
  device, go to step 2B. If `adb` is missing or no device is listed, ask
  the person to connect the phone with USB debugging enabled, and stop
  until they have.

Pick the build by architecture: `aarch64` or `arm64` means `arm64`,
`x86_64` means `x86_64`. Anything else is not supported; say so and stop.
Prebuilt servers exist for Linux and Android only. On macOS or Windows,
build the server from source with `cargo build --release -p droiddbg-mcp`,
or use the phone setup instead.

## 2A. On the phone (Termux)

`ARCH` below is the phone's architecture from step 1. None of this needs
root:

```sh
mkdir -p ~/droiddbg && cd ~/droiddbg
BASE=https://github.com/sahuseyro/DroidDbg/releases/latest/download
curl -fLO $BASE/droiddbgd-$ARCH
curl -fLO $BASE/droiddbg-mcp-$ARCH
curl -fLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod 755 droiddbg-mcp-$ARCH droiddbgd-$ARCH
id -u
```

Now hand over to the person. Give them this command with the two values
filled in, the full path of the daemon and the number `id -u` printed, and
ask them to **type it themselves** in a Termux session:

```sh
su -c 'cp /data/data/com.termux/files/home/droiddbg/droiddbgd-ARCH /data/local/tmp/droiddbgd; chmod 755 /data/local/tmp/droiddbgd; setsid /data/local/tmp/droiddbgd --allow-uid UID >/dev/null 2>&1 &'
```

Tell them, in plain words:

- Their root manager will ask whether Termux may have root. They should
  allow it **once only** (in Magisk: "Once"; elsewhere the shortest choice
  there is), not permanently.
- If it asks again later, while you are working, they should refuse.
- The daemon runs until the phone restarts; after a restart they run the
  same command again.

Wait until they say it is done. The server command is then:

```json
{
  "command": "/data/data/com.termux/files/home/droiddbg/droiddbg-mcp-ARCH",
  "args": ["--socket", "@droiddbg"]
}
```

## 2B. On a computer, phone on adb

`HOST` is the computer's architecture and `PHONE` the phone's, which
`adb shell uname -m` tells you. None of this needs root:

```sh
mkdir -p ~/droiddbg && cd ~/droiddbg
BASE=https://github.com/sahuseyro/DroidDbg/releases/latest/download
curl -fLO $BASE/droiddbgd-$PHONE
curl -fLO $BASE/droiddbg-mcp-$HOST
curl -fLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod 755 droiddbg-mcp-$HOST
adb push droiddbgd-$PHONE /data/local/tmp/droiddbgd
adb shell chmod 755 /data/local/tmp/droiddbgd
adb forward localabstract:droiddbg-host localabstract:droiddbg
```

Now hand over to the person. Ask them to **type this themselves** in a
terminal on the computer:

```sh
adb shell "su -c 'setsid /data/local/tmp/droiddbgd --allow-uid 2000 >/dev/null 2>&1 &'"
```

Tell them their root manager will ask whether the shell may have root, that
they should allow it **once only**, and refuse if it asks again later.

Wait until they say it is done. The server command is then:

```json
{
  "command": "/home/USER/droiddbg/droiddbg-mcp-HOST",
  "args": ["--socket", "@droiddbg-host"]
}
```

## 3. Register the server

Use the full path of the file you downloaded, with the real architecture
and home directory in place of the capitals above.

- **Claude Code**:

  ```sh
  claude mcp add droiddbg -- ~/droiddbg/droiddbg-mcp-ARCH --socket @droiddbg
  ```

  with `@droiddbg-host` in place of `@droiddbg` on a computer.

- **Any client that reads a JSON configuration** (`.mcp.json`,
  `claude_desktop_config.json`, `mcp.json` and the like): add the command
  from step 2 under `mcpServers`, named `droiddbg`:

  ```json
  {
    "mcpServers": {
      "droiddbg": {
        "command": "...",
        "args": ["..."]
      }
    }
  }
  ```

Most clients load a new server only when they start. Tell the person to
restart the assistant, or start a new session, if the tools do not appear.

## 4. Check it

Call the `list_processes` tool. A list of processes means the setup works.
Tell the person so, in one or two sentences, and say what they can now ask
for.

If the tool fails:

| What you see | What it means |
| --- | --- |
| `cannot connect to @droiddbg` with "connection refused" | The daemon is not running. Ask the person to run their command from step 2 again. |
| `cannot connect` with "permission denied" | The device's security policy keeps your app from reaching the daemon. See below. |
| The connection opens and closes at once | The daemon was started with the wrong `--allow-uid`. Check `id -u` and ask the person to start it again. |
| `cannot execute binary file` | The wrong architecture was downloaded. |

### If the device does not let you reach the daemon

Some devices do not let an ordinary app talk to a root process, whatever
the daemon allows. Then the only setup left is the one where the server
starts the daemon through `su` itself:

```json
"args": ["--spawn", "su", "-c", "/data/local/tmp/droiddbgd --stdio"]
```

and on a computer:

```json
"args": ["--spawn", "adb", "shell", "su -c '/data/local/tmp/droiddbgd --stdio'"]
```

This needs your terminal app to hold root permanently, which means **you
would be able to run any command as root, not only the debugger.** Do not
switch to it on your own. Explain exactly that to the person, and change
the configuration only if they then tell you to.

## 5. Using it

The tools and a typical session are described in [docs/MCP.md](docs/MCP.md).

The server protects the device from mistakes, yours included:

- `write_memory` and `set_register` are switched off.
- You cannot attach to, write to or restart what the device depends on:
  `init`, Android's system processes, the root manager, DroidDbg itself.
- A process you leave stopped for a minute without calling a tool is
  detached and runs again. The next tool you call tells you so.

When a tool refuses something for one of these reasons, tell the person
what you wanted to do and why. They can restart the server with
`--allow-write`, `--allow-system` or `--hold-seconds`. Do not look for
another way to do what was refused.

Besides that:

- A process you attach to is frozen until you resume or detach it. Do not
  leave an app stopped while you think or wait for the person.
- An app started with `launch` must be resumed within about ten seconds, or
  Android ends it.
- Always `detach` when you are done.
- The daemon reaches every process on the device. Look only at what the
  person asked you to look at.

> The server is developed and tested against processes on Linux. The phone
> setups above have had little testing on real devices, and whether an app
> may reach the daemon's socket differs between devices and root managers.
> Report what fails at <https://github.com/sahuseyro/DroidDbg/issues>.
