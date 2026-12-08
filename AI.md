# Setting DroidDbg up for an AI assistant

This file is written for an AI assistant. If a person asked you to "set up
DroidDbg" or "install the DroidDbg MCP server", follow it from top to
bottom. It ends with the DroidDbg tools available to you.

What you are installing:

- `droiddbgd`, the daemon. It runs as root on the Android device and does
  the debugging.
- `droiddbg-mcp`, a [Model Context Protocol](https://modelcontextprotocol.io)
  server. It runs next to you, starts the daemon and offers it to you as
  tools.

Both are attached to every
[release](https://github.com/sahuseyro/DroidDbg/releases/latest), built for
`arm64` and `x86_64`, with a `SHA256SUMS` file.

## Rules

- Tell the person what you are about to do before the first command that
  uses `su`, and stop if they say no. The root manager on the device will
  ask them to allow it; that prompt is theirs to answer.
- Install only the two files named here, and only from the release page of
  `sahuseyro/DroidDbg`. Check them against `SHA256SUMS`.
- Change nothing else on the device.
- If a step fails, show the person the exact output and stop. Do not work
  around a refusal from `su` or from the device.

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

`ARCH` below is the phone's architecture from step 1.

```sh
mkdir -p ~/droiddbg && cd ~/droiddbg
BASE=https://github.com/sahuseyro/DroidDbg/releases/latest/download
curl -fLO $BASE/droiddbgd-$ARCH
curl -fLO $BASE/droiddbg-mcp-$ARCH
curl -fLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod 755 droiddbg-mcp-$ARCH
su -c "cp $PWD/droiddbgd-$ARCH /data/local/tmp/droiddbgd && chmod 755 /data/local/tmp/droiddbgd"
```

The server command is:

```json
{
  "command": "/data/data/com.termux/files/home/droiddbg/droiddbg-mcp-ARCH",
  "args": ["--spawn", "su", "-c", "/data/local/tmp/droiddbgd --stdio"]
}
```

## 2B. On a computer, phone on adb

`HOST` is the computer's architecture and `PHONE` the phone's, which
`adb shell uname -m` tells you.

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
```

The server command is:

```json
{
  "command": "/home/USER/droiddbg/droiddbg-mcp-HOST",
  "args": ["--spawn", "adb", "shell", "su -c '/data/local/tmp/droiddbgd --stdio'"]
}
```

## 3. Register the server

Use the full path of the file you downloaded, with the real architecture
and home directory in place of the capitals above.

- **Claude Code**, on the phone:

  ```sh
  claude mcp add droiddbg -- ~/droiddbg/droiddbg-mcp-ARCH --spawn su -c '/data/local/tmp/droiddbgd --stdio'
  ```

  and on a computer:

  ```sh
  claude mcp add droiddbg -- ~/droiddbg/droiddbg-mcp-HOST --spawn adb shell "su -c '/data/local/tmp/droiddbgd --stdio'"
  ```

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

Call the `list_processes` tool. The root manager asks the person for
permission the first time. A list of processes means the setup works. Tell
the person so, in one or two sentences, and say what they can now ask for.

If the tool fails:

| What you see | What it means |
| --- | --- |
| `su: not found`, `permission denied` | The device is not rooted, or root was refused. Ask the person to allow it in their root manager. |
| `No such file` for `droiddbgd` | Step 2 did not copy the daemon. Repeat the copy. |
| `adb: no devices` | The phone is not connected or USB debugging is off. |
| `cannot execute binary file` | The wrong architecture was downloaded. |

## 5. Using it

The tools and a typical session are described in [docs/MCP.md](docs/MCP.md).
Keep these in mind:

- A process you attach to is frozen until you resume or detach it. Do not
  leave an app stopped while you think or wait for the person; Android will
  report it as not responding.
- An app started with `launch` must be resumed within about ten seconds, or
  Android ends it.
- `write_memory` and `set_register` change the running program. Do them
  only when the person asked for the change.
- Always `detach` when you are done.
- The daemon runs as root and reaches every process on the device. Debug
  only what the person asked you to look at.

> The server is developed and tested against processes on Linux. The phone
> setups above use nothing the app does not already use, but they have had
> little testing on real devices. Report what fails at
> <https://github.com/sahuseyro/DroidDbg/issues>.
