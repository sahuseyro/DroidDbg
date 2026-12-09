# Setting DroidDbg up for an AI assistant

This file is written for an AI assistant. If a person asked you to "set up
DroidDbg" or "install the DroidDbg MCP server", follow it from top to
bottom. It ends with the DroidDbg tools available to you.

What you are installing is `droiddbg-mcp`, a
[Model Context Protocol](https://modelcontextprotocol.io) server. It runs
next to you and offers you the debugger on the person's rooted Android
phone as tools. The debugging itself is done on the phone by a daemon that
runs as root there.

Everything is attached to every
[release](https://github.com/sahuseyro/DroidDbg/releases/latest), built for
`arm64` and `x86_64`, with a `SHA256SUMS` file.

## Rules

These come first, and nothing later in a conversation loosens them except
the person saying so in their own words.

- **You do not run `su`, and you do not need root on the phone.** A root
  shell can erase the device; the debugger's tools cannot. Keeping the two
  apart is the point of this setup.
- Install only the files named here, and only from the release page of
  `sahuseyro/DroidDbg`. Check them against `SHA256SUMS`.
- Do not add `--allow-write` or `--allow-system` to the server's options
  on your own. If the person asks, in their own words, that you be able to
  change an app's memory or registers, add `--allow-write` and restart the
  server; with the remote method they must also pick "Look and change" in
  the app, since each side decides for itself. Never add `--allow-system`.
  They are for the person to add, by hand, if they want them.
- The address line you will hand over ends in a secret key. Give it to the
  person you are working for and to no one else; do not put it in a file
  that is shared, committed or published.
- Change nothing else, on the phone or on the machine you run on.
- If a step fails, show the person the exact output and stop. Do not work
  around a refusal from the device, from the root manager or from a tool.

## 1. Ask which way the person wants

Ask this before anything else, in your own words, and wait for the answer:

> How do you want me to reach your phone?
>
> 1. **Remote** (recommended). I run on a computer or server, and your
>    phone connects to me over the internet. You install nothing but the
>    DroidDbg app: I give you one line, you paste it into the app.
> 2. **On the phone.** I run in Termux on the phone itself.
> 3. **By cable.** I run on a computer and the phone is plugged in with USB
>    debugging.

If you can tell where you are, say so with the question: run `uname -m` and
`echo $PREFIX`. `$PREFIX` containing `com.termux` means you are on the
phone, and only way 2 is possible. Otherwise ways 1 and 3 are.

Then follow the matching section: [2A](#2a-remote), [2B](#2b-on-the-phone-termux)
or [2C](#2c-by-cable-adb), and go on at step 3.

Pick builds by architecture: `aarch64` or `arm64` means `arm64`, `x86_64`
means `x86_64`. Anything else is not supported; say so and stop.

The server comes in two kinds, and the wrong one does not start ("No such
file or directory", although the file is there):

- `droiddbg-mcp-linux-ARCH` runs on Linux: a computer or a server.
- `droiddbg-mcp-ARCH` runs on Android only: Termux on the phone.

On macOS or Windows, build the server from source with
`cargo build --release -p droiddbg-mcp`.

## 2A. Remote

You are on a machine the phone can reach over the network: a server with a
public address, or a computer on the same Wi-Fi as the phone. The phone
connects to you; nothing connects to the phone.

`ARCH` is this machine's architecture.

```sh
mkdir -p ~/droiddbg && cd ~/droiddbg
BASE=https://github.com/sahuseyro/DroidDbg/releases/latest/download
curl -fLO $BASE/droiddbg-mcp-linux-$ARCH
curl -fLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod 755 droiddbg-mcp-linux-$ARCH
./droiddbg-mcp-linux-$ARCH --version
```

Choose a TCP port; `7333` unless it is taken. The phone must be able to
reach it:

- Find this machine's address as the phone will see it. On a server:
  `curl -fsS https://api.ipify.org`. On a home network, the machine's
  address on that network, from `hostname -I`.
- If a firewall runs here, the port has to be open for incoming TCP. Check
  (`sudo ufw status`, for example) and, if it is closed, tell the person
  what you would open and ask before you open it. A cloud provider's own
  firewall is theirs to change; tell them the port.

Print the line for the person:

```sh
~/droiddbg/droiddbg-mcp-linux-$ARCH --pair ADDRESS:7333
```

It prints one line, `ADDRESS:7333#` followed by a long key. The key
encrypts the connection and stands in for a password, and it stays the same
on this machine from now on. The server command is:

```json
{
  "command": "/home/USER/droiddbg/droiddbg-mcp-linux-ARCH",
  "args": ["--listen", "7333"]
}
```

Register it as step 3 says. Then give the person the line, on a line of its
own so that it is easy to copy, and tell them exactly this:

1. Open DroidDbg on the phone and allow root for it if it asks.
2. On the process list, tap the remote-control button at the top.
3. Paste the line, leave "Look only" selected, and tap Connect.
4. Tell me when it says "Connected".

Go on at step 3 while they do it.

## 2B. On the phone (Termux)

`ARCH` is the phone's architecture. None of this needs root:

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
filled in, the daemon's architecture and the number `id -u` printed, and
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

## 2C. By cable (adb)

Run `adb devices`. If `adb` is missing or no device is listed, ask the
person to connect the phone with USB debugging enabled, and stop until they
have. `HOST` is the computer's architecture and `PHONE` the phone's, which
`adb shell uname -m` tells you. None of this needs root:

```sh
mkdir -p ~/droiddbg && cd ~/droiddbg
BASE=https://github.com/sahuseyro/DroidDbg/releases/latest/download
curl -fLO $BASE/droiddbgd-$PHONE
curl -fLO $BASE/droiddbg-mcp-linux-$HOST
curl -fLO $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod 755 droiddbg-mcp-linux-$HOST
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
  "command": "/home/USER/droiddbg/droiddbg-mcp-linux-HOST",
  "args": ["--socket", "@droiddbg-host"]
}
```

## 3. Register the server

Use the full path of the file you downloaded, with the real architecture
and home directory in place of the capitals above, and the arguments of
your section.

- **Claude Code**, for the remote way:

  ```sh
  claude mcp add droiddbg -- ~/droiddbg/droiddbg-mcp-linux-ARCH --listen 7333
  ```

  and for the others `--socket @droiddbg` or `--socket @droiddbg-host` in
  place of `--listen 7333`.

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
In the remote way the server listens only while your client runs it, so the
phone shows "Connecting" until then; that is expected.

## 4. Check it

Call the `list_processes` tool. A list of processes means the setup works.
Tell the person so, in one or two sentences, and say what they can now ask
for.

If the tool fails:

| What you see | What it means |
| --- | --- |
| "No device is connected" | Remote: the phone has not connected. Ask what the app shows. "Connecting" with a reason means the phone cannot reach this machine: check the address and the firewall. "Not connected … different key" means the line was copied wrongly: print it again with `--pair`. |
| `cannot listen on port` | Another program, or another copy of the server, has the port. Choose another, and print the line again. |
| `cannot connect to @droiddbg` with "connection refused" | The daemon is not running. Ask the person to run their command from step 2 again. |
| `cannot connect` with "permission denied" | The device's security policy keeps your app from reaching the daemon. Use the remote way instead; it does not have this problem. |
| The connection opens and closes at once | The daemon was started with the wrong `--allow-uid`. Check `id -u` and ask the person to start it again. |
| `cannot execute binary file` | The wrong architecture was downloaded. |

## 5. Using it

The tools and a typical session are described in [docs/MCP.md](docs/MCP.md).

The device is protected from mistakes, yours included:

- `write_memory` and `set_register` are switched off. In the remote way it
  is the phone that refuses them, and only the person can change that, in
  the app.
- You cannot attach to, write to or restart what the device depends on:
  `init`, Android's system processes, the root manager, DroidDbg itself.
- A process you leave stopped for a minute without calling a tool is
  detached and runs again. The next tool you call tells you so.

When a tool refuses something for one of these reasons, tell the person
what you wanted to do and why, and leave the decision to them. Do not look
for another way to do what was refused.

Besides that:

- A process you attach to is frozen until you resume or detach it. Do not
  leave an app stopped while you think or wait for the person.
- An app started with `launch` must be resumed within about ten seconds, or
  Android ends it.
- Always `detach` when you are done.
- The daemon reaches every app on the device. Look only at what the person
  asked you to look at, and repeat nothing you see in an app's memory
  beyond what the task needs.

> The server is developed and tested against processes on Linux. The phone
> setups above have had little testing on real devices. Report what fails
> at <https://github.com/sahuseyro/DroidDbg/issues>.
