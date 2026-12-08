# Releasing

Releases are published by GitHub Actions; nobody creates them by hand.
The version lives in one place, `[workspace.package]` in the root
`Cargo.toml`. The daemon, the command-line client and the app all take it
from there (the app's `versionCode` is derived from it: 1.2.3 becomes
1002003).

To release:

1. Raise `version` in `Cargo.toml` and run `cargo check` so `Cargo.lock`
   follows.
2. Commit and push to `main`.

When CI passes on that commit, the Release workflow sees that there is no
`v<version>` tag yet, builds the signed APK and the command-line binaries
and publishes release `v<version>` with notes generated from the commits
since the previous one. Pushes that leave the version alone publish
nothing, and a CI failure publishes nothing.

Versions below 1.0.0 are marked as pre-releases. The workflow can also be
started by hand from the Actions tab (Release → Run workflow); it still
publishes only a version that has no release yet.

## Signing key

Android only installs an update over an existing install when both are
signed with the same key, so every release must use the same one. The key
lives in four repository secrets (Settings → Secrets and variables →
Actions):

| Secret | Content |
| --- | --- |
| `DROIDDBG_KEYSTORE_BASE64` | The keystore file, base64-encoded |
| `DROIDDBG_KEYSTORE_PASSWORD` | Keystore password |
| `DROIDDBG_KEY_ALIAS` | Key alias |
| `DROIDDBG_KEY_PASSWORD` | Key password |

Keep a copy of the keystore and its passwords somewhere safe outside
GitHub. If the key is lost, users have to uninstall the app before they can
install a release signed with a new one.

To create a key:

```sh
keytool -genkeypair -keystore droiddbg-release.jks -alias droiddbg \
  -keyalg RSA -keysize 4096 -validity 10000 -dname "CN=DroidDbg"
base64 -w0 droiddbg-release.jks   # value for DROIDDBG_KEYSTORE_BASE64
```

## Release files

| File | What it is |
| --- | --- |
| `DroidDbg-<version>.apk` | The app, with the daemon inside, for arm64 and x86_64 |
| `droiddbgd-arm64`, `droiddbgd-x86_64` | The daemon on its own, for use from a root shell |
| `droiddbg-arm64`, `droiddbg-x86_64` | The command-line client |
| `SHA256SUMS` | Checksums of the files above |
