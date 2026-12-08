# Releasing

Releases are built by GitHub Actions. Pushing a tag that starts with `v`
builds the signed APK and the command-line binaries and publishes them on
the repository's Releases page.

```sh
git tag v0.2.0
git push origin v0.2.0
```

Tags below `v1.0.0` are marked as pre-releases.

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
