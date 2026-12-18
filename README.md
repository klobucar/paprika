<p align="center">
  <img src="assets/social-banner.jpg" width="720" alt="Paprika — SSH agent for macOS">
</p>

<p align="center">
  <a href="https://github.com/klobucar/paprika/actions/workflows/ci.yml"><img src="https://github.com/klobucar/paprika/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/swift-5.10%2B-orange.svg" alt="Swift 5.10+">
  <img src="https://img.shields.io/badge/macOS-14%2B-blue.svg" alt="macOS 14+">
  <img src="https://img.shields.io/badge/keys-P--384%20in%20Secure%20Enclave-green.svg" alt="P-384 keys in the Secure Enclave">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
</p>

# Paprika

Paprika is a command-line SSH agent for macOS. By default, it creates a P-384 private key in your Mac's Secure Enclave. The key stays there, and each signature requires Touch ID. You can use the same key to log in to a server, push to GitHub, or sign a Git commit.

Paprika also supports P-256 enclave keys and an optional [post-quantum key](#post-quantum-keys) that signs in software. It records signing requests in a hash-chained audit log.

Paprika works with OpenSSH clients, including Git and rsync when they use OpenSSH. Clients with their own SSH implementation need to support the SSH agent protocol. You'll need to be at your Mac to approve each signature. For a menu bar app with a similar workflow, see [Secretive](https://github.com/maxgoedjen/secretive).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/approval-window-dark.png">
    <img src="assets/approval-window-light.png" width="500" alt="Paprika's approval window. Terminal wants to sign with the key named github, for an SSH login as git, requested via git and ssh. Below are a Deny button and Authorize with Touch ID.">
  </picture>
</p>

[Build and install](#build-and-install) · [Use Paprika](#use-paprika) · [Commands](#commands) · [Key types](#key-types) · [Threat model](#threat-model)

## Build and install

Paprika is currently distributed as source. A notarized download and Homebrew installation are planned.

Before you begin, you'll need all three of the following.

- A Mac with a Secure Enclave and Touch ID, running macOS 14 or later
- Xcode 26 or later
- A paid Apple Developer membership to sign the app

### Build and sign the app

1. Build the release binary.

   ```sh
   git clone --recurse-submodules https://github.com/klobucar/paprika.git
   cd paprika
   swift build -c release
   ```

   The ML-DSA-44 code is [mldsa-native](https://github.com/pq-code-package/mldsa-native), a git submodule in `Sources/CMLDSA44` pinned to a release. If you cloned without `--recurse-submodules`, run `git submodule update --init` before building.

2. Create a throwaway macOS app in Xcode with the bundle identifier `com.paprika.agent`. Select your development team, enable Keychain Sharing, and build the app (⌘B). Look for the generated development provisioning profile in `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`.

3. Put `.build/release/paprika` in `Paprika.app/Contents/MacOS/`. In `Contents/Info.plist`, set `CFBundleExecutable` to `paprika`, `CFBundleIdentifier` to `com.paprika.agent`, and `CFBundlePackageType` to `APPL`. Copy the provisioning profile to `Contents/embedded.provisionprofile`.

4. Create a `local-entitlements.plist` that matches the profile. Use your team ID for `com.apple.developer.team-identifier` and `TEAMID.com.paprika.agent` for both `com.apple.application-identifier` and the entry in the `keychain-access-groups` array. Set `com.apple.security.get-task-allow` to true for the development build. Substitute your signing identity below.

   ```sh
   codesign --force --sign "Apple Development: YOUR NAME" \
     --entitlements local-entitlements.plist --options runtime --timestamp Paprika.app
   ./Paprika.app/Contents/MacOS/paprika --help
   ```

macOS uses the profile to authorize the keychain access group. The development build runs on Macs covered by the profile.

### Start the agent

Move the signed app to its permanent location, then run these commands from its parent directory.

```sh
./Paprika.app/Contents/MacOS/paprika install
launchctl bootstrap "gui/$UID" "$HOME/Library/LaunchAgents/com.paprika.agent.plist"
```

The agent starts at login after that. Add these lines to your shell startup file and replace `/path/to` with the directory containing `Paprika.app`.

```sh
export PATH="/path/to/Paprika.app/Contents/MacOS:$PATH"
export SSH_AUTH_SOCK="$HOME/.paprika/agent.sock"
```

Open a new shell and run `paprika status` to check the agent and socket.

## Use Paprika

### Register your first SSH key

Generate a key and copy the public key to your clipboard.

```sh
paprika generate github
paprika show github | pbcopy
```

Paste the public key into your Git host's SSH key settings or add it to a server's `~/.ssh/authorized_keys`. Then use `ssh` or `git push` as usual. To print the key's SHA-256 fingerprint, run `paprika show github --fingerprint`.

When the client requests a signature, Paprika shows the request in a window: which app asked and through which programs (for example, Terminal via `git → ssh`), what the signature is for, and which key it would use. Click the list of programs to see each one on its own line. Touch the Touch ID sensor to approve, or choose Deny. If Touch ID can't run in the window, such as with the lid closed and no Touch ID keyboard, the system Touch ID dialog asks instead.

### Sign Git commits

Run this in your repo to set up SSH signing and add the public key to your local verification list.

```sh
paprika git-setup github --add-to-allowed
git commit -S
git log --show-signature -1
```

Add `--global` to apply the Git settings across repos. You can leave out the key name if you've generated only one key. If you want Git to sign every commit in the repo by default, set `git config commit.gpgsign true`.

### Use your key from a remote machine

Connect with `ssh -A minimac` from the Mac running Paprika. SSH and Git commands on the remote machine can use the forwarded agent, and the request appears on your Mac, where it names your local `ssh` as the requester.

Forward your agent only to hosts you trust. A privileged process on the remote host can send signing requests through the forwarded socket while the session is open. Those requests still prompt for Touch ID. If the remote machine is just a hop on the way to another host, use `ssh -J` to connect through it without forwarding the agent.

### Remove a key or uninstall

`paprika delete github` permanently deletes the key. Make sure you still have another way into any account or server that uses it. To stop the background agent and remove its launchd entry while keeping your keys, use `paprika uninstall`.

## Status and logs

`paprika status` shows the signing identity, launchd entry, socket, and key count. Use `paprika status --keys` for key names and fingerprints or `paprika status --audit --tail 10` for recent signing activity. Audit entries can include usernames, hostnames, and signing times.

Daemon messages go to the macOS unified log.

```sh
log stream --predicate 'subsystem == "com.paprika.agent"'
log show --predicate 'subsystem == "com.paprika.agent"' --last 1h
```

## Commands

| Command | What it does |
|---|---|
| `paprika generate NAME` | Create a key. See [Key types](#key-types) for `--curve` and `--pq`. |
| `paprika show NAME` | Print the public key, or its fingerprint with `--fingerprint`. |
| `paprika delete NAME` | Permanently delete a key. |
| `paprika git-setup [NAME]` | Configure Git to sign commits with a key. |
| `paprika status` | Show the agent, socket, keys, and audit log. |
| `paprika install` | Write the launchd entry that starts the agent at login. |
| `paprika uninstall` | Stop the agent and remove its launchd entry. Keys stay. |
| `paprika serve` | Run the agent in the foreground. launchd runs this for you. |

Run `paprika help COMMAND` for the options of any command.

## Key types

`paprika generate` creates an ECDSA P-384 key inside the Secure Enclave. Use `--curve p256` for a P-256 enclave key or `--pq` for a hybrid post-quantum key.

| Command | Key type | Where the private key lives |
|---|---|---|
| `paprika generate NAME` | `ecdsa-sha2-nistp384` | Secure Enclave |
| `paprika generate NAME --curve p256` | `ecdsa-sha2-nistp256` | Secure Enclave |
| `paprika generate NAME --pq` | `ssh-mldsa44-ed25519` | Software, wrapped by the Secure Enclave |

### P-384 compatibility

P-384 is the default because the NSA's December 2026 advisory lists elliptic curves other than P-384 and P-521 for replacement. Use `--curve p256` for a server that doesn't accept P-384. Keys you generated before this change are P-256 and keep working.

> **Note:** Apple doesn't document P-384 in the Secure Enclave. Its documentation and CryptoKit list only P-256 for elliptic curves. On macOS 27 the Security framework creates P-384 keys that report the Secure Enclave token and refuse export, and Paprika relies on that. It was tested on macOS 27 only.

If your Mac's enclave can't create a P-384 key, `generate` says so and offers a P-256 enclave key instead. In a terminal it asks first. In a script it creates nothing and exits with an error that names `--curve p256`. It never falls back to a software key.

If a macOS update ever removes P-384 from the enclave, existing P-384 keys stop signing and can't be recovered or converted. Paprika reports this when the key is asked to sign and in `paprika status --keys`. Keep a second way into any account that matters, as you would for any key that can't be backed up.

### Post-quantum keys

A `--pq` key combines ML-DSA-44 and Ed25519. Servers and signature verifiers need OpenSSH 10.6 or later to use this hybrid key. The Secure Enclave protects the stored key, but both algorithms run in software when you sign.

**At rest**, the keychain holds an encrypted record that only Paprika can read. Decrypting it requires Touch ID and an ML-KEM-1024 key held in the Secure Enclave. A copy of the encrypted record alone cannot be used to sign.

**During signing**, Touch ID authorizes Paprika to decrypt the private key into the agent's memory. Malware with access to that memory could copy the key and use it later without another Touch ID approval. Paprika wipes the key after signing, but Swift and CryptoKit may retain copies beyond its reach.

Paprika explains this risk when you generate a `--pq` key, identifies these keys in `paprika status --keys`, and logs a warning each time one signs.

P-384 keeps the private key inside the enclave but is vulnerable to a sufficiently powerful quantum computer. The hybrid key offers post-quantum protection at the cost of exposing the private key in memory during signing. Moving hybrid signing into the enclave would require Apple to support both ML-DSA-44 and Ed25519. Another path would be for SSH to support ML-DSA-65 or ML-DSA-87, which the enclave already supports.

### What the Secure Enclave can hold

The table shows algorithm support on macOS 27. Paprika offers the three key types listed above.

| Algorithm | In enclave | SSH / Git |
|---|---|---|
| P-256 | yes | yes |
| P-384 | yes (undocumented) | yes |
| P-224 | no | no |
| P-521 | no | yes |
| Ed25519 | no | yes |
| RSA | no | yes |
| ML-DSA-44 | no | yes (hybrid) |
| ML-DSA-65 | yes | no |
| ML-DSA-87 | yes | no |
| ML-KEM-768 | yes | n/a |
| ML-KEM-1024 | yes | n/a |

## Threat model

Paprika generates ECDSA P-384 and P-256 keys inside the Secure Enclave. The private key is tied to that Mac and can't be exported or backed up. Each signing request gets a fresh authentication context. A `--pq` key is the exception: it signs in software, with the limits described in [Post-quantum keys](#post-quantum-keys). If your enrolled fingerprints change, you'll need to generate new keys and replace the public keys wherever you registered them.

The agent listens on a local Unix socket at `~/.paprika/agent.sock`. It checks ownership of the socket directory, sets directory permissions to `0700` and socket permissions to `0600`, and caps incoming messages at 256 KiB.

A process running as you can still ask the agent to sign. Decline requests you didn't expect. The window names the requester from the connecting process and its parents. It shows an app's own name and icon only when the app's signature is from Apple, the App Store, or an identified developer. Anything else is listed by its file name, with a plain icon. Treat all of it as a hint: a process running as you can call itself `ssh`, run the real one, or have a genuine app run it. Paprika never allows or refuses a request because of it.

The window is Paprika's, but the approval isn't. Your fingerprint goes from the sensor to macOS, and the Secure Enclave checks it before it signs. One approval covers one signature. Paprika assumes macOS and the Secure Enclave are trusted. For vulnerability reports, see the [security policy](SECURITY.md).

## Credits

Claude helped with the design, implementation, tests, and documentation. The maintainer reviewed and tested the changes.

## License

[MIT](LICENSE)
