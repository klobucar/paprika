<p align="center">
  <img src="assets/paprika.png" width="480" alt="Paprika SSH Agent">
</p>

<p align="center">
  <a href="https://github.com/klobucar/paprika/actions/workflows/ci.yml"><img src="https://github.com/klobucar/paprika/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/swift-5.10%2B-orange.svg" alt="Swift 5.10+">
  <img src="https://img.shields.io/badge/macOS-14%2B-blue.svg" alt="macOS 14+">
  <img src="https://img.shields.io/badge/keys-P--384%20in%20Secure%20Enclave-green.svg" alt="P-384 keys in the Secure Enclave">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
</p>

# Paprika

Paprika is a command-line SSH agent for macOS. It keeps your private keys in the Secure Enclave and asks for Touch ID each time it signs. You can use the same key to log in to a server, push to GitHub, or sign a Git commit.

- **Keys that can't be copied.** The private key is created inside the Secure Enclave and never leaves it.
- **Touch ID for every signature.** One approval covers one signature.
- **P-384 by default.** P-256 is available with a flag, and a post-quantum key type is available as an opt-in with [weaker protection](#post-quantum-keys).
- **An audit log.** Every signing request is recorded in a hash-chained log.

```sh
paprika generate github           # create a key in the Secure Enclave
paprika show github | pbcopy      # copy the public key
git push                          # Touch ID, then it goes
```

Paprika works with OpenSSH through `SSH_AUTH_SOCK`. That covers `ssh`, `scp`, and tools like Git and rsync when they use OpenSSH. If your Git client has its own SSH implementation, check whether it supports the SSH agent protocol.

Paprika is for sitting at a Mac with Touch ID. Scheduled jobs, CI runners, and headless machines need another way to sign unattended. If you'd prefer a menu bar app for the same day-to-day SSH workflow, try [Secretive](https://github.com/maxgoedjen/secretive).

## Build and install

Paprika is a source-only preview. You'll need macOS 14 or later, Xcode 26 or later to build, a Mac with Secure Enclave and Touch ID, and a paid Apple Developer membership for signing. A notarized download and Homebrew install are planned.

1. Build the release binary.

   ```sh
   git clone --recurse-submodules https://github.com/klobucar/paprika.git
   cd paprika
   swift build -c release
   ```

2. Create a throwaway macOS app in Xcode with the bundle identifier `com.paprika.agent`. Select your development team, enable Keychain Sharing, and build the app (⌘B). Look for the generated development provisioning profile in `~/Library/Developer/Xcode/UserData/Provisioning Profiles/`.

3. Put `.build/release/paprika` in `Paprika.app/Contents/MacOS/`. In `Contents/Info.plist`, set `CFBundleExecutable` to `paprika`, `CFBundleIdentifier` to `com.paprika.agent`, and `CFBundlePackageType` to `APPL`. Copy the provisioning profile to `Contents/embedded.provisionprofile`.

4. Create a `local-entitlements.plist` that matches the profile. Use your team ID for `com.apple.developer.team-identifier` and `TEAMID.com.paprika.agent` for both `com.apple.application-identifier` and the entry in the `keychain-access-groups` array. Set `com.apple.security.get-task-allow` to true for the development build. Substitute your signing identity below.

   ```sh
   codesign --force --sign "Apple Development: YOUR NAME" \
     --entitlements local-entitlements.plist --options runtime --timestamp Paprika.app
   ./Paprika.app/Contents/MacOS/paprika --help
   ```

macOS uses the profile to authorize the keychain access group. The development build runs on Macs covered by the profile.

Put the signed app somewhere you plan to keep it. From the directory containing it, run:

```sh
./Paprika.app/Contents/MacOS/paprika install
launchctl bootstrap "gui/$UID" "$HOME/Library/LaunchAgents/com.paprika.agent.plist"
```

The agent starts at login after that. Add these lines to your shell startup file and replace `/path/to` with the directory containing `Paprika.app`.

```sh
export PATH="/path/to/Paprika.app/Contents/MacOS:$PATH"
export SSH_AUTH_SOCK="$HOME/.paprika/agent.sock"
```

## Use Paprika

Generate a key and copy its public half to your clipboard.

```sh
paprika generate github
paprika show github | pbcopy
```

Paste the public key into your Git host's SSH key settings or add it to a server's `~/.ssh/authorized_keys`. Then use `ssh` or `git push` as usual. Touch ID comes up when the client requests a signature. To print the key's SHA-256 fingerprint, run `paprika show github --fingerprint`.

`paprika delete github` permanently deletes the key. Make sure you still have another way into any account or server that uses it. To stop the background agent and remove its launchd entry while keeping your keys, use `paprika uninstall`.

### Sign Git commits

Run this in your repo to set up SSH signing and add the public key to your local verification list.

```sh
paprika git-setup github --add-to-allowed
git commit -S
git log --show-signature -1
```

Add `--global` to apply the Git settings across repos. You can leave out the key name if you've generated only one key. If you want Git to sign every commit in the repo by default, set `git config commit.gpgsign true`.

### Use your key from a remote machine

Connect with `ssh -A minimac` from the Mac running Paprika. SSH and Git commands on the remote machine can use the forwarded agent, and the Touch ID prompt appears on your Mac.

Forward your agent only to hosts you trust. A privileged process on the remote host can send signing requests through the forwarded socket while the session is open. Those requests still prompt for Touch ID. If the remote machine is just a hop on the way to another host, use `ssh -J` to connect through it without forwarding the agent.

## Key types

`paprika generate` creates an ECDSA P-384 key inside the Secure Enclave. Two flags change that.

| Command | Key type | Where the private key lives |
|---|---|---|
| `paprika generate NAME` | `ecdsa-sha2-nistp384` | Secure Enclave |
| `paprika generate NAME --curve p256` | `ecdsa-sha2-nistp256` | Secure Enclave |
| `paprika generate NAME --pq` | `ssh-mldsa44-ed25519` | Software, wrapped by the Secure Enclave |

P-384 is the default because the NSA's December 2026 advisory lists elliptic curves other than P-384 and P-521 for replacement. Use `--curve p256` for a server that doesn't accept P-384. Keys you generated before this change are P-256 and keep working.

> **Note:** Apple doesn't document P-384 in the Secure Enclave. Its documentation and CryptoKit list only P-256 for elliptic curves. On macOS 27 the Security framework creates P-384 keys that report the Secure Enclave token and refuse export, and Paprika relies on that. It was tested on macOS 27 only.

If your Mac's enclave can't create a P-384 key, `generate` says so and offers a P-256 enclave key instead. In a terminal it asks first. In a script it creates nothing and exits with an error that names `--curve p256`. It never falls back to a software key.

If a macOS update ever removes P-384 from the enclave, existing P-384 keys stop signing and can't be recovered or converted. Paprika reports this when the key is asked to sign and in `paprika status --keys`. Keep a second way into any account that matters, as you would for any key that can't be backed up.

`--pq` creates a post-quantum key: ML-DSA-44 and Ed25519 together, the hybrid that OpenSSH 10.6 added. A forger has to break both. Servers and anyone verifying your signatures need OpenSSH 10.6 or later. This key is not a Secure Enclave key; read [Post-quantum keys](#post-quantum-keys) before you use one.

There is no P-224 or P-521 option. The enclave can't create either, and SSH has no P-224 key type.

### What the Secure Enclave can hold

As of macOS 27:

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

## Threat model

Paprika generates ECDSA P-384 and P-256 keys inside the Secure Enclave. The private key is tied to that Mac and can't be exported or backed up. Each signing request gets a fresh authentication context. If your enrolled fingerprints change, you'll need to generate new keys and replace the public keys wherever you registered them.

The agent listens on a local Unix socket at `~/.paprika/agent.sock`. It checks ownership of the socket directory, sets directory permissions to `0700` and socket permissions to `0600`, and caps incoming messages at 256 KiB.

A process running as you can still ask the agent to sign. Decline Touch ID prompts you didn't expect. Paprika assumes macOS and the Secure Enclave are trusted. For vulnerability reports, see the [security policy](SECURITY.md).

### Post-quantum keys

A `--pq` key gives up Paprika's main guarantee. The Secure Enclave can't run ML-DSA-44 or Ed25519, so the private key is a software key.

- **At rest:** the key is encrypted to an ML-KEM-1024 key that lives in the enclave and requires Touch ID. The encrypted record is in the keychain, readable only by Paprika. A copied disk or backup holds nothing usable.
- **While signing:** Touch ID unlocks the enclave key, the private key is decrypted into the agent's memory, the agent signs, and it wipes the key. Malware that can read the agent's memory at that moment could copy the key and sign with it from then on. With an enclave key, the most it can get is one signature per Touch ID approval.
- **Wiping is best effort.** Swift and CryptoKit can leave copies that Paprika can't reach.

`paprika generate --pq` prints this warning, `paprika status --keys` marks these keys, and the agent logs a warning each time one signs.

Whether to use one is a trade. A P-384 key can't be copied off the Mac but will fall to a large quantum computer. A `--pq` key resists that but can be stolen by malware on your Mac. Paprika will move post-quantum keys into the enclave if Apple adds ML-DSA-44 and Ed25519 to it, or if SSH gains a key type for ML-DSA-65 or ML-DSA-87, which the enclave already has.

The ML-DSA-44 code is [mldsa-native](https://github.com/pq-code-package/mldsa-native), a git submodule in `Sources/CMLDSA44` pinned to a release. If you cloned without `--recurse-submodules`, run `git submodule update --init` before building.

## Status and logs

`paprika status` shows the signing identity, launchd entry, socket, and key count. Use `paprika status --keys` for key names and fingerprints or `paprika status --audit --tail 10` for recent signing activity. Audit entries can include usernames, hostnames, and signing times.

Daemon messages go to the macOS unified log.

```sh
log stream --predicate 'subsystem == "com.paprika.agent"'
log show --predicate 'subsystem == "com.paprika.agent"' --last 1h
```

## Credits

Claude helped with the design, implementation, tests, and documentation. The maintainer reviewed and tested the changes.

## License

[MIT](LICENSE)
