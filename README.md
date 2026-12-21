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

Paprika also supports P-256 enclave keys and an optional [post-quantum key](docs/key-types.md#post-quantum-keys) that signs in software. It records signing requests in a hash-chained audit log.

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

Build the release binary.

```sh
git clone --recurse-submodules https://github.com/klobucar/paprika.git
cd paprika
swift build -c release
```

Then sign the binary as `Paprika.app` with your developer identity. macOS authorizes the app's keychain access group through a provisioning profile, so signing takes a few manual steps. Follow [Build and sign the app](docs/building.md).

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

When the client requests a signature, Paprika shows the request in a window: which app asked and through which programs (for example, Terminal via `git → ssh`), what the signature is for, and which key it would use. Click the list of programs to see each one on its own line. For an SSH login, the window also names the server, as your `known_hosts` file has it. A server that isn't in `known_hosts` is shown by its host key's fingerprint. Touch the Touch ID sensor to approve, or choose Deny. If Touch ID can't run in the window, such as with the lid closed and no Touch ID keyboard, the system Touch ID dialog asks instead.

### Sign Git commits

Run this in your repo to set up SSH signing and add the public key to your local verification list.

```sh
paprika git-setup github --add-to-allowed
git commit -S
git log --show-signature -1
```

Add `--global` to apply the Git settings across repos. You can leave out the key name if you've generated only one key. If you want Git to sign every commit in the repo by default, set `git config commit.gpgsign true`.

### Use your key from a remote machine

Connect with `ssh -A minimac` from the Mac running Paprika. SSH and Git commands on the remote machine can use the forwarded agent, and the request appears on your Mac, where it names your local `ssh` as the requester and the server the agent was forwarded through.

Forward your agent only to hosts you trust. A privileged process on the remote host can send signing requests through the forwarded socket while the session is open. Those requests still prompt for Touch ID. If the remote machine is just a hop on the way to another host, use `ssh -J` to connect through it without forwarding the agent.

### Use your key from Apple Container

With `SSH_AUTH_SOCK` pointing to Paprika, `container run --ssh` forwards the agent into the container. Use `--name mima-dev` to give the container a recognizable name. Otherwise the approval window may show a generated ID.

The approval window keeps the requesting app and programs visible. When Paprika can match the runtime to its host configuration, it lists the container ID, image, and host folder mounted at `/workspace` under **Unverified container details**. Programs running as you can change those details. Any process with access to the forwarded socket can request signatures.

### Remove a key or uninstall

`paprika delete github` permanently deletes the key. Make sure you still have another way into any account or server that uses it. To stop the background agent and remove its launchd entry while keeping your keys, use `paprika uninstall`.

## Status and logs

`paprika status` shows the signing identity, launchd entry, socket, and key count. Use `paprika status --keys` for key names and fingerprints or `paprika status --audit --tail 10` for recent signing activity. Audit entries can include usernames, hostnames, and signing times.

`paprika --version` prints which build you're running. Releases aren't numbered yet, so that's `dev-` and the commit it was built from, such as `dev-0af2ed3`, with `-dirty` when it was built with uncommitted changes.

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

- **P-384 in the enclave is undocumented.** Apple documents only P-256 there, and Paprika was tested on macOS 27 only. Use `--curve p256` for a server that doesn't accept P-384. Paprika never falls back to a software key. See [P-384 compatibility](docs/key-types.md#p-384-compatibility).
- **A `--pq` key signs in software.** Servers and verifiers need OpenSSH 10.6 or later, and the private key is in the agent's memory while it signs. See [Post-quantum keys](docs/key-types.md#post-quantum-keys).

[Key types in detail](docs/key-types.md) also lists what the Secure Enclave can hold.

## Threat model

- **Enclave keys stay in the enclave.** A P-384 or P-256 private key is tied to your Mac and can't be exported or backed up. A `--pq` key is the exception: it signs in software.
- **Each signature needs Touch ID.** One approval covers one signature. Paprika draws the window, and macOS and the Secure Enclave check your fingerprint.
- **Any process running as you can ask the agent to sign.** Decline requests you didn't expect. The window names the requester as a hint, and Paprika never allows or refuses a request because of it.

Paprika assumes macOS and the Secure Enclave are trusted. Read the full [threat model](docs/threat-model.md). For vulnerability reports, see the [security policy](SECURITY.md).

## Credits

Claude helped with the design, implementation, tests, and documentation. The maintainer reviewed and tested the changes.

## License

[MIT](LICENSE)
