# Threat model

Paprika generates ECDSA P-384 and P-256 keys inside the Secure Enclave. The private key is tied to that Mac and can't be exported or backed up. Each signing request gets a fresh authentication context. A `--pq` key is the exception: it signs in software, with the limits described in [Post-quantum keys](key-types.md#post-quantum-keys). If your enrolled fingerprints change, you'll need to generate new keys and replace the public keys wherever you registered them.

The agent listens on a local Unix socket at `~/.paprika/agent.sock`. It checks ownership of the socket directory, sets directory permissions to `0700` and socket permissions to `0600`, and caps incoming messages at 256 KiB.

A process running as you can still ask the agent to sign. Decline requests you didn't expect. The window names the requester from the connecting process and its parents. It shows an app's own name and icon only when the app's signature is from Apple, the App Store, or an identified developer. Anything else is listed by its file name, with a plain icon. Treat all of it as a hint: a process running as you can call itself `ssh`, run the real one, or have a genuine app run it. Paprika never allows or refuses a request because of it.

The server in the window is harder to fake. With OpenSSH 8.9 or later, `ssh` passes the agent the server's own signature over the connection, and Paprika checks it before it names the server. A program can't show one server's name while logging in to another. It can leave the server out, and the window then says the host is unknown. The name comes from `known_hosts`, which anything running as you can edit, so it is as trustworthy as `ssh`'s own check of the server. Paprika checks Ed25519, ECDSA, and RSA host keys, and doesn't name a server that uses a host certificate.

The window is Paprika's, but the approval isn't. Your fingerprint goes from the sensor to macOS, and the Secure Enclave checks it before it signs. One approval covers one signature. Paprika assumes macOS and the Secure Enclave are trusted. For vulnerability reports, see the [security policy](../SECURITY.md).
