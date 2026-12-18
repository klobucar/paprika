# Key types in detail

Paprika offers three key types, listed in the [README](../README.md#key-types). This page covers what to know before you rely on each one, and what the Secure Enclave can hold.

## P-384 compatibility

P-384 is the default because the NSA's December 2026 advisory lists elliptic curves other than P-384 and P-521 for replacement. Use `--curve p256` for a server that doesn't accept P-384. Keys you generated before this change are P-256 and keep working.

> **Note:** Apple doesn't document P-384 in the Secure Enclave. Its documentation and CryptoKit list only P-256 for elliptic curves. On macOS 27 the Security framework creates P-384 keys that report the Secure Enclave token and refuse export, and Paprika relies on that. It was tested on macOS 27 only.

If your Mac's enclave can't create a P-384 key, `generate` says so and offers a P-256 enclave key instead. In a terminal it asks first. In a script it creates nothing and exits with an error that names `--curve p256`. It never falls back to a software key.

If a macOS update ever removes P-384 from the enclave, existing P-384 keys stop signing and can't be recovered or converted. Paprika reports this when the key is asked to sign and in `paprika status --keys`. Keep a second way into any account that matters, as you would for any key that can't be backed up.

## Post-quantum keys

A `--pq` key combines ML-DSA-44 and Ed25519. Servers and signature verifiers need OpenSSH 10.6 or later to use this hybrid key. The Secure Enclave protects the stored key, but both algorithms run in software when you sign.

**At rest**, the keychain holds an encrypted record that only Paprika can read. Decrypting it requires Touch ID and an ML-KEM-1024 key held in the Secure Enclave. A copy of the encrypted record alone cannot be used to sign.

**During signing**, Touch ID authorizes Paprika to decrypt the private key into the agent's memory. Malware with access to that memory could copy the key and use it later without another Touch ID approval. Paprika wipes the key after signing, but Swift and CryptoKit may retain copies beyond its reach.

Paprika explains this risk when you generate a `--pq` key, identifies these keys in `paprika status --keys`, and logs a warning each time one signs.

P-384 keeps the private key inside the enclave but is vulnerable to a sufficiently powerful quantum computer. The hybrid key offers post-quantum protection at the cost of exposing the private key in memory during signing. Moving hybrid signing into the enclave would require Apple to support both ML-DSA-44 and Ed25519. Another path would be for SSH to support ML-DSA-65 or ML-DSA-87, which the enclave already supports.

## What the Secure Enclave can hold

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
