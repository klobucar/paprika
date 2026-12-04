# mldsa-native

`mldsa-native/` is a git submodule: the C implementation of ML-DSA (FIPS 204)
from <https://github.com/pq-code-package/mldsa-native>.

- Release: v2.1.0
- Commit: c9999d77599a9f0f0281ad745ad59a83f177b22c
- License: Apache-2.0 OR ISC OR MIT (see `mldsa-native/LICENSE`)

Paprika builds it as one compilation unit from `paprika_mldsa44.c`, with the
settings in `paprika_mldsa44_config.h`: ML-DSA-44 only, portable C only (the
assembly backends are not compiled), and every mldsa-native symbol private to
that file.

To update: check out a newer release tag inside `mldsa-native/`, update the
release and commit above, run `swift test`, and commit the new submodule
pointer. The tests check the code against OpenSSH's `ssh-keygen` when one with
`ssh-mldsa44-ed25519` support is installed.
