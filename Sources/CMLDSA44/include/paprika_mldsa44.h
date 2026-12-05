/* ML-DSA-44 (FIPS 204) for Paprika's ssh-mldsa44-ed25519 keys.
 * A thin wrapper around the mldsa-native submodule; see ../VENDORED.md. */
#ifndef PAPRIKA_MLDSA44_H
#define PAPRIKA_MLDSA44_H

#include <stddef.h>
#include <stdint.h>

#define PAPRIKA_MLDSA44_SEED_BYTES 32
#define PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES 1312
#define PAPRIKA_MLDSA44_SIGNATURE_BYTES 2420

/* Every function returns 0 on success and non-zero on failure. */

/* Derive the public key from a 32-byte seed. */
int paprika_mldsa44_public_key(
    uint8_t public_key[PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t seed[PAPRIKA_MLDSA44_SEED_BYTES]);

/* Sign `message` with the key derived from `seed`. `context` is the FIPS 204
 * context string, at most 255 bytes. The expanded private key is wiped
 * before returning; wiping `seed` is the caller's job. */
int paprika_mldsa44_sign(
    uint8_t signature[PAPRIKA_MLDSA44_SIGNATURE_BYTES],
    const uint8_t *message, size_t message_len,
    const uint8_t *context, size_t context_len,
    const uint8_t seed[PAPRIKA_MLDSA44_SEED_BYTES]);

/* Check `signature` over `message` and `context`. */
int paprika_mldsa44_verify(
    const uint8_t signature[PAPRIKA_MLDSA44_SIGNATURE_BYTES],
    const uint8_t *message, size_t message_len,
    const uint8_t *context, size_t context_len,
    const uint8_t public_key[PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES]);

#endif /* PAPRIKA_MLDSA44_H */
