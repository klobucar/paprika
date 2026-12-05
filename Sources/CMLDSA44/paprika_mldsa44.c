/* Builds the mldsa-native submodule as a single compilation unit and exposes
 * the three operations Paprika needs. See VENDORED.md. */
#if !__has_include("mldsa-native/mldsa/mldsa_native.h")
#error "mldsa-native is missing. Run: git submodule update --init"
#endif
#define MLD_CONFIG_FILE "paprika_mldsa44_config.h"
#include "mldsa-native/mldsa/mldsa_native.h"

#include <string.h>

#include "include/paprika_mldsa44.h"

/* Checked here because mldsa_native.c undefines its size macros at the end. */
_Static_assert(PAPRIKA_MLDSA44_SEED_BYTES == MLDSA_SEEDBYTES, "seed size");
_Static_assert(PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES == MLDSA44_PUBLICKEYBYTES, "public key size");
_Static_assert(PAPRIKA_MLDSA44_SIGNATURE_BYTES == MLDSA44_BYTES, "signature size");
enum { SECRET_KEY_BYTES = MLDSA44_SECRETKEYBYTES };

#include "mldsa-native/mldsa/mldsa_native.c"

int paprika_mldsa44_public_key(
    uint8_t public_key[PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t seed[PAPRIKA_MLDSA44_SEED_BYTES])
{
  uint8_t sk[SECRET_KEY_BYTES];
  int rc = paprika_mld_keypair_internal(public_key, sk, seed);
  memset_s(sk, sizeof sk, 0, sizeof sk);
  return rc;
}

int paprika_mldsa44_sign(
    uint8_t signature[PAPRIKA_MLDSA44_SIGNATURE_BYTES],
    const uint8_t *message, size_t message_len,
    const uint8_t *context, size_t context_len,
    const uint8_t seed[PAPRIKA_MLDSA44_SEED_BYTES])
{
  uint8_t pk[PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES];
  uint8_t sk[SECRET_KEY_BYTES];
  int rc = paprika_mld_keypair_internal(pk, sk, seed);
  if (rc == 0)
  {
    rc = paprika_mld_signature(signature, message, message_len, context,
                               context_len, sk);
  }
  memset_s(sk, sizeof sk, 0, sizeof sk);
  if (rc != 0)
  {
    memset_s(signature, PAPRIKA_MLDSA44_SIGNATURE_BYTES, 0,
             PAPRIKA_MLDSA44_SIGNATURE_BYTES);
  }
  return rc;
}

int paprika_mldsa44_verify(
    const uint8_t signature[PAPRIKA_MLDSA44_SIGNATURE_BYTES],
    const uint8_t *message, size_t message_len,
    const uint8_t *context, size_t context_len,
    const uint8_t public_key[PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES])
{
  return paprika_mld_verify(signature, message, message_len, context,
                            context_len, public_key);
}
