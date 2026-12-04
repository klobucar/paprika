/* Paprika's build settings for the mldsa-native submodule. See VENDORED.md. */
#ifndef PAPRIKA_MLDSA44_CONFIG_H
#define PAPRIKA_MLDSA44_CONFIG_H

/* ML-DSA-44 is the parameter set ssh-mldsa44-ed25519 uses. */
#define MLD_CONFIG_PARAMETER_SET 44

/* One compilation unit, so nothing from mldsa-native needs to be visible
 * outside paprika_mldsa44.c. */
#define MLD_CONFIG_NAMESPACE_PREFIX paprika_mld
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static

/* Signing is hedged (FIPS 204 default): each signature mixes in fresh
 * randomness from the system generator. */
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stdint.h>
#include <stdlib.h>
#include "mldsa-native/mldsa/src/sys.h"
static MLD_INLINE int mld_randombytes(uint8_t *ptr, size_t len)
{
  arc4random_buf(ptr, len);
  return 0;
}
#endif

#endif /* PAPRIKA_MLDSA44_CONFIG_H */
