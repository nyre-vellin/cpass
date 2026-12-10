#ifndef SSS_H
#define SSS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SSS_SECRET_LEN    32U
#define SSS_MIN_THRESHOLD 2U
#define SSS_MAX_SHARES    16U
#define SSS_SHARE_STR_MAX 128U

typedef struct {
    uint8_t threshold;
    uint8_t total;
    uint8_t index;
    uint8_t data[SSS_SECRET_LEN];
} SssShare;

/* Constant-time GF(2^8) primitives (0x11B AES/Shamir polynomial) */
uint8_t sss_gf256_mul(uint8_t a, uint8_t b);
uint8_t sss_gf256_inv(uint8_t a);

/* Splits a 32-byte secret into N shares requiring M shares (2 <= M <= N <= 16) */
bool sss_split(const uint8_t secret[SSS_SECRET_LEN],
               uint8_t threshold,
               uint8_t total,
               SssShare *out_shares);

/* Reconstructs a 32-byte secret from M..N distinct shares via Lagrange interpolation at x=0 */
bool sss_combine(const SssShare *shares,
                 size_t share_count,
                 uint8_t out_secret[SSS_SECRET_LEN]);

/* Encodes/decodes printable grouped Base32 shares with BLAKE2b checksum ("LOCKFAST-S1-...") */
bool sss_share_encode(const SssShare *share, char *out_str, size_t out_cap);
bool sss_share_decode(const char *str, SssShare *out_share);

/* Encodes/decodes printable 1-of-1 recovery keys with BLAKE2b checksum ("LOCKFAST-R1-...") */
bool sss_recovery_key_encode(const uint8_t key[SSS_SECRET_LEN],
                             char *out_str,
                             size_t out_cap);
bool sss_recovery_key_decode(const char *str, uint8_t out_key[SSS_SECRET_LEN]);

#endif /* SSS_H */
