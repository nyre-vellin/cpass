#include "sss.h"
#include "crypto.h"
#include "runtime.h"
#include <sodium.h>
#include <string.h>

#define SSS_SHARE_MAGIC   "LFS1"
#define SSS_RECOV_MAGIC   "LFR1"
#define SSS_SHARE_RAW_LEN 44U
#define SSS_RECOV_RAW_LEN 40U
#define SSS_CSUM_LEN      4U

static uint8_t gf256_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0U;
    for (unsigned int i = 0U; i < 8U; i++) {
        uint8_t mask = (uint8_t)(0U - (unsigned int)(b & 1U));
        p ^= (uint8_t)(a & mask);
        uint8_t hi_mask = (uint8_t)(0U - (unsigned int)((a >> 7) & 1U));
        a = (uint8_t)(a << 1);
        a ^= (uint8_t)(0x1BU & hi_mask);
        b = (uint8_t)(b >> 1);
    }
    return p;
}

static uint8_t gf256_inv(uint8_t a) {
    uint8_t a2   = gf256_mul(a, a);
    uint8_t a4   = gf256_mul(a2, a2);
    uint8_t a8   = gf256_mul(a4, a4);
    uint8_t a16  = gf256_mul(a8, a8);
    uint8_t a32  = gf256_mul(a16, a16);
    uint8_t a64  = gf256_mul(a32, a32);
    uint8_t a128 = gf256_mul(a64, a64);

    uint8_t r = gf256_mul(a2, a4);
    r = gf256_mul(r, a8);
    r = gf256_mul(r, a16);
    r = gf256_mul(r, a32);
    r = gf256_mul(r, a64);
    r = gf256_mul(r, a128);
    return r;
}

uint8_t sss_gf256_mul(uint8_t a, uint8_t b) {
    return gf256_mul(a, b);
}

uint8_t sss_gf256_inv(uint8_t a) {
    return gf256_inv(a);
}

bool sss_split(const uint8_t secret[SSS_SECRET_LEN],
               uint8_t threshold,
               uint8_t total,
               SssShare *out_shares) {
    if (!secret || !out_shares ||
        threshold < SSS_MIN_THRESHOLD ||
        threshold > total ||
        total > SSS_MAX_SHARES) {
        return false;
    }

    uint8_t *coeffs = sodium_malloc(SSS_MAX_SHARES);
    if (!coeffs) {
        return false;
    }
    memset(coeffs, 0, SSS_MAX_SHARES);

    for (unsigned int x = 1U; x <= (unsigned int)total; x++) {
        memset(&out_shares[x - 1U], 0, sizeof(out_shares[x - 1U]));
        out_shares[x - 1U].threshold = threshold;
        out_shares[x - 1U].total = total;
        out_shares[x - 1U].index = (uint8_t)x;
    }

    for (size_t b = 0U; b < SSS_SECRET_LEN; b++) {
        coeffs[0] = secret[b];
        randombytes_buf(&coeffs[1], (size_t)threshold - 1U);

        for (unsigned int x = 1U; x <= (unsigned int)total; x++) {
            size_t deg = (size_t)threshold - 1U;
            uint8_t y = coeffs[deg];
            while (deg > 0U) {
                deg--;
                y = (uint8_t)(gf256_mul(y, (uint8_t)x) ^ coeffs[deg]);
            }
            out_shares[x - 1U].data[b] = y;
        }
        crypto_wipe(coeffs, SSS_MAX_SHARES);
    }

    lockfast_secret_free(coeffs);
    return true;
}

bool sss_combine(const SssShare *shares,
                 size_t share_count,
                 uint8_t out_secret[SSS_SECRET_LEN]) {
    if (!out_secret) {
        return false;
    }
    crypto_wipe(out_secret, SSS_SECRET_LEN);

    if (!shares || share_count < SSS_MIN_THRESHOLD || share_count > SSS_MAX_SHARES) {
        return false;
    }

    uint8_t t = shares[0].threshold;
    uint8_t n = shares[0].total;
    if (t < SSS_MIN_THRESHOLD || t > n || n > SSS_MAX_SHARES || share_count < (size_t)t) {
        return false;
    }

    uint32_t seen = 0U;
    for (size_t i = 0U; i < share_count; i++) {
        if (shares[i].threshold != t || shares[i].total != n ||
            shares[i].index < 1U || shares[i].index > n) {
            return false;
        }
        uint32_t bit = UINT32_C(1) << (unsigned int)(shares[i].index - 1U);
        if ((seen & bit) != 0U) {
            return false;
        }
        seen |= bit;
    }

    uint8_t lambda[SSS_MAX_SHARES];
    memset(lambda, 0, sizeof(lambda));
    for (size_t i = 0U; i < (size_t)t; i++) {
        uint8_t xi = shares[i].index;
        uint8_t num = 1U;
        uint8_t den = 1U;
        for (size_t j = 0U; j < (size_t)t; j++) {
            if (i == j) {
                continue;
            }
            uint8_t xj = shares[j].index;
            num = gf256_mul(num, xj);
            den = gf256_mul(den, (uint8_t)(xi ^ xj));
        }
        lambda[i] = gf256_mul(num, gf256_inv(den));
    }

    for (size_t b = 0U; b < SSS_SECRET_LEN; b++) {
        uint8_t acc = 0U;
        for (size_t i = 0U; i < (size_t)t; i++) {
            acc ^= gf256_mul(shares[i].data[b], lambda[i]);
        }
        out_secret[b] = acc;
    }

    crypto_wipe(lambda, sizeof(lambda));
    return true;
}

static bool b32_encode_grouped(const char *prefix,
                               const uint8_t *raw,
                               size_t raw_len,
                               char *out_str,
                               size_t out_cap) {
    static const char B32_ALPH[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if (!prefix || !raw || !out_str || out_cap == 0U) {
        return false;
    }

    size_t pfx_len = strlen(prefix);
    size_t pos = 0U;
    if (pfx_len >= out_cap) {
        return false;
    }
    memcpy(out_str, prefix, pfx_len);
    pos = pfx_len;

    uint32_t acc = 0U;
    unsigned int bits = 0U;
    size_t grp_chars = 0U;

    for (size_t i = 0U; i < raw_len; i++) {
        acc = (acc << 8) | (uint32_t)raw[i];
        bits += 8U;
        while (bits >= 5U) {
            bits -= 5U;
            if (grp_chars == 4U) {
                if (pos + 1U >= out_cap) {
                    crypto_wipe(out_str, out_cap);
                    return false;
                }
                out_str[pos++] = '-';
                grp_chars = 0U;
            }
            if (pos + 1U >= out_cap) {
                crypto_wipe(out_str, out_cap);
                return false;
            }
            out_str[pos++] = B32_ALPH[(acc >> bits) & 0x1FU];
            grp_chars++;
        }
    }

    if (bits > 0U) {
        if (grp_chars == 4U) {
            if (pos + 1U >= out_cap) {
                crypto_wipe(out_str, out_cap);
                return false;
            }
            out_str[pos++] = '-';
        }
        if (pos + 1U >= out_cap) {
            crypto_wipe(out_str, out_cap);
            return false;
        }
        out_str[pos++] = B32_ALPH[(acc << (5U - bits)) & 0x1FU];
    }

    out_str[pos] = '\0';
    return true;
}

static int b32_val(char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return (int)(ch - 'A');
    }
    if (ch >= '2' && ch <= '7') {
        return (int)(26 + (ch - '2'));
    }
    return -1;
}

static bool b32_decode_prefixed(const char *str,
                                const char *norm_prefix,
                                size_t expected_raw_len,
                                uint8_t *out_raw) {
    if (!str || !norm_prefix || !out_raw) {
        return false;
    }

    char clean[SSS_SHARE_STR_MAX * 2U];
    size_t clen = 0U;
    for (size_t i = 0U; str[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)str[i];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-') {
            continue;
        }
        if (ch >= 'a' && ch <= 'z') {
            ch = (unsigned char)(ch - ('a' - 'A'));
        }
        if (clen + 1U >= sizeof(clean)) {
            crypto_wipe(clean, sizeof(clean));
            return false;
        }
        clean[clen++] = (char)ch;
    }
    clean[clen] = '\0';

    size_t pfx_len = strlen(norm_prefix);
    size_t expected_b32_len = (expected_raw_len * 8U + 4U) / 5U;
    if (clen != pfx_len + expected_b32_len || memcmp(clean, norm_prefix, pfx_len) != 0) {
        crypto_wipe(clean, sizeof(clean));
        return false;
    }

    const char *b32 = clean + pfx_len;
    uint32_t acc = 0U;
    unsigned int bits = 0U;
    size_t out_pos = 0U;
    bool ok = true;

    for (size_t i = 0U; i < expected_b32_len; i++) {
        int v = b32_val(b32[i]);
        if (v < 0) {
            ok = false;
            break;
        }
        acc = (acc << 5) | (uint32_t)v;
        bits += 5U;
        if (bits >= 8U) {
            bits -= 8U;
            if (out_pos >= expected_raw_len) {
                ok = false;
                break;
            }
            out_raw[out_pos++] = (uint8_t)((acc >> bits) & 0xFFU);
        }
    }

    if (ok && (out_pos != expected_raw_len ||
               (bits > 0U && (acc & ((UINT32_C(1) << bits) - 1U)) != 0U))) {
        ok = false;
    }

    crypto_wipe(clean, sizeof(clean));
    if (!ok) {
        crypto_wipe(out_raw, expected_raw_len);
    }
    return ok;
}

bool sss_share_encode(const SssShare *share, char *out_str, size_t out_cap) {
    if (!share || !out_str ||
        share->threshold < SSS_MIN_THRESHOLD ||
        share->threshold > share->total ||
        share->total > SSS_MAX_SHARES ||
        share->index < 1U ||
        share->index > share->total) {
        return false;
    }

    uint8_t raw[SSS_SHARE_RAW_LEN];
    uint8_t hash[crypto_generichash_BYTES];
    memcpy(raw, SSS_SHARE_MAGIC, 4U);
    raw[4] = share->threshold;
    raw[5] = share->total;
    raw[6] = share->index;
    raw[7] = 0U;
    memcpy(raw + 8U, share->data, SSS_SECRET_LEN);

    bool ok = (crypto_generichash_blake2b(hash,
                                          crypto_generichash_BYTES,
                                          raw,
                                          SSS_SHARE_RAW_LEN - SSS_CSUM_LEN,
                                          NULL,
                                          0U) == 0);
    if (ok) {
        memcpy(raw + SSS_SHARE_RAW_LEN - SSS_CSUM_LEN, hash, SSS_CSUM_LEN);
        ok = b32_encode_grouped("LOCKFAST-S1-", raw, sizeof(raw), out_str, out_cap);
    }

    crypto_wipe(hash, sizeof(hash));
    crypto_wipe(raw, sizeof(raw));
    return ok;
}

bool sss_share_decode(const char *str, SssShare *out_share) {
    if (!out_share) {
        return false;
    }
    crypto_wipe(out_share, sizeof(*out_share));
    if (!str) {
        return false;
    }

    uint8_t raw[SSS_SHARE_RAW_LEN];
    uint8_t hash[crypto_generichash_BYTES];
    bool ok = b32_decode_prefixed(str, "LOCKFASTS1", sizeof(raw), raw) &&
              memcmp(raw, SSS_SHARE_MAGIC, 4U) == 0 &&
              raw[7] == 0U &&
              raw[4] >= SSS_MIN_THRESHOLD &&
              raw[4] <= raw[5] &&
              raw[5] <= SSS_MAX_SHARES &&
              raw[6] >= 1U &&
              raw[6] <= raw[5] &&
              crypto_generichash_blake2b(hash,
                                         crypto_generichash_BYTES,
                                         raw,
                                         SSS_SHARE_RAW_LEN - SSS_CSUM_LEN,
                                         NULL,
                                         0U) == 0 &&
              sodium_memcmp(raw + SSS_SHARE_RAW_LEN - SSS_CSUM_LEN, hash, SSS_CSUM_LEN) == 0;

    if (ok) {
        out_share->threshold = raw[4];
        out_share->total = raw[5];
        out_share->index = raw[6];
        memcpy(out_share->data, raw + 8U, SSS_SECRET_LEN);
    }

    crypto_wipe(hash, sizeof(hash));
    crypto_wipe(raw, sizeof(raw));
    return ok;
}

bool sss_recovery_key_encode(const uint8_t key[SSS_SECRET_LEN],
                             char *out_str,
                             size_t out_cap) {
    if (!key || !out_str) {
        return false;
    }

    uint8_t raw[SSS_RECOV_RAW_LEN];
    uint8_t hash[crypto_generichash_BYTES];
    memcpy(raw, SSS_RECOV_MAGIC, 4U);
    memcpy(raw + 4U, key, SSS_SECRET_LEN);

    bool ok = (crypto_generichash_blake2b(hash,
                                          crypto_generichash_BYTES,
                                          raw,
                                          SSS_RECOV_RAW_LEN - SSS_CSUM_LEN,
                                          NULL,
                                          0U) == 0);
    if (ok) {
        memcpy(raw + SSS_RECOV_RAW_LEN - SSS_CSUM_LEN, hash, SSS_CSUM_LEN);
        ok = b32_encode_grouped("LOCKFAST-R1-", raw, sizeof(raw), out_str, out_cap);
    }

    crypto_wipe(hash, sizeof(hash));
    crypto_wipe(raw, sizeof(raw));
    return ok;
}

bool sss_recovery_key_decode(const char *str, uint8_t out_key[SSS_SECRET_LEN]) {
    if (!out_key) {
        return false;
    }
    crypto_wipe(out_key, SSS_SECRET_LEN);
    if (!str) {
        return false;
    }

    uint8_t raw[SSS_RECOV_RAW_LEN];
    uint8_t hash[crypto_generichash_BYTES];
    bool ok = b32_decode_prefixed(str, "LOCKFASTR1", sizeof(raw), raw) &&
              memcmp(raw, SSS_RECOV_MAGIC, 4U) == 0 &&
              crypto_generichash_blake2b(hash,
                                         crypto_generichash_BYTES,
                                         raw,
                                         SSS_RECOV_RAW_LEN - SSS_CSUM_LEN,
                                         NULL,
                                         0U) == 0 &&
              sodium_memcmp(raw + SSS_RECOV_RAW_LEN - SSS_CSUM_LEN, hash, SSS_CSUM_LEN) == 0;

    if (ok) {
        memcpy(out_key, raw + 4U, SSS_SECRET_LEN);
    }

    crypto_wipe(hash, sizeof(hash));
    crypto_wipe(raw, sizeof(raw));
    return ok;
}
