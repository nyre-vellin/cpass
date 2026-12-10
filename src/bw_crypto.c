#include "bw_crypto.h"
#include "crypto.h"
#include "runtime.h"
#include <sodium.h>
#include <stdlib.h>
#include <string.h>

#define AES_BLOCK_LEN           16U
#define AES256_RK_BYTES         240U
#define AES256_ROUNDS           14U
#define SHA256_DIGEST_LEN       32U
#define BLAKE2B_OUT_MAX         64U
#define ARGON2_BLOCK_U64S       128U
#define ARGON2_BLOCK_BYTES      1024U
#define ARGON2_SYNC_POINTS      4U
#define ARGON2_VERSION_13       0x13U
#define ARGON2_TYPE_ARGON2ID    2U

static void write_le32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static void write_be32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)((val >> 24) & 0xFFU);
    dst[1] = (uint8_t)((val >> 16) & 0xFFU);
    dst[2] = (uint8_t)((val >> 8) & 0xFFU);
    dst[3] = (uint8_t)(val & 0xFFU);
}

static uint64_t read_le64(const uint8_t *src) {
    uint64_t val = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        val |= ((uint64_t)src[i]) << (i * 8U);
    }
    return val;
}

static void write_le64(uint8_t *dst, uint64_t val) {
    for (size_t i = 0U; i < 8U; i++) {
        dst[i] = (uint8_t)((val >> (i * 8U)) & 0xFFU);
    }
}

static uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64U - n));
}

/* ---------------- Strict RFC 4648 Standard Base64 ---------------- */

bool bw_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    if (!out || (in_len > 0U && !in)) {
        return false;
    }
    if (in_len == 0U) {
        if (out_cap < 1U) {
            return false;
        }
        out[0] = '\0';
        if (out_len) {
            *out_len = 0U;
        }
        return true;
    }

    size_t groups = ((in_len - 1U) / 3U) + 1U;
    if (groups > (SIZE_MAX - 1U) / 4U) {
        return false;
    }
    size_t need = groups * 4U;
    if (out_cap < need + 1U) {
        return false;
    }

    size_t i = 0U;
    size_t o = 0U;
    while (i + 3U <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1U] << 8) |
                     (uint32_t)in[i + 2U];
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
        out[o++] = tbl[(v >> 6) & 0x3FU];
        out[o++] = tbl[v & 0x3FU];
        i += 3U;
    }

    size_t rem = in_len - i;
    if (rem == 1U) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1U] << 8);
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
        out[o++] = tbl[(v >> 6) & 0x3FU];
        out[o++] = '=';
    }

    out[o] = '\0';
    if (out_len) {
        *out_len = o;
    }
    return true;
}

static int b64_dec_char(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c - 'A');
    }
    if (c >= 'a' && c <= 'z') {
        return (int)(c - 'a' + 26);
    }
    if (c >= '0' && c <= '9') {
        return (int)(c - '0' + 52);
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

bool bw_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (in_len == 0U) {
        if (out_len) {
            *out_len = 0U;
        }
        return true;
    }
    if (!in || (in_len % 4U) != 0U) {
        return false;
    }

    size_t pad = 0U;
    if (in[in_len - 1U] == '=') {
        pad++;
        if (in[in_len - 2U] == '=') {
            pad++;
        }
    } else if (in[in_len - 2U] == '=') {
        return false;
    }

    size_t max_decoded = (in_len / 4U) * 3U;
    size_t expected = max_decoded - pad;
    if (expected > 0U && (!out || out_cap < expected)) {
        return false;
    }

    size_t o = 0U;
    for (size_t i = 0U; i < in_len; i += 4U) {
        bool is_last = (i + 4U == in_len);
        int v0 = b64_dec_char(in[i]);
        int v1 = b64_dec_char(in[i + 1U]);
        if (v0 < 0 || v1 < 0) {
            crypto_wipe(out, o);
            return false;
        }

        if (is_last && in[i + 2U] == '=') {
            if (in[i + 3U] != '=' || ((uint32_t)v1 & 0x0FU) != 0U) {
                crypto_wipe(out, o);
                return false;
            }
            out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
        } else if (is_last && in[i + 3U] == '=') {
            int v2 = b64_dec_char(in[i + 2U]);
            if (v2 < 0 || ((uint32_t)v2 & 0x03U) != 0U) {
                crypto_wipe(out, o);
                return false;
            }
            out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
            out[o++] = (uint8_t)((((uint32_t)v1 & 0x0FU) << 4) | ((uint32_t)v2 >> 2));
        } else {
            int v2 = b64_dec_char(in[i + 2U]);
            int v3 = b64_dec_char(in[i + 3U]);
            if (v2 < 0 || v3 < 0) {
                crypto_wipe(out, o);
                return false;
            }
            out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
            out[o++] = (uint8_t)((((uint32_t)v1 & 0x0FU) << 4) | ((uint32_t)v2 >> 2));
            out[o++] = (uint8_t)((((uint32_t)v2 & 0x03U) << 6) | (uint32_t)v3);
        }
    }

    if (out_len) {
        *out_len = o;
    }
    return true;
}

/* ---------------- FIPS 197 AES-256 + CBC + Constant-Time PKCS#7 ---------------- */

static const uint8_t AES_SBOX[256] = {
    0x63U, 0x7CU, 0x77U, 0x7BU, 0xF2U, 0x6BU, 0x6FU, 0xC5U, 0x30U, 0x01U, 0x67U, 0x2BU, 0xFEU, 0xD7U, 0xABU, 0x76U,
    0xCAU, 0x82U, 0xC9U, 0x7DU, 0xFAU, 0x59U, 0x47U, 0xF0U, 0xADU, 0xD4U, 0xA2U, 0xAFU, 0x9CU, 0xA4U, 0x72U, 0xC0U,
    0xB7U, 0xFDU, 0x93U, 0x26U, 0x36U, 0x3FU, 0xF7U, 0xCCU, 0x34U, 0xA5U, 0xE5U, 0xF1U, 0x71U, 0xD8U, 0x31U, 0x15U,
    0x04U, 0xC7U, 0x23U, 0xC3U, 0x18U, 0x96U, 0x05U, 0x9AU, 0x07U, 0x12U, 0x80U, 0xE2U, 0xEBU, 0x27U, 0xB2U, 0x75U,
    0x09U, 0x83U, 0x2CU, 0x1AU, 0x1BU, 0x6EU, 0x5AU, 0xA0U, 0x52U, 0x3BU, 0xD6U, 0xB3U, 0x29U, 0xE3U, 0x2FU, 0x84U,
    0x53U, 0xD1U, 0x00U, 0xEDU, 0x20U, 0xFCU, 0xB1U, 0x5BU, 0x6AU, 0xCBU, 0xBEU, 0x39U, 0x4AU, 0x4CU, 0x58U, 0xCFU,
    0xD0U, 0xEFU, 0xAAU, 0xFBU, 0x43U, 0x4DU, 0x33U, 0x85U, 0x45U, 0xF9U, 0x02U, 0x7FU, 0x50U, 0x3CU, 0x9FU, 0xA8U,
    0x51U, 0xA3U, 0x40U, 0x8FU, 0x92U, 0x9DU, 0x38U, 0xF5U, 0xBCU, 0xB6U, 0xDAU, 0x21U, 0x10U, 0xFFU, 0xF3U, 0xD2U,
    0xCDU, 0x0CU, 0x13U, 0xECU, 0x5FU, 0x97U, 0x44U, 0x17U, 0xC4U, 0xA7U, 0x7EU, 0x3DU, 0x64U, 0x5DU, 0x19U, 0x73U,
    0x60U, 0x81U, 0x4FU, 0xDCU, 0x22U, 0x2AU, 0x90U, 0x88U, 0x46U, 0xEEU, 0xB8U, 0x14U, 0xDEU, 0x5EU, 0x0BU, 0xDBU,
    0xE0U, 0x32U, 0x3AU, 0x0AU, 0x49U, 0x06U, 0x24U, 0x5CU, 0xC2U, 0xD3U, 0xACU, 0x62U, 0x91U, 0x95U, 0xE4U, 0x79U,
    0xE7U, 0xC8U, 0x37U, 0x6DU, 0x8DU, 0xD5U, 0x4EU, 0xA9U, 0x6CU, 0x56U, 0xF4U, 0xEAU, 0x65U, 0x7AU, 0xAEU, 0x08U,
    0xBAU, 0x78U, 0x25U, 0x2EU, 0x1CU, 0xA6U, 0xB4U, 0xC6U, 0xE8U, 0xDDU, 0x74U, 0x1FU, 0x4BU, 0xBDU, 0x8BU, 0x8AU,
    0x70U, 0x3EU, 0xB5U, 0x66U, 0x48U, 0x03U, 0xF6U, 0x0EU, 0x61U, 0x35U, 0x57U, 0xB9U, 0x86U, 0xC1U, 0x1DU, 0x9EU,
    0xE1U, 0xF8U, 0x98U, 0x11U, 0x69U, 0xD9U, 0x8EU, 0x94U, 0x9BU, 0x1EU, 0x87U, 0xE9U, 0xCEU, 0x55U, 0x28U, 0xDFU,
    0x8CU, 0xA1U, 0x89U, 0x0DU, 0xBFU, 0xE6U, 0x42U, 0x68U, 0x41U, 0x99U, 0x2DU, 0x0FU, 0xB0U, 0x54U, 0xBBU, 0x16U
};

static const uint8_t AES_INV_SBOX[256] = {
    0x52U, 0x09U, 0x6AU, 0xD5U, 0x30U, 0x36U, 0xA5U, 0x38U, 0xBFU, 0x40U, 0xA3U, 0x9EU, 0x81U, 0xF3U, 0xD7U, 0xFBU,
    0x7CU, 0xE3U, 0x39U, 0x82U, 0x9BU, 0x2FU, 0xFFU, 0x87U, 0x34U, 0x8EU, 0x43U, 0x44U, 0xC4U, 0xDEU, 0xE9U, 0xCBU,
    0x54U, 0x7BU, 0x94U, 0x32U, 0xA6U, 0xC2U, 0x23U, 0x3DU, 0xEEU, 0x4CU, 0x95U, 0x0BU, 0x42U, 0xFAU, 0xC3U, 0x4EU,
    0x08U, 0x2EU, 0xA1U, 0x66U, 0x28U, 0xD9U, 0x24U, 0xB2U, 0x76U, 0x5BU, 0xA2U, 0x49U, 0x6DU, 0x8BU, 0xD1U, 0x25U,
    0x72U, 0xF8U, 0xF6U, 0x64U, 0x86U, 0x68U, 0x98U, 0x16U, 0xD4U, 0xA4U, 0x5CU, 0xCCU, 0x5DU, 0x65U, 0xB6U, 0x92U,
    0x6CU, 0x70U, 0x48U, 0x50U, 0xFDU, 0xEDU, 0xB9U, 0xDAU, 0x5EU, 0x15U, 0x46U, 0x57U, 0xA7U, 0x8DU, 0x9DU, 0x84U,
    0x90U, 0xD8U, 0xABU, 0x00U, 0x8CU, 0xBCU, 0xD3U, 0x0AU, 0xF7U, 0xE4U, 0x58U, 0x05U, 0xB8U, 0xB3U, 0x45U, 0x06U,
    0xD0U, 0x2CU, 0x1EU, 0x8FU, 0xCAU, 0x3FU, 0x0FU, 0x02U, 0xC1U, 0xAFU, 0xBDU, 0x03U, 0x01U, 0x13U, 0x8AU, 0x6BU,
    0x3AU, 0x91U, 0x11U, 0x41U, 0x4FU, 0x67U, 0xDCU, 0xEAU, 0x97U, 0xF2U, 0xCFU, 0xCEU, 0xF0U, 0xB4U, 0xE6U, 0x73U,
    0x96U, 0xACU, 0x74U, 0x22U, 0xE7U, 0xADU, 0x35U, 0x85U, 0xE2U, 0xF9U, 0x37U, 0xE8U, 0x1CU, 0x75U, 0xDFU, 0x6EU,
    0x47U, 0xF1U, 0x1AU, 0x71U, 0x1DU, 0x29U, 0xC5U, 0x89U, 0x6FU, 0xB7U, 0x62U, 0x0EU, 0xAAU, 0x18U, 0xBEU, 0x1BU,
    0xFCU, 0x56U, 0x3EU, 0x4BU, 0xC6U, 0xD2U, 0x79U, 0x20U, 0x9AU, 0xDBU, 0xC0U, 0xFEU, 0x78U, 0xCDU, 0x5AU, 0xF4U,
    0x1FU, 0xDDU, 0xA8U, 0x33U, 0x88U, 0x07U, 0xC7U, 0x31U, 0xB1U, 0x12U, 0x10U, 0x59U, 0x27U, 0x80U, 0xECU, 0x5FU,
    0x60U, 0x51U, 0x7FU, 0xA9U, 0x19U, 0xB5U, 0x4AU, 0x0DU, 0x2DU, 0xE5U, 0x7AU, 0x9FU, 0x93U, 0xC9U, 0x9CU, 0xEFU,
    0xA0U, 0xE0U, 0x3BU, 0x4DU, 0xAEU, 0x2AU, 0xF5U, 0xB0U, 0xC8U, 0xEBU, 0xBBU, 0x3CU, 0x83U, 0x53U, 0x99U, 0x61U,
    0x17U, 0x2BU, 0x04U, 0x7EU, 0xBAU, 0x77U, 0xD6U, 0x26U, 0xE1U, 0x69U, 0x14U, 0x63U, 0x55U, 0x21U, 0x0CU, 0x7DU
};

static uint8_t gf_xtime(uint8_t x) {
    return (uint8_t)((uint32_t)(x << 1) ^ (((x >> 7) & 1U) * 0x1BU));
}

static uint8_t gf_mul9(uint8_t a) {
    uint8_t a2 = gf_xtime(a);
    uint8_t a4 = gf_xtime(a2);
    uint8_t a8 = gf_xtime(a4);
    return (uint8_t)(a8 ^ a);
}

static uint8_t gf_mul11(uint8_t a) {
    uint8_t a2 = gf_xtime(a);
    uint8_t a4 = gf_xtime(a2);
    uint8_t a8 = gf_xtime(a4);
    return (uint8_t)(a8 ^ a2 ^ a);
}

static uint8_t gf_mul13(uint8_t a) {
    uint8_t a2 = gf_xtime(a);
    uint8_t a4 = gf_xtime(a2);
    uint8_t a8 = gf_xtime(a4);
    return (uint8_t)(a8 ^ a4 ^ a);
}

static uint8_t gf_mul14(uint8_t a) {
    uint8_t a2 = gf_xtime(a);
    uint8_t a4 = gf_xtime(a2);
    uint8_t a8 = gf_xtime(a4);
    return (uint8_t)(a8 ^ a4 ^ a2);
}

static void aes256_expand_key(const uint8_t key[BW_KEY_LEN], uint8_t rk[AES256_RK_BYTES]) {
    static const uint8_t rcon[8] = {0x00U, 0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x20U, 0x40U};
    memcpy(rk, key, BW_KEY_LEN);

    for (size_t i = 8U; i < 60U; i++) {
        size_t pos = i * 4U;
        uint8_t tmp[4];
        tmp[0] = rk[pos - 4U];
        tmp[1] = rk[pos - 3U];
        tmp[2] = rk[pos - 2U];
        tmp[3] = rk[pos - 1U];

        if ((i % 8U) == 0U) {
            uint8_t rot0 = tmp[0];
            tmp[0] = AES_SBOX[tmp[1]] ^ rcon[i / 8U];
            tmp[1] = AES_SBOX[tmp[2]];
            tmp[2] = AES_SBOX[tmp[3]];
            tmp[3] = AES_SBOX[rot0];
        } else if ((i % 8U) == 4U) {
            tmp[0] = AES_SBOX[tmp[0]];
            tmp[1] = AES_SBOX[tmp[1]];
            tmp[2] = AES_SBOX[tmp[2]];
            tmp[3] = AES_SBOX[tmp[3]];
        }

        rk[pos + 0U] = (uint8_t)(rk[pos - 32U + 0U] ^ tmp[0]);
        rk[pos + 1U] = (uint8_t)(rk[pos - 32U + 1U] ^ tmp[1]);
        rk[pos + 2U] = (uint8_t)(rk[pos - 32U + 2U] ^ tmp[2]);
        rk[pos + 3U] = (uint8_t)(rk[pos - 32U + 3U] ^ tmp[3]);
    }
}

static void aes_add_round_key(uint8_t state[AES_BLOCK_LEN], const uint8_t rk[AES_BLOCK_LEN]) {
    for (size_t i = 0U; i < AES_BLOCK_LEN; i++) {
        state[i] ^= rk[i];
    }
}

static void aes_sub_bytes(uint8_t state[AES_BLOCK_LEN]) {
    for (size_t i = 0U; i < AES_BLOCK_LEN; i++) {
        state[i] = AES_SBOX[state[i]];
    }
}

static void aes_inv_sub_bytes(uint8_t state[AES_BLOCK_LEN]) {
    for (size_t i = 0U; i < AES_BLOCK_LEN; i++) {
        state[i] = AES_INV_SBOX[state[i]];
    }
}

static void aes_shift_rows(uint8_t s[AES_BLOCK_LEN]) {
    uint8_t t;
    t = s[1];  s[1]  = s[5];  s[5]  = s[9];  s[9]  = s[13]; s[13] = t;
    t = s[2];  s[2]  = s[10]; s[10] = t;
    t = s[6];  s[6]  = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7]  = s[3];  s[3]  = t;
}

static void aes_inv_shift_rows(uint8_t s[AES_BLOCK_LEN]) {
    uint8_t t;
    t = s[13]; s[13] = s[9];  s[9]  = s[5];  s[5]  = s[1];  s[1]  = t;
    t = s[2];  s[2]  = s[10]; s[10] = t;
    t = s[6];  s[6]  = s[14]; s[14] = t;
    t = s[3];  s[3]  = s[7];  s[7]  = s[11]; s[11] = s[15]; s[15] = t;
}

static void aes_mix_columns(uint8_t s[AES_BLOCK_LEN]) {
    for (size_t c = 0U; c < 4U; c++) {
        size_t i = c * 4U;
        uint8_t s0 = s[i + 0U];
        uint8_t s1 = s[i + 1U];
        uint8_t s2 = s[i + 2U];
        uint8_t s3 = s[i + 3U];
        uint8_t t = (uint8_t)(s0 ^ s1 ^ s2 ^ s3);
        s[i + 0U] = (uint8_t)(s0 ^ t ^ gf_xtime((uint8_t)(s0 ^ s1)));
        s[i + 1U] = (uint8_t)(s1 ^ t ^ gf_xtime((uint8_t)(s1 ^ s2)));
        s[i + 2U] = (uint8_t)(s2 ^ t ^ gf_xtime((uint8_t)(s2 ^ s3)));
        s[i + 3U] = (uint8_t)(s3 ^ t ^ gf_xtime((uint8_t)(s3 ^ s0)));
    }
}

static void aes_inv_mix_columns(uint8_t s[AES_BLOCK_LEN]) {
    for (size_t c = 0U; c < 4U; c++) {
        size_t i = c * 4U;
        uint8_t s0 = s[i + 0U];
        uint8_t s1 = s[i + 1U];
        uint8_t s2 = s[i + 2U];
        uint8_t s3 = s[i + 3U];
        s[i + 0U] = (uint8_t)(gf_mul14(s0) ^ gf_mul11(s1) ^ gf_mul13(s2) ^ gf_mul9(s3));
        s[i + 1U] = (uint8_t)(gf_mul9(s0)  ^ gf_mul14(s1) ^ gf_mul11(s2) ^ gf_mul13(s3));
        s[i + 2U] = (uint8_t)(gf_mul13(s0) ^ gf_mul9(s1)  ^ gf_mul14(s2) ^ gf_mul11(s3));
        s[i + 3U] = (uint8_t)(gf_mul11(s0) ^ gf_mul13(s1) ^ gf_mul9(s2)  ^ gf_mul14(s3));
    }
}

static void aes256_encrypt_block(const uint8_t rk[AES256_RK_BYTES], uint8_t state[AES_BLOCK_LEN]) {
    aes_add_round_key(state, rk);
    for (size_t round = 1U; round < AES256_ROUNDS; round++) {
        aes_sub_bytes(state);
        aes_shift_rows(state);
        aes_mix_columns(state);
        aes_add_round_key(state, rk + round * AES_BLOCK_LEN);
    }
    aes_sub_bytes(state);
    aes_shift_rows(state);
    aes_add_round_key(state, rk + AES256_ROUNDS * AES_BLOCK_LEN);
}

static void aes256_decrypt_block(const uint8_t rk[AES256_RK_BYTES], uint8_t state[AES_BLOCK_LEN]) {
    aes_add_round_key(state, rk + AES256_ROUNDS * AES_BLOCK_LEN);
    for (size_t round = AES256_ROUNDS - 1U; round >= 1U; round--) {
        aes_inv_shift_rows(state);
        aes_inv_sub_bytes(state);
        aes_add_round_key(state, rk + round * AES_BLOCK_LEN);
        aes_inv_mix_columns(state);
    }
    aes_inv_shift_rows(state);
    aes_inv_sub_bytes(state);
    aes_add_round_key(state, rk);
}

static uint32_t ct_is_zero_u32(uint32_t x) {
    return 1U ^ ((x | (0U - x)) >> 31);
}

static uint32_t ct_le_u8(uint8_t a, uint8_t b) {
    return ((uint32_t)a - (uint32_t)b - 1U) >> 31;
}

bool bw_aes256_cbc_encrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *pt,
                           size_t pt_len,
                           uint8_t *out_ct,
                           size_t out_cap,
                           size_t *out_ct_len) {
    if (!key || !iv || !out_ct || (pt_len > 0U && !pt)) {
        return false;
    }
    if (pt_len > SIZE_MAX - AES_BLOCK_LEN) {
        return false;
    }
    size_t num_blocks = (pt_len / AES_BLOCK_LEN) + 1U;
    size_t ct_len = num_blocks * AES_BLOCK_LEN;
    if (out_cap < ct_len) {
        return false;
    }

    uint8_t rk[AES256_RK_BYTES];
    aes256_expand_key(key, rk);

    uint8_t prev[AES_BLOCK_LEN];
    memcpy(prev, iv, AES_BLOCK_LEN);

    size_t full_blocks = pt_len / AES_BLOCK_LEN;
    for (size_t b = 0U; b < full_blocks; b++) {
        uint8_t block[AES_BLOCK_LEN];
        const uint8_t *src = pt + (b * AES_BLOCK_LEN);
        for (size_t k = 0U; k < AES_BLOCK_LEN; k++) {
            block[k] = (uint8_t)(src[k] ^ prev[k]);
        }
        aes256_encrypt_block(rk, block);
        memcpy(out_ct + (b * AES_BLOCK_LEN), block, AES_BLOCK_LEN);
        memcpy(prev, block, AES_BLOCK_LEN);
        crypto_wipe(block, sizeof(block));
    }

    size_t rem = pt_len - (full_blocks * AES_BLOCK_LEN);
    uint8_t pad_val = (uint8_t)(AES_BLOCK_LEN - rem);
    uint8_t last_block[AES_BLOCK_LEN];
    for (size_t k = 0U; k < AES_BLOCK_LEN; k++) {
        uint8_t pbyte = (k < rem) ? pt[(full_blocks * AES_BLOCK_LEN) + k] : pad_val;
        last_block[k] = (uint8_t)(pbyte ^ prev[k]);
    }
    aes256_encrypt_block(rk, last_block);
    memcpy(out_ct + (full_blocks * AES_BLOCK_LEN), last_block, AES_BLOCK_LEN);

    crypto_wipe(last_block, sizeof(last_block));
    crypto_wipe(prev, sizeof(prev));
    crypto_wipe(rk, sizeof(rk));

    if (out_ct_len) {
        *out_ct_len = ct_len;
    }
    return true;
}

bool bw_aes256_cbc_decrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *ct,
                           size_t ct_len,
                           uint8_t *out_pt,
                           size_t out_cap,
                           size_t *out_pt_len) {
    if (!key || !iv || !ct || ct_len < AES_BLOCK_LEN || (ct_len % AES_BLOCK_LEN) != 0U) {
        if (out_pt && out_cap > 0U) {
            crypto_wipe(out_pt, out_cap);
        }
        return false;
    }

    size_t num_blocks = ct_len / AES_BLOCK_LEN;
    size_t prefix_len = (num_blocks - 1U) * AES_BLOCK_LEN;
    if (prefix_len > 0U && (!out_pt || out_cap < prefix_len)) {
        if (out_pt && out_cap > 0U) {
            crypto_wipe(out_pt, out_cap);
        }
        return false;
    }

    uint8_t rk[AES256_RK_BYTES];
    aes256_expand_key(key, rk);

    uint8_t prev[AES_BLOCK_LEN];
    memcpy(prev, iv, AES_BLOCK_LEN);

    for (size_t b = 0U; b + 1U < num_blocks; b++) {
        uint8_t block[AES_BLOCK_LEN];
        const uint8_t *ct_blk = ct + (b * AES_BLOCK_LEN);
        memcpy(block, ct_blk, AES_BLOCK_LEN);
        aes256_decrypt_block(rk, block);
        uint8_t *dst = out_pt + (b * AES_BLOCK_LEN);
        for (size_t k = 0U; k < AES_BLOCK_LEN; k++) {
            dst[k] = (uint8_t)(block[k] ^ prev[k]);
        }
        memcpy(prev, ct_blk, AES_BLOCK_LEN);
        crypto_wipe(block, sizeof(block));
    }

    uint8_t last_block[AES_BLOCK_LEN];
    memcpy(last_block, ct + prefix_len, AES_BLOCK_LEN);
    aes256_decrypt_block(rk, last_block);
    for (size_t k = 0U; k < AES_BLOCK_LEN; k++) {
        last_block[k] ^= prev[k];
    }

    crypto_wipe(prev, sizeof(prev));
    crypto_wipe(rk, sizeof(rk));

    uint8_t pad_len = last_block[AES_BLOCK_LEN - 1U];
    uint32_t bad = ct_is_zero_u32((uint32_t)pad_len) | (1U ^ ct_le_u8(pad_len, (uint8_t)AES_BLOCK_LEN));
    for (size_t i = 0U; i < AES_BLOCK_LEN; i++) {
        uint8_t from_end = (uint8_t)(AES_BLOCK_LEN - i);
        uint32_t in_pad = ct_le_u8(from_end, pad_len);
        uint32_t mismatch = 1U ^ ct_is_zero_u32((uint32_t)(last_block[i] ^ pad_len));
        bad |= in_pad & mismatch;
    }

    if (bad != 0U) {
        crypto_wipe(last_block, sizeof(last_block));
        if (out_pt && out_cap > 0U) {
            crypto_wipe(out_pt, out_cap);
        }
        return false;
    }

    size_t last_keep = AES_BLOCK_LEN - (size_t)pad_len;
    size_t total_pt = prefix_len + last_keep;
    if (total_pt > out_cap || (total_pt > 0U && !out_pt)) {
        crypto_wipe(last_block, sizeof(last_block));
        if (out_pt && out_cap > 0U) {
            crypto_wipe(out_pt, out_cap);
        }
        return false;
    }

    if (last_keep > 0U) {
        memcpy(out_pt + prefix_len, last_block, last_keep);
    }
    crypto_wipe(last_block, sizeof(last_block));

    if (out_pt_len) {
        *out_pt_len = total_pt;
    }
    return true;
}

static bool aes256_cfb128(const uint8_t key[BW_KEY_LEN],
                          const uint8_t iv[BW_IV_LEN],
                          const uint8_t *src,
                          size_t len,
                          uint8_t *dst,
                          bool encrypt) {
    if (!key || !iv || (len > 0U && (!src || !dst))) {
        return false;
    }
    if (len == 0U) {
        return true;
    }

    uint8_t rk[AES256_RK_BYTES];
    uint8_t feedback[AES_BLOCK_LEN];
    uint8_t keystream[AES_BLOCK_LEN];
    aes256_expand_key(key, rk);
    memcpy(feedback, iv, AES_BLOCK_LEN);

    for (size_t off = 0U; off < len; off += AES_BLOCK_LEN) {
        size_t chunk = (len - off < AES_BLOCK_LEN) ? (len - off) : AES_BLOCK_LEN;
        memcpy(keystream, feedback, AES_BLOCK_LEN);
        aes256_encrypt_block(rk, keystream);
        for (size_t k = 0U; k < chunk; k++) {
            uint8_t in_b = src[off + k];
            uint8_t out_b = (uint8_t)(in_b ^ keystream[k]);
            dst[off + k] = out_b;
            feedback[k] = encrypt ? out_b : in_b;
        }
    }

    crypto_wipe(keystream, sizeof(keystream));
    crypto_wipe(feedback, sizeof(feedback));
    crypto_wipe(rk, sizeof(rk));
    return true;
}

bool bw_aes256_cfb_encrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *pt,
                           size_t pt_len,
                           uint8_t *out_ct) {
    return aes256_cfb128(key, iv, pt, pt_len, out_ct, true);
}

bool bw_aes256_cfb_decrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *ct,
                           size_t ct_len,
                           uint8_t *out_pt) {
    return aes256_cfb128(key, iv, ct, ct_len, out_pt, false);
}

/* ---------------- PBKDF2-HMAC-SHA256 ---------------- */

bool bw_pbkdf2_sha256(const uint8_t *password,
                      size_t password_len,
                      const uint8_t *salt,
                      size_t salt_len,
                      uint32_t iterations,
                      uint8_t *out_key,
                      size_t out_len) {
    if (!out_key || out_len == 0U || iterations == 0U ||
        (password_len > 0U && !password) || (salt_len > 0U && !salt)) {
        return false;
    }
    if ((out_len - 1U) / SHA256_DIGEST_LEN + 1U > (size_t)UINT32_MAX) {
        return false;
    }

    static const uint8_t empty_dummy = 0U;
    const uint8_t *pw_ptr = (password_len > 0U) ? password : &empty_dummy;

    crypto_auth_hmacsha256_state base_st;
    if (crypto_auth_hmacsha256_init(&base_st, pw_ptr, password_len) != 0) {
        crypto_wipe(&base_st, sizeof(base_st));
        return false;
    }

    uint8_t u[SHA256_DIGEST_LEN];
    uint8_t t[SHA256_DIGEST_LEN];
    size_t off = 0U;
    uint32_t block_idx = 1U;

    while (off < out_len) {
        crypto_auth_hmacsha256_state st = base_st;
        uint8_t be_blk[4];
        write_be32(be_blk, block_idx);

        if (salt_len > 0U && crypto_auth_hmacsha256_update(&st, salt, salt_len) != 0) {
            crypto_wipe(&st, sizeof(st));
            crypto_wipe(&base_st, sizeof(base_st));
            crypto_wipe(out_key, out_len);
            return false;
        }
        if (crypto_auth_hmacsha256_update(&st, be_blk, sizeof(be_blk)) != 0 ||
            crypto_auth_hmacsha256_final(&st, u) != 0) {
            crypto_wipe(&st, sizeof(st));
            crypto_wipe(&base_st, sizeof(base_st));
            crypto_wipe(out_key, out_len);
            return false;
        }
        memcpy(t, u, sizeof(t));

        for (uint32_t iter = 2U; iter <= iterations; iter++) {
            st = base_st;
            if (crypto_auth_hmacsha256_update(&st, u, sizeof(u)) != 0 ||
                crypto_auth_hmacsha256_final(&st, u) != 0) {
                crypto_wipe(&st, sizeof(st));
                crypto_wipe(&base_st, sizeof(base_st));
                crypto_wipe(u, sizeof(u));
                crypto_wipe(t, sizeof(t));
                crypto_wipe(out_key, out_len);
                return false;
            }
            for (size_t k = 0U; k < SHA256_DIGEST_LEN; k++) {
                t[k] ^= u[k];
            }
        }

        size_t take = out_len - off;
        if (take > SHA256_DIGEST_LEN) {
            take = SHA256_DIGEST_LEN;
        }
        memcpy(out_key + off, t, take);
        off += take;
        block_idx++;
    }

    crypto_wipe(u, sizeof(u));
    crypto_wipe(t, sizeof(t));
    crypto_wipe(&base_st, sizeof(base_st));
    return true;
}

/* ---------------- Pure-C11 RFC 9106 Argon2id (Version 0x13) ---------------- */

typedef struct {
    uint64_t v[ARGON2_BLOCK_U64S];
} Argon2Block;

static bool blake2b_long(const uint8_t *in, size_t in_len, uint8_t *out, uint32_t out_len) {
    if (!out || out_len == 0U || (in_len > 0U && !in)) {
        return false;
    }

    uint8_t le_len[4];
    write_le32(le_len, out_len);

    crypto_generichash_blake2b_state st;
    size_t first_out = (out_len <= BLAKE2B_OUT_MAX) ? (size_t)out_len : BLAKE2B_OUT_MAX;
    if (crypto_generichash_blake2b_init(&st, NULL, 0U, first_out) != 0 ||
        crypto_generichash_blake2b_update(&st, le_len, sizeof(le_len)) != 0 ||
        (in_len > 0U && crypto_generichash_blake2b_update(&st, in, (unsigned long long)in_len) != 0)) {
        crypto_wipe(&st, sizeof(st));
        return false;
    }

    if (out_len <= BLAKE2B_OUT_MAX) {
        int rc = crypto_generichash_blake2b_final(&st, out, (size_t)out_len);
        crypto_wipe(&st, sizeof(st));
        return rc == 0;
    }

    uint8_t v_buf[BLAKE2B_OUT_MAX];
    if (crypto_generichash_blake2b_final(&st, v_buf, sizeof(v_buf)) != 0) {
        crypto_wipe(&st, sizeof(st));
        crypto_wipe(v_buf, sizeof(v_buf));
        return false;
    }
    crypto_wipe(&st, sizeof(st));

    memcpy(out, v_buf, 32U);
    size_t pos = 32U;
    while ((size_t)out_len - pos > BLAKE2B_OUT_MAX) {
        if (crypto_generichash_blake2b(v_buf, sizeof(v_buf), v_buf, sizeof(v_buf), NULL, 0U) != 0) {
            crypto_wipe(v_buf, sizeof(v_buf));
            return false;
        }
        memcpy(out + pos, v_buf, 32U);
        pos += 32U;
    }

    size_t rem = (size_t)out_len - pos;
    int rc = crypto_generichash_blake2b(out + pos, rem, v_buf, sizeof(v_buf), NULL, 0U);
    crypto_wipe(v_buf, sizeof(v_buf));
    return rc == 0;
}

static uint64_t fblamka(uint64_t x, uint64_t y) {
    uint64_t x0 = x & UINT64_C(0xFFFFFFFF);
    uint64_t y0 = y & UINT64_C(0xFFFFFFFF);
    return x0 * y0;
}

#define ARGON2_GB(a, b, c, d)                        \
    do {                                             \
        (a) = (a) + (b) + 2U * fblamka((a), (b));    \
        (d) = rotr64((d) ^ (a), 32U);                \
        (c) = (c) + (d) + 2U * fblamka((c), (d));    \
        (b) = rotr64((b) ^ (c), 24U);                \
        (a) = (a) + (b) + 2U * fblamka((a), (b));    \
        (d) = rotr64((d) ^ (a), 16U);                \
        (c) = (c) + (d) + 2U * fblamka((c), (d));    \
        (b) = rotr64((b) ^ (c), 63U);                \
    } while (0)

#define ARGON2_P(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) \
    do {                                                                                \
        ARGON2_GB((v0), (v4), (v8),  (v12));                                            \
        ARGON2_GB((v1), (v5), (v9),  (v13));                                            \
        ARGON2_GB((v2), (v6), (v10), (v14));                                            \
        ARGON2_GB((v3), (v7), (v11), (v15));                                            \
        ARGON2_GB((v0), (v5), (v10), (v15));                                            \
        ARGON2_GB((v1), (v6), (v11), (v12));                                            \
        ARGON2_GB((v2), (v7), (v8),  (v13));                                            \
        ARGON2_GB((v3), (v4), (v9),  (v14));                                            \
    } while (0)

static void argon2_fill_block(const Argon2Block *prev_block,
                              const Argon2Block *ref_block,
                              Argon2Block *next_block,
                              bool with_xor) {
    Argon2Block block_r;
    Argon2Block block_tmp;

    for (size_t i = 0U; i < ARGON2_BLOCK_U64S; i++) {
        block_r.v[i] = ref_block->v[i] ^ prev_block->v[i];
        block_tmp.v[i] = block_r.v[i];
    }

    if (with_xor) {
        for (size_t i = 0U; i < ARGON2_BLOCK_U64S; i++) {
            block_tmp.v[i] ^= next_block->v[i];
        }
    }

    for (size_t i = 0U; i < 8U; i++) {
        size_t o = 16U * i;
        ARGON2_P(block_r.v[o + 0U],  block_r.v[o + 1U],  block_r.v[o + 2U],  block_r.v[o + 3U],
                 block_r.v[o + 4U],  block_r.v[o + 5U],  block_r.v[o + 6U],  block_r.v[o + 7U],
                 block_r.v[o + 8U],  block_r.v[o + 9U],  block_r.v[o + 10U], block_r.v[o + 11U],
                 block_r.v[o + 12U], block_r.v[o + 13U], block_r.v[o + 14U], block_r.v[o + 15U]);
    }

    for (size_t i = 0U; i < 8U; i++) {
        size_t o = 2U * i;
        ARGON2_P(block_r.v[o + 0U],   block_r.v[o + 1U],   block_r.v[o + 16U],  block_r.v[o + 17U],
                 block_r.v[o + 32U],  block_r.v[o + 33U],  block_r.v[o + 48U],  block_r.v[o + 49U],
                 block_r.v[o + 64U],  block_r.v[o + 65U],  block_r.v[o + 80U],  block_r.v[o + 81U],
                 block_r.v[o + 96U],  block_r.v[o + 97U],  block_r.v[o + 112U], block_r.v[o + 113U]);
    }

    for (size_t i = 0U; i < ARGON2_BLOCK_U64S; i++) {
        next_block->v[i] = block_tmp.v[i] ^ block_r.v[i];
    }

    crypto_wipe(&block_r, sizeof(block_r));
    crypto_wipe(&block_tmp, sizeof(block_tmp));
}

static void argon2_next_addresses(Argon2Block *address_block,
                                  Argon2Block *input_block,
                                  const Argon2Block *zero_block) {
    input_block->v[6]++;
    argon2_fill_block(zero_block, input_block, address_block, false);
    argon2_fill_block(zero_block, address_block, address_block, false);
}

static uint32_t argon2_index_alpha(uint32_t pass,
                                   uint32_t slice,
                                   uint32_t lane_length,
                                   uint32_t segment_length,
                                   uint32_t index,
                                   uint32_t pseudo_rand,
                                   bool same_lane) {
    uint32_t area_size;
    if (pass == 0U) {
        if (slice == 0U) {
            area_size = index - 1U;
        } else if (same_lane) {
            area_size = slice * segment_length + index - 1U;
        } else {
            area_size = slice * segment_length - ((index == 0U) ? 1U : 0U);
        }
    } else {
        if (same_lane) {
            area_size = lane_length - segment_length + index - 1U;
        } else {
            area_size = lane_length - segment_length - ((index == 0U) ? 1U : 0U);
        }
    }

    uint64_t rel_rand = (uint64_t)pseudo_rand;
    rel_rand = (rel_rand * rel_rand) >> 32;
    rel_rand = ((uint64_t)area_size * rel_rand) >> 32;
    uint32_t rel_pos = area_size - 1U - (uint32_t)rel_rand;

    uint32_t start_pos = 0U;
    if (pass != 0U) {
        start_pos = (slice + 1U == ARGON2_SYNC_POINTS) ? 0U : (slice + 1U) * segment_length;
    }
    return (start_pos + rel_pos) % lane_length;
}

static bool argon2_hash_update_le32_bytes(crypto_generichash_blake2b_state *st,
                                          const uint8_t *buf,
                                          size_t len) {
    if (len > (size_t)UINT32_MAX || (len > 0U && !buf)) {
        return false;
    }
    uint8_t le[4];
    write_le32(le, (uint32_t)len);
    if (crypto_generichash_blake2b_update(st, le, sizeof(le)) != 0) {
        return false;
    }
    if (len > 0U && crypto_generichash_blake2b_update(st, buf, (unsigned long long)len) != 0) {
        return false;
    }
    return true;
}

bool bw_argon2id_raw_ext(const uint8_t *password,
                         size_t password_len,
                         const uint8_t *salt,
                         size_t salt_len,
                         const uint8_t *secret,
                         size_t secret_len,
                         const uint8_t *ad,
                         size_t ad_len,
                         uint32_t t_cost,
                         uint32_t m_cost_kib,
                         uint32_t parallelism,
                         uint8_t *out_tag,
                         size_t out_len) {
    if (!out_tag || out_len < 4U || out_len > (size_t)UINT32_MAX ||
        t_cost == 0U || parallelism == 0U || parallelism > BW_ARGON2_PAR_MAX ||
        m_cost_kib < 8U * parallelism ||
        password_len > (size_t)UINT32_MAX || salt_len > (size_t)UINT32_MAX ||
        secret_len > (size_t)UINT32_MAX || ad_len > (size_t)UINT32_MAX) {
        return false;
    }
    if ((password_len > 0U && !password) || (salt_len > 0U && !salt) ||
        (secret_len > 0U && !secret) || (ad_len > 0U && !ad)) {
        return false;
    }

    uint32_t segment_length = m_cost_kib / (ARGON2_SYNC_POINTS * parallelism);
    uint32_t lane_length = segment_length * ARGON2_SYNC_POINTS;
    uint32_t memory_blocks = lane_length * parallelism;

#if SIZE_MAX < (UINT64_C(1) << 42)
    if ((size_t)memory_blocks > SIZE_MAX / sizeof(Argon2Block)) {
        return false;
    }
#endif
    size_t mem_bytes = (size_t)memory_blocks * sizeof(Argon2Block);

    uint8_t h0[BLAKE2B_OUT_MAX];
    crypto_generichash_blake2b_state st;
    uint8_t hdr[24];
    write_le32(hdr + 0U,  parallelism);
    write_le32(hdr + 4U,  (uint32_t)out_len);
    write_le32(hdr + 8U,  m_cost_kib);
    write_le32(hdr + 12U, t_cost);
    write_le32(hdr + 16U, ARGON2_VERSION_13);
    write_le32(hdr + 20U, ARGON2_TYPE_ARGON2ID);

    bool h0_ok = (crypto_generichash_blake2b_init(&st, NULL, 0U, sizeof(h0)) == 0) &&
                 (crypto_generichash_blake2b_update(&st, hdr, sizeof(hdr)) == 0) &&
                 argon2_hash_update_le32_bytes(&st, password, password_len) &&
                 argon2_hash_update_le32_bytes(&st, salt, salt_len) &&
                 argon2_hash_update_le32_bytes(&st, secret, secret_len) &&
                 argon2_hash_update_le32_bytes(&st, ad, ad_len) &&
                 (crypto_generichash_blake2b_final(&st, h0, sizeof(h0)) == 0);
    crypto_wipe(&st, sizeof(st));
    if (!h0_ok) {
        crypto_wipe(h0, sizeof(h0));
        return false;
    }

    Argon2Block *memory = calloc((size_t)memory_blocks, sizeof(Argon2Block));
    if (!memory) {
        crypto_wipe(h0, sizeof(h0));
        return false;
    }

    uint8_t seed_buf[BLAKE2B_OUT_MAX + 8U];
    uint8_t init_bytes[ARGON2_BLOCK_BYTES];
    memcpy(seed_buf, h0, sizeof(h0));

    bool init_ok = true;
    for (uint32_t lane = 0U; init_ok && lane < parallelism; lane++) {
        for (uint32_t blk_idx = 0U; blk_idx < 2U; blk_idx++) {
            write_le32(seed_buf + sizeof(h0), blk_idx);
            write_le32(seed_buf + sizeof(h0) + 4U, lane);
            if (!blake2b_long(seed_buf, sizeof(seed_buf), init_bytes, ARGON2_BLOCK_BYTES)) {
                init_ok = false;
                break;
            }
            Argon2Block *dst = &memory[lane * lane_length + blk_idx];
            for (size_t k = 0U; k < ARGON2_BLOCK_U64S; k++) {
                dst->v[k] = read_le64(init_bytes + (k * 8U));
            }
        }
    }

    crypto_wipe(seed_buf, sizeof(seed_buf));
    crypto_wipe(init_bytes, sizeof(init_bytes));
    crypto_wipe(h0, sizeof(h0));

    if (!init_ok) {
        crypto_wipe(memory, mem_bytes);
        free(memory);
        return false;
    }

    Argon2Block zero_block;
    Argon2Block input_block;
    Argon2Block address_block;
    memset(&zero_block, 0, sizeof(zero_block));
    memset(&input_block, 0, sizeof(input_block));
    memset(&address_block, 0, sizeof(address_block));

    for (uint32_t pass = 0U; pass < t_cost; pass++) {
        for (uint32_t slice = 0U; slice < ARGON2_SYNC_POINTS; slice++) {
            bool data_independent = (pass == 0U && slice < 2U);
            uint32_t starting_index = (pass == 0U && slice == 0U) ? 2U : 0U;

            for (uint32_t lane = 0U; lane < parallelism; lane++) {
                if (data_independent) {
                    memset(&input_block, 0, sizeof(input_block));
                    input_block.v[0] = (uint64_t)pass;
                    input_block.v[1] = (uint64_t)lane;
                    input_block.v[2] = (uint64_t)slice;
                    input_block.v[3] = (uint64_t)memory_blocks;
                    input_block.v[4] = (uint64_t)t_cost;
                    input_block.v[5] = (uint64_t)ARGON2_TYPE_ARGON2ID;
                    if (starting_index > 0U) {
                        argon2_next_addresses(&address_block, &input_block, &zero_block);
                    }
                }

                uint32_t lane_base = lane * lane_length;
                for (uint32_t index = starting_index; index < segment_length; index++) {
                    uint32_t curr_idx = slice * segment_length + index;
                    uint32_t prev_idx = (curr_idx == 0U) ? (lane_length - 1U) : (curr_idx - 1U);
                    uint32_t curr_offset = lane_base + curr_idx;
                    uint32_t prev_offset = lane_base + prev_idx;

                    uint64_t pseudo_rand;
                    if (data_independent) {
                        if ((index % ARGON2_BLOCK_U64S) == 0U) {
                            argon2_next_addresses(&address_block, &input_block, &zero_block);
                        }
                        pseudo_rand = address_block.v[index % ARGON2_BLOCK_U64S];
                    } else {
                        pseudo_rand = memory[prev_offset].v[0];
                    }

                    uint32_t j1 = (uint32_t)(pseudo_rand & UINT64_C(0xFFFFFFFF));
                    uint32_t j2 = (uint32_t)(pseudo_rand >> 32);
                    uint32_t ref_lane = (pass == 0U && slice == 0U) ? lane : (j2 % parallelism);
                    uint32_t ref_index = argon2_index_alpha(pass,
                                                            slice,
                                                            lane_length,
                                                            segment_length,
                                                            index,
                                                            j1,
                                                            ref_lane == lane);
                    uint32_t ref_offset = ref_lane * lane_length + ref_index;

                    argon2_fill_block(&memory[prev_offset],
                                      &memory[ref_offset],
                                      &memory[curr_offset],
                                      pass > 0U);
                }
            }
        }
    }

    Argon2Block final_block = memory[lane_length - 1U];
    for (uint32_t lane = 1U; lane < parallelism; lane++) {
        size_t last_off = (size_t)lane * lane_length + (lane_length - 1U);
        for (size_t k = 0U; k < ARGON2_BLOCK_U64S; k++) {
            final_block.v[k] ^= memory[last_off].v[k];
        }
    }

    crypto_wipe(memory, mem_bytes);
    free(memory);
    crypto_wipe(&address_block, sizeof(address_block));
    crypto_wipe(&input_block, sizeof(input_block));

    uint8_t final_bytes[ARGON2_BLOCK_BYTES];
    for (size_t k = 0U; k < ARGON2_BLOCK_U64S; k++) {
        write_le64(final_bytes + (k * 8U), final_block.v[k]);
    }
    crypto_wipe(&final_block, sizeof(final_block));

    bool tag_ok = blake2b_long(final_bytes, sizeof(final_bytes), out_tag, (uint32_t)out_len);
    crypto_wipe(final_bytes, sizeof(final_bytes));
    if (!tag_ok) {
        crypto_wipe(out_tag, out_len);
        return false;
    }
    return true;
}

bool bw_argon2id_raw(const uint8_t *password,
                     size_t password_len,
                     const uint8_t *salt,
                     size_t salt_len,
                     uint32_t t_cost,
                     uint32_t m_cost_kib,
                     uint32_t parallelism,
                     uint8_t *out_tag,
                     size_t out_len) {
    return bw_argon2id_raw_ext(password,
                                password_len,
                                salt,
                                salt_len,
                                NULL,
                                0U,
                                NULL,
                                0U,
                                t_cost,
                                m_cost_kib,
                                parallelism,
                                out_tag,
                                out_len);
}

/* ---------------- Bitwarden KDF & Symmetric EncString Type 2 ---------------- */

bool bw_kdf_params_valid(const BwKdfParams *params) {
    if (!params) {
        return false;
    }
    if (params->kdf_type == BW_KDF_PBKDF2_SHA256) {
        return params->iterations >= BW_PBKDF2_ITER_MIN &&
               params->iterations <= BW_PBKDF2_ITER_MAX;
    }
    if (params->kdf_type == BW_KDF_ARGON2ID) {
        return params->iterations >= BW_ARGON2_ITER_MIN &&
               params->iterations <= BW_ARGON2_ITER_MAX &&
               params->memory_mib >= BW_ARGON2_MEM_MIB_MIN &&
               params->memory_mib <= BW_ARGON2_MEM_MIB_MAX &&
               params->parallelism >= BW_ARGON2_PAR_MIN &&
               params->parallelism <= BW_ARGON2_PAR_MAX;
    }
    return false;
}

static bool hkdf_expand_label32(const uint8_t prk[BW_KEY_LEN],
                                const char *label,
                                size_t label_len,
                                uint8_t out_key[BW_KEY_LEN]) {
    static const uint8_t counter_one = 0x01U;
    crypto_auth_hmacsha256_state st;
    bool ok = (crypto_auth_hmacsha256_init(&st, prk, BW_KEY_LEN) == 0) &&
              (crypto_auth_hmacsha256_update(&st, (const uint8_t *)label, label_len) == 0) &&
              (crypto_auth_hmacsha256_update(&st, &counter_one, 1U) == 0) &&
              (crypto_auth_hmacsha256_final(&st, out_key) == 0);
    crypto_wipe(&st, sizeof(st));
    return ok;
}

bool bw_derive_keys(const char *password,
                    size_t password_len,
                    const char *salt_str,
                    size_t salt_str_len,
                    const BwKdfParams *params,
                    uint8_t out_enc_key[BW_KEY_LEN],
                    uint8_t out_mac_key[BW_KEY_LEN]) {
    if (!out_enc_key || !out_mac_key || !bw_kdf_params_valid(params) ||
        (password_len > 0U && !password) || (salt_str_len > 0U && !salt_str)) {
        return false;
    }

    uint8_t *master_key = sodium_malloc(BW_KEY_LEN);
    if (!master_key) {
        return false;
    }

    bool ok = false;
    if (params->kdf_type == BW_KDF_PBKDF2_SHA256) {
        ok = bw_pbkdf2_sha256((const uint8_t *)password,
                              password_len,
                              (const uint8_t *)salt_str,
                              salt_str_len,
                              params->iterations,
                              master_key,
                              BW_KEY_LEN);
    } else {
        uint8_t salt_hash[SHA256_DIGEST_LEN];
        static const uint8_t empty_dummy = 0U;
        const uint8_t *salt_ptr = (salt_str_len > 0U) ? (const uint8_t *)salt_str : &empty_dummy;
        if (crypto_hash_sha256(salt_hash, salt_ptr, (unsigned long long)salt_str_len) == 0) {
            uint32_t m_cost_kib = params->memory_mib * 1024U;
            ok = bw_argon2id_raw((const uint8_t *)password,
                                 password_len,
                                 salt_hash,
                                 sizeof(salt_hash),
                                 params->iterations,
                                 m_cost_kib,
                                 params->parallelism,
                                 master_key,
                                 BW_KEY_LEN);
        }
        crypto_wipe(salt_hash, sizeof(salt_hash));
    }

    if (ok) {
        ok = hkdf_expand_label32(master_key, "enc", 3U, out_enc_key) &&
             hkdf_expand_label32(master_key, "mac", 3U, out_mac_key);
    }

    lockfast_secret_free(master_key);
    if (!ok) {
        crypto_wipe(out_enc_key, BW_KEY_LEN);
        crypto_wipe(out_mac_key, BW_KEY_LEN);
    }
    return ok;
}

static bool compute_encstring_mac(const uint8_t mac_key[BW_KEY_LEN],
                                  const uint8_t iv[BW_IV_LEN],
                                  const uint8_t *ct,
                                  size_t ct_len,
                                  uint8_t out_mac[BW_MAC_LEN]) {
    crypto_auth_hmacsha256_state st;
    bool ok = (crypto_auth_hmacsha256_init(&st, mac_key, BW_KEY_LEN) == 0) &&
              (crypto_auth_hmacsha256_update(&st, iv, BW_IV_LEN) == 0) &&
              (crypto_auth_hmacsha256_update(&st, ct, ct_len) == 0) &&
              (crypto_auth_hmacsha256_final(&st, out_mac) == 0);
    crypto_wipe(&st, sizeof(st));
    return ok;
}

bool bw_encstring_encrypt(const uint8_t enc_key[BW_KEY_LEN],
                          const uint8_t mac_key[BW_KEY_LEN],
                          const uint8_t *pt,
                          size_t pt_len,
                          char **out_str,
                          size_t *out_len) {
    if (!enc_key || !mac_key || !out_str || (pt_len > 0U && !pt)) {
        return false;
    }
    *out_str = NULL;
    if (out_len) {
        *out_len = 0U;
    }
    if (pt_len > SIZE_MAX - AES_BLOCK_LEN) {
        return false;
    }

    size_t ct_max = ((pt_len / AES_BLOCK_LEN) + 1U) * AES_BLOCK_LEN;
    size_t ct_b64_groups = ((ct_max - 1U) / 3U) + 1U;
    if (ct_b64_groups > (SIZE_MAX - 128U) / 4U) {
        return false;
    }
    size_t ct_b64_cap = ct_b64_groups * 4U + 1U;

    uint8_t *ct = malloc(ct_max);
    if (!ct) {
        return false;
    }

    uint8_t iv[BW_IV_LEN];
    randombytes_buf(iv, sizeof(iv));

    size_t ct_len = 0U;
    uint8_t mac[BW_MAC_LEN];
    bool ok = bw_aes256_cbc_encrypt(enc_key, iv, pt, pt_len, ct, ct_max, &ct_len) &&
              compute_encstring_mac(mac_key, iv, ct, ct_len, mac);

    char *res = NULL;
    size_t total_len = 0U;
    if (ok) {
        size_t res_cap = 2U + 24U + 1U + ct_b64_cap + 1U + 44U + 1U;
        res = malloc(res_cap);
        if (!res) {
            ok = false;
        } else {
            size_t iv_b64_len = 0U;
            size_t ct_b64_len = 0U;
            size_t mac_b64_len = 0U;
            res[0] = '2';
            res[1] = '.';
            size_t off = 2U;
            ok = bw_b64_encode(iv, sizeof(iv), res + off, res_cap - off, &iv_b64_len);
            off += iv_b64_len;
            if (ok && off < res_cap) {
                res[off++] = '|';
                ok = bw_b64_encode(ct, ct_len, res + off, res_cap - off, &ct_b64_len);
                off += ct_b64_len;
            } else {
                ok = false;
            }
            if (ok && off < res_cap) {
                res[off++] = '|';
                ok = bw_b64_encode(mac, sizeof(mac), res + off, res_cap - off, &mac_b64_len);
                off += mac_b64_len;
            } else {
                ok = false;
            }
            if (ok) {
                total_len = off;
            } else {
                crypto_wipe(res, res_cap);
                free(res);
                res = NULL;
            }
        }
    }

    crypto_wipe(iv, sizeof(iv));
    crypto_wipe(mac, sizeof(mac));
    crypto_wipe(ct, ct_max);
    free(ct);

    if (!ok) {
        return false;
    }
    *out_str = res;
    if (out_len) {
        *out_len = total_len;
    }
    return true;
}

bool bw_encstring_decrypt(const uint8_t enc_key[BW_KEY_LEN],
                          const uint8_t mac_key[BW_KEY_LEN],
                          const char *enc_str,
                          size_t enc_str_len,
                          uint8_t **out_pt,
                          size_t *out_pt_len) {
    if (!enc_key || !mac_key || !enc_str || !out_pt || !out_pt_len || enc_str_len < 72U) {
        return false;
    }
    *out_pt = NULL;
    *out_pt_len = 0U;

    if (enc_str[0] != '2' || enc_str[1] != '.') {
        return false;
    }

    const char *p1 = NULL;
    const char *p2 = NULL;
    for (size_t i = 2U; i < enc_str_len; i++) {
        if (enc_str[i] == '\0') {
            return false;
        }
        if (enc_str[i] == '|') {
            if (!p1) {
                p1 = enc_str + i;
            } else if (!p2) {
                p2 = enc_str + i;
            } else {
                return false;
            }
        }
    }
    if (!p1 || !p2) {
        return false;
    }

    const char *iv_b64 = enc_str + 2U;
    size_t iv_b64_len = (size_t)(p1 - iv_b64);
    const char *ct_b64 = p1 + 1U;
    size_t ct_b64_len = (size_t)(p2 - ct_b64);
    const char *mac_b64 = p2 + 1U;
    size_t mac_b64_len = (size_t)((enc_str + enc_str_len) - mac_b64);

    if (iv_b64_len != 24U || mac_b64_len != 44U || ct_b64_len < 24U || (ct_b64_len % 4U) != 0U) {
        return false;
    }

    uint8_t iv[BW_IV_LEN];
    size_t iv_len = 0U;
    uint8_t mac[BW_MAC_LEN];
    size_t mac_len = 0U;
    if (!bw_b64_decode(iv_b64, iv_b64_len, iv, sizeof(iv), &iv_len) || iv_len != BW_IV_LEN ||
        !bw_b64_decode(mac_b64, mac_b64_len, mac, sizeof(mac), &mac_len) || mac_len != BW_MAC_LEN) {
        crypto_wipe(iv, sizeof(iv));
        crypto_wipe(mac, sizeof(mac));
        return false;
    }

    size_t ct_cap = (ct_b64_len / 4U) * 3U;
    uint8_t *ct = malloc(ct_cap);
    if (!ct) {
        crypto_wipe(iv, sizeof(iv));
        crypto_wipe(mac, sizeof(mac));
        return false;
    }

    size_t ct_len = 0U;
    uint8_t expected_mac[BW_MAC_LEN];
    bool auth_ok = bw_b64_decode(ct_b64, ct_b64_len, ct, ct_cap, &ct_len) &&
                   ct_len >= AES_BLOCK_LEN &&
                   (ct_len % AES_BLOCK_LEN) == 0U &&
                   compute_encstring_mac(mac_key, iv, ct, ct_len, expected_mac) &&
                   (sodium_memcmp(mac, expected_mac, BW_MAC_LEN) == 0);

    crypto_wipe(mac, sizeof(mac));
    crypto_wipe(expected_mac, sizeof(expected_mac));

    if (!auth_ok) {
        crypto_wipe(iv, sizeof(iv));
        crypto_wipe(ct, ct_cap);
        free(ct);
        return false;
    }

    uint8_t *pt = sodium_malloc(ct_len + 1U);
    if (!pt) {
        crypto_wipe(iv, sizeof(iv));
        crypto_wipe(ct, ct_cap);
        free(ct);
        return false;
    }

    size_t pt_len = 0U;
    bool dec_ok = bw_aes256_cbc_decrypt(enc_key, iv, ct, ct_len, pt, ct_len, &pt_len);

    crypto_wipe(iv, sizeof(iv));
    crypto_wipe(ct, ct_cap);
    free(ct);

    if (!dec_ok) {
        lockfast_secret_free(pt);
        return false;
    }

    pt[pt_len] = '\0';
    *out_pt = pt;
    *out_pt_len = pt_len;
    return true;
}
