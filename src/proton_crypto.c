#include "proton_crypto.h"
#include "bw_crypto.h"
#include "crypto.h"
#include "runtime.h"
#include <limits.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROTON_MP_MAX_DEPTH     32U
#define PROTON_MAX_B64_CONTENT  (1024U * 1024U)
#define PROTON_MAX_INNER_BYTES  (512U * 1024U)
#define PROTON_MAX_RAW_CID_LEN  256U
#define PROTON_MAX_RAW_UH_LEN   256U
#define PROTON_P256_PKCS8_LEN   138U
#define PROTON_ED25519_PKCS8_LEN 48U

static void set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0U) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

/* ---------------- Base64url & Permissive Base64/Base64url ---------------- */

bool proton_b64url_encode(const uint8_t *in,
                          size_t in_len,
                          char *out,
                          size_t out_cap,
                          size_t *out_len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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

    size_t full = in_len / 3U;
    size_t rem = in_len % 3U;
    if (full > (SIZE_MAX - 4U) / 4U) {
        return false;
    }
    size_t need = (full * 4U) + ((rem > 0U) ? (rem + 1U) : 0U);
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

    if (rem == 1U) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1U] << 8);
        out[o++] = tbl[(v >> 18) & 0x3FU];
        out[o++] = tbl[(v >> 12) & 0x3FU];
        out[o++] = tbl[(v >> 6) & 0x3FU];
    }

    out[o] = '\0';
    if (out_len) {
        *out_len = o;
    }
    return true;
}

static int b64_any_dec_char(char c, bool *is_std, bool *is_url) {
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
        *is_std = true;
        return 62;
    }
    if (c == '/') {
        *is_std = true;
        return 63;
    }
    if (c == '-') {
        *is_url = true;
        return 62;
    }
    if (c == '_') {
        *is_url = true;
        return 63;
    }
    return -1;
}

bool proton_b64_any_decode(const char *in,
                           size_t in_len,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len) {
    if (in_len == 0U) {
        if (out_len) {
            *out_len = 0U;
        }
        return true;
    }
    if (!in) {
        return false;
    }

    size_t pad = 0U;
    if (in[in_len - 1U] == '=') {
        if ((in_len % 4U) != 0U) {
            return false;
        }
        pad++;
        if (in[in_len - 2U] == '=') {
            pad++;
        }
    } else if (in_len >= 2U && in[in_len - 2U] == '=') {
        return false;
    }

    size_t body_len = in_len - pad;
    if (body_len == 0U || (body_len % 4U) == 1U) {
        return false;
    }

    size_t groups = body_len / 4U;
    size_t tail = body_len % 4U;
    if (groups > SIZE_MAX / 3U) {
        return false;
    }
    size_t expected = (groups * 3U) + ((tail > 0U) ? (tail - 1U) : 0U);
    if (expected > 0U && (!out || out_cap < expected)) {
        return false;
    }

    bool saw_std = false;
    bool saw_url = false;
    size_t o = 0U;
    size_t i = 0U;

    while (i + 4U <= body_len) {
        int v0 = b64_any_dec_char(in[i], &saw_std, &saw_url);
        int v1 = b64_any_dec_char(in[i + 1U], &saw_std, &saw_url);
        int v2 = b64_any_dec_char(in[i + 2U], &saw_std, &saw_url);
        int v3 = b64_any_dec_char(in[i + 3U], &saw_std, &saw_url);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0 || (saw_std && saw_url)) {
            crypto_wipe(out, o);
            return false;
        }
        out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
        out[o++] = (uint8_t)((((uint32_t)v1 & 0x0FU) << 4) | ((uint32_t)v2 >> 2));
        out[o++] = (uint8_t)((((uint32_t)v2 & 0x03U) << 6) | (uint32_t)v3);
        i += 4U;
    }

    if (tail == 2U) {
        int v0 = b64_any_dec_char(in[i], &saw_std, &saw_url);
        int v1 = b64_any_dec_char(in[i + 1U], &saw_std, &saw_url);
        if (v0 < 0 || v1 < 0 || (saw_std && saw_url) || ((uint32_t)v1 & 0x0FU) != 0U) {
            crypto_wipe(out, o);
            return false;
        }
        out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
    } else if (tail == 3U) {
        int v0 = b64_any_dec_char(in[i], &saw_std, &saw_url);
        int v1 = b64_any_dec_char(in[i + 1U], &saw_std, &saw_url);
        int v2 = b64_any_dec_char(in[i + 2U], &saw_std, &saw_url);
        if (v0 < 0 || v1 < 0 || v2 < 0 || (saw_std && saw_url) || ((uint32_t)v2 & 0x03U) != 0U) {
            crypto_wipe(out, o);
            return false;
        }
        out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
        out[o++] = (uint8_t)((((uint32_t)v1 & 0x0FU) << 4) | ((uint32_t)v2 >> 2));
    }

    if (out_len) {
        *out_len = o;
    }
    return true;
}

/* ---------------- UUID <-> 16-byte Credential ID Helpers ---------------- */

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A' + 10);
    }
    return -1;
}

bool proton_uuid_parse(const char *uuid_str, uint8_t out_bytes[16]) {
    if (!uuid_str || !out_bytes) {
        return false;
    }
    if (strlen(uuid_str) != 36U) {
        return false;
    }
    if (uuid_str[8] != '-' || uuid_str[13] != '-' ||
        uuid_str[18] != '-' || uuid_str[23] != '-') {
        return false;
    }

    uint8_t tmp[16];
    size_t pos = 0U;
    for (size_t i = 0U; i < 16U; i++) {
        if (pos == 8U || pos == 13U || pos == 18U || pos == 23U) {
            pos++;
        }
        int hi = hex_val(uuid_str[pos]);
        int lo = hex_val(uuid_str[pos + 1U]);
        if (hi < 0 || lo < 0) {
            crypto_wipe(tmp, sizeof(tmp));
            return false;
        }
        tmp[i] = (uint8_t)(((uint32_t)hi << 4) | (uint32_t)lo);
        pos += 2U;
    }

    memcpy(out_bytes, tmp, 16U);
    crypto_wipe(tmp, sizeof(tmp));
    return true;
}

bool proton_uuid_format(const uint8_t bytes[16], char out_str[37]) {
    static const char hex[] = "0123456789abcdef";
    if (!bytes || !out_str) {
        return false;
    }
    size_t pos = 0U;
    for (size_t i = 0U; i < 16U; i++) {
        if (i == 4U || i == 6U || i == 8U || i == 10U) {
            out_str[pos++] = '-';
        }
        out_str[pos++] = hex[(bytes[i] >> 4) & 0x0FU];
        out_str[pos++] = hex[bytes[i] & 0x0FU];
    }
    out_str[pos] = '\0';
    return true;
}

/* ---------------- Pure-C11 NIST P-256 Arithmetic & Scalar Mul ---------------- */

/* Little-endian 8x32-bit limbs (v[0] = LSW, v[7] = MSW) */
typedef struct {
    uint32_t v[8];
} P256Fe;

typedef struct {
    P256Fe x;
    P256Fe y;
    P256Fe z;
} P256Proj;

static const P256Fe P256_P = {{
    0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000001U, 0xFFFFFFFFU
}};

/* 2^256 - P256_P */
static const uint32_t P256_DELTA[8] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0xFFFFFFFFU,
    0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFEU, 0x00000000U
};

static const P256Fe P256_N = {{
    0xFC632551U, 0xF3B9CAC2U, 0xA7179E84U, 0xBCE6FAADU,
    0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U, 0xFFFFFFFFU
}};

static const P256Fe P256_B = {{
    0x27D2604BU, 0x3BCE3C3EU, 0xCC53B0F6U, 0x651D06B0U,
    0x769886BCU, 0xB3EBBD55U, 0xAA3A93E7U, 0x5AC635D8U
}};

static const P256Fe P256_GX = {{
    0xD898C296U, 0xF4A13945U, 0x2DEB33A0U, 0x77037D81U,
    0x63A440F2U, 0xF8BCE6E5U, 0xE12C4247U, 0x6B17D1F2U
}};

static const P256Fe P256_GY = {{
    0x37BF51F5U, 0xCBB64068U, 0x6B315ECEU, 0x2BCE3357U,
    0x7C0F9E16U, 0x8EE7EB4AU, 0xFE1A7F9BU, 0x4FE342E2U
}};

static void fe_from_be(P256Fe *out, const uint8_t be[32]) {
    for (size_t i = 0U; i < 8U; i++) {
        size_t off = (7U - i) * 4U;
        out->v[i] = ((uint32_t)be[off] << 24) |
                    ((uint32_t)be[off + 1U] << 16) |
                    ((uint32_t)be[off + 2U] << 8) |
                    (uint32_t)be[off + 3U];
    }
}

static void fe_to_be(uint8_t be[32], const P256Fe *a) {
    for (size_t i = 0U; i < 8U; i++) {
        size_t off = (7U - i) * 4U;
        uint32_t w = a->v[i];
        be[off] = (uint8_t)((w >> 24) & 0xFFU);
        be[off + 1U] = (uint8_t)((w >> 16) & 0xFFU);
        be[off + 2U] = (uint8_t)((w >> 8) & 0xFFU);
        be[off + 3U] = (uint8_t)(w & 0xFFU);
    }
}

static uint32_t fe_is_zero_ct(const P256Fe *a) {
    uint32_t acc = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        acc |= a->v[i];
    }
    return ((acc | (0U - acc)) >> 31) ^ 1U;
}

static uint32_t fe_eq_ct(const P256Fe *a, const P256Fe *b) {
    uint32_t diff = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        diff |= (a->v[i] ^ b->v[i]);
    }
    return ((diff | (0U - diff)) >> 31) ^ 1U;
}

/* Returns 1 if a < b, 0 if a >= b (constant-time) */
static uint32_t fe_lt_ct(const P256Fe *a, const P256Fe *b) {
    uint64_t borrow = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t diff = (uint64_t)a->v[i] - (uint64_t)b->v[i] - borrow;
        borrow = (diff >> 63) & 1U;
    }
    return (uint32_t)borrow;
}

static void fe_cswap(P256Fe *a, P256Fe *b, uint32_t swap) {
    uint32_t mask = 0U - (swap & 1U);
    for (size_t i = 0U; i < 8U; i++) {
        uint32_t t = mask & (a->v[i] ^ b->v[i]);
        a->v[i] ^= t;
        b->v[i] ^= t;
    }
}

static void proj_cswap(P256Proj *a, P256Proj *b, uint32_t swap) {
    fe_cswap(&a->x, &b->x, swap);
    fe_cswap(&a->y, &b->y, swap);
    fe_cswap(&a->z, &b->z, swap);
}

/* Conditional subtract p if (carry != 0) or (res >= p) */
static void fe_sub_p_if_needed(P256Fe *res, uint32_t carry_in) {
    uint32_t tmp[8];
    uint64_t borrow = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t diff = (uint64_t)res->v[i] - (uint64_t)P256_P.v[i] - borrow;
        tmp[i] = (uint32_t)(diff & 0xFFFFFFFFULL);
        borrow = (diff >> 63) & 1U;
    }
    /* Keep tmp iff carry_in == 1 || borrow == 0 */
    uint32_t use_tmp = (carry_in | ((uint32_t)borrow ^ 1U)) & 1U;
    uint32_t mask = 0U - use_tmp;
    for (size_t i = 0U; i < 8U; i++) {
        res->v[i] = (res->v[i] & ~mask) | (tmp[i] & mask);
    }
}

static void fe_add(P256Fe *out, const P256Fe *a, const P256Fe *b) {
    uint64_t carry = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t sum = (uint64_t)a->v[i] + (uint64_t)b->v[i] + carry;
        out->v[i] = (uint32_t)(sum & 0xFFFFFFFFULL);
        carry = sum >> 32;
    }
    fe_sub_p_if_needed(out, (uint32_t)carry);
}

static void fe_sub(P256Fe *out, const P256Fe *a, const P256Fe *b) {
    uint64_t borrow = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t diff = (uint64_t)a->v[i] - (uint64_t)b->v[i] - borrow;
        out->v[i] = (uint32_t)(diff & 0xFFFFFFFFULL);
        borrow = (diff >> 63) & 1U;
    }
    uint32_t mask = 0U - ((uint32_t)borrow & 1U);
    uint64_t carry = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t sum = (uint64_t)out->v[i] + (uint64_t)(P256_P.v[i] & mask) + carry;
        out->v[i] = (uint32_t)(sum & 0xFFFFFFFFULL);
        carry = sum >> 32;
    }
}

/* FIPS 186-4 D.2.3 reduction of 512-bit c[0..15] mod P256_P */
static void fe_reduce_512(P256Fe *out, const uint32_t c[16]) {
    uint64_t pos_acc[9] = {0U};
    uint64_t neg_acc[9] = {0U};

    /* s1 = (c7, c6, c5, c4, c3, c2, c1, c0) */
    for (size_t i = 0U; i < 8U; i++) {
        pos_acc[i] += c[i];
    }

    /* 2 * s2 = 2 * (c15, c14, c13, c12, c11, 0, 0, 0) */
    pos_acc[3] += 2ULL * c[11];
    pos_acc[4] += 2ULL * c[12];
    pos_acc[5] += 2ULL * c[13];
    pos_acc[6] += 2ULL * c[14];
    pos_acc[7] += 2ULL * c[15];

    /* 2 * s3 = 2 * (0, c15, c14, c13, c12, 0, 0, 0) */
    pos_acc[3] += 2ULL * c[12];
    pos_acc[4] += 2ULL * c[13];
    pos_acc[5] += 2ULL * c[14];
    pos_acc[6] += 2ULL * c[15];

    /* s4 = (c15, c14, 0, 0, 0, c10, c9, c8) */
    pos_acc[0] += c[8];
    pos_acc[1] += c[9];
    pos_acc[2] += c[10];
    pos_acc[6] += c[14];
    pos_acc[7] += c[15];

    /* s5 = (c8, c13, c15, c14, c13, c11, c10, c9) */
    pos_acc[0] += c[9];
    pos_acc[1] += c[10];
    pos_acc[2] += c[11];
    pos_acc[3] += c[13];
    pos_acc[4] += c[14];
    pos_acc[5] += c[15];
    pos_acc[6] += c[13];
    pos_acc[7] += c[8];

    /* + 5 * p ensures pos_acc >= neg_acc */
    for (size_t i = 0U; i < 8U; i++) {
        pos_acc[i] += 5ULL * (uint64_t)P256_P.v[i];
    }

    /* s6 = (c10, c8, 0, 0, 0, c13, c12, c11) */
    neg_acc[0] += c[11];
    neg_acc[1] += c[12];
    neg_acc[2] += c[13];
    neg_acc[6] += c[8];
    neg_acc[7] += c[10];

    /* s7 = (c11, c9, 0, 0, c15, c14, c13, c12) */
    neg_acc[0] += c[12];
    neg_acc[1] += c[13];
    neg_acc[2] += c[14];
    neg_acc[3] += c[15];
    neg_acc[6] += c[9];
    neg_acc[7] += c[11];

    /* s8 = (c12, 0, c10, c9, c8, c15, c14, c13) */
    neg_acc[0] += c[13];
    neg_acc[1] += c[14];
    neg_acc[2] += c[15];
    neg_acc[3] += c[8];
    neg_acc[4] += c[9];
    neg_acc[5] += c[10];
    neg_acc[7] += c[12];

    /* s9 = (c13, 0, c11, c10, c9, 0, c15, c14) */
    neg_acc[0] += c[14];
    neg_acc[1] += c[15];
    neg_acc[3] += c[9];
    neg_acc[4] += c[10];
    neg_acc[5] += c[11];
    neg_acc[7] += c[13];

    uint32_t pos_w[9];
    uint32_t neg_w[9];
    uint64_t carry_p = 0U;
    uint64_t carry_n = 0U;
    for (size_t i = 0U; i < 9U; i++) {
        uint64_t sp = pos_acc[i] + carry_p;
        pos_w[i] = (uint32_t)(sp & 0xFFFFFFFFULL);
        carry_p = sp >> 32;

        uint64_t sn = neg_acc[i] + carry_n;
        neg_w[i] = (uint32_t)(sn & 0xFFFFFFFFULL);
        carry_n = sn >> 32;
    }

    uint32_t w[9];
    uint64_t borrow = 0U;
    for (size_t i = 0U; i < 9U; i++) {
        uint64_t diff = (uint64_t)pos_w[i] - (uint64_t)neg_w[i] - borrow;
        w[i] = (uint32_t)(diff & 0xFFFFFFFFULL);
        borrow = (diff >> 63) & 1U;
    }

    /* Reduce w[8] * 2^256 ≡ w[8] * P256_DELTA (mod P256_P), twice */
    uint32_t q = w[8];
    uint32_t w1[8];
    uint64_t carry = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t sum = (uint64_t)w[i] + (uint64_t)q * (uint64_t)P256_DELTA[i] + carry;
        w1[i] = (uint32_t)(sum & 0xFFFFFFFFULL);
        carry = sum >> 32;
    }

    uint32_t q1 = (uint32_t)carry;
    carry = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t sum = (uint64_t)w1[i] + (uint64_t)q1 * (uint64_t)P256_DELTA[i] + carry;
        out->v[i] = (uint32_t)(sum & 0xFFFFFFFFULL);
        carry = sum >> 32;
    }

    fe_sub_p_if_needed(out, (uint32_t)carry);
}

static void fe_mul(P256Fe *out, const P256Fe *a, const P256Fe *b) {
    uint64_t w[16] = {0U};
    for (size_t i = 0U; i < 8U; i++) {
        uint64_t carry = 0U;
        for (size_t j = 0U; j < 8U; j++) {
            uint64_t prod = (uint64_t)a->v[i] * (uint64_t)b->v[j] + w[i + j] + carry;
            w[i + j] = prod & 0xFFFFFFFFULL;
            carry = prod >> 32;
        }
        w[i + 8U] += carry;
    }

    uint32_t c[16];
    for (size_t i = 0U; i < 16U; i++) {
        c[i] = (uint32_t)w[i];
    }
    fe_reduce_512(out, c);
}

static void fe_sqr(P256Fe *out, const P256Fe *a) {
    fe_mul(out, a, a);
}

/* Compute out = a^(p-2) mod p */
static void fe_inv(P256Fe *out, const P256Fe *a) {
    /* p - 2 in little-endian 32-bit words */
    static const uint32_t exp_pm2[8] = {
        0xFFFFFFFDU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U,
        0x00000000U, 0x00000000U, 0x00000001U, 0xFFFFFFFFU
    };

    P256Fe res = {{1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}};
    P256Fe base = *a;
    for (size_t wi = 0U; wi < 8U; wi++) {
        uint32_t word = exp_pm2[wi];
        for (unsigned int bi = 0U; bi < 32U; bi++) {
            if (((word >> bi) & 1U) != 0U) {
                fe_mul(&res, &res, &base);
            }
            if (!(wi == 7U && bi == 31U)) {
                fe_sqr(&base, &base);
            }
        }
    }
    *out = res;
    crypto_wipe(&res, sizeof(res));
    crypto_wipe(&base, sizeof(base));
}

/* Renes-Costello-Batina 2015 Algorithm 4: complete projective addition (a = -3) */
static void pt_add_complete(P256Proj *out, const P256Proj *p, const P256Proj *q) {
    P256Fe t0, t1, t2, t3, t4, x3, y3, z3;

    fe_mul(&t0, &p->x, &q->x);
    fe_mul(&t1, &p->y, &q->y);
    fe_mul(&t2, &p->z, &q->z);
    fe_add(&t3, &p->x, &p->y);
    fe_add(&t4, &q->x, &q->y);
    fe_mul(&t3, &t3, &t4);
    fe_add(&t4, &t0, &t1);
    fe_sub(&t3, &t3, &t4);
    fe_add(&t4, &p->y, &p->z);
    fe_add(&x3, &q->y, &q->z);
    fe_mul(&t4, &t4, &x3);
    fe_add(&x3, &t1, &t2);
    fe_sub(&t4, &t4, &x3);
    fe_add(&x3, &p->x, &p->z);
    fe_add(&y3, &q->x, &q->z);
    fe_mul(&x3, &x3, &y3);
    fe_add(&y3, &t0, &t2);
    fe_sub(&y3, &x3, &y3);
    fe_mul(&z3, &P256_B, &t2);
    fe_sub(&x3, &y3, &z3);
    fe_add(&z3, &x3, &x3);
    fe_add(&x3, &x3, &z3);
    fe_sub(&z3, &t1, &x3);
    fe_add(&x3, &t1, &x3);
    fe_mul(&y3, &P256_B, &y3);
    fe_add(&t1, &t2, &t2);
    fe_add(&t2, &t1, &t2);
    fe_sub(&y3, &y3, &t2);
    fe_sub(&y3, &y3, &t0);
    fe_add(&t1, &y3, &y3);
    fe_add(&y3, &t1, &y3);
    fe_add(&t1, &t0, &t0);
    fe_add(&t0, &t1, &t0);
    fe_sub(&t0, &t0, &t2);
    fe_mul(&t1, &t4, &y3);
    fe_mul(&t2, &t0, &y3);
    fe_mul(&y3, &x3, &z3);
    fe_add(&y3, &y3, &t2);
    fe_mul(&x3, &t3, &x3);
    fe_sub(&x3, &x3, &t1);
    fe_mul(&z3, &t4, &z3);
    fe_mul(&t1, &t3, &t0);
    fe_add(&z3, &z3, &t1);

    out->x = x3;
    out->y = y3;
    out->z = z3;

    crypto_wipe(&t0, sizeof(t0));
    crypto_wipe(&t1, sizeof(t1));
    crypto_wipe(&t2, sizeof(t2));
    crypto_wipe(&t3, sizeof(t3));
    crypto_wipe(&t4, sizeof(t4));
    crypto_wipe(&x3, sizeof(x3));
    crypto_wipe(&y3, sizeof(y3));
    crypto_wipe(&z3, sizeof(z3));
}

/* Renes-Costello-Batina 2015 Algorithm 6: projective doubling (a = -3) */
static void pt_dbl_complete(P256Proj *out, const P256Proj *p) {
    P256Fe t0, t1, t2, t3, x3, y3, z3;

    fe_sqr(&t0, &p->x);
    fe_sqr(&t1, &p->y);
    fe_sqr(&t2, &p->z);
    fe_mul(&t3, &p->x, &p->y);
    fe_add(&t3, &t3, &t3);
    fe_mul(&z3, &p->x, &p->z);
    fe_add(&z3, &z3, &z3);
    fe_mul(&y3, &P256_B, &t2);
    fe_sub(&y3, &y3, &z3);
    fe_add(&x3, &y3, &y3);
    fe_add(&y3, &x3, &y3);
    fe_sub(&x3, &t1, &y3);
    fe_add(&y3, &t1, &y3);
    fe_mul(&y3, &x3, &y3);
    fe_mul(&x3, &x3, &t3);
    fe_add(&t3, &t2, &t2);
    fe_add(&t2, &t2, &t3);
    fe_mul(&z3, &P256_B, &z3);
    fe_sub(&z3, &z3, &t2);
    fe_sub(&z3, &z3, &t0);
    fe_add(&t3, &z3, &z3);
    fe_add(&z3, &z3, &t3);
    fe_add(&t3, &t0, &t0);
    fe_add(&t0, &t3, &t0);
    fe_sub(&t0, &t0, &t2);
    fe_mul(&t0, &t0, &z3);
    fe_add(&y3, &y3, &t0);
    fe_mul(&t0, &p->y, &p->z);
    fe_add(&t0, &t0, &t0);
    fe_mul(&z3, &t0, &z3);
    fe_sub(&x3, &x3, &z3);
    fe_mul(&z3, &t0, &t1);
    fe_add(&z3, &z3, &z3);
    fe_add(&z3, &z3, &z3);

    out->x = x3;
    out->y = y3;
    out->z = z3;

    crypto_wipe(&t0, sizeof(t0));
    crypto_wipe(&t1, sizeof(t1));
    crypto_wipe(&t2, sizeof(t2));
    crypto_wipe(&t3, sizeof(t3));
    crypto_wipe(&x3, sizeof(x3));
    crypto_wipe(&y3, sizeof(y3));
    crypto_wipe(&z3, sizeof(z3));
}

static bool p256_point_on_curve(const P256Fe *x, const P256Fe *y) {
    /* y^2 == x^3 - 3x + b (mod p) */
    P256Fe lhs, rhs, x2, three_x;
    fe_sqr(&lhs, y);
    fe_sqr(&x2, x);
    fe_mul(&rhs, &x2, x);
    fe_add(&three_x, x, x);
    fe_add(&three_x, &three_x, x);
    fe_sub(&rhs, &rhs, &three_x);
    fe_add(&rhs, &rhs, &P256_B);
    return fe_eq_ct(&lhs, &rhs) == 1U;
}

bool proton_p256_public_from_private(const uint8_t d[32],
                                     uint8_t out_x[32],
                                     uint8_t out_y[32]) {
    if (!d || !out_x || !out_y) {
        return false;
    }

    P256Fe d_fe;
    fe_from_be(&d_fe, d);

    /* Validate 0 < d < n */
    if (fe_is_zero_ct(&d_fe) != 0U || fe_lt_ct(&d_fe, &P256_N) == 0U) {
        crypto_wipe(&d_fe, sizeof(d_fe));
        return false;
    }

    P256Proj r0;
    memset(&r0, 0, sizeof(r0));
    r0.y.v[0] = 1U; /* Point at infinity (0 : 1 : 0) */

    P256Proj r1;
    r1.x = P256_GX;
    r1.y = P256_GY;
    memset(&r1.z, 0, sizeof(r1.z));
    r1.z.v[0] = 1U;

    /* Constant-time Montgomery ladder over 256 bits */
    for (int bit_idx = 255; bit_idx >= 0; bit_idx--) {
        size_t word_idx = (size_t)bit_idx >> 5;
        unsigned int shift = (unsigned int)(bit_idx & 31);
        uint32_t bit = (d_fe.v[word_idx] >> shift) & 1U;

        proj_cswap(&r0, &r1, bit);
        pt_add_complete(&r1, &r0, &r1);
        pt_dbl_complete(&r0, &r0);
        proj_cswap(&r0, &r1, bit);
    }

    bool ok = (fe_is_zero_ct(&r0.z) == 0U);
    if (ok) {
        P256Fe z_inv, ax, ay;
        fe_inv(&z_inv, &r0.z);
        fe_mul(&ax, &r0.x, &z_inv);
        fe_mul(&ay, &r0.y, &z_inv);
        ok = p256_point_on_curve(&ax, &ay);
        if (ok) {
            fe_to_be(out_x, &ax);
            fe_to_be(out_y, &ay);
        }
        crypto_wipe(&z_inv, sizeof(z_inv));
        crypto_wipe(&ax, sizeof(ax));
        crypto_wipe(&ay, sizeof(ay));
    }

    crypto_wipe(&d_fe, sizeof(d_fe));
    crypto_wipe(&r0, sizeof(r0));
    crypto_wipe(&r1, sizeof(r1));
    return ok;
}

/* ---------------- ASN.1 DER PKCS#8 Codec (P-256 & Ed25519) ---------------- */

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} DerReader;

static bool der_read_tlv(DerReader *r,
                         uint8_t expected_tag,
                         const uint8_t **out_val,
                         size_t *out_len) {
    if (r->pos >= r->len || r->buf[r->pos] != expected_tag) {
        return false;
    }
    r->pos++;
    if (r->pos >= r->len) {
        return false;
    }

    uint8_t lb = r->buf[r->pos++];
    size_t vlen = 0U;
    if ((lb & 0x80U) == 0U) {
        vlen = lb;
    } else {
        uint8_t nbytes = (uint8_t)(lb & 0x7FU);
        if (nbytes == 0U || nbytes > 2U || r->pos + nbytes > r->len) {
            return false;
        }
        if (nbytes == 1U) {
            vlen = r->buf[r->pos++];
            if (vlen < 0x80U) {
                return false; /* Non-minimal DER length */
            }
        } else {
            if (r->buf[r->pos] == 0U) {
                return false; /* Leading zero in DER length */
            }
            vlen = ((size_t)r->buf[r->pos] << 8) | (size_t)r->buf[r->pos + 1U];
            r->pos += 2U;
            if (vlen < 0x100U) {
                return false; /* Non-minimal DER length */
            }
        }
    }

    if (vlen > r->len - r->pos) {
        return false;
    }
    *out_val = r->buf + r->pos;
    *out_len = vlen;
    r->pos += vlen;
    return true;
}

static bool der_read_small_int(DerReader *r, int *out_val) {
    const uint8_t *val = NULL;
    size_t vlen = 0U;
    if (!der_read_tlv(r, 0x02U, &val, &vlen) || vlen != 1U || val[0] > 127U) {
        return false;
    }
    *out_val = (int)val[0];
    return true;
}

static bool der_parse_ec_p256_priv(const uint8_t *ec_der,
                                   size_t ec_len,
                                   ProtonRawKey *out_key) {
    static const uint8_t oid_p256[8] = {
        0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U
    };

    DerReader ec = {ec_der, ec_len, 0U};
    const uint8_t *seq = NULL;
    size_t seq_len = 0U;
    if (!der_read_tlv(&ec, 0x30U, &seq, &seq_len) || ec.pos != ec.len) {
        return false;
    }

    DerReader inner = {seq, seq_len, 0U};
    int ver = -1;
    if (!der_read_small_int(&inner, &ver) || ver != 1) {
        return false;
    }

    const uint8_t *priv_bytes = NULL;
    size_t priv_len = 0U;
    if (!der_read_tlv(&inner, 0x04U, &priv_bytes, &priv_len)) {
        return false;
    }
    if (priv_len == 0U || priv_len > 33U) {
        return false;
    }
    if (priv_len == 33U) {
        if (priv_bytes[0] != 0x00U) {
            return false;
        }
        memcpy(out_key->d, priv_bytes + 1U, 32U);
    } else {
        memset(out_key->d, 0, 32U);
        memcpy(out_key->d + (32U - priv_len), priv_bytes, priv_len);
    }

    /* Optional [0] EXPLICIT parameters */
    if (inner.pos < inner.len && inner.buf[inner.pos] == 0xA0U) {
        const uint8_t *p0 = NULL;
        size_t p0_len = 0U;
        if (!der_read_tlv(&inner, 0xA0U, &p0, &p0_len)) {
            return false;
        }
        DerReader pr = {p0, p0_len, 0U};
        const uint8_t *oid = NULL;
        size_t oid_len = 0U;
        if (!der_read_tlv(&pr, 0x06U, &oid, &oid_len) ||
            pr.pos != pr.len ||
            oid_len != sizeof(oid_p256) ||
            memcmp(oid, oid_p256, sizeof(oid_p256)) != 0) {
            return false;
        }
    }

    uint8_t calc_x[32];
    uint8_t calc_y[32];
    if (!proton_p256_public_from_private(out_key->d, calc_x, calc_y)) {
        crypto_wipe(calc_x, sizeof(calc_x));
        crypto_wipe(calc_y, sizeof(calc_y));
        return false;
    }

    bool ok = true;
    /* Optional [1] EXPLICIT BIT STRING publicKey */
    if (inner.pos < inner.len && inner.buf[inner.pos] == 0xA1U) {
        const uint8_t *p1 = NULL;
        size_t p1_len = 0U;
        if (!der_read_tlv(&inner, 0xA1U, &p1, &p1_len)) {
            ok = false;
        } else {
            DerReader br = {p1, p1_len, 0U};
            const uint8_t *bits = NULL;
            size_t bits_len = 0U;
            if (!der_read_tlv(&br, 0x03U, &bits, &bits_len) ||
                br.pos != br.len ||
                bits_len != 66U ||
                bits[0] != 0x00U ||
                bits[1] != 0x04U) {
                ok = false;
            } else {
                const uint8_t *px = bits + 2U;
                const uint8_t *py = bits + 34U;
                if (sodium_memcmp(px, calc_x, 32U) != 0 ||
                    sodium_memcmp(py, calc_y, 32U) != 0) {
                    ok = false;
                } else {
                    memcpy(out_key->x, px, 32U);
                    memcpy(out_key->y, py, 32U);
                }
            }
        }
    } else {
        memcpy(out_key->x, calc_x, 32U);
        memcpy(out_key->y, calc_y, 32U);
    }

    crypto_wipe(calc_x, sizeof(calc_x));
    crypto_wipe(calc_y, sizeof(calc_y));
    if (!ok || inner.pos != inner.len) {
        return false;
    }
    out_key->alg = PROTON_KEY_P256;
    return true;
}

bool proton_pkcs8_decode(const char *b64_pkcs8, ProtonRawKey *out_key) {
    static const uint8_t oid_ec_pubkey[7] = {
        0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U
    };
    static const uint8_t oid_p256[8] = {
        0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U
    };
    static const uint8_t oid_ed25519[3] = {
        0x2BU, 0x65U, 0x70U
    };

    if (!b64_pkcs8 || !out_key) {
        return false;
    }
    crypto_wipe(out_key, sizeof(*out_key));

    size_t b64_len = strlen(b64_pkcs8);
    if (b64_len == 0U || b64_len > 4096U) {
        return false;
    }

    uint8_t der_buf[3072];
    size_t der_len = 0U;
    if (!proton_b64_any_decode(b64_pkcs8, b64_len, der_buf, sizeof(der_buf), &der_len)) {
        crypto_wipe(der_buf, sizeof(der_buf));
        return false;
    }

    bool ok = false;
    DerReader top = {der_buf, der_len, 0U};
    const uint8_t *pki_seq = NULL;
    size_t pki_len = 0U;
    if (der_read_tlv(&top, 0x30U, &pki_seq, &pki_len) && top.pos == top.len) {
        DerReader pki = {pki_seq, pki_len, 0U};
        int ver = -1;
        const uint8_t *alg_seq = NULL;
        size_t alg_len = 0U;
        const uint8_t *pk_oct = NULL;
        size_t pk_oct_len = 0U;

        if (der_read_small_int(&pki, &ver) &&
            (ver == 0 || ver == 1) &&
            der_read_tlv(&pki, 0x30U, &alg_seq, &alg_len) &&
            der_read_tlv(&pki, 0x04U, &pk_oct, &pk_oct_len)) {
            DerReader alg = {alg_seq, alg_len, 0U};
            const uint8_t *oid = NULL;
            size_t oid_len = 0U;
            if (der_read_tlv(&alg, 0x06U, &oid, &oid_len)) {
                if (oid_len == sizeof(oid_ec_pubkey) &&
                    memcmp(oid, oid_ec_pubkey, sizeof(oid_ec_pubkey)) == 0) {
                    const uint8_t *curve_oid = NULL;
                    size_t curve_len = 0U;
                    if (der_read_tlv(&alg, 0x06U, &curve_oid, &curve_len) &&
                        alg.pos == alg.len &&
                        curve_len == sizeof(oid_p256) &&
                        memcmp(curve_oid, oid_p256, sizeof(oid_p256)) == 0 &&
                        ver == 0 &&
                        pki.pos == pki.len) {
                        ok = der_parse_ec_p256_priv(pk_oct, pk_oct_len, out_key);
                    }
                } else if (oid_len == sizeof(oid_ed25519) &&
                           memcmp(oid, oid_ed25519, sizeof(oid_ed25519)) == 0 &&
                           alg.pos == alg.len) {
                    DerReader inner_oct = {pk_oct, pk_oct_len, 0U};
                    const uint8_t *seed = NULL;
                    size_t seed_len = 0U;
                    if (der_read_tlv(&inner_oct, 0x04U, &seed, &seed_len) &&
                        inner_oct.pos == inner_oct.len &&
                        seed_len == 32U) {
                        uint8_t sk_tmp[crypto_sign_ed25519_SECRETKEYBYTES];
                        memcpy(out_key->d, seed, 32U);
                        if (crypto_sign_ed25519_seed_keypair(out_key->x, sk_tmp, out_key->d) == 0) {
                            memset(out_key->y, 0, sizeof(out_key->y));
                            out_key->alg = PROTON_KEY_ED25519;
                            ok = true;
                        }
                        crypto_wipe(sk_tmp, sizeof(sk_tmp));

                        if (ok && ver == 1) {
                            /* Optional RFC 8410 v2 [0] attributes and [1] IMPLICIT publicKey */
                            if (pki.pos < pki.len && pki.buf[pki.pos] == 0xA0U) {
                                const uint8_t *attr = NULL;
                                size_t attr_len = 0U;
                                if (!der_read_tlv(&pki, 0xA0U, &attr, &attr_len)) {
                                    ok = false;
                                }
                            }
                            if (ok && pki.pos < pki.len && pki.buf[pki.pos] == 0x81U) {
                                const uint8_t *pub_bits = NULL;
                                size_t pub_bits_len = 0U;
                                if (!der_read_tlv(&pki, 0x81U, &pub_bits, &pub_bits_len) ||
                                    pub_bits_len != 33U ||
                                    pub_bits[0] != 0x00U ||
                                    sodium_memcmp(pub_bits + 1U, out_key->x, 32U) != 0) {
                                    ok = false;
                                }
                            }
                        }
                        if (pki.pos != pki.len) {
                            ok = false;
                        }
                    }
                }
            }
        }
    }

    crypto_wipe(der_buf, sizeof(der_buf));
    if (!ok) {
        crypto_wipe(out_key, sizeof(*out_key));
    }
    return ok;
}

bool proton_pkcs8_encode(const ProtonRawKey *key, char *out_b64url, size_t out_cap) {
    if (!key || !out_b64url) {
        return false;
    }

    if (key->alg == PROTON_KEY_ED25519) {
        static const uint8_t ed_hdr[16] = {
            0x30U, 0x2EU, 0x02U, 0x01U, 0x00U, 0x30U, 0x05U, 0x06U,
            0x03U, 0x2BU, 0x65U, 0x70U, 0x04U, 0x22U, 0x04U, 0x20U
        };
        uint8_t der[PROTON_ED25519_PKCS8_LEN];
        memcpy(der, ed_hdr, sizeof(ed_hdr));
        memcpy(der + sizeof(ed_hdr), key->d, 32U);
        bool ok = proton_b64url_encode(der, sizeof(der), out_b64url, out_cap, NULL);
        crypto_wipe(der, sizeof(der));
        return ok;
    }

    if (key->alg == PROTON_KEY_P256) {
        static const uint8_t p256_hdr[36] = {
            0x30U, 0x81U, 0x87U,
            0x02U, 0x01U, 0x00U,
            0x30U, 0x13U,
            0x06U, 0x07U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U,
            0x06U, 0x08U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U,
            0x04U, 0x6DU,
            0x30U, 0x6BU,
            0x02U, 0x01U, 0x01U,
            0x04U, 0x20U
        };
        static const uint8_t pub_hdr[5] = {
            0xA1U, 0x44U, 0x03U, 0x42U, 0x00U
        };

        uint8_t calc_x[32];
        uint8_t calc_y[32];
        if (!proton_p256_public_from_private(key->d, calc_x, calc_y)) {
            crypto_wipe(calc_x, sizeof(calc_x));
            crypto_wipe(calc_y, sizeof(calc_y));
            return false;
        }
        if (sodium_memcmp(calc_x, key->x, 32U) != 0 ||
            sodium_memcmp(calc_y, key->y, 32U) != 0) {
            crypto_wipe(calc_x, sizeof(calc_x));
            crypto_wipe(calc_y, sizeof(calc_y));
            return false;
        }
        crypto_wipe(calc_x, sizeof(calc_x));
        crypto_wipe(calc_y, sizeof(calc_y));

        uint8_t der[PROTON_P256_PKCS8_LEN];
        size_t pos = 0U;
        memcpy(der + pos, p256_hdr, sizeof(p256_hdr));
        pos += sizeof(p256_hdr);
        memcpy(der + pos, key->d, 32U);
        pos += 32U;
        memcpy(der + pos, pub_hdr, sizeof(pub_hdr));
        pos += sizeof(pub_hdr);
        der[pos++] = 0x04U;
        memcpy(der + pos, key->x, 32U);
        pos += 32U;
        memcpy(der + pos, key->y, 32U);
        pos += 32U;

        bool ok = (pos == PROTON_P256_PKCS8_LEN) &&
                  proton_b64url_encode(der, pos, out_b64url, out_cap, NULL);
        crypto_wipe(der, sizeof(der));
        return ok;
    }

    return false;
}

/* ---------------- Bounded MessagePack Reader / Writer ---------------- */

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} MpReader;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
} MpWriter;

static bool mp_read_u8(MpReader *r, uint8_t *out) {
    if (r->pos >= r->len) {
        return false;
    }
    *out = r->buf[r->pos++];
    return true;
}

static bool mp_read_u16_be(MpReader *r, uint16_t *out) {
    if (r->len - r->pos < 2U) {
        return false;
    }
    *out = (uint16_t)(((uint16_t)r->buf[r->pos] << 8) | (uint16_t)r->buf[r->pos + 1U]);
    r->pos += 2U;
    return true;
}

static bool mp_read_u32_be(MpReader *r, uint32_t *out) {
    if (r->len - r->pos < 4U) {
        return false;
    }
    *out = ((uint32_t)r->buf[r->pos] << 24) |
           ((uint32_t)r->buf[r->pos + 1U] << 16) |
           ((uint32_t)r->buf[r->pos + 2U] << 8) |
           (uint32_t)r->buf[r->pos + 3U];
    r->pos += 4U;
    return true;
}

static bool mp_read_u64_be(MpReader *r, uint64_t *out) {
    if (r->len - r->pos < 8U) {
        return false;
    }
    uint64_t v = 0U;
    for (size_t i = 0U; i < 8U; i++) {
        v = (v << 8) | (uint64_t)r->buf[r->pos + i];
    }
    r->pos += 8U;
    *out = v;
    return true;
}

static bool mp_read_uint64(MpReader *r, uint64_t *out) {
    uint8_t tag = 0U;
    if (!mp_read_u8(r, &tag)) {
        return false;
    }
    if (tag <= 0x7FU) {
        *out = (uint64_t)tag;
        return true;
    }
    if (tag == 0xCCU) {
        uint8_t v = 0U;
        if (!mp_read_u8(r, &v)) {
            return false;
        }
        *out = (uint64_t)v;
        return true;
    }
    if (tag == 0xCDU) {
        uint16_t v = 0U;
        if (!mp_read_u16_be(r, &v)) {
            return false;
        }
        *out = (uint64_t)v;
        return true;
    }
    if (tag == 0xCEU) {
        uint32_t v = 0U;
        if (!mp_read_u32_be(r, &v)) {
            return false;
        }
        *out = (uint64_t)v;
        return true;
    }
    if (tag == 0xCFU) {
        return mp_read_u64_be(r, out);
    }
    if (tag == 0xD0U) {
        uint8_t u = 0U;
        if (!mp_read_u8(r, &u) || (u & 0x80U) != 0U) {
            return false;
        }
        *out = (uint64_t)u;
        return true;
    }
    if (tag == 0xD1U) {
        uint16_t u = 0U;
        if (!mp_read_u16_be(r, &u) || (u & 0x8000U) != 0U) {
            return false;
        }
        *out = (uint64_t)u;
        return true;
    }
    if (tag == 0xD2U) {
        uint32_t u = 0U;
        if (!mp_read_u32_be(r, &u) || (u & 0x80000000U) != 0U) {
            return false;
        }
        *out = (uint64_t)u;
        return true;
    }
    if (tag == 0xD3U) {
        uint64_t u = 0U;
        if (!mp_read_u64_be(r, &u) || (u & 0x8000000000000000ULL) != 0U) {
            return false;
        }
        *out = u;
        return true;
    }
    return false;
}

static bool mp_read_int64(MpReader *r, int64_t *out) {
    uint8_t tag = 0U;
    if (!mp_read_u8(r, &tag)) {
        return false;
    }
    if (tag <= 0x7FU) {
        *out = (int64_t)tag;
        return true;
    }
    if (tag >= 0xE0U) {
        *out = (int64_t)(int8_t)tag;
        return true;
    }
    if (tag == 0xCCU) {
        uint8_t v = 0U;
        if (!mp_read_u8(r, &v)) {
            return false;
        }
        *out = (int64_t)v;
        return true;
    }
    if (tag == 0xCDU) {
        uint16_t v = 0U;
        if (!mp_read_u16_be(r, &v)) {
            return false;
        }
        *out = (int64_t)v;
        return true;
    }
    if (tag == 0xCEU) {
        uint32_t v = 0U;
        if (!mp_read_u32_be(r, &v)) {
            return false;
        }
        *out = (int64_t)v;
        return true;
    }
    if (tag == 0xCFU) {
        uint64_t v = 0U;
        if (!mp_read_u64_be(r, &v) || v > (uint64_t)INT64_MAX) {
            return false;
        }
        *out = (int64_t)v;
        return true;
    }
    if (tag == 0xD0U) {
        uint8_t u = 0U;
        if (!mp_read_u8(r, &u)) {
            return false;
        }
        *out = (int64_t)(int8_t)u;
        return true;
    }
    if (tag == 0xD1U) {
        uint16_t u = 0U;
        if (!mp_read_u16_be(r, &u)) {
            return false;
        }
        *out = (int64_t)(int16_t)u;
        return true;
    }
    if (tag == 0xD2U) {
        uint32_t u = 0U;
        if (!mp_read_u32_be(r, &u)) {
            return false;
        }
        *out = (int64_t)(int32_t)u;
        return true;
    }
    if (tag == 0xD3U) {
        uint64_t u = 0U;
        if (!mp_read_u64_be(r, &u)) {
            return false;
        }
        *out = (int64_t)u;
        return true;
    }
    return false;
}

static bool mp_read_str(MpReader *r, char *out, size_t out_cap, size_t *out_len) {
    uint8_t tag = 0U;
    if (!mp_read_u8(r, &tag)) {
        return false;
    }
    size_t slen = 0U;
    if (tag >= 0xA0U && tag <= 0xBFU) {
        slen = (size_t)(tag & 0x1FU);
    } else if (tag == 0xD9U) {
        uint8_t n = 0U;
        if (!mp_read_u8(r, &n)) {
            return false;
        }
        slen = n;
    } else if (tag == 0xDAU) {
        uint16_t n = 0U;
        if (!mp_read_u16_be(r, &n)) {
            return false;
        }
        slen = n;
    } else if (tag == 0xDBU) {
        uint32_t n = 0U;
        if (!mp_read_u32_be(r, &n)) {
            return false;
        }
        slen = n;
    } else {
        return false;
    }

    if (slen > r->len - r->pos || slen >= out_cap) {
        return false;
    }
    if (memchr(r->buf + r->pos, '\0', slen) != NULL) {
        return false;
    }
    if (slen > 0U) {
        memcpy(out, r->buf + r->pos, slen);
    }
    out[slen] = '\0';
    r->pos += slen;
    if (out_len) {
        *out_len = slen;
    }
    return true;
}

static bool mp_read_array_hdr(MpReader *r, size_t *out_count) {
    uint8_t tag = 0U;
    if (!mp_read_u8(r, &tag)) {
        return false;
    }
    size_t count = 0U;
    if (tag >= 0x90U && tag <= 0x9FU) {
        count = (size_t)(tag & 0x0FU);
    } else if (tag == 0xDCU) {
        uint16_t n = 0U;
        if (!mp_read_u16_be(r, &n)) {
            return false;
        }
        count = n;
    } else if (tag == 0xDDU) {
        uint32_t n = 0U;
        if (!mp_read_u32_be(r, &n)) {
            return false;
        }
        count = n;
    } else {
        return false;
    }

    if (count > r->len - r->pos) {
        return false;
    }
    *out_count = count;
    return true;
}

static bool mp_read_map_hdr(MpReader *r, size_t *out_count) {
    uint8_t tag = 0U;
    if (!mp_read_u8(r, &tag)) {
        return false;
    }
    size_t count = 0U;
    if (tag >= 0x80U && tag <= 0x8FU) {
        count = (size_t)(tag & 0x0FU);
    } else if (tag == 0xDEU) {
        uint16_t n = 0U;
        if (!mp_read_u16_be(r, &n)) {
            return false;
        }
        count = n;
    } else if (tag == 0xDFU) {
        uint32_t n = 0U;
        if (!mp_read_u32_be(r, &n)) {
            return false;
        }
        count = n;
    } else {
        return false;
    }

    if (count > (r->len - r->pos) / 2U) {
        return false;
    }
    *out_count = count;
    return true;
}

static bool mp_peek_is_nil(const MpReader *r) {
    return (r->pos < r->len) && (r->buf[r->pos] == 0xC0U);
}

/* Read byte array encoded either as MessagePack array of u8 or MessagePack bin */
static bool mp_read_bytes(MpReader *r, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (r->pos >= r->len) {
        return false;
    }
    uint8_t tag = r->buf[r->pos];

    if (tag == 0xC4U || tag == 0xC5U || tag == 0xC6U) {
        r->pos++;
        size_t blen = 0U;
        if (tag == 0xC4U) {
            uint8_t n = 0U;
            if (!mp_read_u8(r, &n)) {
                return false;
            }
            blen = n;
        } else if (tag == 0xC5U) {
            uint16_t n = 0U;
            if (!mp_read_u16_be(r, &n)) {
                return false;
            }
            blen = n;
        } else {
            uint32_t n = 0U;
            if (!mp_read_u32_be(r, &n)) {
                return false;
            }
            blen = n;
        }
        if (blen > r->len - r->pos || blen > out_cap) {
            return false;
        }
        if (blen > 0U) {
            memcpy(out, r->buf + r->pos, blen);
        }
        r->pos += blen;
        *out_len = blen;
        return true;
    }

    size_t count = 0U;
    if (!mp_read_array_hdr(r, &count) || count > out_cap) {
        return false;
    }
    for (size_t i = 0U; i < count; i++) {
        int64_t val = -1;
        if (!mp_read_int64(r, &val) || val < 0 || val > 255) {
            crypto_wipe(out, i);
            return false;
        }
        out[i] = (uint8_t)val;
    }
    *out_len = count;
    return true;
}

static bool mp_skip_value(MpReader *r, size_t depth) {
    if (depth >= PROTON_MP_MAX_DEPTH) {
        return false;
    }
    uint8_t tag = 0U;
    if (!mp_read_u8(r, &tag)) {
        return false;
    }

    if (tag <= 0x7FU || tag >= 0xE0U) {
        return true;
    }
    if (tag >= 0x80U && tag <= 0x8FU) {
        size_t cnt = (size_t)(tag & 0x0FU);
        if (cnt > (r->len - r->pos) / 2U) {
            return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
            if (!mp_skip_value(r, depth + 1U) || !mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    if (tag >= 0x90U && tag <= 0x9FU) {
        size_t cnt = (size_t)(tag & 0x0FU);
        if (cnt > r->len - r->pos) {
            return false;
        }
        for (size_t i = 0U; i < cnt; i++) {
            if (!mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    if (tag >= 0xA0U && tag <= 0xBFU) {
        size_t slen = (size_t)(tag & 0x1FU);
        if (slen > r->len - r->pos) {
            return false;
        }
        r->pos += slen;
        return true;
    }

    switch (tag) {
    case 0xC0U:
    case 0xC2U:
    case 0xC3U:
        return true;
    case 0xC1U:
        return false;
    case 0xC4U:
    case 0xD9U: {
        uint8_t n = 0U;
        if (!mp_read_u8(r, &n) || (size_t)n > r->len - r->pos) {
            return false;
        }
        r->pos += n;
        return true;
    }
    case 0xC5U:
    case 0xDAU: {
        uint16_t n = 0U;
        if (!mp_read_u16_be(r, &n) || (size_t)n > r->len - r->pos) {
            return false;
        }
        r->pos += n;
        return true;
    }
    case 0xC6U:
    case 0xDBU: {
        uint32_t n = 0U;
        if (!mp_read_u32_be(r, &n) || (size_t)n > r->len - r->pos) {
            return false;
        }
        r->pos += n;
        return true;
    }
    case 0xC7U: {
        uint8_t n = 0U;
        if (!mp_read_u8(r, &n) || (size_t)n + 1U > r->len - r->pos) {
            return false;
        }
        r->pos += (size_t)n + 1U;
        return true;
    }
    case 0xC8U: {
        uint16_t n = 0U;
        if (!mp_read_u16_be(r, &n) || (size_t)n + 1U > r->len - r->pos) {
            return false;
        }
        r->pos += (size_t)n + 1U;
        return true;
    }
    case 0xC9U: {
        uint32_t n = 0U;
        if (!mp_read_u32_be(r, &n) || (size_t)n > r->len - r->pos ||
            r->len - r->pos - (size_t)n < 1U) {
            return false;
        }
        r->pos += (size_t)n + 1U;
        return true;
    }
    case 0xCAU:
    case 0xCEU:
    case 0xD2U:
        if (r->len - r->pos < 4U) {
            return false;
        }
        r->pos += 4U;
        return true;
    case 0xCBU:
    case 0xCFU:
    case 0xD3U:
        if (r->len - r->pos < 8U) {
            return false;
        }
        r->pos += 8U;
        return true;
    case 0xCCU:
    case 0xD0U:
        if (r->len - r->pos < 1U) {
            return false;
        }
        r->pos += 1U;
        return true;
    case 0xCDU:
    case 0xD1U:
        if (r->len - r->pos < 2U) {
            return false;
        }
        r->pos += 2U;
        return true;
    case 0xD4U:
        if (r->len - r->pos < 2U) {
            return false;
        }
        r->pos += 2U;
        return true;
    case 0xD5U:
        if (r->len - r->pos < 3U) {
            return false;
        }
        r->pos += 3U;
        return true;
    case 0xD6U:
        if (r->len - r->pos < 5U) {
            return false;
        }
        r->pos += 5U;
        return true;
    case 0xD7U:
        if (r->len - r->pos < 9U) {
            return false;
        }
        r->pos += 9U;
        return true;
    case 0xD8U:
        if (r->len - r->pos < 17U) {
            return false;
        }
        r->pos += 17U;
        return true;
    case 0xDCU: {
        uint16_t cnt = 0U;
        if (!mp_read_u16_be(r, &cnt) || (size_t)cnt > r->len - r->pos) {
            return false;
        }
        for (size_t i = 0U; i < (size_t)cnt; i++) {
            if (!mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    case 0xDDU: {
        uint32_t cnt = 0U;
        if (!mp_read_u32_be(r, &cnt) || (size_t)cnt > r->len - r->pos) {
            return false;
        }
        for (size_t i = 0U; i < (size_t)cnt; i++) {
            if (!mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    case 0xDEU: {
        uint16_t cnt = 0U;
        if (!mp_read_u16_be(r, &cnt) || (size_t)cnt > (r->len - r->pos) / 2U) {
            return false;
        }
        for (size_t i = 0U; i < (size_t)cnt; i++) {
            if (!mp_skip_value(r, depth + 1U) || !mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    case 0xDFU: {
        uint32_t cnt = 0U;
        if (!mp_read_u32_be(r, &cnt) || (size_t)cnt > (r->len - r->pos) / 2U) {
            return false;
        }
        for (size_t i = 0U; i < (size_t)cnt; i++) {
            if (!mp_skip_value(r, depth + 1U) || !mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
        return true;
    }
    default:
        return false;
    }
}

static bool mp_write_byte(MpWriter *w, uint8_t b) {
    if (w->len >= w->cap) {
        return false;
    }
    w->buf[w->len++] = b;
    return true;
}

static bool mp_write_raw(MpWriter *w, const uint8_t *data, size_t n) {
    if (n > w->cap - w->len) {
        return false;
    }
    if (n > 0U) {
        memcpy(w->buf + w->len, data, n);
        w->len += n;
    }
    return true;
}

static bool mp_write_nil(MpWriter *w) {
    return mp_write_byte(w, 0xC0U);
}

static bool mp_write_uint(MpWriter *w, uint64_t val) {
    if (val <= 0x7FU) {
        return mp_write_byte(w, (uint8_t)val);
    }
    if (val <= 0xFFU) {
        uint8_t b[2] = {0xCCU, (uint8_t)val};
        return mp_write_raw(w, b, sizeof(b));
    }
    if (val <= 0xFFFFU) {
        uint8_t b[3] = {
            0xCDU,
            (uint8_t)((val >> 8) & 0xFFU),
            (uint8_t)(val & 0xFFU)
        };
        return mp_write_raw(w, b, sizeof(b));
    }
    if (val <= 0xFFFFFFFFULL) {
        uint8_t b[5] = {
            0xCEU,
            (uint8_t)((val >> 24) & 0xFFU),
            (uint8_t)((val >> 16) & 0xFFU),
            (uint8_t)((val >> 8) & 0xFFU),
            (uint8_t)(val & 0xFFU)
        };
        return mp_write_raw(w, b, sizeof(b));
    }
    uint8_t b[9];
    b[0] = 0xCFU;
    for (size_t i = 0U; i < 8U; i++) {
        b[1U + i] = (uint8_t)((val >> ((7U - i) * 8U)) & 0xFFU);
    }
    return mp_write_raw(w, b, sizeof(b));
}

static bool mp_write_neg_fixint(MpWriter *w, int8_t val) {
    if (val >= 0) {
        return mp_write_uint(w, (uint64_t)val);
    }
    if (val >= -32) {
        return mp_write_byte(w, (uint8_t)val);
    }
    uint8_t b[2] = {0xD0U, (uint8_t)val};
    return mp_write_raw(w, b, sizeof(b));
}

static bool mp_write_str(MpWriter *w, const char *s) {
    size_t slen = strlen(s);
    if (slen <= 31U) {
        if (!mp_write_byte(w, (uint8_t)(0xA0U | (uint8_t)slen))) {
            return false;
        }
    } else if (slen <= 255U) {
        uint8_t hdr[2] = {0xD9U, (uint8_t)slen};
        if (!mp_write_raw(w, hdr, sizeof(hdr))) {
            return false;
        }
    } else if (slen <= 65535U) {
        uint8_t hdr[3] = {
            0xDAU,
            (uint8_t)((slen >> 8) & 0xFFU),
            (uint8_t)(slen & 0xFFU)
        };
        if (!mp_write_raw(w, hdr, sizeof(hdr))) {
            return false;
        }
    } else {
        return false;
    }
    return mp_write_raw(w, (const uint8_t *)s, slen);
}

static bool mp_write_array_hdr(MpWriter *w, size_t count) {
    if (count <= 15U) {
        return mp_write_byte(w, (uint8_t)(0x90U | (uint8_t)count));
    }
    if (count <= 65535U) {
        uint8_t hdr[3] = {
            0xDCU,
            (uint8_t)((count >> 8) & 0xFFU),
            (uint8_t)(count & 0xFFU)
        };
        return mp_write_raw(w, hdr, sizeof(hdr));
    }
    if (count <= UINT32_MAX) {
        uint8_t hdr[5] = {
            0xDDU,
            (uint8_t)((count >> 24) & 0xFFU),
            (uint8_t)((count >> 16) & 0xFFU),
            (uint8_t)((count >> 8) & 0xFFU),
            (uint8_t)(count & 0xFFU)
        };
        return mp_write_raw(w, hdr, sizeof(hdr));
    }
    return false;
}

static bool mp_write_map_hdr(MpWriter *w, size_t count) {
    if (count <= 15U) {
        return mp_write_byte(w, (uint8_t)(0x80U | (uint8_t)count));
    }
    if (count <= 65535U) {
        uint8_t hdr[3] = {
            0xDEU,
            (uint8_t)((count >> 8) & 0xFFU),
            (uint8_t)(count & 0xFFU)
        };
        return mp_write_raw(w, hdr, sizeof(hdr));
    }
    return false;
}

static bool mp_write_u8_array(MpWriter *w, const uint8_t *bytes, size_t len) {
    if (!mp_write_array_hdr(w, len)) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        if (bytes[i] <= 0x7FU) {
            if (!mp_write_byte(w, bytes[i])) {
                return false;
            }
        } else {
            uint8_t pair[2] = {0xCCU, bytes[i]};
            if (!mp_write_raw(w, pair, sizeof(pair))) {
                return false;
            }
        }
    }
    return true;
}

/* ---------------- Proton Pass Passkey MessagePack Bridge ---------------- */

/* Read {"t": <tag>, "c": <content>} enum wrapper (arbitrary key order) */
static bool mp_read_tagged_enum(MpReader *r,
                                size_t depth,
                                char *out_t,
                                size_t t_cap,
                                size_t *out_c_pos,
                                size_t *out_c_end) {
    if (depth >= PROTON_MP_MAX_DEPTH) {
        return false;
    }
    size_t count = 0U;
    if (!mp_read_map_hdr(r, &count)) {
        return false;
    }

    bool has_t = false;
    bool has_c = false;
    size_t c_start = 0U;
    size_t c_end = 0U;
    char key_buf[32];

    for (size_t i = 0U; i < count; i++) {
        if (!mp_read_str(r, key_buf, sizeof(key_buf), NULL)) {
            return false;
        }
        if (strcmp(key_buf, "t") == 0) {
            if (has_t || !mp_read_str(r, out_t, t_cap, NULL)) {
                return false;
            }
            has_t = true;
        } else if (strcmp(key_buf, "c") == 0) {
            if (has_c) {
                return false;
            }
            c_start = r->pos;
            if (!mp_skip_value(r, depth + 1U)) {
                return false;
            }
            c_end = r->pos;
            has_c = true;
        } else {
            if (!mp_skip_value(r, depth + 1U)) {
                return false;
            }
        }
    }

    if (!has_t || !has_c) {
        return false;
    }
    *out_c_pos = c_start;
    *out_c_end = c_end;
    return true;
}

static bool mp_read_assign_str(MpReader *r, size_t depth, char *out, size_t out_cap) {
    char t_buf[32];
    size_t c_pos = 0U;
    size_t c_end = 0U;
    if (!mp_read_tagged_enum(r, depth, t_buf, sizeof(t_buf), &c_pos, &c_end) ||
        strcmp(t_buf, "assign") != 0) {
        return false;
    }
    MpReader cr = {r->buf + c_pos, c_end - c_pos, 0U};
    return mp_read_str(&cr, out, out_cap, NULL) && cr.pos == cr.len;
}

static bool mp_read_cose_int_val(MpReader *r, size_t depth, int64_t *out_val) {
    char t_buf[32];
    size_t c_pos = 0U;
    size_t c_end = 0U;
    if (!mp_read_tagged_enum(r, depth, t_buf, sizeof(t_buf), &c_pos, &c_end) ||
        strcmp(t_buf, "int") != 0) {
        return false;
    }

    MpReader cr = {r->buf + c_pos, c_end - c_pos, 0U};
    if (cr.pos < cr.len &&
        ((cr.buf[cr.pos] >= 0x80U && cr.buf[cr.pos] <= 0x8FU) ||
         cr.buf[cr.pos] == 0xDEU || cr.buf[cr.pos] == 0xDFU)) {
        size_t mcnt = 0U;
        if (!mp_read_map_hdr(&cr, &mcnt)) {
            return false;
        }
        bool has_inner = false;
        uint8_t le16[16];
        char key_buf[32];
        for (size_t i = 0U; i < mcnt; i++) {
            if (!mp_read_str(&cr, key_buf, sizeof(key_buf), NULL)) {
                return false;
            }
            if (strcmp(key_buf, "inner") == 0) {
                size_t blen = 0U;
                if (has_inner || !mp_read_bytes(&cr, le16, sizeof(le16), &blen) || blen != 16U) {
                    return false;
                }
                has_inner = true;
            } else {
                if (!mp_skip_value(&cr, depth + 2U)) {
                    return false;
                }
            }
        }
        if (!has_inner || cr.pos != cr.len) {
            return false;
        }
        /* Check upper 8 bytes are sign extension of low 8 bytes */
        uint8_t sign_byte = (le16[7] & 0x80U) ? 0xFFU : 0x00U;
        for (size_t i = 8U; i < 16U; i++) {
            if (le16[i] != sign_byte) {
                return false;
            }
        }
        uint64_t uval = 0U;
        for (size_t i = 0U; i < 8U; i++) {
            uval |= ((uint64_t)le16[i]) << (i * 8U);
        }
        *out_val = (int64_t)uval;
        return true;
    }

    return mp_read_int64(&cr, out_val) && cr.pos == cr.len;
}

static bool mp_read_cose_bytes_val(MpReader *r,
                                   size_t depth,
                                   uint8_t *out,
                                   size_t out_cap,
                                   size_t *out_len) {
    char t_buf[32];
    size_t c_pos = 0U;
    size_t c_end = 0U;
    if (!mp_read_tagged_enum(r, depth, t_buf, sizeof(t_buf), &c_pos, &c_end) ||
        strcmp(t_buf, "bytes") != 0) {
        return false;
    }
    MpReader cr = {r->buf + c_pos, c_end - c_pos, 0U};
    bool ok = mp_read_bytes(&cr, out, out_cap, out_len) && cr.pos == cr.len;
    return ok;
}

static bool mp_parse_cose_key(MpReader *r, size_t depth, ProtonRawKey *out_key) {
    if (depth >= PROTON_MP_MAX_DEPTH) {
        return false;
    }
    size_t map_cnt = 0U;
    if (!mp_read_map_hdr(r, &map_cnt)) {
        return false;
    }

    char kty[32] = "";
    char alg[32] = "";
    bool has_kty = false;
    bool has_alg = false;
    bool has_par = false;
    bool has_crv = false;
    bool has_x = false;
    bool has_y = false;
    bool has_d = false;
    int64_t crv = 0;

    uint8_t x_buf[32];
    uint8_t y_buf[32];
    uint8_t d_buf[32];
    memset(x_buf, 0, sizeof(x_buf));
    memset(y_buf, 0, sizeof(y_buf));
    memset(d_buf, 0, sizeof(d_buf));

    bool ok = true;
    char key_buf[32];
    for (size_t i = 0U; i < map_cnt && ok; i++) {
        if (!mp_read_str(r, key_buf, sizeof(key_buf), NULL)) {
            ok = false;
            break;
        }
        if (strcmp(key_buf, "kty") == 0) {
            if (has_kty || !mp_read_assign_str(r, depth + 1U, kty, sizeof(kty))) {
                ok = false;
            }
            has_kty = true;
        } else if (strcmp(key_buf, "alg") == 0) {
            if (has_alg || !mp_read_assign_str(r, depth + 1U, alg, sizeof(alg))) {
                ok = false;
            }
            has_alg = true;
        } else if (strcmp(key_buf, "par") == 0) {
            size_t par_cnt = 0U;
            if (has_par || !mp_read_array_hdr(r, &par_cnt)) {
                ok = false;
                break;
            }
            has_par = true;
            for (size_t p = 0U; p < par_cnt && ok; p++) {
                size_t pair_cnt = 0U;
                int64_t label = 0;
                if (!mp_read_array_hdr(r, &pair_cnt) ||
                    pair_cnt != 2U ||
                    !mp_read_cose_int_val(r, depth + 2U, &label)) {
                    ok = false;
                    break;
                }
                if (label == -1) {
                    if (has_crv || !mp_read_cose_int_val(r, depth + 2U, &crv)) {
                        ok = false;
                    }
                    has_crv = true;
                } else if (label == -2) {
                    size_t n = 0U;
                    if (has_x || !mp_read_cose_bytes_val(r, depth + 2U, x_buf, sizeof(x_buf), &n) || n != 32U) {
                        ok = false;
                    }
                    has_x = true;
                } else if (label == -3) {
                    size_t n = 0U;
                    if (has_y || !mp_read_cose_bytes_val(r, depth + 2U, y_buf, sizeof(y_buf), &n) || n != 32U) {
                        ok = false;
                    }
                    has_y = true;
                } else if (label == -4) {
                    size_t n = 0U;
                    if (has_d || !mp_read_cose_bytes_val(r, depth + 2U, d_buf, sizeof(d_buf), &n) || n != 32U) {
                        ok = false;
                    }
                    has_d = true;
                } else {
                    if (!mp_skip_value(r, depth + 2U)) {
                        ok = false;
                    }
                }
            }
        } else {
            if (!mp_skip_value(r, depth + 1U)) {
                ok = false;
            }
        }
    }

    if (ok && has_kty && has_alg && has_par && has_crv && has_x && has_d) {
        if (strcmp(kty, "EC2") == 0 && strcmp(alg, "ES256") == 0 && crv == 1 && has_y) {
            uint8_t calc_x[32];
            uint8_t calc_y[32];
            if (proton_p256_public_from_private(d_buf, calc_x, calc_y) &&
                sodium_memcmp(calc_x, x_buf, 32U) == 0 &&
                sodium_memcmp(calc_y, y_buf, 32U) == 0) {
                out_key->alg = PROTON_KEY_P256;
                memcpy(out_key->d, d_buf, 32U);
                memcpy(out_key->x, x_buf, 32U);
                memcpy(out_key->y, y_buf, 32U);
            } else {
                ok = false;
            }
            crypto_wipe(calc_x, sizeof(calc_x));
            crypto_wipe(calc_y, sizeof(calc_y));
        } else if (strcmp(kty, "OKP") == 0 && strcmp(alg, "EdDSA") == 0 && crv == 6 && !has_y) {
            uint8_t calc_pk[32];
            uint8_t tmp_sk[crypto_sign_ed25519_SECRETKEYBYTES];
            if (crypto_sign_ed25519_seed_keypair(calc_pk, tmp_sk, d_buf) == 0 &&
                sodium_memcmp(calc_pk, x_buf, 32U) == 0) {
                out_key->alg = PROTON_KEY_ED25519;
                memcpy(out_key->d, d_buf, 32U);
                memcpy(out_key->x, x_buf, 32U);
                memset(out_key->y, 0, sizeof(out_key->y));
            } else {
                ok = false;
            }
            crypto_wipe(calc_pk, sizeof(calc_pk));
            crypto_wipe(tmp_sk, sizeof(tmp_sk));
        } else {
            ok = false;
        }
    } else {
        ok = false;
    }

    crypto_wipe(x_buf, sizeof(x_buf));
    crypto_wipe(y_buf, sizeof(y_buf));
    crypto_wipe(d_buf, sizeof(d_buf));
    return ok;
}

bool proton_passkey_decode_content(const char *content_b64,
                                   VaultPasskey *out_pk,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!content_b64 || !out_pk) {
        set_err(err_buf, err_cap, "Invalid arguments for passkey decode.");
        return false;
    }
    crypto_wipe(out_pk, sizeof(*out_pk));

    size_t b64_len = strlen(content_b64);
    if (b64_len == 0U || b64_len > PROTON_MAX_B64_CONTENT) {
        set_err(err_buf, err_cap, "Invalid Proton passkey content length.");
        return false;
    }

    size_t outer_cap = ((b64_len + 3U) / 4U) * 3U + 4U;
    uint8_t *outer_buf = sodium_malloc(outer_cap);
    uint8_t *inner_buf = sodium_malloc(PROTON_MAX_INNER_BYTES);
    if (!outer_buf || !inner_buf) {
        lockfast_secret_free(outer_buf);
        lockfast_secret_free(inner_buf);
        set_err(err_buf, err_cap, "Out of locked memory decoding passkey.");
        return false;
    }

    size_t outer_len = 0U;
    if (!proton_b64_any_decode(content_b64, b64_len, outer_buf, outer_cap, &outer_len)) {
        lockfast_secret_free(outer_buf);
        lockfast_secret_free(inner_buf);
        set_err(err_buf, err_cap, "Invalid Base64 in Proton passkey content.");
        return false;
    }

    MpReader ordr = {outer_buf, outer_len, 0U};
    size_t outer_map_cnt = 0U;
    bool has_v = false;
    bool has_c = false;
    int64_t version = -1;
    size_t inner_len = 0U;
    bool ok = mp_read_map_hdr(&ordr, &outer_map_cnt);
    char key_buf[64];

    for (size_t i = 0U; i < outer_map_cnt && ok; i++) {
        if (!mp_read_str(&ordr, key_buf, sizeof(key_buf), NULL)) {
            ok = false;
            break;
        }
        if (strcmp(key_buf, "v") == 0) {
            if (has_v || !mp_read_int64(&ordr, &version)) {
                ok = false;
            }
            has_v = true;
        } else if (strcmp(key_buf, "c") == 0) {
            if (has_c || !mp_read_bytes(&ordr, inner_buf, PROTON_MAX_INNER_BYTES, &inner_len)) {
                ok = false;
            }
            has_c = true;
        } else {
            if (!mp_skip_value(&ordr, 1U)) {
                ok = false;
            }
        }
    }
    if (!ok || ordr.pos != ordr.len || !has_v || version != 1 || !has_c || inner_len == 0U) {
        lockfast_secret_free(outer_buf);
        lockfast_secret_free(inner_buf);
        set_err(err_buf, err_cap, "Malformed Proton passkey outer MessagePack envelope.");
        return false;
    }

    lockfast_secret_free(outer_buf);
    outer_buf = NULL;

    ProtonRawKey raw_key;
    crypto_wipe(&raw_key, sizeof(raw_key));

    uint8_t cid[PROTON_MAX_RAW_CID_LEN];
    uint8_t uh[PROTON_MAX_RAW_UH_LEN];
    size_t cid_len = 0U;
    size_t uh_len = 0U;
    memset(cid, 0, sizeof(cid));
    memset(uh, 0, sizeof(uh));

    bool has_key = false;
    bool has_cid = false;
    bool has_rid = false;
    bool has_uh = false;
    bool has_cnt = false;
    bool has_udn = false;
    bool has_un = false;
    uint64_t cnt_val = 0U;

    MpReader irdr = {inner_buf, inner_len, 0U};
    size_t inner_cnt = 0U;
    ok = mp_read_map_hdr(&irdr, &inner_cnt);
    for (size_t i = 0U; i < inner_cnt && ok; i++) {
        if (!mp_read_str(&irdr, key_buf, sizeof(key_buf), NULL)) {
            ok = false;
            break;
        }
        if (strcmp(key_buf, "key") == 0) {
            if (has_key || !mp_parse_cose_key(&irdr, 1U, &raw_key)) {
                ok = false;
            }
            has_key = true;
        } else if (strcmp(key_buf, "cid") == 0) {
            if (has_cid || !mp_read_bytes(&irdr, cid, sizeof(cid), &cid_len) || cid_len == 0U) {
                ok = false;
            }
            has_cid = true;
        } else if (strcmp(key_buf, "rid") == 0) {
            if (has_rid || !mp_read_str(&irdr, out_pk->rp_id, sizeof(out_pk->rp_id), NULL)) {
                ok = false;
            }
            has_rid = true;
        } else if (strcmp(key_buf, "uhd") == 0 || strcmp(key_buf, "uh") == 0) {
            if (has_uh) {
                ok = false;
            } else if (mp_peek_is_nil(&irdr)) {
                irdr.pos++;
                uh_len = 0U;
            } else if (!mp_read_bytes(&irdr, uh, sizeof(uh), &uh_len)) {
                ok = false;
            }
            has_uh = true;
        } else if (strcmp(key_buf, "cnt") == 0) {
            if (has_cnt) {
                ok = false;
            } else if (mp_peek_is_nil(&irdr)) {
                irdr.pos++;
                cnt_val = 0U;
            } else if (!mp_read_uint64(&irdr, &cnt_val)) {
                ok = false;
            }
            has_cnt = true;
        } else if (strcmp(key_buf, "udn") == 0) {
            if (has_udn) {
                ok = false;
            } else if (mp_peek_is_nil(&irdr)) {
                irdr.pos++;
                out_pk->user_display_name[0] = '\0';
            } else if (!mp_read_str(&irdr, out_pk->user_display_name, sizeof(out_pk->user_display_name), NULL)) {
                ok = false;
            }
            has_udn = true;
        } else if (strcmp(key_buf, "un") == 0) {
            if (has_un) {
                ok = false;
            } else if (mp_peek_is_nil(&irdr)) {
                irdr.pos++;
                out_pk->user_name[0] = '\0';
            } else if (!mp_read_str(&irdr, out_pk->user_name, sizeof(out_pk->user_name), NULL)) {
                ok = false;
            }
            has_un = true;
        } else {
            if (!mp_skip_value(&irdr, 1U)) {
                ok = false;
            }
        }
    }

    lockfast_secret_free(inner_buf);
    inner_buf = NULL;

    if (!ok || irdr.pos != irdr.len || !has_key || !has_cid || !has_rid) {
        crypto_wipe(&raw_key, sizeof(raw_key));
        crypto_wipe(cid, sizeof(cid));
        crypto_wipe(uh, sizeof(uh));
        crypto_wipe(out_pk, sizeof(*out_pk));
        set_err(err_buf, err_cap, "Invalid Proton passkey inner MessagePack fields.");
        return false;
    }

    bool map_ok = true;
    if (!proton_pkcs8_encode(&raw_key, out_pk->key_value, sizeof(out_pk->key_value))) {
        map_ok = false;
    }
    if (map_ok) {
        if (cid_len == 16U) {
            map_ok = proton_uuid_format(cid, out_pk->credential_id);
        } else {
            map_ok = proton_b64url_encode(cid,
                                          cid_len,
                                          out_pk->credential_id,
                                          sizeof(out_pk->credential_id),
                                          NULL);
        }
    }
    if (map_ok && uh_len > 0U) {
        map_ok = proton_b64url_encode(uh,
                                      uh_len,
                                      out_pk->user_handle,
                                      sizeof(out_pk->user_handle),
                                      NULL);
    }

    if (map_ok) {
        (void)snprintf(out_pk->key_type, sizeof(out_pk->key_type), "public-key");
        if (raw_key.alg == PROTON_KEY_P256) {
            (void)snprintf(out_pk->key_algorithm, sizeof(out_pk->key_algorithm), "ECDSA");
            (void)snprintf(out_pk->key_curve, sizeof(out_pk->key_curve), "P-256");
        } else {
            (void)snprintf(out_pk->key_algorithm, sizeof(out_pk->key_algorithm), "EdDSA");
            (void)snprintf(out_pk->key_curve, sizeof(out_pk->key_curve), "Ed25519");
        }
        (void)snprintf(out_pk->discoverable, sizeof(out_pk->discoverable), "true");
        (void)snprintf(out_pk->counter,
                       sizeof(out_pk->counter),
                       "%llu",
                       (unsigned long long)cnt_val);
        out_pk->present = true;
        map_ok = vault_passkey_is_valid(out_pk);
    }

    crypto_wipe(&raw_key, sizeof(raw_key));
    crypto_wipe(cid, sizeof(cid));
    crypto_wipe(uh, sizeof(uh));

    if (!map_ok) {
        crypto_wipe(out_pk, sizeof(*out_pk));
        set_err(err_buf, err_cap, "Decoded Proton passkey failed validation or buffer limits.");
        return false;
    }
    return true;
}

static bool parse_strict_u64(const char *s, uint64_t *out) {
    if (!s || s[0] == '\0') {
        *out = 0U;
        return true;
    }
    uint64_t acc = 0U;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(s[i] - '0');
        if (acc > (UINT64_MAX - d) / 10U) {
            return false;
        }
        acc = (acc * 10U) + d;
    }
    *out = acc;
    return true;
}

static bool mp_write_cose_int_pair(MpWriter *w, int8_t label, uint8_t curve_id) {
    uint8_t inner_le[16];
    memset(inner_le, 0, sizeof(inner_le));
    inner_le[0] = curve_id;

    return mp_write_array_hdr(w, 2U) &&
           mp_write_map_hdr(w, 2U) &&
           mp_write_str(w, "t") && mp_write_str(w, "int") &&
           mp_write_str(w, "c") && mp_write_neg_fixint(w, label) &&
           mp_write_map_hdr(w, 2U) &&
           mp_write_str(w, "t") && mp_write_str(w, "int") &&
           mp_write_str(w, "c") && mp_write_map_hdr(w, 1U) &&
           mp_write_str(w, "inner") && mp_write_u8_array(w, inner_le, sizeof(inner_le));
}

static bool mp_write_cose_bytes_pair(MpWriter *w, int8_t label, const uint8_t bytes[32]) {
    return mp_write_array_hdr(w, 2U) &&
           mp_write_map_hdr(w, 2U) &&
           mp_write_str(w, "t") && mp_write_str(w, "int") &&
           mp_write_str(w, "c") && mp_write_neg_fixint(w, label) &&
           mp_write_map_hdr(w, 2U) &&
           mp_write_str(w, "t") && mp_write_str(w, "bytes") &&
           mp_write_str(w, "c") && mp_write_u8_array(w, bytes, 32U);
}

bool proton_passkey_encode_content(const VaultPasskey *pk,
                                   char **out_content_b64,
                                   char *out_key_id,
                                   size_t key_id_cap,
                                   char *out_cred_b64,
                                   size_t cred_b64_cap,
                                   char *out_uh_b64,
                                   size_t uh_b64_cap,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!pk || !out_content_b64) {
        set_err(err_buf, err_cap, "Invalid arguments for passkey encode.");
        return false;
    }
    *out_content_b64 = NULL;

    if ((!out_key_id && key_id_cap > 0U) ||
        (!out_cred_b64 && cred_b64_cap > 0U) ||
        (!out_uh_b64 && uh_b64_cap > 0U)) {
        set_err(err_buf, err_cap, "Invalid metadata buffer arguments for passkey encode.");
        return false;
    }

    if (!pk->present || !vault_passkey_is_valid(pk)) {
        set_err(err_buf, err_cap, "Passkey entry is missing or invalid.");
        return false;
    }

    uint64_t cnt = 0U;
    if (!parse_strict_u64(pk->counter, &cnt)) {
        set_err(err_buf, err_cap, "Invalid passkey counter value.");
        return false;
    }

    ProtonRawKey raw_key;
    if (!proton_pkcs8_decode(pk->key_value, &raw_key)) {
        set_err(err_buf, err_cap, "Failed to decode passkey PKCS#8 key.");
        return false;
    }

    uint8_t cid[PROTON_MAX_RAW_CID_LEN];
    size_t cid_len = 0U;
    size_t cred_str_len = strlen(pk->credential_id);
    bool cid_ok = false;
    if (cred_str_len == 36U && proton_uuid_parse(pk->credential_id, cid)) {
        cid_len = 16U;
        cid_ok = true;
    } else {
        cid_ok = proton_b64_any_decode(pk->credential_id,
                                       cred_str_len,
                                       cid,
                                       sizeof(cid),
                                       &cid_len);
    }
    if (!cid_ok || cid_len == 0U) {
        crypto_wipe(&raw_key, sizeof(raw_key));
        crypto_wipe(cid, sizeof(cid));
        set_err(err_buf, err_cap, "Invalid passkey credentialId.");
        return false;
    }

    uint8_t uh[PROTON_MAX_RAW_UH_LEN];
    size_t uh_len = 0U;
    size_t uh_str_len = strlen(pk->user_handle);
    if (uh_str_len > 0U &&
        !proton_b64_any_decode(pk->user_handle, uh_str_len, uh, sizeof(uh), &uh_len)) {
        crypto_wipe(&raw_key, sizeof(raw_key));
        crypto_wipe(cid, sizeof(cid));
        crypto_wipe(uh, sizeof(uh));
        set_err(err_buf, err_cap, "Invalid passkey userHandle Base64.");
        return false;
    }

    const size_t inner_cap = 4096U;
    const size_t outer_cap = 8192U;
    uint8_t *inner_buf = sodium_malloc(inner_cap);
    uint8_t *outer_buf = sodium_malloc(outer_cap);
    if (!inner_buf || !outer_buf) {
        lockfast_secret_free(inner_buf);
        lockfast_secret_free(outer_buf);
        crypto_wipe(&raw_key, sizeof(raw_key));
        crypto_wipe(cid, sizeof(cid));
        crypto_wipe(uh, sizeof(uh));
        set_err(err_buf, err_cap, "Out of locked memory encoding passkey.");
        return false;
    }

    MpWriter iw = {inner_buf, inner_cap, 0U};
    const bool is_p256 = (raw_key.alg == PROTON_KEY_P256);
    bool w_ok = mp_write_map_hdr(&iw, 8U) &&
                mp_write_str(&iw, "key") &&
                mp_write_map_hdr(&iw, 6U) &&
                mp_write_str(&iw, "kty") && mp_write_map_hdr(&iw, 2U) &&
                mp_write_str(&iw, "t") && mp_write_str(&iw, "assign") &&
                mp_write_str(&iw, "c") && mp_write_str(&iw, is_p256 ? "EC2" : "OKP") &&
                mp_write_str(&iw, "kid") && mp_write_array_hdr(&iw, 0U) &&
                mp_write_str(&iw, "alg") && mp_write_map_hdr(&iw, 2U) &&
                mp_write_str(&iw, "t") && mp_write_str(&iw, "assign") &&
                mp_write_str(&iw, "c") && mp_write_str(&iw, is_p256 ? "ES256" : "EdDSA") &&
                mp_write_str(&iw, "kops") && mp_write_array_hdr(&iw, 0U) &&
                mp_write_str(&iw, "biv") && mp_write_array_hdr(&iw, 0U) &&
                mp_write_str(&iw, "par") && mp_write_array_hdr(&iw, is_p256 ? 4U : 3U) &&
                mp_write_cose_int_pair(&iw, -1, is_p256 ? 1U : 6U) &&
                mp_write_cose_bytes_pair(&iw, -2, raw_key.x);

    if (w_ok && is_p256) {
        w_ok = mp_write_cose_bytes_pair(&iw, -3, raw_key.y);
    }
    if (w_ok) {
        w_ok = mp_write_cose_bytes_pair(&iw, -4, raw_key.d) &&
               mp_write_str(&iw, "cid") && mp_write_u8_array(&iw, cid, cid_len) &&
               mp_write_str(&iw, "rid") && mp_write_str(&iw, pk->rp_id) &&
               mp_write_str(&iw, "uhd") &&
               ((uh_len > 0U) ? mp_write_u8_array(&iw, uh, uh_len) : mp_write_nil(&iw)) &&
               mp_write_str(&iw, "cnt") &&
               ((cnt == 0U) ? mp_write_nil(&iw) : mp_write_uint(&iw, cnt)) &&
               mp_write_str(&iw, "ext") && mp_write_map_hdr(&iw, 1U) &&
               mp_write_str(&iw, "hmac_secret") && mp_write_nil(&iw) &&
               mp_write_str(&iw, "udn") &&
               ((pk->user_display_name[0] != '\0') ? mp_write_str(&iw, pk->user_display_name)
                                                   : mp_write_nil(&iw)) &&
               mp_write_str(&iw, "un") &&
               ((pk->user_name[0] != '\0') ? mp_write_str(&iw, pk->user_name)
                                           : mp_write_nil(&iw));
    }

    MpWriter ow = {outer_buf, outer_cap, 0U};
    if (w_ok) {
        w_ok = mp_write_map_hdr(&ow, 2U) &&
               mp_write_str(&ow, "c") && mp_write_u8_array(&ow, iw.buf, iw.len) &&
               mp_write_str(&ow, "v") && mp_write_uint(&ow, 1U);
    }

    lockfast_secret_free(inner_buf);
    inner_buf = NULL;
    crypto_wipe(&raw_key, sizeof(raw_key));

    char *b64_out = NULL;
    if (w_ok) {
        size_t groups = ((ow.len - 1U) / 3U) + 1U;
        size_t b64_cap = groups * 4U + 1U;
        b64_out = sodium_malloc(b64_cap);
        if (!b64_out || !bw_b64_encode(ow.buf, ow.len, b64_out, b64_cap, NULL)) {
            w_ok = false;
        }
    }

    lockfast_secret_free(outer_buf);
    outer_buf = NULL;

    if (w_ok && out_key_id) {
        w_ok = proton_b64url_encode(cid, cid_len, out_key_id, key_id_cap, NULL);
    }
    if (w_ok && out_cred_b64) {
        w_ok = bw_b64_encode(cid, cid_len, out_cred_b64, cred_b64_cap, NULL);
    }
    if (w_ok && out_uh_b64) {
        if (uh_len == 0U) {
            if (uh_b64_cap < 1U) {
                w_ok = false;
            } else {
                out_uh_b64[0] = '\0';
            }
        } else {
            w_ok = bw_b64_encode(uh, uh_len, out_uh_b64, uh_b64_cap, NULL);
        }
    }

    crypto_wipe(cid, sizeof(cid));
    crypto_wipe(uh, sizeof(uh));

    if (!w_ok) {
        lockfast_secret_free(b64_out);
        set_err(err_buf, err_cap, "Failed to serialize Proton passkey content.");
        return false;
    }

    *out_content_b64 = b64_out;
    return true;
}
