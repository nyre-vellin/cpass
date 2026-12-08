#include "totp.h"
#include <inttypes.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TOTP_DEFAULT_DIGITS 6U
#define TOTP_DEFAULT_PERIOD 30U
#define TOTP_MIN_PERIOD     15U
#define TOTP_MAX_PERIOD     120U
#define TOTP_MAX_SECRET_STR 512U

typedef enum {
    TOTP_ALG_SHA1 = 0,
    TOTP_ALG_SHA256,
    TOTP_ALG_SHA512
} TotpAlg;

typedef struct {
    TotpAlg  alg;
    uint32_t digits;
    uint32_t period;
    char     secret[TOTP_MAX_SECRET_STR];
} TotpParams;

typedef struct {
    uint32_t state[5];
    uint64_t bit_count;
    uint8_t  buffer[64];
    size_t   buf_len;
} Sha1Ctx;

static uint32_t rol32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (size_t i = 0; i < 16U; i++) {
        size_t j = i * 4U;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               (uint32_t)block[j + 3U];
    }
    for (size_t i = 16U; i < 80U; i++) {
        w[i] = rol32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (size_t i = 0; i < 80U; i++) {
        uint32_t f, k;
        if (i < 20U) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999U;
        } else if (i < 40U) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1U;
        } else if (i < 60U) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCU;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6U;
        }
        uint32_t temp = rol32(a, 5U) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol32(b, 30U);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    sodium_memzero(w, sizeof(w));
}

static void sha1_init(Sha1Ctx *ctx) {
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->state[4] = 0xC3D2E1F0U;
    ctx->bit_count = 0;
    ctx->buf_len = 0;
}

static void sha1_update(Sha1Ctx *ctx, const uint8_t *data, size_t len) {
    ctx->bit_count += (uint64_t)len * 8U;
    size_t idx = 0;
    if (ctx->buf_len > 0) {
        size_t need = 64U - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        idx += take;
        if (ctx->buf_len == 64U) {
            sha1_transform(ctx->state, ctx->buffer);
            ctx->buf_len = 0;
        }
    }
    while (idx + 64U <= len) {
        sha1_transform(ctx->state, data + idx);
        idx += 64U;
    }
    if (idx < len) {
        ctx->buf_len = len - idx;
        memcpy(ctx->buffer, data + idx, ctx->buf_len);
    }
}

static void sha1_final(Sha1Ctx *ctx, uint8_t out[20]) {
    ctx->buffer[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buffer + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha1_transform(ctx->state, ctx->buffer);
        ctx->buf_len = 0;
    }
    memset(ctx->buffer + ctx->buf_len, 0, 56U - ctx->buf_len);
    for (size_t i = 0; i < 8U; i++) {
        ctx->buffer[56U + i] = (uint8_t)((ctx->bit_count >> ((7U - i) * 8U)) & 0xFFU);
    }
    sha1_transform(ctx->state, ctx->buffer);
    for (size_t i = 0; i < 5U; i++) {
        out[i * 4U]      = (uint8_t)((ctx->state[i] >> 24) & 0xFFU);
        out[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16) & 0xFFU);
        out[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8) & 0xFFU);
        out[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
    sodium_memzero(ctx, sizeof(*ctx));
}

static void hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[20]) {
    uint8_t k0[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[20];
    Sha1Ctx ctx;

    memset(k0, 0, sizeof(k0));
    if (key_len > 64U) {
        sha1_init(&ctx);
        sha1_update(&ctx, key, key_len);
        sha1_final(&ctx, k0);
    } else if (key_len > 0) {
        memcpy(k0, key, key_len);
    }

    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36U);
        opad[i] = (uint8_t)(k0[i] ^ 0x5CU);
    }

    sha1_init(&ctx);
    sha1_update(&ctx, ipad, sizeof(ipad));
    sha1_update(&ctx, msg, msg_len);
    sha1_final(&ctx, inner);

    sha1_init(&ctx);
    sha1_update(&ctx, opad, sizeof(opad));
    sha1_update(&ctx, inner, sizeof(inner));
    sha1_final(&ctx, out);

    sodium_memzero(k0, sizeof(k0));
    sodium_memzero(ipad, sizeof(ipad));
    sodium_memzero(opad, sizeof(opad));
    sodium_memzero(inner, sizeof(inner));
}

static int ascii_tolower_ch(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c + ('a' - 'A'));
    }
    return (int)c;
}

static int ascii_casecmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        int ca = ascii_tolower_ch((unsigned char)*a);
        int cb = ascii_tolower_ch((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return ascii_tolower_ch((unsigned char)*a) - ascii_tolower_ch((unsigned char)*b);
}

static bool ascii_strncaseeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] == '\0' || b[i] == '\0') {
            return false;
        }
        if (ascii_tolower_ch((unsigned char)a[i]) != ascii_tolower_ch((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static int base32_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c - 'A');
    }
    if (c >= 'a' && c <= 'z') {
        return (int)(c - 'a');
    }
    if (c >= '2' && c <= '7') {
        return (int)(c - '2' + 26);
    }
    return -1;
}

static bool base32_decode_and_normalize(const char *in,
                                        uint8_t **out_key,
                                        size_t *out_key_len,
                                        char *out_norm,
                                        size_t norm_cap) {
    if (!in || in[0] == '\0') {
        return false;
    }

    size_t in_len = strlen(in);
    if (in_len >= TOTP_MAX_SECRET_STR) {
        return false;
    }

    uint8_t *buf = NULL;
    size_t buf_cap = ((in_len * 5U) / 8U) + 1U;
    if (out_key) {
        *out_key = NULL;
        *out_key_len = 0;
        buf = sodium_malloc(buf_cap);
        if (!buf) {
            return false;
        }
        memset(buf, 0, buf_cap);
    }

    uint32_t acc = 0;
    uint32_t bits = 0;
    size_t out_idx = 0;
    size_t norm_idx = 0;
    size_t sym_count = 0;
    bool seen_pad = false;
    size_t pad_count = 0;

    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '-') {
            continue;
        }
        if (c == '=') {
            seen_pad = true;
            pad_count++;
            if (pad_count > 6U) {
                sodium_free(buf);
                return false;
            }
            continue;
        }
        if (seen_pad) {
            sodium_free(buf);
            return false;
        }

        int v = base32_val(c);
        if (v < 0) {
            sodium_free(buf);
            return false;
        }

        if (out_norm) {
            if (norm_idx + 1U >= norm_cap) {
                sodium_free(buf);
                return false;
            }
            out_norm[norm_idx++] = (c >= 'a' && c <= 'z') ? (char)(c - ('a' - 'A')) : (char)c;
        }

        acc = (acc << 5) | (uint32_t)v;
        bits += 5U;
        sym_count++;
        if (bits >= 8U) {
            bits -= 8U;
            if (buf) {
                buf[out_idx] = (uint8_t)((acc >> bits) & 0xFFU);
            }
            out_idx++;
        }
    }

    size_t rem = sym_count % 8U;
    if (sym_count == 0 || rem == 1U || rem == 3U || rem == 6U) {
        sodium_free(buf);
        return false;
    }
    if (pad_count > 0) {
        size_t expected_pad = (rem == 0U) ? 0U : (8U - rem);
        if (expected_pad == 0U || pad_count != expected_pad) {
            sodium_free(buf);
            return false;
        }
    }
    if (out_idx == 0) {
        sodium_free(buf);
        return false;
    }

    if (out_norm) {
        out_norm[norm_idx] = '\0';
    }
    if (out_key) {
        *out_key = buf;
        *out_key_len = out_idx;
    }
    return true;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static bool url_decode(const char *src, size_t len, char *dst, size_t dst_cap) {
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        char ch = src[i];
        if (ch == '%') {
            if (i + 2U >= len) {
                return false;
            }
            int hi = hex_val(src[i + 1U]);
            int lo = hex_val(src[i + 2U]);
            if (hi < 0 || lo < 0) {
                return false;
            }
            unsigned char decoded = (unsigned char)((hi << 4) | lo);
            if (decoded == 0) {
                return false;
            }
            ch = (char)decoded;
            i += 2U;
        }
        if (j + 1U >= dst_cap) {
            return false;
        }
        dst[j++] = ch;
    }
    dst[j] = '\0';
    return true;
}

static bool parse_strict_u32(const char *s, uint32_t *out_val) {
    if (!s || s[0] < '0' || s[0] > '9') {
        return false;
    }
    uint64_t acc = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        acc = acc * 10U + (uint64_t)(s[i] - '0');
        if (acc > UINT32_MAX) {
            return false;
        }
    }
    *out_val = (uint32_t)acc;
    return true;
}

static bool parse_totp_spec(const char *spec, TotpParams *out_params) {
    if (!spec || spec[0] == '\0' || !out_params) {
        return false;
    }

    memset(out_params, 0, sizeof(*out_params));
    out_params->alg = TOTP_ALG_SHA1;
    out_params->digits = TOTP_DEFAULT_DIGITS;
    out_params->period = TOTP_DEFAULT_PERIOD;

    if (!ascii_strncaseeq(spec, "otpauth://", 10U)) {
        if (strstr(spec, "://") != NULL) {
            return false;
        }
        return base32_decode_and_normalize(spec, NULL, NULL, out_params->secret, sizeof(out_params->secret));
    }

    const char *rest = spec + 10U;
    if (!ascii_strncaseeq(rest, "totp/", 5U)) {
        return false;
    }

    const char *q = strchr(rest + 5U, '?');
    if (!q || q[1] == '\0') {
        return false;
    }

    bool has_secret = false;
    bool has_digits = false;
    bool has_period = false;
    bool has_alg = false;

    const char *p = q + 1;
    while (*p != '\0') {
        if (*p == '#') {
            break;
        }
        const char *amp = strchr(p, '&');
        const char *hash = strchr(p, '#');
        const char *end = p + strlen(p);
        if (amp && amp < end) {
            end = amp;
        }
        if (hash && hash < end) {
            end = hash;
        }

        const char *eq = memchr(p, '=', (size_t)(end - p));
        if (!eq || eq == p) {
            sodium_memzero(out_params, sizeof(*out_params));
            return false;
        }

        char key[64];
        char val[TOTP_MAX_SECRET_STR];
        if (!url_decode(p, (size_t)(eq - p), key, sizeof(key)) ||
            !url_decode(eq + 1, (size_t)(end - (eq + 1)), val, sizeof(val))) {
            sodium_memzero(key, sizeof(key));
            sodium_memzero(val, sizeof(val));
            sodium_memzero(out_params, sizeof(*out_params));
            return false;
        }

        if (ascii_casecmp(key, "secret") == 0) {
            if (has_secret || !base32_decode_and_normalize(val, NULL, NULL, out_params->secret, sizeof(out_params->secret))) {
                sodium_memzero(val, sizeof(val));
                sodium_memzero(out_params, sizeof(*out_params));
                return false;
            }
            has_secret = true;
        } else if (ascii_casecmp(key, "digits") == 0) {
            uint32_t d = 0;
            if (has_digits || !parse_strict_u32(val, &d) || (d != 6U && d != 8U)) {
                sodium_memzero(val, sizeof(val));
                sodium_memzero(out_params, sizeof(*out_params));
                return false;
            }
            out_params->digits = d;
            has_digits = true;
        } else if (ascii_casecmp(key, "period") == 0) {
            uint32_t per = 0;
            if (has_period || !parse_strict_u32(val, &per) || per < TOTP_MIN_PERIOD || per > TOTP_MAX_PERIOD) {
                sodium_memzero(val, sizeof(val));
                sodium_memzero(out_params, sizeof(*out_params));
                return false;
            }
            out_params->period = per;
            has_period = true;
        } else if (ascii_casecmp(key, "algorithm") == 0) {
            if (has_alg) {
                sodium_memzero(val, sizeof(val));
                sodium_memzero(out_params, sizeof(*out_params));
                return false;
            }
            if (ascii_casecmp(val, "SHA1") == 0) {
                out_params->alg = TOTP_ALG_SHA1;
            } else if (ascii_casecmp(val, "SHA256") == 0) {
                out_params->alg = TOTP_ALG_SHA256;
            } else if (ascii_casecmp(val, "SHA512") == 0) {
                out_params->alg = TOTP_ALG_SHA512;
            } else {
                sodium_memzero(val, sizeof(val));
                sodium_memzero(out_params, sizeof(*out_params));
                return false;
            }
            has_alg = true;
        }

        sodium_memzero(val, sizeof(val));
        if (end == amp) {
            p = end + 1;
        } else {
            break;
        }
    }

    if (!has_secret) {
        sodium_memzero(out_params, sizeof(*out_params));
        return false;
    }
    return true;
}

bool totp_validate_spec(const char *totp_spec) {
    TotpParams params;
    bool ok = parse_totp_spec(totp_spec, &params);
    sodium_memzero(&params, sizeof(params));
    return ok;
}

bool totp_normalize_spec(const char *totp_spec, char *out_spec, size_t out_cap) {
    if (!out_spec || out_cap == 0) {
        return false;
    }

    TotpParams params;
    if (!parse_totp_spec(totp_spec, &params)) {
        return false;
    }

    int n;
    if (params.alg == TOTP_ALG_SHA1 &&
        params.digits == TOTP_DEFAULT_DIGITS &&
        params.period == TOTP_DEFAULT_PERIOD) {
        n = snprintf(out_spec, out_cap, "%s", params.secret);
    } else {
        const char *alg_str = (params.alg == TOTP_ALG_SHA256) ? "SHA256"
                            : (params.alg == TOTP_ALG_SHA512) ? "SHA512"
                                                              : "SHA1";
        n = snprintf(out_spec,
                     out_cap,
                     "otpauth://totp/?secret=%s&algorithm=%s&digits=%u&period=%u",
                     params.secret,
                     alg_str,
                     params.digits,
                     params.period);
    }

    sodium_memzero(&params, sizeof(params));
    if (n < 0 || (size_t)n >= out_cap) {
        sodium_memzero(out_spec, out_cap);
        return false;
    }
    return true;
}

bool totp_generate(const char *totp_spec,
                   int64_t unix_time,
                   char *out_code,
                   size_t out_cap,
                   uint32_t *out_remaining_sec) {
    if (!totp_spec || !out_code || out_cap == 0 || unix_time < 0) {
        return false;
    }

    TotpParams params;
    if (!parse_totp_spec(totp_spec, &params)) {
        return false;
    }

    if (out_cap <= (size_t)params.digits) {
        sodium_memzero(&params, sizeof(params));
        return false;
    }

    uint8_t *key = NULL;
    size_t key_len = 0;
    if (!base32_decode_and_normalize(params.secret, &key, &key_len, NULL, 0U)) {
        sodium_memzero(&params, sizeof(params));
        return false;
    }

    uint64_t counter = (uint64_t)unix_time / (uint64_t)params.period;
    uint32_t remaining = params.period - (uint32_t)((uint64_t)unix_time % (uint64_t)params.period);
    uint8_t msg[8];
    for (size_t i = 0; i < 8U; i++) {
        msg[i] = (uint8_t)((counter >> ((7U - i) * 8U)) & 0xFFU);
    }

    uint8_t digest[64];
    size_t digest_len = 0;
    bool hmac_ok = true;

    if (params.alg == TOTP_ALG_SHA1) {
        hmac_sha1(key, key_len, msg, sizeof(msg), digest);
        digest_len = 20U;
    } else if (params.alg == TOTP_ALG_SHA256) {
        crypto_auth_hmacsha256_state st;
        if (crypto_auth_hmacsha256_init(&st, key, key_len) != 0 ||
            crypto_auth_hmacsha256_update(&st, msg, sizeof(msg)) != 0 ||
            crypto_auth_hmacsha256_final(&st, digest) != 0) {
            hmac_ok = false;
        }
        sodium_memzero(&st, sizeof(st));
        digest_len = crypto_auth_hmacsha256_BYTES;
    } else {
        crypto_auth_hmacsha512_state st;
        if (crypto_auth_hmacsha512_init(&st, key, key_len) != 0 ||
            crypto_auth_hmacsha512_update(&st, msg, sizeof(msg)) != 0 ||
            crypto_auth_hmacsha512_final(&st, digest) != 0) {
            hmac_ok = false;
        }
        sodium_memzero(&st, sizeof(st));
        digest_len = crypto_auth_hmacsha512_BYTES;
    }

    sodium_free(key);

    bool ok = false;
    if (hmac_ok && digest_len >= 20U) {
        size_t off = (size_t)(digest[digest_len - 1U] & 0x0FU);
        if (off + 4U <= digest_len) {
            uint32_t bin_code = ((uint32_t)(digest[off] & 0x7FU) << 24) |
                                ((uint32_t)digest[off + 1U] << 16) |
                                ((uint32_t)digest[off + 2U] << 8) |
                                (uint32_t)digest[off + 3U];
            uint32_t mod = (params.digits == 8U) ? UINT32_C(100000000) : UINT32_C(1000000);
            uint32_t code = bin_code % mod;
            int n = snprintf(out_code, out_cap, (params.digits == 8U) ? "%08" PRIu32 : "%06" PRIu32, code);
            if (n == (int)params.digits) {
                if (out_remaining_sec) {
                    *out_remaining_sec = remaining;
                }
                ok = true;
            }
        }
    }

    sodium_memzero(digest, sizeof(digest));
    sodium_memzero(&params, sizeof(params));
    return ok;
}
