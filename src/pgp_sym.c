#include "pgp_sym.h"
#include "bw_crypto.h"
#include "crypto.h"
#include "runtime.h"
#include "zip_mini.h"
#include <sodium.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PGP_MAX_PACKET_LEN    (PGP_MAX_PLAINTEXT_LEN + 65536U)
#define PGP_MAX_ARMOR_B64_LEN (((PGP_MAX_PACKET_LEN / 3U) + 128U) * 4U)

#define PGP_TAG_SKESK      3U
#define PGP_TAG_COMPRESSED 8U
#define PGP_TAG_MARKER     10U
#define PGP_TAG_LITERAL    11U
#define PGP_TAG_SEIPD      18U

#define PGP_CIPHER_AES256  9U
#define PGP_S2K_ITER_SALT  3U
#define PGP_HASH_SHA256    8U

static void pgp_set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0U) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

/* ---------------- RFC 4880 S2K Count & CRC-24 ---------------- */

uint32_t pgp_s2k_decode_count(uint8_t c) {
    return ((uint32_t)(16U + (c & 15U))) << (((unsigned int)(c >> 4)) + 6U);
}

uint32_t pgp_crc24(const uint8_t *data, size_t len) {
    uint32_t crc = 0xB704CEU;
    if (!data && len > 0U) {
        return 0U;
    }
    for (size_t i = 0U; i < len; i++) {
        crc ^= ((uint32_t)data[i]) << 16;
        for (int bit = 0; bit < 8; bit++) {
            crc <<= 1;
            if ((crc & 0x1000000U) != 0U) {
                crc ^= 0x1864CFBU;
            }
        }
    }
    return crc & 0xFFFFFFU;
}

/* ---------------- Pure-C11 FIPS 180-4 SHA-1 ---------------- */

typedef struct {
    uint32_t state[5];
    uint64_t bit_count;
    uint8_t  buffer[64];
    size_t   buf_len;
} PgpSha1Ctx;

static uint32_t rol32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (size_t i = 0U; i < 16U; i++) {
        size_t j = i * 4U;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               (uint32_t)block[j + 3U];
    }
    for (size_t i = 16U; i < 80U; i++) {
        w[i] = rol32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (size_t i = 0U; i < 80U; i++) {
        uint32_t f = 0U;
        uint32_t k = 0U;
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
    crypto_wipe(w, sizeof(w));
}

static void sha1_init(PgpSha1Ctx *ctx) {
    ctx->state[0] = 0x67452301U;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->state[4] = 0xC3D2E1F0U;
    ctx->bit_count = 0U;
    ctx->buf_len = 0U;
}

static void sha1_update(PgpSha1Ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0U) {
        return;
    }
    ctx->bit_count += (uint64_t)len * 8U;
    size_t idx = 0U;
    if (ctx->buf_len > 0U) {
        size_t need = 64U - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        idx += take;
        if (ctx->buf_len == 64U) {
            sha1_transform(ctx->state, ctx->buffer);
            ctx->buf_len = 0U;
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

static void sha1_final(PgpSha1Ctx *ctx, uint8_t out[20]) {
    ctx->buffer[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buffer + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha1_transform(ctx->state, ctx->buffer);
        ctx->buf_len = 0U;
    }
    memset(ctx->buffer + ctx->buf_len, 0, 56U - ctx->buf_len);
    for (size_t i = 0U; i < 8U; i++) {
        ctx->buffer[56U + i] = (uint8_t)((ctx->bit_count >> ((7U - i) * 8U)) & 0xFFU);
    }
    sha1_transform(ctx->state, ctx->buffer);
    for (size_t i = 0U; i < 5U; i++) {
        out[i * 4U]      = (uint8_t)((ctx->state[i] >> 24) & 0xFFU);
        out[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16) & 0xFFU);
        out[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8) & 0xFFU);
        out[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
    crypto_wipe(ctx, sizeof(*ctx));
}

void pgp_sha1(const uint8_t *data, size_t len, uint8_t out_digest[20]) {
    if (!out_digest || (len > 0U && !data)) {
        return;
    }
    PgpSha1Ctx ctx;
    sha1_init(&ctx);
    if (len > 0U) {
        sha1_update(&ctx, data, len);
    }
    sha1_final(&ctx, out_digest);
}

/* ---------------- RFC 4880 §3.7.1.3 Iterated+Salted S2K ---------------- */

bool pgp_s2k_iterated_sha256(const uint8_t *passphrase,
                             size_t pass_len,
                             const uint8_t salt[8],
                             uint32_t count_bytes,
                             uint8_t out_key[32]) {
    if (!salt || !out_key || (pass_len > 0U && !passphrase)) {
        return false;
    }
    if (pass_len > SIZE_MAX - 8U || pass_len > PGP_MAX_PLAINTEXT_LEN) {
        return false;
    }

    size_t d_len = 8U + pass_len;
    size_t total = ((size_t)count_bytes < d_len) ? d_len : (size_t)count_bytes;

    size_t chunk_len = d_len;
    if (d_len <= 4096U) {
        size_t reps = 4096U / d_len;
        chunk_len = reps * d_len;
    }

    uint8_t *chunk = sodium_malloc(chunk_len);
    if (!chunk) {
        return false;
    }

    for (size_t off = 0U; off < chunk_len; off += d_len) {
        memcpy(chunk + off, salt, 8U);
        if (pass_len > 0U) {
            memcpy(chunk + off + 8U, passphrase, pass_len);
        }
    }

    crypto_hash_sha256_state st;
    if (crypto_hash_sha256_init(&st) != 0) {
        crypto_wipe(&st, sizeof(st));
        lockfast_secret_free(chunk);
        return false;
    }

    size_t remaining = total;
    bool ok = true;
    while (remaining > 0U) {
        size_t step = (remaining < chunk_len) ? remaining : chunk_len;
        if (crypto_hash_sha256_update(&st, chunk, step) != 0) {
            ok = false;
            break;
        }
        remaining -= step;
    }

    if (ok && crypto_hash_sha256_final(&st, out_key) != 0) {
        ok = false;
    }

    crypto_wipe(&st, sizeof(st));
    lockfast_secret_free(chunk);
    if (!ok) {
        crypto_wipe(out_key, 32U);
    }
    return ok;
}

/* ---------------- RFC 4880 ASCII Armor Codec ---------------- */

static bool is_armor_ws(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static size_t trim_line_end(const uint8_t *line, size_t len) {
    while (len > 0U && (line[len - 1U] == '\r' || line[len - 1U] == ' ' || line[len - 1U] == '\t')) {
        len--;
    }
    return len;
}

static bool next_line(const uint8_t *buf, size_t len, size_t *pos, const uint8_t **out_line, size_t *out_len) {
    if (*pos >= len) {
        return false;
    }
    size_t start = *pos;
    while (*pos < len && buf[*pos] != '\n') {
        (*pos)++;
    }
    *out_line = buf + start;
    *out_len = *pos - start;
    if (*pos < len && buf[*pos] == '\n') {
        (*pos)++;
    }
    return true;
}

static bool armor_looks_present(const uint8_t *msg, size_t msg_len) {
    static const char hdr[] = "-----BEGIN PGP MESSAGE-----";
    size_t i = 0U;
    while (i < msg_len && is_armor_ws(msg[i])) {
        i++;
    }
    return (msg_len - i >= sizeof(hdr) - 1U) &&
           (memcmp(msg + i, hdr, sizeof(hdr) - 1U) == 0);
}

static bool armor_decode(const uint8_t *msg,
                         size_t msg_len,
                         uint8_t **out_bin,
                         size_t *out_bin_len,
                         char *err_buf,
                         size_t err_cap) {
    static const char begin_hdr[] = "-----BEGIN PGP MESSAGE-----";
    static const char end_hdr[] = "-----END PGP MESSAGE-----";

    *out_bin = NULL;
    *out_bin_len = 0U;

    if (memchr(msg, '\0', msg_len) != NULL) {
        pgp_set_err(err_buf, err_cap, "ASCII-armored OpenPGP message contains invalid NUL byte.");
        return false;
    }

    size_t pos = 0U;
    while (pos < msg_len && is_armor_ws(msg[pos])) {
        pos++;
    }

    const uint8_t *line = NULL;
    size_t line_len = 0U;
    if (!next_line(msg, msg_len, &pos, &line, &line_len)) {
        pgp_set_err(err_buf, err_cap, "Truncated OpenPGP ASCII armor header.");
        return false;
    }
    line_len = trim_line_end(line, line_len);
    if (line_len != sizeof(begin_hdr) - 1U ||
        memcmp(line, begin_hdr, sizeof(begin_hdr) - 1U) != 0) {
        pgp_set_err(err_buf, err_cap, "Invalid OpenPGP ASCII armor begin header.");
        return false;
    }

    /* Consume optional armor headers up to blank line */
    bool saw_blank = false;
    while (next_line(msg, msg_len, &pos, &line, &line_len)) {
        size_t tlen = trim_line_end(line, line_len);
        if (tlen == 0U) {
            saw_blank = true;
            break;
        }
        if (memchr(line, ':', tlen) == NULL ||
            (tlen >= sizeof(end_hdr) - 1U && memcmp(line, end_hdr, sizeof(end_hdr) - 1U) == 0)) {
            pgp_set_err(err_buf, err_cap, "Malformed OpenPGP ASCII armor header line.");
            return false;
        }
    }
    if (!saw_blank) {
        pgp_set_err(err_buf, err_cap, "Missing blank line after OpenPGP ASCII armor headers.");
        return false;
    }

    size_t b64_cap = 4096U;
    size_t b64_len = 0U;
    char *b64_buf = malloc(b64_cap);
    if (!b64_buf) {
        pgp_set_err(err_buf, err_cap, "Out of memory decoding OpenPGP ASCII armor.");
        return false;
    }

    bool saw_crc = false;
    uint32_t expected_crc = 0U;
    bool saw_end = false;

    while (next_line(msg, msg_len, &pos, &line, &line_len)) {
        size_t tlen = trim_line_end(line, line_len);
        if (tlen == 0U) {
            continue;
        }
        if (line[0] == '=') {
            if (tlen != 5U) {
                free(b64_buf);
                pgp_set_err(err_buf, err_cap, "Malformed OpenPGP ASCII armor CRC-24 line.");
                return false;
            }
            uint8_t crc_bytes[3];
            size_t crc_dec_len = 0U;
            if (!bw_b64_decode((const char *)(line + 1U), 4U, crc_bytes, sizeof(crc_bytes), &crc_dec_len) ||
                crc_dec_len != 3U) {
                free(b64_buf);
                pgp_set_err(err_buf, err_cap, "Invalid Base64 in OpenPGP ASCII armor CRC-24.");
                return false;
            }
            expected_crc = ((uint32_t)crc_bytes[0] << 16) |
                           ((uint32_t)crc_bytes[1] << 8) |
                           (uint32_t)crc_bytes[2];
            saw_crc = true;
            break;
        }
        if (tlen >= sizeof(end_hdr) - 1U && memcmp(line, end_hdr, sizeof(end_hdr) - 1U) == 0) {
            free(b64_buf);
            pgp_set_err(err_buf, err_cap, "OpenPGP ASCII armor is missing CRC-24 checksum line.");
            return false;
        }
        if (tlen > PGP_MAX_ARMOR_B64_LEN - b64_len) {
            free(b64_buf);
            pgp_set_err(err_buf, err_cap, "OpenPGP ASCII armor payload exceeds size limit.");
            return false;
        }
        if (b64_len + tlen > b64_cap) {
            size_t new_cap = b64_cap;
            while (new_cap < b64_len + tlen) {
                if (new_cap > PGP_MAX_ARMOR_B64_LEN / 2U) {
                    new_cap = PGP_MAX_ARMOR_B64_LEN;
                    break;
                }
                new_cap *= 2U;
            }
            if (new_cap < b64_len + tlen) {
                new_cap = b64_len + tlen;
            }
            char *next_buf = realloc(b64_buf, new_cap);
            if (!next_buf) {
                free(b64_buf);
                pgp_set_err(err_buf, err_cap, "Out of memory growing OpenPGP armor buffer.");
                return false;
            }
            b64_buf = next_buf;
            b64_cap = new_cap;
        }
        memcpy(b64_buf + b64_len, line, tlen);
        b64_len += tlen;
    }

    if (!saw_crc || b64_len == 0U) {
        free(b64_buf);
        pgp_set_err(err_buf, err_cap, "Missing CRC-24 checksum or empty body in OpenPGP armor.");
        return false;
    }

    if (next_line(msg, msg_len, &pos, &line, &line_len)) {
        size_t tlen = trim_line_end(line, line_len);
        if (tlen == sizeof(end_hdr) - 1U && memcmp(line, end_hdr, sizeof(end_hdr) - 1U) == 0) {
            saw_end = true;
        }
    }
    if (!saw_end) {
        free(b64_buf);
        pgp_set_err(err_buf, err_cap, "Missing OpenPGP ASCII armor end footer.");
        return false;
    }
    while (pos < msg_len) {
        if (!is_armor_ws(msg[pos])) {
            free(b64_buf);
            pgp_set_err(err_buf, err_cap, "Unexpected trailing data after OpenPGP ASCII armor footer.");
            return false;
        }
        pos++;
    }

    size_t bin_cap = (b64_len / 4U) * 3U + 4U;
    uint8_t *bin_buf = malloc(bin_cap);
    if (!bin_buf) {
        free(b64_buf);
        pgp_set_err(err_buf, err_cap, "Out of memory decoding OpenPGP Base64 body.");
        return false;
    }

    size_t bin_len = 0U;
    bool b64_ok = bw_b64_decode(b64_buf, b64_len, bin_buf, bin_cap, &bin_len);
    free(b64_buf);
    if (!b64_ok || bin_len == 0U) {
        free(bin_buf);
        pgp_set_err(err_buf, err_cap, "Invalid Base64 in OpenPGP ASCII armor body.");
        return false;
    }

    uint32_t actual_crc = pgp_crc24(bin_buf, bin_len);
    if (actual_crc != expected_crc) {
        free(bin_buf);
        pgp_set_err(err_buf,
                    err_cap,
                    "OpenPGP ASCII armor CRC-24 mismatch (expected 0x%06x, got 0x%06x).",
                    expected_crc,
                    actual_crc);
        return false;
    }

    *out_bin = bin_buf;
    *out_bin_len = bin_len;
    return true;
}

static bool armor_encode(const uint8_t *bin,
                         size_t bin_len,
                         char **out_armored,
                         size_t *out_len) {
    static const char begin_hdr[] = "-----BEGIN PGP MESSAGE-----\n\n";
    static const char end_hdr[] = "-----END PGP MESSAGE-----\n";

    if (bin_len == 0U || bin_len > PGP_MAX_PACKET_LEN) {
        return false;
    }

    size_t b64_cap = (((bin_len - 1U) / 3U) + 1U) * 4U + 1U;
    char *b64 = malloc(b64_cap);
    if (!b64) {
        return false;
    }
    size_t b64_len = 0U;
    if (!bw_b64_encode(bin, bin_len, b64, b64_cap, &b64_len)) {
        free(b64);
        return false;
    }

    uint32_t crc = pgp_crc24(bin, bin_len);
    uint8_t crc_bytes[3] = {
        (uint8_t)((crc >> 16) & 0xFFU),
        (uint8_t)((crc >> 8) & 0xFFU),
        (uint8_t)(crc & 0xFFU)
    };
    char crc_b64[8];
    if (!bw_b64_encode(crc_bytes, sizeof(crc_bytes), crc_b64, sizeof(crc_b64), NULL)) {
        free(b64);
        return false;
    }

    size_t num_lines = (b64_len + 63U) / 64U;
    size_t total_len = (sizeof(begin_hdr) - 1U) + b64_len + num_lines + 6U + (sizeof(end_hdr) - 1U);
    char *armored = malloc(total_len + 1U);
    if (!armored) {
        free(b64);
        return false;
    }

    size_t out_pos = 0U;
    memcpy(armored + out_pos, begin_hdr, sizeof(begin_hdr) - 1U);
    out_pos += sizeof(begin_hdr) - 1U;

    for (size_t off = 0U; off < b64_len; off += 64U) {
        size_t chunk = (b64_len - off < 64U) ? (b64_len - off) : 64U;
        memcpy(armored + out_pos, b64 + off, chunk);
        out_pos += chunk;
        armored[out_pos++] = '\n';
    }

    armored[out_pos++] = '=';
    memcpy(armored + out_pos, crc_b64, 4U);
    out_pos += 4U;
    armored[out_pos++] = '\n';

    memcpy(armored + out_pos, end_hdr, sizeof(end_hdr) - 1U);
    out_pos += sizeof(end_hdr) - 1U;
    armored[out_pos] = '\0';

    free(b64);
    *out_armored = armored;
    if (out_len) {
        *out_len = out_pos;
    }
    return true;
}

/* ---------------- RFC 4880 Packet Framing ---------------- */

static bool append_locked_chunk(uint8_t **buf,
                                size_t *used,
                                size_t *cap,
                                const uint8_t *chunk,
                                size_t chunk_len,
                                size_t max_len) {
    if (chunk_len > max_len - *used) {
        return false;
    }
    if (chunk_len == 0U) {
        return true;
    }
    size_t need = *used + chunk_len;
    if (need > *cap) {
        size_t new_cap = (*cap == 0U) ? 4096U : *cap;
        while (new_cap < need) {
            if (new_cap > max_len / 2U) {
                new_cap = max_len;
                break;
            }
            new_cap *= 2U;
        }
        if (new_cap < need) {
            new_cap = need;
        }
        uint8_t *next = sodium_malloc(new_cap);
        if (!next) {
            return false;
        }
        if (*buf && *used > 0U) {
            memcpy(next, *buf, *used);
        }
        lockfast_secret_free(*buf);
        *buf = next;
        *cap = new_cap;
    }
    memcpy(*buf + *used, chunk, chunk_len);
    *used += chunk_len;
    return true;
}

static bool pgp_read_new_len(const uint8_t *src,
                             size_t src_len,
                             size_t *pos,
                             size_t *out_len,
                             bool *out_partial) {
    if (*pos >= src_len) {
        return false;
    }
    uint8_t b0 = src[(*pos)++];
    if (b0 < 192U) {
        *out_len = b0;
        *out_partial = false;
        return true;
    }
    if (b0 <= 223U) {
        if (*pos >= src_len) {
            return false;
        }
        uint8_t b1 = src[(*pos)++];
        *out_len = (((size_t)b0 - 192U) << 8) + (size_t)b1 + 192U;
        *out_partial = false;
        return true;
    }
    if (b0 <= 254U) {
        unsigned int shift = (unsigned int)(b0 & 0x1FU);
        if (shift > 25U) {
            return false;
        }
        *out_len = (size_t)1U << shift;
        *out_partial = true;
        return true;
    }
    if (src_len - *pos < 4U) {
        return false;
    }
    *out_len = (size_t)read_be32(src + *pos);
    *pos += 4U;
    *out_partial = false;
    return true;
}

/* Reads one RFC 4880 packet into *out_body (allocated via sodium_malloc) */
static bool pgp_read_packet_locked(const uint8_t *src,
                                   size_t src_len,
                                   size_t *pos,
                                   uint8_t *out_tag,
                                   uint8_t **out_body,
                                   size_t *out_body_len,
                                   char *err_buf,
                                   size_t err_cap) {
    *out_tag = 0U;
    *out_body = NULL;
    *out_body_len = 0U;

    if (*pos >= src_len) {
        pgp_set_err(err_buf, err_cap, "Unexpected end of OpenPGP packet stream.");
        return false;
    }
    uint8_t ctb = src[(*pos)++];
    if ((ctb & 0x80U) == 0U) {
        pgp_set_err(err_buf, err_cap, "Invalid OpenPGP packet header byte.");
        return false;
    }

    if ((ctb & 0x40U) != 0U) {
        *out_tag = (uint8_t)(ctb & 0x3FU);
        uint8_t *acc = NULL;
        size_t acc_len = 0U;
        size_t acc_cap = 0U;

        for (;;) {
            size_t chunk_len = 0U;
            bool is_partial = false;
            if (!pgp_read_new_len(src, src_len, pos, &chunk_len, &is_partial) ||
                chunk_len > src_len - *pos) {
                lockfast_secret_free(acc);
                pgp_set_err(err_buf, err_cap, "Truncated or invalid new-format OpenPGP packet length.");
                return false;
            }
            if (!append_locked_chunk(&acc, &acc_len, &acc_cap, src + *pos, chunk_len, PGP_MAX_PACKET_LEN)) {
                lockfast_secret_free(acc);
                pgp_set_err(err_buf, err_cap, "OpenPGP packet exceeds maximum allowed size.");
                return false;
            }
            *pos += chunk_len;
            if (!is_partial) {
                break;
            }
        }

        if (!acc) {
            acc = sodium_malloc(1U);
            if (!acc) {
                pgp_set_err(err_buf, err_cap, "Out of locked memory.");
                return false;
            }
        }
        *out_body = acc;
        *out_body_len = acc_len;
        return true;
    }

    /* Old-format header */
    *out_tag = (uint8_t)((ctb >> 2) & 0x0FU);
    uint8_t ltype = (uint8_t)(ctb & 0x03U);
    size_t pkt_len = 0U;
    if (ltype == 0U) {
        if (*pos >= src_len) {
            pgp_set_err(err_buf, err_cap, "Truncated old-format OpenPGP packet length.");
            return false;
        }
        pkt_len = src[(*pos)++];
    } else if (ltype == 1U) {
        if (src_len - *pos < 2U) {
            pgp_set_err(err_buf, err_cap, "Truncated old-format OpenPGP packet length.");
            return false;
        }
        pkt_len = ((size_t)src[*pos] << 8) | (size_t)src[*pos + 1U];
        *pos += 2U;
    } else if (ltype == 2U) {
        if (src_len - *pos < 4U) {
            pgp_set_err(err_buf, err_cap, "Truncated old-format OpenPGP packet length.");
            return false;
        }
        pkt_len = (size_t)read_be32(src + *pos);
        *pos += 4U;
    } else {
        pkt_len = src_len - *pos;
    }

    if (pkt_len > PGP_MAX_PACKET_LEN || pkt_len > src_len - *pos) {
        pgp_set_err(err_buf, err_cap, "Invalid or truncated old-format OpenPGP packet body.");
        return false;
    }

    uint8_t *body = sodium_malloc((pkt_len > 0U) ? pkt_len : 1U);
    if (!body) {
        pgp_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }
    if (pkt_len > 0U) {
        memcpy(body, src + *pos, pkt_len);
        *pos += pkt_len;
    }
    *out_body = body;
    *out_body_len = pkt_len;
    return true;
}

static size_t write_new_packet_header(uint8_t *dst, uint8_t tag, size_t body_len) {
    dst[0] = (uint8_t)(0xC0U | (tag & 0x3FU));
    if (body_len < 192U) {
        dst[1] = (uint8_t)body_len;
        return 2U;
    }
    if (body_len <= 8383U) {
        size_t adj = body_len - 192U;
        dst[1] = (uint8_t)((adj >> 8) + 192U);
        dst[2] = (uint8_t)(adj & 0xFFU);
        return 3U;
    }
    dst[1] = 0xFFU;
    write_be32(dst + 2U, (uint32_t)body_len);
    return 6U;
}

static uint32_t adler32_calc(const uint8_t *data, size_t len) {
    uint32_t s1 = 1U;
    uint32_t s2 = 0U;
    for (size_t i = 0U; i < len; i++) {
        s1 = (s1 + data[i]) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    return (s2 << 16) | s1;
}

/* ---------------- Public Encrypt / Decrypt APIs ---------------- */

bool pgp_sym_encrypt_armored(const uint8_t *pt,
                             size_t pt_len,
                             const char *passphrase,
                             size_t pass_len,
                             uint8_t s2k_count_byte,
                             uint32_t timestamp,
                             char **out_armored,
                             size_t *out_len,
                             char *err_buf,
                             size_t err_cap) {
    if (!out_armored || !passphrase || (pt_len > 0U && !pt) || pt_len > PGP_MAX_PLAINTEXT_LEN) {
        pgp_set_err(err_buf, err_cap, "Invalid arguments for OpenPGP encryption.");
        return false;
    }
    *out_armored = NULL;
    if (out_len) {
        *out_len = 0U;
    }

    uint32_t count_bytes = pgp_s2k_decode_count(s2k_count_byte);
    uint8_t salt[8];
    randombytes_buf(salt, sizeof(salt));

    uint8_t *s2k_key = sodium_malloc(32U);
    uint8_t *session_key = sodium_malloc(32U);
    uint8_t *esk_plain = sodium_malloc(33U);
    if (!s2k_key || !session_key || !esk_plain) {
        lockfast_secret_free(s2k_key);
        lockfast_secret_free(session_key);
        lockfast_secret_free(esk_plain);
        pgp_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    if (!pgp_s2k_iterated_sha256((const uint8_t *)passphrase, pass_len, salt, count_bytes, s2k_key)) {
        lockfast_secret_free(s2k_key);
        lockfast_secret_free(session_key);
        lockfast_secret_free(esk_plain);
        pgp_set_err(err_buf, err_cap, "Failed to derive OpenPGP S2K key.");
        return false;
    }
    randombytes_buf(session_key, 32U);

    uint8_t zero_iv[16];
    memset(zero_iv, 0, sizeof(zero_iv));

    esk_plain[0] = PGP_CIPHER_AES256;
    memcpy(esk_plain + 1U, session_key, 32U);

    uint8_t skesk[48];
    skesk[0] = (uint8_t)(0xC0U | PGP_TAG_SKESK);
    skesk[1] = 46U;
    skesk[2] = 4U; /* version 4 */
    skesk[3] = PGP_CIPHER_AES256;
    skesk[4] = PGP_S2K_ITER_SALT;
    skesk[5] = PGP_HASH_SHA256;
    memcpy(skesk + 6U, salt, sizeof(salt));
    skesk[14] = s2k_count_byte;

    bool esk_ok = bw_aes256_cfb_encrypt(s2k_key, zero_iv, esk_plain, 33U, skesk + 15U);
    lockfast_secret_free(s2k_key);
    lockfast_secret_free(esk_plain);
    crypto_wipe(salt, sizeof(salt));
    if (!esk_ok) {
        lockfast_secret_free(session_key);
        pgp_set_err(err_buf, err_cap, "Failed to encrypt OpenPGP session key.");
        return false;
    }

    /* Literal Data packet (Tag 11): format 'b' + namelen 0 + timestamp[4] + pt */
    uint8_t lit_hdr[6];
    size_t lit_body_len = 6U + pt_len;
    size_t lit_hdr_len = write_new_packet_header(lit_hdr, PGP_TAG_LITERAL, lit_body_len);
    size_t lit_pkt_len = lit_hdr_len + lit_body_len;

    size_t dec_len = 18U + lit_pkt_len + 22U;
    size_t seipd_body_len = 1U + dec_len;
    uint8_t seipd_hdr[6];
    size_t seipd_hdr_len = write_new_packet_header(seipd_hdr, PGP_TAG_SEIPD, seipd_body_len);

    uint8_t *dec_plain = sodium_malloc(dec_len);
    uint8_t *bin_msg = malloc(sizeof(skesk) + seipd_hdr_len + seipd_body_len);
    if (!dec_plain || !bin_msg) {
        lockfast_secret_free(dec_plain);
        free(bin_msg);
        lockfast_secret_free(session_key);
        pgp_set_err(err_buf, err_cap, "Out of memory building OpenPGP SEIPD packet.");
        return false;
    }

    randombytes_buf(dec_plain, 16U);
    dec_plain[16] = dec_plain[14];
    dec_plain[17] = dec_plain[15];

    size_t lpos = 18U;
    memcpy(dec_plain + lpos, lit_hdr, lit_hdr_len);
    lpos += lit_hdr_len;
    dec_plain[lpos++] = 'b';
    dec_plain[lpos++] = 0U;
    write_be32(dec_plain + lpos, timestamp);
    lpos += 4U;
    if (pt_len > 0U) {
        memcpy(dec_plain + lpos, pt, pt_len);
        lpos += pt_len;
    }
    dec_plain[lpos++] = 0xD3U;
    dec_plain[lpos++] = 0x14U;
    pgp_sha1(dec_plain, lpos, dec_plain + lpos);

    size_t bpos = 0U;
    memcpy(bin_msg + bpos, skesk, sizeof(skesk));
    bpos += sizeof(skesk);
    memcpy(bin_msg + bpos, seipd_hdr, seipd_hdr_len);
    bpos += seipd_hdr_len;
    bin_msg[bpos++] = 1U; /* SEIPD v1 */

    bool cfb_ok = bw_aes256_cfb_encrypt(session_key, zero_iv, dec_plain, dec_len, bin_msg + bpos);
    bpos += dec_len;

    lockfast_secret_free(dec_plain);
    lockfast_secret_free(session_key);
    crypto_wipe(skesk, sizeof(skesk));

    bool arm_ok = false;
    if (cfb_ok) {
        arm_ok = armor_encode(bin_msg, bpos, out_armored, out_len);
    }
    free(bin_msg);

    if (!cfb_ok || !arm_ok) {
        pgp_set_err(err_buf, err_cap, "Failed to encrypt or armor OpenPGP payload.");
        return false;
    }
    return true;
}

static bool extract_literal_from_inner(const uint8_t *inner,
                                       size_t inner_len,
                                       uint8_t **out_pt,
                                       size_t *out_pt_len,
                                       char *err_buf,
                                       size_t err_cap) {
    size_t pos = 0U;
    uint8_t *decomp = NULL;
    size_t decomp_len = 0U;
    const uint8_t *cur = inner;
    size_t cur_len = inner_len;

    while (pos < cur_len) {
        uint8_t tag = 0U;
        uint8_t *body = NULL;
        size_t body_len = 0U;
        if (!pgp_read_packet_locked(cur, cur_len, &pos, &tag, &body, &body_len, err_buf, err_cap)) {
            lockfast_secret_free(decomp);
            return false;
        }

        if (tag == PGP_TAG_MARKER) {
            lockfast_secret_free(body);
            continue;
        }

        if (tag == PGP_TAG_COMPRESSED) {
            if (decomp != NULL || pos != cur_len || body_len < 1U) {
                lockfast_secret_free(body);
                lockfast_secret_free(decomp);
                pgp_set_err(err_buf, err_cap, "Invalid nested or empty OpenPGP compressed packet.");
                return false;
            }
            uint8_t algo = body[0];
            const uint8_t *cdata = body + 1U;
            size_t clen = body_len - 1U;

            if (algo == 0U) {
                decomp = sodium_malloc((clen > 0U) ? clen : 1U);
                if (!decomp) {
                    lockfast_secret_free(body);
                    pgp_set_err(err_buf, err_cap, "Out of locked memory.");
                    return false;
                }
                if (clen > 0U) {
                    memcpy(decomp, cdata, clen);
                }
                decomp_len = clen;
            } else if (algo == 1U) {
                if (!zip_inflate_raw(cdata,
                                     clen,
                                     ZIP_MINI_MAX_OUT_LEN,
                                     &decomp,
                                     &decomp_len,
                                     err_buf,
                                     err_cap)) {
                    lockfast_secret_free(body);
                    return false;
                }
            } else if (algo == 2U) {
                if (clen < 6U ||
                    (cdata[0] & 0x0FU) != 8U ||
                    ((((uint32_t)cdata[0] << 8) | (uint32_t)cdata[1]) % 31U) != 0U ||
                    (cdata[1] & 0x20U) != 0U) {
                    lockfast_secret_free(body);
                    pgp_set_err(err_buf, err_cap, "Invalid ZLIB header in OpenPGP compressed packet.");
                    return false;
                }
                uint32_t expected_adler = read_be32(cdata + clen - 4U);
                if (!zip_inflate_raw(cdata + 2U,
                                     clen - 6U,
                                     ZIP_MINI_MAX_OUT_LEN,
                                     &decomp,
                                     &decomp_len,
                                     err_buf,
                                     err_cap)) {
                    lockfast_secret_free(body);
                    return false;
                }
                if (adler32_calc(decomp, decomp_len) != expected_adler) {
                    lockfast_secret_free(body);
                    lockfast_secret_free(decomp);
                    pgp_set_err(err_buf, err_cap, "OpenPGP ZLIB Adler-32 checksum mismatch.");
                    return false;
                }
            } else {
                lockfast_secret_free(body);
                pgp_set_err(err_buf, err_cap, "Unsupported OpenPGP compression algorithm %u.", (unsigned)algo);
                return false;
            }

            lockfast_secret_free(body);
            cur = decomp;
            cur_len = decomp_len;
            pos = 0U;
            continue;
        }

        if (tag == PGP_TAG_LITERAL) {
            if (pos != cur_len || body_len < 6U) {
                lockfast_secret_free(body);
                lockfast_secret_free(decomp);
                pgp_set_err(err_buf, err_cap, "Invalid OpenPGP Literal Data packet.");
                return false;
            }
            uint8_t fmt = body[0];
            uint8_t namelen = body[1];
            if ((fmt != 'b' && fmt != 't' && fmt != 'u') ||
                (size_t)namelen > body_len - 6U) {
                lockfast_secret_free(body);
                lockfast_secret_free(decomp);
                pgp_set_err(err_buf, err_cap, "Malformed OpenPGP Literal Data metadata.");
                return false;
            }
            size_t data_off = 2U + (size_t)namelen + 4U;
            size_t pt_len = body_len - data_off;
            if (pt_len > PGP_MAX_PLAINTEXT_LEN) {
                lockfast_secret_free(body);
                lockfast_secret_free(decomp);
                pgp_set_err(err_buf, err_cap, "OpenPGP plaintext exceeds 32 MiB limit.");
                return false;
            }

            uint8_t *pt = sodium_malloc(pt_len + 1U);
            if (!pt) {
                lockfast_secret_free(body);
                lockfast_secret_free(decomp);
                pgp_set_err(err_buf, err_cap, "Out of locked memory.");
                return false;
            }
            if (pt_len > 0U) {
                memcpy(pt, body + data_off, pt_len);
            }
            pt[pt_len] = '\0';

            lockfast_secret_free(body);
            lockfast_secret_free(decomp);
            *out_pt = pt;
            *out_pt_len = pt_len;
            return true;
        }

        lockfast_secret_free(body);
        lockfast_secret_free(decomp);
        pgp_set_err(err_buf, err_cap, "Unexpected inner OpenPGP packet tag %u.", (unsigned)tag);
        return false;
    }

    lockfast_secret_free(decomp);
    pgp_set_err(err_buf, err_cap, "Missing OpenPGP Literal Data packet.");
    return false;
}

bool pgp_sym_decrypt_locked_ex(const uint8_t *msg,
                               size_t msg_len,
                               const char *passphrase,
                               size_t pass_len,
                               uint32_t max_s2k_bytes,
                               uint8_t **out_pt,
                               size_t *out_pt_len,
                               char *err_buf,
                               size_t err_cap) {
    if (!msg || msg_len == 0U || !passphrase || (pass_len > 0U && !passphrase) ||
        !out_pt || !out_pt_len) {
        pgp_set_err(err_buf, err_cap, "Invalid arguments for OpenPGP decryption.");
        return false;
    }
    *out_pt = NULL;
    *out_pt_len = 0U;

    const uint8_t *bin = msg;
    size_t bin_len = msg_len;
    uint8_t *armor_bin = NULL;

    if (armor_looks_present(msg, msg_len)) {
        if (!armor_decode(msg, msg_len, &armor_bin, &bin_len, err_buf, err_cap)) {
            return false;
        }
        bin = armor_bin;
    }

    size_t pos = 0U;
    uint8_t tag = 0U;
    uint8_t *pkt = NULL;
    size_t pkt_len = 0U;
    bool got_skesk = false;
    uint8_t *session_key = sodium_malloc(32U);
    if (!session_key) {
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    while (pos < bin_len) {
        if (!pgp_read_packet_locked(bin, bin_len, &pos, &tag, &pkt, &pkt_len, err_buf, err_cap)) {
            lockfast_secret_free(session_key);
            free(armor_bin);
            return false;
        }
        if (tag == PGP_TAG_MARKER) {
            lockfast_secret_free(pkt);
            pkt = NULL;
            continue;
        }
        if (tag == PGP_TAG_SKESK) {
            got_skesk = true;
            break;
        }
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "Expected OpenPGP Tag 3 SKESK packet.");
        return false;
    }

    if (!got_skesk || !pkt) {
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "Missing OpenPGP Tag 3 SKESK packet.");
        return false;
    }

    if ((pkt_len != 13U && pkt_len != 46U) ||
        pkt[0] != 4U ||
        pkt[1] != PGP_CIPHER_AES256 ||
        pkt[2] != PGP_S2K_ITER_SALT ||
        pkt[3] != PGP_HASH_SHA256) {
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "Unsupported OpenPGP SKESK version, cipher, or S2K parameters.");
        return false;
    }

    uint32_t s2k_count = pgp_s2k_decode_count(pkt[12]);
    if (s2k_count > max_s2k_bytes) {
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "OpenPGP S2K iteration count exceeds allowed limit.");
        return false;
    }

    uint8_t *s2k_key = sodium_malloc(32U);
    if (!s2k_key ||
        !pgp_s2k_iterated_sha256((const uint8_t *)passphrase, pass_len, pkt + 4U, s2k_count, s2k_key)) {
        lockfast_secret_free(s2k_key);
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "Failed to derive OpenPGP S2K key.");
        return false;
    }

    uint8_t zero_iv[16];
    memset(zero_iv, 0, sizeof(zero_iv));

    if (pkt_len == 46U) {
        uint8_t *esk_plain = sodium_malloc(33U);
        if (!esk_plain || !bw_aes256_cfb_decrypt(s2k_key, zero_iv, pkt + 13U, 33U, esk_plain)) {
            lockfast_secret_free(esk_plain);
            lockfast_secret_free(s2k_key);
            lockfast_secret_free(pkt);
            lockfast_secret_free(session_key);
            free(armor_bin);
            pgp_set_err(err_buf, err_cap, "Failed to decrypt OpenPGP encrypted session key.");
            return false;
        }
        bool alg_ok = (esk_plain[0] == PGP_CIPHER_AES256);
        if (alg_ok) {
            memcpy(session_key, esk_plain + 1U, 32U);
        }
        lockfast_secret_free(esk_plain);
        if (!alg_ok) {
            lockfast_secret_free(s2k_key);
            lockfast_secret_free(pkt);
            lockfast_secret_free(session_key);
            free(armor_bin);
            pgp_set_err(err_buf, err_cap, "Wrong passphrase or corrupted OpenPGP session key.");
            return false;
        }
    } else {
        memcpy(session_key, s2k_key, 32U);
    }
    lockfast_secret_free(s2k_key);
    lockfast_secret_free(pkt);
    pkt = NULL;

    /* Next packet must be Tag 18 SEIPD v1 */
    bool got_seipd = false;
    while (pos < bin_len) {
        if (!pgp_read_packet_locked(bin, bin_len, &pos, &tag, &pkt, &pkt_len, err_buf, err_cap)) {
            lockfast_secret_free(session_key);
            free(armor_bin);
            return false;
        }
        if (tag == PGP_TAG_MARKER) {
            lockfast_secret_free(pkt);
            pkt = NULL;
            continue;
        }
        if (tag == PGP_TAG_SEIPD) {
            got_seipd = true;
            break;
        }
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        free(armor_bin);
        pgp_set_err(err_buf, err_cap, "Expected OpenPGP Tag 18 SEIPD packet.");
        return false;
    }

    free(armor_bin);
    armor_bin = NULL;

    if (!got_seipd || !pkt || pos != bin_len || pkt_len < 1U + 18U + 22U || pkt[0] != 1U) {
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        pgp_set_err(err_buf, err_cap, "Invalid or truncated OpenPGP Tag 18 SEIPD v1 packet.");
        return false;
    }

    size_t dec_len = pkt_len - 1U;
    uint8_t *dec = sodium_malloc(dec_len);
    if (!dec) {
        lockfast_secret_free(pkt);
        lockfast_secret_free(session_key);
        pgp_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    bool dec_ok = bw_aes256_cfb_decrypt(session_key, zero_iv, pkt + 1U, dec_len, dec);
    lockfast_secret_free(pkt);
    lockfast_secret_free(session_key);
    if (!dec_ok) {
        lockfast_secret_free(dec);
        pgp_set_err(err_buf, err_cap, "OpenPGP SEIPD decryption failed.");
        return false;
    }

    /* Check quick-check bytes + Tag 19 SHA-1 MDC */
    uint8_t mdc_sha1[20];
    pgp_sha1(dec, dec_len - 20U, mdc_sha1);
    bool qc_ok = (dec[14] == dec[16]) && (dec[15] == dec[17]);
    bool mdc_hdr_ok = (dec[dec_len - 22U] == 0xD3U) && (dec[dec_len - 21U] == 0x14U);
    bool mdc_cmp_ok = (sodium_memcmp(mdc_sha1, dec + (dec_len - 20U), 20U) == 0);
    crypto_wipe(mdc_sha1, sizeof(mdc_sha1));

    if (!qc_ok || !mdc_hdr_ok || !mdc_cmp_ok) {
        lockfast_secret_free(dec);
        pgp_set_err(err_buf, err_cap, "Wrong passphrase or OpenPGP MDC integrity check failed.");
        return false;
    }

    bool lit_ok = extract_literal_from_inner(dec + 18U,
                                             dec_len - 18U - 22U,
                                             out_pt,
                                             out_pt_len,
                                             err_buf,
                                             err_cap);
    lockfast_secret_free(dec);
    return lit_ok;
}

bool pgp_sym_decrypt_locked(const uint8_t *msg,
                            size_t msg_len,
                            const char *passphrase,
                            size_t pass_len,
                            uint8_t **out_pt,
                            size_t *out_pt_len,
                            char *err_buf,
                            size_t err_cap) {
    return pgp_sym_decrypt_locked_ex(msg,
                                     msg_len,
                                     passphrase,
                                     pass_len,
                                     PGP_S2K_MAX_BYTES,
                                     out_pt,
                                     out_pt_len,
                                     err_buf,
                                     err_cap);
}
