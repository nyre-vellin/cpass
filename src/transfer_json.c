#define _POSIX_C_SOURCE 200809L

#include "transfer_internal.h"
#include "bw_crypto.h"
#include "db.h"
#include "runtime.h"
#include "totp.h"
#include "vault.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#define BW_JSON_MAX_FILE_LEN (32U * 1024U * 1024U)
#define JSON_MAX_DEPTH       32U
#define JSON_TEXT_SCRATCH    4096U
#define JSON_TOTP_SCRATCH    1024U
#define JSON_NUM_BUF_CAP     64U
#define JSON_WRITER_CAP      4096U
#define BW_MAX_CREDS_ITEM    256U
#define BW_ID_STR_MAX        64U
#define BW_MAP_MAX           4096U
#define BW_ITEM_COLL_MAX     64U

static const char *const BW_PK_JSON_KEYS[VAULT_PASSKEY_FIELD_COUNT] = {
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "userHandle",
    "userName",
    "counter",
    "rpName",
    "userDisplayName",
    "discoverable",
    "creationDate"
};

/* ---------------- Strict Bounded RFC 8259 Parser ---------------- */

typedef TransferJsonParser JsonParser;

static void jp_fail(JsonParser *p, const char *msg) {
    if (!p->has_err) {
        p->has_err = true;
        transfer_int_set_err(p->err_buf, p->err_cap, "%s", msg);
    }
}

static void jp_skip_ws(JsonParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            p->pos++;
        } else {
            break;
        }
    }
}

static bool jp_consume(JsonParser *p, char expected) {
    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == expected) {
        p->pos++;
        return true;
    }
    return false;
}

static bool jp_peek_char(JsonParser *p, char *out_ch) {
    jp_skip_ws(p);
    if (p->pos >= p->len) {
        return false;
    }
    *out_ch = p->src[p->pos];
    return true;
}

static bool jp_parse_hex4(JsonParser *p, uint32_t *out_val) {
    if (p->len - p->pos < 4U) {
        jp_fail(p, "Truncated \\uXXXX escape in JSON string.");
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 4U; i++) {
        unsigned char ch = (unsigned char)p->src[p->pos++];
        uint32_t d = 0;
        if (ch >= '0' && ch <= '9') {
            d = (uint32_t)(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            d = (uint32_t)(10 + (ch - 'a'));
        } else if (ch >= 'A' && ch <= 'F') {
            d = (uint32_t)(10 + (ch - 'A'));
        } else {
            jp_fail(p, "Invalid hex digit in \\uXXXX escape.");
            return false;
        }
        v = (v << 4) | d;
    }
    *out_val = v;
    return true;
}

static size_t jp_encode_utf8(uint32_t cp, char out[4]) {
    if (cp <= 0x7FU) {
        out[0] = (char)cp;
        return 1U;
    }
    if (cp <= 0x7FFU) {
        out[0] = (char)(0xC0U | (cp >> 6));
        out[1] = (char)(0x80U | (cp & 0x3FU));
        return 2U;
    }
    if (cp <= 0xFFFFU) {
        out[0] = (char)(0xE0U | (cp >> 12));
        out[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        out[2] = (char)(0x80U | (cp & 0x3FU));
        return 3U;
    }
    out[0] = (char)(0xF0U | (cp >> 18));
    out[1] = (char)(0x80U | ((cp >> 12) & 0x3FU));
    out[2] = (char)(0x80U | ((cp >> 6) & 0x3FU));
    out[3] = (char)(0x80U | (cp & 0x3FU));
    return 4U;
}

static bool jp_append_bytes(char *dst,
                            size_t dst_cap,
                            size_t *out_len,
                            const char *bytes,
                            size_t count,
                            bool allow_truncate,
                            bool *truncated,
                            JsonParser *p) {
    if (!dst) {
        return true;
    }
    if (*truncated) {
        return true;
    }
    if (dst_cap == 0 || count >= dst_cap - *out_len) {
        if (!allow_truncate) {
            jp_fail(p, "JSON string field exceeds maximum allowed length.");
            return false;
        }
        *truncated = true;
        return true;
    }
    memcpy(dst + *out_len, bytes, count);
    *out_len += count;
    return true;
}

static bool jp_parse_string(JsonParser *p,
                            char *dst,
                            size_t dst_cap,
                            bool allow_truncate,
                            bool *out_truncated) {
    if (out_truncated) {
        *out_truncated = false;
    }
    if (dst && dst_cap > 0) {
        dst[0] = '\0';
    }
    jp_skip_ws(p);
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        jp_fail(p, "Expected JSON string.");
        return false;
    }
    p->pos++;

    size_t out_len = 0;
    bool truncated = false;

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == '"') {
            p->pos++;
            if (dst && dst_cap > 0) {
                dst[out_len] = '\0';
            }
            if (out_truncated) {
                *out_truncated = truncated;
            }
            return true;
        }
        if (c < 0x20U) {
            jp_fail(p, "Unescaped control character in JSON string.");
            return false;
        }
        if (c != '\\') {
            p->pos++;
            char ch = (char)c;
            if (!jp_append_bytes(dst, dst_cap, &out_len, &ch, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
            continue;
        }

        p->pos++;
        if (p->pos >= p->len) {
            jp_fail(p, "Unterminated escape sequence in JSON string.");
            return false;
        }
        char esc = p->src[p->pos++];
        if (esc == '"' || esc == '\\' || esc == '/') {
            if (!jp_append_bytes(dst, dst_cap, &out_len, &esc, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
        } else if (esc == 'b') {
            char ch = '\b';
            if (!jp_append_bytes(dst, dst_cap, &out_len, &ch, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
        } else if (esc == 'f') {
            char ch = '\f';
            if (!jp_append_bytes(dst, dst_cap, &out_len, &ch, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
        } else if (esc == 'n') {
            char ch = '\n';
            if (!jp_append_bytes(dst, dst_cap, &out_len, &ch, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
        } else if (esc == 'r') {
            char ch = '\r';
            if (!jp_append_bytes(dst, dst_cap, &out_len, &ch, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
        } else if (esc == 't') {
            char ch = '\t';
            if (!jp_append_bytes(dst, dst_cap, &out_len, &ch, 1U, allow_truncate, &truncated, p)) {
                return false;
            }
        } else if (esc == 'u') {
            uint32_t cp1 = 0;
            if (!jp_parse_hex4(p, &cp1)) {
                return false;
            }
            uint32_t cp = cp1;
            if (cp1 >= 0xD800U && cp1 <= 0xDBFFU) {
                if (p->len - p->pos < 2U || p->src[p->pos] != '\\' || p->src[p->pos + 1U] != 'u') {
                    jp_fail(p, "Unpaired UTF-16 high surrogate in JSON string.");
                    return false;
                }
                p->pos += 2U;
                uint32_t cp2 = 0;
                if (!jp_parse_hex4(p, &cp2)) {
                    return false;
                }
                if (cp2 < 0xDC00U || cp2 > 0xDFFFU) {
                    jp_fail(p, "Invalid UTF-16 low surrogate in JSON string.");
                    return false;
                }
                cp = 0x10000U + (((cp1 - 0xD800U) << 10) | (cp2 - 0xDC00U));
            } else if (cp1 >= 0xDC00U && cp1 <= 0xDFFFU) {
                jp_fail(p, "Unexpected lone UTF-16 low surrogate in JSON string.");
                return false;
            }
            if (cp == 0U) {
                if (dst) {
                    jp_fail(p, "JSON string contains embedded NUL character.");
                    return false;
                }
            } else {
                char u8[4];
                size_t u8_len = jp_encode_utf8(cp, u8);
                if (!jp_append_bytes(dst, dst_cap, &out_len, u8, u8_len, allow_truncate, &truncated, p)) {
                    return false;
                }
            }
        } else {
            jp_fail(p, "Invalid escape sequence in JSON string.");
            return false;
        }
    }

    jp_fail(p, "Unterminated JSON string.");
    return false;
}

static bool jp_parse_null(JsonParser *p) {
    jp_skip_ws(p);
    if (p->len - p->pos >= 4U && memcmp(p->src + p->pos, "null", 4U) == 0) {
        p->pos += 4U;
        return true;
    }
    jp_fail(p, "Invalid JSON literal (expected null).");
    return false;
}

static bool jp_parse_bool(JsonParser *p, bool *out_val) {
    jp_skip_ws(p);
    if (p->len - p->pos >= 4U && memcmp(p->src + p->pos, "true", 4U) == 0) {
        p->pos += 4U;
        *out_val = true;
        return true;
    }
    if (p->len - p->pos >= 5U && memcmp(p->src + p->pos, "false", 5U) == 0) {
        p->pos += 5U;
        *out_val = false;
        return true;
    }
    jp_fail(p, "Expected JSON boolean.");
    return false;
}

static bool is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

static bool jp_parse_number(JsonParser *p, char *out_buf, size_t out_cap) {
    jp_skip_ws(p);
    size_t start = p->pos;
    if (p->pos < p->len && p->src[p->pos] == '-') {
        p->pos++;
    }
    if (p->pos >= p->len) {
        jp_fail(p, "Invalid JSON number.");
        return false;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && is_ascii_digit(p->src[p->pos])) {
            jp_fail(p, "Invalid leading zero in JSON number.");
            return false;
        }
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && is_ascii_digit(p->src[p->pos])) {
            p->pos++;
        }
    } else {
        jp_fail(p, "Invalid JSON number.");
        return false;
    }

    if (p->pos < p->len && p->src[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || !is_ascii_digit(p->src[p->pos])) {
            jp_fail(p, "Invalid fraction in JSON number.");
            return false;
        }
        while (p->pos < p->len && is_ascii_digit(p->src[p->pos])) {
            p->pos++;
        }
    }

    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || !is_ascii_digit(p->src[p->pos])) {
            jp_fail(p, "Invalid exponent in JSON number.");
            return false;
        }
        while (p->pos < p->len && is_ascii_digit(p->src[p->pos])) {
            p->pos++;
        }
    }

    if (out_buf && out_cap > 0) {
        size_t nlen = p->pos - start;
        if (nlen >= out_cap) {
            jp_fail(p, "JSON number exceeds maximum length.");
            return false;
        }
        memcpy(out_buf, p->src + start, nlen);
        out_buf[nlen] = '\0';
    }
    return true;
}

static bool jp_skip_value(JsonParser *p, size_t depth) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON input.");
        return false;
    }
    if (ch == '"') {
        return jp_parse_string(p, NULL, 0U, true, NULL);
    }
    if (ch == 'n') {
        return jp_parse_null(p);
    }
    if (ch == 't' || ch == 'f') {
        bool b = false;
        return jp_parse_bool(p, &b);
    }
    if (ch == '-' || is_ascii_digit(ch)) {
        return jp_parse_number(p, NULL, 0U);
    }
    if (ch == '{') {
        if (depth >= JSON_MAX_DEPTH) {
            jp_fail(p, "JSON nesting depth exceeds maximum.");
            return false;
        }
        p->pos++;
        if (jp_consume(p, '}')) {
            return true;
        }
        for (;;) {
            if (!jp_parse_string(p, NULL, 0U, true, NULL) ||
                !jp_consume(p, ':') ||
                !jp_skip_value(p, depth + 1U)) {
                if (!p->has_err) {
                    jp_fail(p, "Malformed JSON object.");
                }
                return false;
            }
            if (jp_consume(p, ',')) {
                continue;
            }
            if (jp_consume(p, '}')) {
                return true;
            }
            jp_fail(p, "Expected ',' or '}' in JSON object.");
            return false;
        }
    }
    if (ch == '[') {
        if (depth >= JSON_MAX_DEPTH) {
            jp_fail(p, "JSON nesting depth exceeds maximum.");
            return false;
        }
        p->pos++;
        if (jp_consume(p, ']')) {
            return true;
        }
        for (;;) {
            if (!jp_skip_value(p, depth + 1U)) {
                return false;
            }
            if (jp_consume(p, ',')) {
                continue;
            }
            if (jp_consume(p, ']')) {
                return true;
            }
            jp_fail(p, "Expected ',' or ']' in JSON array.");
            return false;
        }
    }

    jp_fail(p, "Unexpected token in JSON input.");
    return false;
}

static bool jp_parse_string_or_null(JsonParser *p,
                                    char *dst,
                                    size_t dst_cap,
                                    bool allow_truncate,
                                    bool *out_truncated) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON input.");
        return false;
    }
    if (ch == 'n') {
        if (dst && dst_cap > 0) {
            dst[0] = '\0';
        }
        if (out_truncated) {
            *out_truncated = false;
        }
        return jp_parse_null(p);
    }
    return jp_parse_string(p, dst, dst_cap, allow_truncate, out_truncated);
}

/* ---------------- Bitwarden JSON Import ---------------- */

typedef struct {
    bool          has_type;
    int64_t       item_type;
    bool          has_login;
    char          folder_id[BW_ID_STR_MAX];
    char          coll_ids[BW_ITEM_COLL_MAX][BW_ID_STR_MAX];
    size_t        coll_count;
    char          name_raw[JSON_TEXT_SCRATCH];
    char          notes_raw[JSON_TEXT_SCRATCH];
    char          user_raw[JSON_TEXT_SCRATCH];
    char          url[MAX_URL_LEN];
    char          password[MAX_PASS_LEN];
    char          totp_raw[JSON_TOTP_SCRATCH];
    bool          totp_trunc;
    VaultPasskey *creds;
    size_t        cred_count;
    size_t        cred_cap;
    char          key_buf[64];
    char          str_scratch[JSON_TEXT_SCRATCH];
} BwItemBuf;

typedef struct {
    char id[BW_ID_STR_MAX];
    char name[MAX_COLLECTION_LEN];
} BwIdName;

typedef struct {
    BwIdName *items;
    size_t    count;
    size_t    cap;
} BwIdNameMap;

typedef struct {
    char   folder_id[BW_ID_STR_MAX];
    char (*coll_ids)[BW_ID_STR_MAX];
    size_t coll_count;
} BwEntryOrgLinks;

static bool bw_push_cred(BwItemBuf *item, const VaultPasskey *pk) {
    return transfer_int_push_passkey_locked(&item->creds, &item->cred_count, &item->cred_cap, pk);
}

static bool bw_parse_fido2_cred(JsonParser *p, size_t depth, BwItemBuf *item, VaultPasskey *out_pk) {
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '{')) {
        jp_fail(p, "Expected passkey credential object in fido2Credentials.");
        return false;
    }

    memset(out_pk, 0, sizeof(*out_pk));
    bool has_key_type = false;

    if (!jp_consume(p, '}')) {
        for (;;) {
            if (!jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
                !jp_consume(p, ':')) {
                if (!p->has_err) {
                    jp_fail(p, "Malformed passkey credential object.");
                }
                return false;
            }

            if (strcmp(item->key_buf, "counter") == 0) {
                char ch = '\0';
                if (!jp_peek_char(p, &ch)) {
                    jp_fail(p, "Unexpected end of JSON in passkey counter.");
                    return false;
                }
                if (ch == 'n') {
                    if (!jp_parse_null(p)) {
                        return false;
                    }
                    out_pk->counter[0] = '\0';
                } else if (ch == '"') {
                    if (!jp_parse_string(p, out_pk->counter, sizeof(out_pk->counter), false, NULL)) {
                        return false;
                    }
                } else if (is_ascii_digit(ch)) {
                    char nbuf[JSON_NUM_BUF_CAP];
                    if (!jp_parse_number(p, nbuf, sizeof(nbuf))) {
                        return false;
                    }
                    size_t nlen = strlen(nbuf);
                    if (nlen >= sizeof(out_pk->counter)) {
                        jp_fail(p, "Passkey counter exceeds maximum length.");
                        return false;
                    }
                    for (size_t i = 0; i < nlen; i++) {
                        if (!is_ascii_digit(nbuf[i])) {
                            jp_fail(p, "Passkey numeric counter must be a non-negative integer.");
                            return false;
                        }
                    }
                    memcpy(out_pk->counter, nbuf, nlen + 1U);
                } else {
                    jp_fail(p, "Invalid passkey counter type in Bitwarden JSON.");
                    return false;
                }
            } else if (strcmp(item->key_buf, "discoverable") == 0) {
                char ch = '\0';
                if (!jp_peek_char(p, &ch)) {
                    jp_fail(p, "Unexpected end of JSON in passkey discoverable.");
                    return false;
                }
                if (ch == 'n') {
                    if (!jp_parse_null(p)) {
                        return false;
                    }
                    out_pk->discoverable[0] = '\0';
                } else if (ch == 't' || ch == 'f') {
                    bool b = false;
                    if (!jp_parse_bool(p, &b)) {
                        return false;
                    }
                    snprintf(out_pk->discoverable, sizeof(out_pk->discoverable), "%s", b ? "true" : "false");
                } else if (ch == '"') {
                    if (!jp_parse_string(p, out_pk->discoverable, sizeof(out_pk->discoverable), false, NULL)) {
                        return false;
                    }
                } else {
                    jp_fail(p, "Invalid passkey discoverable type in Bitwarden JSON.");
                    return false;
                }
            } else {
                size_t matched_idx = VAULT_PASSKEY_FIELD_COUNT;
                for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
                    if (strcmp(item->key_buf, BW_PK_JSON_KEYS[i]) == 0) {
                        matched_idx = i;
                        break;
                    }
                }
                if (matched_idx < VAULT_PASSKEY_FIELD_COUNT) {
                    size_t f_off = 0;
                    size_t f_cap = 0;
                    if (!vault_passkey_field_meta(matched_idx, &f_off, &f_cap)) {
                        return false;
                    }
                    if (matched_idx == 1U) {
                        has_key_type = true;
                    }
                    if (!jp_parse_string_or_null(p, (char *)out_pk + f_off, f_cap, false, NULL)) {
                        return false;
                    }
                } else {
                    if (!jp_skip_value(p, depth + 1U)) {
                        return false;
                    }
                }
            }

            if (jp_consume(p, ',')) {
                continue;
            }
            if (jp_consume(p, '}')) {
                break;
            }
            jp_fail(p, "Expected ',' or '}' in passkey credential object.");
            return false;
        }
    }

    if (!has_key_type) {
        snprintf(out_pk->key_type, sizeof(out_pk->key_type), "public-key");
    }
    out_pk->present = true;
    if (!vault_passkey_is_valid(out_pk)) {
        jp_fail(p, "Passkey credential is missing required fields or contains control characters.");
        return false;
    }
    return true;
}

static bool bw_parse_fido2_array(JsonParser *p, size_t depth, BwItemBuf *item) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON in fido2Credentials.");
        return false;
    }
    if (ch == 'n') {
        return jp_parse_null(p);
    }
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '[')) {
        jp_fail(p, "Expected array for login.fido2Credentials.");
        return false;
    }
    if (jp_consume(p, ']')) {
        return true;
    }

    VaultPasskey *tmp_pk = sodium_malloc(sizeof(*tmp_pk));
    if (!tmp_pk) {
        jp_fail(p, "Out of locked memory.");
        return false;
    }

    bool ok = true;
    for (;;) {
        memset(tmp_pk, 0, sizeof(*tmp_pk));
        if (!bw_parse_fido2_cred(p, depth + 1U, item, tmp_pk)) {
            ok = false;
            break;
        }
        if (!bw_push_cred(item, tmp_pk)) {
            jp_fail(p, "Too many passkeys on a single login or out of locked memory.");
            ok = false;
            break;
        }
        if (jp_consume(p, ',')) {
            continue;
        }
        if (jp_consume(p, ']')) {
            break;
        }
        jp_fail(p, "Expected ',' or ']' in fido2Credentials array.");
        ok = false;
        break;
    }

    lockfast_secret_free(tmp_pk);
    return ok;
}

static bool bw_parse_uris_array(JsonParser *p, size_t depth, BwItemBuf *item) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON in login.uris.");
        return false;
    }
    if (ch == 'n') {
        return jp_parse_null(p);
    }
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '[')) {
        jp_fail(p, "Expected array for login.uris.");
        return false;
    }
    if (jp_consume(p, ']')) {
        return true;
    }

    for (;;) {
        if (depth + 1U >= JSON_MAX_DEPTH) {
            jp_fail(p, "JSON nesting depth exceeds maximum.");
            return false;
        }
        if (!jp_consume(p, '{')) {
            jp_fail(p, "Expected object inside login.uris.");
            return false;
        }
        if (!jp_consume(p, '}')) {
            for (;;) {
                if (!jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
                    !jp_consume(p, ':')) {
                    if (!p->has_err) {
                        jp_fail(p, "Malformed URI entry in login.uris.");
                    }
                    return false;
                }
                if (strcmp(item->key_buf, "uri") == 0) {
                    if (!jp_parse_string_or_null(p, item->str_scratch, sizeof(item->str_scratch), true, NULL)) {
                        return false;
                    }
                    if (item->url[0] == '\0' && item->str_scratch[0] != '\0') {
                        char sanitized_url[MAX_URL_LEN];
                        transfer_int_sanitize_text(item->str_scratch, sanitized_url, sizeof(sanitized_url));
                        if (sanitized_url[0] != '\0') {
                            memcpy(item->url, sanitized_url, sizeof(item->url));
                        }
                        crypto_wipe(sanitized_url, sizeof(sanitized_url));
                    }
                    crypto_wipe(item->str_scratch, sizeof(item->str_scratch));
                } else {
                    if (!jp_skip_value(p, depth + 2U)) {
                        return false;
                    }
                }
                if (jp_consume(p, ',')) {
                    continue;
                }
                if (jp_consume(p, '}')) {
                    break;
                }
                jp_fail(p, "Expected ',' or '}' in login.uris object.");
                return false;
            }
        }
        if (jp_consume(p, ',')) {
            continue;
        }
        if (jp_consume(p, ']')) {
            return true;
        }
        jp_fail(p, "Expected ',' or ']' in login.uris array.");
        return false;
    }
}

static bool bw_parse_login_obj(JsonParser *p, size_t depth, BwItemBuf *item) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON in login.");
        return false;
    }
    if (ch == 'n') {
        return jp_parse_null(p);
    }
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '{')) {
        jp_fail(p, "Expected object for item.login.");
        return false;
    }
    item->has_login = true;
    if (jp_consume(p, '}')) {
        return true;
    }

    for (;;) {
        if (!jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !jp_consume(p, ':')) {
            if (!p->has_err) {
                jp_fail(p, "Malformed item.login object.");
            }
            return false;
        }

        if (strcmp(item->key_buf, "username") == 0) {
            if (!jp_parse_string_or_null(p, item->user_raw, sizeof(item->user_raw), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "password") == 0) {
            if (!jp_parse_string_or_null(p, item->password, sizeof(item->password), false, NULL)) {
                return false;
            }
            if (vault_str_has_ctrl(item->password)) {
                jp_fail(p, "Password in Bitwarden JSON contains disallowed control characters.");
                return false;
            }
        } else if (strcmp(item->key_buf, "totp") == 0) {
            if (!jp_parse_string_or_null(p, item->totp_raw, sizeof(item->totp_raw), true, &item->totp_trunc)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "uris") == 0) {
            if (!bw_parse_uris_array(p, depth + 1U, item)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "fido2Credentials") == 0) {
            if (!bw_parse_fido2_array(p, depth + 1U, item)) {
                return false;
            }
        } else {
            if (!jp_skip_value(p, depth + 1U)) {
                return false;
            }
        }

        if (jp_consume(p, ',')) {
            continue;
        }
        if (jp_consume(p, '}')) {
            return true;
        }
        jp_fail(p, "Expected ',' or '}' in item.login object.");
        return false;
    }
}

static void bw_id_name_map_free(BwIdNameMap *m) {
    if (!m) {
        return;
    }
    if (m->items && m->cap > 0U) {
        crypto_wipe(m->items, m->cap * sizeof(BwIdName));
        free(m->items);
    }
    m->items = NULL;
    m->count = 0U;
    m->cap = 0U;
}

static bool bw_id_name_map_push(BwIdNameMap *m, const char *entry_id, const char *entry_name) {
    if (!m || !entry_id || entry_id[0] == '\0' || !entry_name || entry_name[0] == '\0') {
        return true;
    }
    for (size_t i = 0U; i < m->count; i++) {
        if (strcmp(m->items[i].id, entry_id) == 0) {
            return true;
        }
    }
    if (m->count >= BW_MAP_MAX) {
        return true;
    }
    if (m->count == m->cap) {
        size_t new_cap = (m->cap == 0U) ? 16U : (m->cap * 2U);
        if (new_cap > BW_MAP_MAX) {
            new_cap = BW_MAP_MAX;
        }
        BwIdName *next = calloc(new_cap, sizeof(BwIdName));
        if (!next) {
            return false;
        }
        if (m->items && m->count > 0U) {
            memcpy(next, m->items, m->count * sizeof(BwIdName));
            crypto_wipe(m->items, m->count * sizeof(BwIdName));
            free(m->items);
        }
        m->items = next;
        m->cap = new_cap;
    }
    BwIdName *dst = &m->items[m->count++];
    (void)snprintf(dst->id, sizeof(dst->id), "%s", entry_id);
    transfer_int_sanitize_text(entry_name, dst->name, sizeof(dst->name));
    if (dst->name[0] == '\0') {
        m->count--;
        crypto_wipe(dst, sizeof(*dst));
    }
    return true;
}

static const char *bw_id_name_map_find(const BwIdNameMap *m, const char *entry_id) {
    if (!m || !entry_id || entry_id[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < m->count; i++) {
        if (strcmp(m->items[i].id, entry_id) == 0) {
            return m->items[i].name;
        }
    }
    return NULL;
}

static void bw_links_free(BwEntryOrgLinks *links, size_t count) {
    if (!links) {
        return;
    }
    for (size_t i = 0U; i < count; i++) {
        if (links[i].coll_ids) {
            crypto_wipe(links[i].coll_ids, links[i].coll_count * BW_ID_STR_MAX);
            free(links[i].coll_ids);
        }
    }
    crypto_wipe(links, count * sizeof(BwEntryOrgLinks));
    free(links);
}

static bool bw_links_append_copies(BwEntryOrgLinks **links,
                                   size_t *link_count,
                                   size_t *link_cap,
                                   const BwItemBuf *item,
                                   size_t copies) {
    for (size_t c = 0U; c < copies; c++) {
        if (*link_count == *link_cap) {
            size_t new_cap = (*link_cap == 0U) ? 16U : (*link_cap * 2U);
            if (new_cap <= *link_cap || new_cap > SIZE_MAX / sizeof(BwEntryOrgLinks)) {
                return false;
            }
            BwEntryOrgLinks *next = calloc(new_cap, sizeof(BwEntryOrgLinks));
            if (!next) {
                return false;
            }
            if (*links && *link_count > 0U) {
                memcpy(next, *links, (*link_count) * sizeof(BwEntryOrgLinks));
                crypto_wipe(*links, (*link_count) * sizeof(BwEntryOrgLinks));
                free(*links);
            }
            *links = next;
            *link_cap = new_cap;
        }
        BwEntryOrgLinks *dst = &(*links)[*link_count];
        memset(dst, 0, sizeof(*dst));
        memcpy(dst->folder_id, item->folder_id, sizeof(dst->folder_id));
        if (item->coll_count > 0U) {
            dst->coll_ids = calloc(item->coll_count, BW_ID_STR_MAX);
            if (!dst->coll_ids) {
                return false;
            }
            memcpy(dst->coll_ids, item->coll_ids, item->coll_count * BW_ID_STR_MAX);
            dst->coll_count = item->coll_count;
        }
        (*link_count)++;
    }
    return true;
}

static void bw_resolve_org_links(VaultEntry *entries,
                                 const BwEntryOrgLinks *links,
                                 size_t count,
                                 const BwIdNameMap *folders_map,
                                 const BwIdNameMap *colls_map) {
    if (!entries || !links) {
        return;
    }
    for (size_t i = 0U; i < count; i++) {
        if (links[i].folder_id[0] != '\0') {
            const char *fname = bw_id_name_map_find(folders_map, links[i].folder_id);
            if (fname && fname[0] != '\0') {
                transfer_int_sanitize_text(fname, entries[i].folder, sizeof(entries[i].folder));
            }
        }
        if (links[i].coll_count > 0U) {
            const char *seen_names[BW_ITEM_COLL_MAX];
            size_t seen_count = 0U;
            size_t off = 0U;
            entries[i].collection[0] = '\0';
            for (size_t k = 0U; k < links[i].coll_count; k++) {
                const char *cname = bw_id_name_map_find(colls_map, links[i].coll_ids[k]);
                if (!cname || cname[0] == '\0') {
                    continue;
                }
                bool dup_name = false;
                for (size_t s = 0U; s < seen_count; s++) {
                    if (strcmp(seen_names[s], cname) == 0) {
                        dup_name = true;
                        break;
                    }
                }
                if (dup_name) {
                    continue;
                }
                if (seen_count < BW_ITEM_COLL_MAX) {
                    seen_names[seen_count++] = cname;
                }
                size_t clen = strlen(cname);
                if (off == 0U) {
                    if (clen < sizeof(entries[i].collection)) {
                        memcpy(entries[i].collection, cname, clen + 1U);
                        off = clen;
                    } else {
                        transfer_int_sanitize_text(cname,
                                                   entries[i].collection,
                                                   sizeof(entries[i].collection));
                        off = strlen(entries[i].collection);
                        break;
                    }
                } else {
                    if (off + 2U + clen >= sizeof(entries[i].collection)) {
                        break;
                    }
                    entries[i].collection[off++] = ',';
                    entries[i].collection[off++] = ' ';
                    memcpy(entries[i].collection + off, cname, clen + 1U);
                    off += clen;
                }
            }
        }
    }
}

static bool bw_parse_id_name_array(JsonParser *p,
                                   size_t depth,
                                   BwIdNameMap *map,
                                   const char *arr_label,
                                   BwItemBuf *scratch) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON reading metadata array.");
        return false;
    }
    if (ch == 'n') {
        return jp_parse_null(p);
    }
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '[')) {
        jp_fail(p, "Expected array in Bitwarden metadata field.");
        return false;
    }
    if (jp_consume(p, ']')) {
        return true;
    }

    for (;;) {
        if (!jp_consume(p, '{')) {
            jp_fail(p, "Expected object inside Bitwarden folders/collections array.");
            return false;
        }
        char entry_id[BW_ID_STR_MAX];
        char raw_name[JSON_TEXT_SCRATCH];
        entry_id[0] = '\0';
        raw_name[0] = '\0';

        if (!jp_consume(p, '}')) {
            for (;;) {
                if (!jp_parse_string(p, scratch->key_buf, sizeof(scratch->key_buf), true, NULL) ||
                    !jp_consume(p, ':')) {
                    if (!p->has_err) {
                        jp_fail(p, "Malformed object inside Bitwarden folders/collections.");
                    }
                    return false;
                }
                if (strcmp(scratch->key_buf, "id") == 0) {
                    if (!jp_parse_string_or_null(p, entry_id, sizeof(entry_id), true, NULL)) {
                        return false;
                    }
                } else if (strcmp(scratch->key_buf, "name") == 0) {
                    if (!jp_parse_string_or_null(p, raw_name, sizeof(raw_name), true, NULL)) {
                        return false;
                    }
                } else {
                    if (!jp_skip_value(p, depth + 2U)) {
                        return false;
                    }
                }

                if (jp_consume(p, ',')) {
                    continue;
                }
                if (jp_consume(p, '}')) {
                    break;
                }
                jp_fail(p, "Expected ',' or '}' in Bitwarden folder/collection object.");
                return false;
            }
        }

        if (!bw_id_name_map_push(map, entry_id, raw_name)) {
            jp_fail(p, "Out of memory storing Bitwarden metadata.");
            crypto_wipe(raw_name, sizeof(raw_name));
            return false;
        }
        crypto_wipe(raw_name, sizeof(raw_name));

        if (jp_consume(p, ',')) {
            continue;
        }
        if (jp_consume(p, ']')) {
            (void)arr_label;
            return true;
        }
        jp_fail(p, "Expected ',' or ']' in Bitwarden folders/collections array.");
        return false;
    }
}

static bool bw_parse_collection_ids_array(JsonParser *p, size_t depth, BwItemBuf *item) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON in item collectionIds.");
        return false;
    }
    if (ch == 'n') {
        return jp_parse_null(p);
    }
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '[')) {
        jp_fail(p, "Expected array for item collectionIds.");
        return false;
    }
    if (jp_consume(p, ']')) {
        return true;
    }

    for (;;) {
        char cid[BW_ID_STR_MAX];
        cid[0] = '\0';
        if (!jp_parse_string_or_null(p, cid, sizeof(cid), true, NULL)) {
            return false;
        }
        if (cid[0] != '\0' && item->coll_count < BW_ITEM_COLL_MAX) {
            memcpy(item->coll_ids[item->coll_count++], cid, sizeof(cid));
        }

        if (jp_consume(p, ',')) {
            continue;
        }
        if (jp_consume(p, ']')) {
            return true;
        }
        jp_fail(p, "Expected ',' or ']' in Bitwarden collectionIds array.");
        return false;
    }
}

static bool bw_parse_item(JsonParser *p, size_t depth, BwItemBuf *item) {
    if (depth >= JSON_MAX_DEPTH) {
        jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!jp_consume(p, '{')) {
        jp_fail(p, "Expected item object in Bitwarden items array.");
        return false;
    }
    if (jp_consume(p, '}')) {
        jp_fail(p, "Empty item object in Bitwarden items array.");
        return false;
    }

    for (;;) {
        if (!jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !jp_consume(p, ':')) {
            if (!p->has_err) {
                jp_fail(p, "Malformed item object in Bitwarden JSON.");
            }
            return false;
        }

        if (strcmp(item->key_buf, "type") == 0) {
            char nbuf[JSON_NUM_BUF_CAP];
            if (!jp_parse_number(p, nbuf, sizeof(nbuf))) {
                return false;
            }
            if (!vault_parse_entry_id(nbuf, &item->item_type)) {
                jp_fail(p, "Invalid item type in Bitwarden JSON.");
                return false;
            }
            item->has_type = true;
        } else if (strcmp(item->key_buf, "folderId") == 0) {
            if (!jp_parse_string_or_null(p, item->folder_id, sizeof(item->folder_id), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "collectionIds") == 0) {
            if (!bw_parse_collection_ids_array(p, depth + 1U, item)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "name") == 0) {
            if (!jp_parse_string_or_null(p, item->name_raw, sizeof(item->name_raw), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "notes") == 0) {
            if (!jp_parse_string_or_null(p, item->notes_raw, sizeof(item->notes_raw), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "login") == 0) {
            if (!bw_parse_login_obj(p, depth + 1U, item)) {
                return false;
            }
        } else {
            if (!jp_skip_value(p, depth + 1U)) {
                return false;
            }
        }

        if (jp_consume(p, ',')) {
            continue;
        }
        if (jp_consume(p, '}')) {
            break;
        }
        jp_fail(p, "Expected ',' or '}' in Bitwarden item object.");
        return false;
    }

    if (!item->has_type) {
        jp_fail(p, "Missing 'type' field in Bitwarden item.");
        return false;
    }
    return true;
}

static bool bw_append_entry(VaultEntry **entries,
                            size_t *count,
                            size_t *cap,
                            const VaultEntry *e) {
    if (*count == *cap) {
        size_t new_cap = (*cap == 0) ? 16U : (*cap * 2U);
        if (new_cap <= *cap || new_cap > SIZE_MAX / sizeof(VaultEntry)) {
            return false;
        }
        VaultEntry *next = sodium_malloc(new_cap * sizeof(VaultEntry));
        if (!next) {
            return false;
        }
        memset(next, 0, new_cap * sizeof(VaultEntry));
        if (*entries && *count > 0) {
            memcpy(next, *entries, (*count) * sizeof(VaultEntry));
        }
        lockfast_secret_free(*entries);
        *entries = next;
        *cap = new_cap;
    }
    memcpy(&(*entries)[(*count)++], e, sizeof(*e));
    return true;
}

static void bw_reset_item(BwItemBuf *item) {
    VaultPasskey *saved_creds = item->creds;
    size_t saved_cap = item->cred_cap;
    if (saved_creds && saved_cap > 0) {
        crypto_wipe(saved_creds, saved_cap * sizeof(VaultPasskey));
    }
    crypto_wipe(item, sizeof(*item));
    item->creds = saved_creds;
    item->cred_cap = saved_cap;
}

static bool bw_emit_item_entries(const BwItemBuf *item,
                                 VaultEntry *scratch_entry,
                                 VaultEntry **entries,
                                 size_t *entry_count,
                                 size_t *entry_cap,
                                 size_t *pre_skipped,
                                 JsonParser *p) {
    if (item->item_type != 1) {
        (*pre_skipped)++;
        return true;
    }

    memset(scratch_entry, 0, sizeof(*scratch_entry));
    transfer_int_sanitize_text(item->name_raw, scratch_entry->title, sizeof(scratch_entry->title));
    transfer_int_sanitize_text(item->user_raw, scratch_entry->username, sizeof(scratch_entry->username));
    memcpy(scratch_entry->url, item->url, sizeof(scratch_entry->url));
    memcpy(scratch_entry->password, item->password, sizeof(scratch_entry->password));
    transfer_int_sanitize_text(item->notes_raw, scratch_entry->notes, sizeof(scratch_entry->notes));

    if (!item->totp_trunc && item->totp_raw[0] != '\0') {
        char norm_totp[MAX_TOTP_LEN];
        if (totp_normalize_spec(item->totp_raw, norm_totp, sizeof(norm_totp))) {
            memcpy(scratch_entry->totp, norm_totp, sizeof(scratch_entry->totp));
        }
        crypto_wipe(norm_totp, sizeof(norm_totp));
    }

    if (scratch_entry->title[0] == '\0' && scratch_entry->url[0] != '\0') {
        transfer_int_extract_url_hostname(scratch_entry->url, scratch_entry->title, sizeof(scratch_entry->title));
    }
    if (scratch_entry->title[0] == '\0' && item->cred_count > 0) {
        transfer_int_sanitize_text(item->creds[0].rp_name, scratch_entry->title, sizeof(scratch_entry->title));
        if (scratch_entry->title[0] == '\0') {
            transfer_int_sanitize_text(item->creds[0].rp_id, scratch_entry->title, sizeof(scratch_entry->title));
        }
    }
    if (scratch_entry->title[0] == '\0') {
        (*pre_skipped)++;
        return true;
    }

    if (item->cred_count > 0) {
        memcpy(&scratch_entry->passkey, &item->creds[0], sizeof(VaultPasskey));
    }
    if (!bw_append_entry(entries, entry_count, entry_cap, scratch_entry)) {
        jp_fail(p, "Out of locked memory storing imported Bitwarden entries.");
        return false;
    }

    if (item->cred_count > 1U &&
        !transfer_int_emit_passkey_siblings(scratch_entry,
                                            item->creds,
                                            item->cred_count,
                                            entries,
                                            entry_count,
                                            entry_cap)) {
        jp_fail(p, "Out of locked memory storing imported passkey entry.");
        return false;
    }

    return true;
}

bool transfer_import_bitwarden_json_buf(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const uint8_t *buf,
                                        size_t len,
                                        TransferStats *out_stats,
                                        char *err_buf,
                                        size_t err_cap) {
    if (!db || !dek || !out_stats || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Bitwarden JSON import arguments.");
        return false;
    }
    out_stats->imported = 0;
    out_stats->skipped = 0;

    if (len > BW_JSON_MAX_FILE_LEN) {
        transfer_int_set_err(err_buf, err_cap, "Bitwarden JSON input is too large.");
        return false;
    }

    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        transfer_int_set_err(err_buf, err_cap, "JSON file contains invalid NUL bytes.");
        return false;
    }

    const uint8_t *raw = buf ? buf : (const uint8_t *)"";
    size_t start_pos = 0;
    if (len >= 3U && raw[0] == 0xEFU && raw[1] == 0xBBU && raw[2] == 0xBFU) {
        start_pos = 3U;
    }

    JsonParser parser;
    memset(&parser, 0, sizeof(parser));
    parser.src = (const char *)raw;
    parser.len = len;
    parser.pos = start_pos;
    parser.err_buf = err_buf;
    parser.err_cap = err_cap;

    BwItemBuf *item = sodium_malloc(sizeof(*item));
    VaultEntry *scratch_entry = sodium_malloc(sizeof(*scratch_entry));
    if (!item || !scratch_entry) {
        lockfast_secret_free(item);
        lockfast_secret_free(scratch_entry);
        transfer_int_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }
    memset(item, 0, sizeof(*item));
    memset(scratch_entry, 0, sizeof(*scratch_entry));

    VaultEntry *entries = NULL;
    size_t entry_count = 0;
    size_t entry_cap = 0;
    BwEntryOrgLinks *links = NULL;
    size_t link_count = 0U;
    size_t link_cap = 0U;
    BwIdNameMap folders_map = {NULL, 0U, 0U};
    BwIdNameMap colls_map = {NULL, 0U, 0U};
    size_t pre_skipped = 0;
    bool has_folders = false;
    bool has_colls = false;
    bool has_items = false;
    bool ok = true;

    if (!jp_consume(&parser, '{')) {
        jp_fail(&parser, "Expected top-level JSON object.");
        ok = false;
    } else if (!jp_consume(&parser, '}')) {
        for (;;) {
            if (!jp_parse_string(&parser, item->key_buf, sizeof(item->key_buf), true, NULL) ||
                !jp_consume(&parser, ':')) {
                if (!parser.has_err) {
                    jp_fail(&parser, "Malformed top-level Bitwarden JSON object.");
                }
                ok = false;
                break;
            }

            if (strcmp(item->key_buf, "encrypted") == 0) {
                bool enc = false;
                if (!jp_parse_bool(&parser, &enc)) {
                    ok = false;
                    break;
                }
                if (enc) {
                    jp_fail(&parser,
                            "Encrypted Bitwarden JSON is not supported; export unencrypted JSON from Vaultwarden/Bitwarden.");
                    ok = false;
                    break;
                }
            } else if (strcmp(item->key_buf, "folders") == 0) {
                if (has_folders) {
                    jp_fail(&parser, "Duplicate 'folders' array in Bitwarden JSON.");
                    ok = false;
                    break;
                }
                has_folders = true;
                if (!bw_parse_id_name_array(&parser, 1U, &folders_map, "folders", item)) {
                    ok = false;
                    break;
                }
            } else if (strcmp(item->key_buf, "collections") == 0) {
                if (has_colls) {
                    jp_fail(&parser, "Duplicate 'collections' array in Bitwarden JSON.");
                    ok = false;
                    break;
                }
                has_colls = true;
                if (!bw_parse_id_name_array(&parser, 1U, &colls_map, "collections", item)) {
                    ok = false;
                    break;
                }
            } else if (strcmp(item->key_buf, "items") == 0) {
                if (has_items) {
                    jp_fail(&parser, "Duplicate 'items' array in Bitwarden JSON.");
                    ok = false;
                    break;
                }
                has_items = true;
                if (!jp_consume(&parser, '[')) {
                    jp_fail(&parser, "Expected 'items' to be a JSON array.");
                    ok = false;
                    break;
                }
                if (!jp_consume(&parser, ']')) {
                    for (;;) {
                        bw_reset_item(item);
                        size_t prev_count = entry_count;
                        if (!bw_parse_item(&parser, 2U, item) ||
                            !bw_emit_item_entries(item,
                                                  scratch_entry,
                                                  &entries,
                                                  &entry_count,
                                                  &entry_cap,
                                                  &pre_skipped,
                                                  &parser)) {
                            ok = false;
                            break;
                        }
                        if (entry_count > prev_count &&
                            !bw_links_append_copies(&links,
                                                    &link_count,
                                                    &link_cap,
                                                    item,
                                                    entry_count - prev_count)) {
                            jp_fail(&parser, "Out of memory recording Bitwarden folder/collection links.");
                            ok = false;
                            break;
                        }
                        if (jp_consume(&parser, ',')) {
                            continue;
                        }
                        if (jp_consume(&parser, ']')) {
                            break;
                        }
                        jp_fail(&parser, "Expected ',' or ']' in Bitwarden 'items' array.");
                        ok = false;
                        break;
                    }
                    if (!ok) {
                        break;
                    }
                }
            } else {
                if (!jp_skip_value(&parser, 1U)) {
                    ok = false;
                    break;
                }
            }

            if (jp_consume(&parser, ',')) {
                continue;
            }
            if (jp_consume(&parser, '}')) {
                break;
            }
            jp_fail(&parser, "Expected ',' or '}' in top-level Bitwarden JSON.");
            ok = false;
            break;
        }
    }

    if (ok) {
        jp_skip_ws(&parser);
        if (parser.pos != parser.len) {
            jp_fail(&parser, "Unexpected trailing data after JSON root object.");
            ok = false;
        } else if (!has_items) {
            jp_fail(&parser, "Missing 'items' array in Bitwarden JSON.");
            ok = false;
        }
    }

    lockfast_secret_free(item->creds);
    item->creds = NULL;
    lockfast_secret_free(item);
    lockfast_secret_free(scratch_entry);

    if (ok) {
        if (entry_count == 0) {
            out_stats->imported = 0;
            out_stats->skipped = pre_skipped;
        } else {
            bw_resolve_org_links(entries, links, entry_count, &folders_map, &colls_map);
            ok = transfer_int_insert_entries_atomic(db,
                                                    dek,
                                                    entries,
                                                    entry_count,
                                                    NULL,
                                                    out_stats,
                                                    err_buf,
                                                    err_cap);
            if (ok) {
                out_stats->skipped += pre_skipped;
            }
        }
    }

    bw_links_free(links, link_count);
    bw_id_name_map_free(&folders_map);
    bw_id_name_map_free(&colls_map);
    lockfast_secret_free(entries);
    return ok;
}

bool transfer_import_bitwarden_json(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *in_path,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !out_stats) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Bitwarden JSON import arguments.");
        return false;
    }
    out_stats->imported = 0;
    out_stats->skipped = 0;

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!transfer_int_read_file_locked(in_path, BW_JSON_MAX_FILE_LEN, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }

    bool ok = transfer_import_bitwarden_json_buf(db, dek, raw, raw_len, out_stats, err_buf, err_cap);
    lockfast_secret_free(raw);
    return ok;
}

/* ---------------- Bitwarden JSON Export & Encrypted Envelope ---------------- */

typedef TransferJsonWriter JsonWriter;

static bool jw_init_locked(JsonWriter *w) {
    memset(w, 0, sizeof(*w));
    w->buf = sodium_malloc(JSON_WRITER_CAP);
    if (!w->buf) {
        w->failed = true;
        return false;
    }
    w->buf[0] = '\0';
    w->cap = JSON_WRITER_CAP;
    return true;
}

static void jw_free_locked(JsonWriter *w) {
    if (w && w->buf) {
        lockfast_secret_free(w->buf);
        w->buf = NULL;
    }
    if (w) {
        w->cap = 0U;
        w->len = 0U;
    }
}

static bool jw_reserve(JsonWriter *w, size_t extra) {
    if (!w || w->failed) {
        return false;
    }
    if (extra > SIZE_MAX - 1U - w->len) {
        w->failed = true;
        return false;
    }
    size_t needed = w->len + extra + 1U;
    if (needed <= w->cap) {
        return true;
    }
    if (needed > BW_JSON_MAX_FILE_LEN) {
        w->failed = true;
        return false;
    }
    size_t new_cap = (w->cap > 0U) ? w->cap : JSON_WRITER_CAP;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }
    if (new_cap > BW_JSON_MAX_FILE_LEN) {
        new_cap = BW_JSON_MAX_FILE_LEN;
    }
    if (new_cap < needed) {
        w->failed = true;
        return false;
    }
    uint8_t *next = sodium_malloc(new_cap);
    if (!next) {
        w->failed = true;
        return false;
    }
    if (w->buf && w->len > 0U) {
        memcpy(next, w->buf, w->len);
    }
    next[w->len] = '\0';
    lockfast_secret_free(w->buf);
    w->buf = next;
    w->cap = new_cap;
    return true;
}

static bool jw_bytes(JsonWriter *w, const char *s, size_t n) {
    if (w->failed) {
        return false;
    }
    if (n == 0U) {
        return true;
    }
    if (!s || !jw_reserve(w, n)) {
        return false;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
    return true;
}

static bool jw_str(JsonWriter *w, const char *s) {
    return jw_bytes(w, s, strlen(s));
}

static bool jw_json_str(JsonWriter *w, const char *s) {
    static const char hex[] = "0123456789abcdef";
    if (!jw_bytes(w, "\"", 1U)) {
        return false;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') {
            if (!jw_bytes(w, "\\\"", 2U)) {
                return false;
            }
        } else if (c == '\\') {
            if (!jw_bytes(w, "\\\\", 2U)) {
                return false;
            }
        } else if (c == '\b') {
            if (!jw_bytes(w, "\\b", 2U)) {
                return false;
            }
        } else if (c == '\f') {
            if (!jw_bytes(w, "\\f", 2U)) {
                return false;
            }
        } else if (c == '\n') {
            if (!jw_bytes(w, "\\n", 2U)) {
                return false;
            }
        } else if (c == '\r') {
            if (!jw_bytes(w, "\\r", 2U)) {
                return false;
            }
        } else if (c == '\t') {
            if (!jw_bytes(w, "\\t", 2U)) {
                return false;
            }
        } else if (c < 0x20U || c == 0x7FU) {
            char esc[6] = {'\\', 'u', '0', '0', hex[(c >> 4) & 0x0FU], hex[c & 0x0FU]};
            if (!jw_bytes(w, esc, 6U)) {
                return false;
            }
        } else {
            char ch = (char)c;
            if (!jw_bytes(w, &ch, 1U)) {
                return false;
            }
        }
    }
    return jw_bytes(w, "\"", 1U);
}

static bool jw_json_str_or_null(JsonWriter *w, const char *s) {
    if (!s || s[0] == '\0') {
        return jw_str(w, "null");
    }
    return jw_json_str(w, s);
}

static void generate_uuid_v4(char out[37]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t b[16];
    randombytes_buf(b, sizeof(b));
    b[6] = (uint8_t)((b[6] & 0x0FU) | 0x40U);
    b[8] = (uint8_t)((b[8] & 0x3FU) | 0x80U);

    size_t pos = 0;
    for (size_t i = 0; i < 16U; i++) {
        if (i == 4U || i == 6U || i == 8U || i == 10U) {
            out[pos++] = '-';
        }
        out[pos++] = hex[(b[i] >> 4) & 0x0FU];
        out[pos++] = hex[b[i] & 0x0FU];
    }
    out[pos] = '\0';
}

static bool jw_write_passkey(JsonWriter *w, const VaultPasskey *pk) {
    if (!pk->present) {
        return jw_str(w, "[]");
    }
    if (!jw_str(w, "[\n          {\n")) {
        return false;
    }
    for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
        size_t f_off = 0;
        size_t f_cap = 0;
        if (!vault_passkey_field_meta(i, &f_off, &f_cap)) {
            return false;
        }
        if (!jw_str(w, "            ") ||
            !jw_json_str(w, BW_PK_JSON_KEYS[i]) ||
            !jw_str(w, ": ") ||
            !jw_json_str(w, (const char *)pk + f_off) ||
            !jw_str(w, (i + 1U < VAULT_PASSKEY_FIELD_COUNT) ? ",\n" : "\n")) {
            return false;
        }
    }
    return jw_str(w, "          }\n        ]");
}

typedef struct {
    char name[MAX_COLLECTION_LEN];
    char uuid[37];
} BwUuidEntry;

typedef struct {
    BwUuidEntry *items;
    size_t       count;
    size_t       cap;
} BwUuidMap;

static void bw_uuid_map_free(BwUuidMap *m) {
    if (!m) {
        return;
    }
    if (m->items && m->cap > 0U) {
        crypto_wipe(m->items, m->cap * sizeof(BwUuidEntry));
        free(m->items);
    }
    m->items = NULL;
    m->count = 0U;
    m->cap = 0U;
}

static const char *bw_uuid_map_find(const BwUuidMap *m, const char *name) {
    if (!m || !name || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < m->count; i++) {
        if (strcmp(m->items[i].name, name) == 0) {
            return m->items[i].uuid;
        }
    }
    return NULL;
}

static const char *bw_uuid_map_get_or_add(BwUuidMap *m, const char *name) {
    if (!m || !name || name[0] == '\0') {
        return NULL;
    }
    const char *existing = bw_uuid_map_find(m, name);
    if (existing) {
        return existing;
    }
    if (m->count == m->cap) {
        size_t new_cap = (m->cap == 0U) ? 16U : (m->cap * 2U);
        if (new_cap <= m->cap || new_cap > SIZE_MAX / sizeof(BwUuidEntry)) {
            return NULL;
        }
        BwUuidEntry *next = calloc(new_cap, sizeof(BwUuidEntry));
        if (!next) {
            return NULL;
        }
        if (m->items && m->count > 0U) {
            memcpy(next, m->items, m->count * sizeof(BwUuidEntry));
            crypto_wipe(m->items, m->count * sizeof(BwUuidEntry));
            free(m->items);
        }
        m->items = next;
        m->cap = new_cap;
    }
    BwUuidEntry *dst = &m->items[m->count++];
    (void)snprintf(dst->name, sizeof(dst->name), "%s", name);
    generate_uuid_v4(dst->uuid);
    return dst->uuid;
}

static bool bw_collect_org_colls(const char *collection,
                                 const char *folder,
                                 BwUuidMap *colls_map,
                                 const char **out_uuids,
                                 size_t *out_count,
                                 size_t max_out) {
    if (out_count) {
        *out_count = 0U;
    }
    size_t collected = 0U;

    if (collection && collection[0] != '\0') {
        const char *p = collection;
        while (*p != '\0') {
            while (*p == ',' || *p == ' ' || *p == '\t') {
                p++;
            }
            if (*p == '\0') {
                break;
            }
            const char *start = p;
            while (*p != '\0' && *p != ',') {
                p++;
            }
            size_t len = (size_t)(p - start);
            while (len > 0U && (start[len - 1U] == ' ' || start[len - 1U] == '\t')) {
                len--;
            }
            if (len > 0U) {
                if (len >= MAX_COLLECTION_LEN) {
                    len = MAX_COLLECTION_LEN - 1U;
                }
                char tok[MAX_COLLECTION_LEN];
                memcpy(tok, start, len);
                tok[len] = '\0';
                const char *uuid = bw_uuid_map_get_or_add(colls_map, tok);
                crypto_wipe(tok, sizeof(tok));
                if (!uuid) {
                    return false;
                }
                bool dup = false;
                for (size_t i = 0U; i < collected; i++) {
                    if (strcmp(out_uuids[i], uuid) == 0) {
                        dup = true;
                        break;
                    }
                }
                if (!dup && collected < max_out) {
                    out_uuids[collected++] = uuid;
                }
            }
            if (*p == ',') {
                p++;
            }
        }
    }

    if (collected == 0U) {
        const char *fb = (folder && folder[0] != '\0') ? folder : "Default";
        const char *uuid = bw_uuid_map_get_or_add(colls_map, fb);
        if (!uuid) {
            return false;
        }
        if (collected < max_out) {
            out_uuids[collected++] = uuid;
        }
    }

    if (out_count) {
        *out_count = collected;
    }
    return true;
}

static bool jw_write_entry(JsonWriter *w,
                           const VaultEntry *entry,
                           bool org_mode,
                           const char *org_uuid,
                           const BwUuidMap *folders_map,
                           BwUuidMap *colls_map,
                           bool trailing_comma) {
    char uuid[37];
    generate_uuid_v4(uuid);

    const char *folder_uuid = NULL;
    if (!org_mode && entry->folder[0] != '\0') {
        folder_uuid = bw_uuid_map_find(folders_map, entry->folder);
    }

    bool ok = jw_str(w, "    {\n") &&
              jw_str(w, "      \"id\": ") && jw_json_str(w, uuid) && jw_str(w, ",\n") &&
              jw_str(w, "      \"organizationId\": ") &&
              jw_json_str_or_null(w, org_mode ? org_uuid : NULL) && jw_str(w, ",\n") &&
              jw_str(w, "      \"folderId\": ") && jw_json_str_or_null(w, folder_uuid) && jw_str(w, ",\n");

    if (ok && org_mode) {
        const char *item_cuuids[BW_ITEM_COLL_MAX];
        size_t item_ccount = 0U;
        if (!bw_collect_org_colls(entry->collection,
                                  entry->folder,
                                  colls_map,
                                  item_cuuids,
                                  &item_ccount,
                                  BW_ITEM_COLL_MAX)) {
            ok = false;
        } else {
            ok = jw_str(w, "      \"collectionIds\": [");
            for (size_t c = 0U; ok && c < item_ccount; c++) {
                ok = (c == 0U ? jw_str(w, "\n        ") : jw_str(w, ",\n        ")) &&
                     jw_json_str(w, item_cuuids[c]);
            }
            if (ok) {
                ok = jw_str(w, item_ccount > 0U ? "\n      ],\n" : "],\n");
            }
        }
    }

    if (ok) {
        ok = jw_str(w, "      \"type\": 1,\n") &&
             jw_str(w, "      \"reprompt\": 0,\n") &&
             jw_str(w, "      \"name\": ") && jw_json_str(w, entry->title) && jw_str(w, ",\n") &&
             jw_str(w, "      \"notes\": ") && jw_json_str_or_null(w, entry->notes) && jw_str(w, ",\n") &&
             jw_str(w, "      \"favorite\": false,\n") &&
             jw_str(w, "      \"login\": {\n") &&
             jw_str(w, "        \"fido2Credentials\": ") && jw_write_passkey(w, &entry->passkey) && jw_str(w, ",\n") &&
             jw_str(w, "        \"uris\": ");
    }

    if (ok) {
        if (entry->url[0] != '\0') {
            ok = jw_str(w, "[\n          {\n            \"match\": null,\n            \"uri\": ") &&
                 jw_json_str(w, entry->url) &&
                 jw_str(w, "\n          }\n        ],\n");
        } else {
            ok = jw_str(w, "[],\n");
        }
    }

    if (ok) {
        ok = jw_str(w, "        \"username\": ") && jw_json_str_or_null(w, entry->username) && jw_str(w, ",\n") &&
             jw_str(w, "        \"password\": ") && jw_json_str_or_null(w, entry->password) && jw_str(w, ",\n") &&
             jw_str(w, "        \"totp\": ") && jw_json_str_or_null(w, entry->totp) && jw_str(w, "\n") &&
             jw_str(w, "      }\n") &&
             jw_str(w, trailing_comma ? "    },\n" : "    }\n");
    }

    return ok;
}

static bool serialize_bitwarden_json_locked(sqlite3 *db,
                                          const uint8_t dek[VAULT_KEY_LEN],
                                          bool org_mode,
                                          uint8_t **out_json,
                                          size_t *out_len,
                                          size_t *out_count,
                                          char *err_buf,
                                          size_t err_cap) {
    *out_json = NULL;
    *out_len = 0U;
    if (out_count) {
        *out_count = 0U;
    }

    VaultSummary *list = NULL;
    size_t count = 0U;
    if (!db_list_entries(db, dek, NULL, &list, &count)) {
        transfer_int_set_err(err_buf, err_cap, "Failed to list vault entries.");
        return false;
    }

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    JsonWriter w;
    if (!entry || !jw_init_locked(&w)) {
        lockfast_secret_free(entry);
        jw_free_locked(&w);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        transfer_int_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    BwUuidMap folders_map = {NULL, 0U, 0U};
    BwUuidMap colls_map = {NULL, 0U, 0U};
    char org_uuid[37];
    generate_uuid_v4(org_uuid);

    bool ok = true;
    for (size_t i = 0U; ok && i < count; i++) {
        if (org_mode) {
            const char *dummy[BW_ITEM_COLL_MAX];
            size_t dummy_n = 0U;
            if (!bw_collect_org_colls(list[i].collection,
                                      list[i].folder,
                                      &colls_map,
                                      dummy,
                                      &dummy_n,
                                      BW_ITEM_COLL_MAX)) {
                ok = false;
            }
        } else if (list[i].folder[0] != '\0') {
            if (!bw_uuid_map_get_or_add(&folders_map, list[i].folder)) {
                ok = false;
            }
        }
    }

    if (ok) {
        if (org_mode) {
            ok = jw_str(&w, "{\n  \"encrypted\": false,\n  \"collections\": [");
            for (size_t i = 0U; ok && i < colls_map.count; i++) {
                ok = jw_str(&w, i == 0U ? "\n    {\n      \"id\": " : ",\n    {\n      \"id\": ") &&
                     jw_json_str(&w, colls_map.items[i].uuid) && jw_str(&w, ",\n") &&
                     jw_str(&w, "      \"organizationId\": ") && jw_json_str(&w, org_uuid) && jw_str(&w, ",\n") &&
                     jw_str(&w, "      \"name\": ") && jw_json_str(&w, colls_map.items[i].name) && jw_str(&w, ",\n") &&
                     jw_str(&w, "      \"externalId\": null\n    }");
            }
            if (ok) {
                ok = jw_str(&w, colls_map.count > 0U ? "\n  ],\n  \"items\": [" : "],\n  \"items\": [");
            }
        } else {
            ok = jw_str(&w, "{\n  \"encrypted\": false,\n  \"folders\": [");
            for (size_t i = 0U; ok && i < folders_map.count; i++) {
                ok = jw_str(&w, i == 0U ? "\n    {\n      \"id\": " : ",\n    {\n      \"id\": ") &&
                     jw_json_str(&w, folders_map.items[i].uuid) && jw_str(&w, ",\n") &&
                     jw_str(&w, "      \"name\": ") && jw_json_str(&w, folders_map.items[i].name) && jw_str(&w, "\n    }");
            }
            if (ok) {
                ok = jw_str(&w, folders_map.count > 0U ? "\n  ],\n  \"items\": [" : "],\n  \"items\": [");
            }
        }
    }

    if (ok && count > 0U) {
        ok = jw_str(&w, "\n");
    }

    for (size_t i = 0U; ok && i < count; i++) {
        memset(entry, 0, sizeof(*entry));
        if (!db_get_entry(db, dek, list[i].id, entry)) {
            transfer_int_set_err(err_buf, err_cap, "Failed to decrypt entry during Bitwarden JSON export.");
            ok = false;
            break;
        }
        if (!jw_write_entry(&w,
                            entry,
                            org_mode,
                            org_uuid,
                            &folders_map,
                            &colls_map,
                            i + 1U < count)) {
            transfer_int_set_err(err_buf, err_cap, "Failed serializing Bitwarden JSON entries.");
            ok = false;
            break;
        }
        crypto_wipe(entry, sizeof(*entry));
    }

    if (ok) {
        ok = jw_str(&w, (count > 0U) ? "  ]\n}\n" : "]\n}\n");
        if (!ok) {
            transfer_int_set_err(err_buf, err_cap, "Out of locked memory serializing Bitwarden JSON.");
        }
    }

    bw_uuid_map_free(&folders_map);
    bw_uuid_map_free(&colls_map);
    lockfast_secret_free(entry);
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (!ok) {
        jw_free_locked(&w);
        return false;
    }

    *out_json = w.buf;
    *out_len = w.len;
    if (out_count) {
        *out_count = count;
    }
    return true;
}

static bool write_new_exclusive_file(const char *out_path,
                                     const uint8_t *buf,
                                     size_t len,
                                     const char *fail_prefix,
                                     char *err_buf,
                                     size_t err_cap) {
    int fd = -1;
    if (!transfer_int_open_new_exclusive(out_path, err_buf, err_cap, &fd)) {
        return false;
    }
    if (!transfer_int_write_all_fd(fd, buf, len)) {
        transfer_int_set_err(err_buf, err_cap, "%s '%s': %s", fail_prefix, out_path, strerror(errno));
#ifdef _WIN32
        (void)_close(fd);
#else
        (void)close(fd);
#endif
        (void)remove(out_path);
        return false;
    }
    return transfer_int_close_sync_fd(fd, out_path, err_buf, err_cap);
}

static bool export_bitwarden_json_common(sqlite3 *db,
                                         const uint8_t dek[VAULT_KEY_LEN],
                                         const char *out_path,
                                         bool org_mode,
                                         size_t *out_exported_count,
                                         char *err_buf,
                                         size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid Bitwarden JSON export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    size_t count = 0U;
    if (!serialize_bitwarden_json_locked(db, dek, org_mode, &json_buf, &json_len, &count, err_buf, err_cap)) {
        return false;
    }

    bool wr_ok = write_new_exclusive_file(out_path,
                                          json_buf,
                                          json_len,
                                          "Failed writing Bitwarden JSON output",
                                          err_buf,
                                          err_cap);
    lockfast_secret_free(json_buf);

    if (!wr_ok) {
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = count;
    }
    return true;
}

bool transfer_export_bitwarden_json(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *out_path,
                                    size_t *out_exported_count,
                                    char *err_buf,
                                    size_t err_cap) {
    return export_bitwarden_json_common(db, dek, out_path, false, out_exported_count, err_buf, err_cap);
}

bool transfer_export_bitwarden_org_json(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const char *out_path,
                                        size_t *out_exported_count,
                                        char *err_buf,
                                        size_t err_cap) {
    return export_bitwarden_json_common(db, dek, out_path, true, out_exported_count, err_buf, err_cap);
}

/* ---------------- Bitwarden Password-Protected Encrypted JSON ---------------- */

static BwJsonKind probe_bitwarden_json_buf(const uint8_t *buf,
                                           size_t len,
                                           char *err_buf,
                                           size_t err_cap) {
    if (len > BW_JSON_MAX_FILE_LEN || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Bitwarden JSON input buffer.");
        return BW_JSON_INVALID;
    }
    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        transfer_int_set_err(err_buf, err_cap, "JSON file contains invalid NUL bytes.");
        return BW_JSON_INVALID;
    }

    const uint8_t *raw = buf ? buf : (const uint8_t *)"";
    size_t start_pos = (len >= 3U && raw[0] == 0xEFU && raw[1] == 0xBBU && raw[2] == 0xBFU) ? 3U : 0U;

    JsonParser parser;
    memset(&parser, 0, sizeof(parser));
    parser.src = (const char *)raw;
    parser.len = len;
    parser.pos = start_pos;
    parser.err_buf = err_buf;
    parser.err_cap = err_cap;

    bool has_encrypted = false;
    bool encrypted_val = false;
    bool pw_prot_val = false;
    bool has_items = false;
    char key_buf[64];

    if (!jp_consume(&parser, '{')) {
        jp_fail(&parser, "Expected top-level JSON object.");
        return BW_JSON_INVALID;
    }

    if (!jp_consume(&parser, '}')) {
        for (;;) {
            if (!jp_parse_string(&parser, key_buf, sizeof(key_buf), true, NULL) ||
                !jp_consume(&parser, ':')) {
                if (!parser.has_err) {
                    jp_fail(&parser, "Malformed top-level Bitwarden JSON object.");
                }
                return BW_JSON_INVALID;
            }

            if (strcmp(key_buf, "encrypted") == 0) {
                if (!jp_parse_bool(&parser, &encrypted_val)) {
                    return BW_JSON_INVALID;
                }
                has_encrypted = true;
            } else if (strcmp(key_buf, "passwordProtected") == 0) {
                char ch = '\0';
                if (!jp_peek_char(&parser, &ch)) {
                    jp_fail(&parser, "Unexpected end of JSON input.");
                    return BW_JSON_INVALID;
                }
                if (ch == 'n') {
                    if (!jp_parse_null(&parser)) {
                        return BW_JSON_INVALID;
                    }
                    pw_prot_val = false;
                } else if (!jp_parse_bool(&parser, &pw_prot_val)) {
                    return BW_JSON_INVALID;
                }
            } else if (strcmp(key_buf, "items") == 0) {
                char ch = '\0';
                if (!jp_peek_char(&parser, &ch)) {
                    jp_fail(&parser, "Unexpected end of JSON input.");
                    return BW_JSON_INVALID;
                }
                if (ch == '[') {
                    has_items = true;
                }
                if (!jp_skip_value(&parser, 1U)) {
                    return BW_JSON_INVALID;
                }
            } else {
                if (!jp_skip_value(&parser, 1U)) {
                    return BW_JSON_INVALID;
                }
            }

            if (jp_consume(&parser, ',')) {
                continue;
            }
            if (jp_consume(&parser, '}')) {
                break;
            }
            jp_fail(&parser, "Expected ',' or '}' in top-level Bitwarden JSON.");
            return BW_JSON_INVALID;
        }
    }

    jp_skip_ws(&parser);
    if (parser.pos != parser.len) {
        jp_fail(&parser, "Unexpected trailing data after JSON root object.");
        return BW_JSON_INVALID;
    }

    if (has_encrypted && encrypted_val) {
        return pw_prot_val ? BW_JSON_PASSWORD_ENCRYPTED : BW_JSON_ACCOUNT_RESTRICTED;
    }
    if (!has_items) {
        transfer_int_set_err(err_buf, err_cap, "Missing 'items' array in Bitwarden JSON.");
        return BW_JSON_INVALID;
    }
    return BW_JSON_PLAINTEXT;
}

BwJsonKind transfer_probe_bitwarden_json_file(const char *in_path,
                                              char *err_buf,
                                              size_t err_cap) {
    if (!in_path || in_path[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid input file path.");
        return BW_JSON_INVALID;
    }
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path, BW_JSON_MAX_FILE_LEN, &raw, &raw_len, err_buf, err_cap)) {
        return BW_JSON_INVALID;
    }
    BwJsonKind kind = probe_bitwarden_json_buf(raw, raw_len, err_buf, err_cap);
    lockfast_secret_free(raw);
    return kind;
}

static bool jp_parse_int_or_null(JsonParser *p, int *out_val, bool *out_is_null) {
    char ch = '\0';
    if (!jp_peek_char(p, &ch)) {
        jp_fail(p, "Unexpected end of JSON input.");
        return false;
    }
    if (ch == 'n') {
        *out_is_null = true;
        *out_val = 0;
        return jp_parse_null(p);
    }
    char nbuf[JSON_NUM_BUF_CAP];
    if (!jp_parse_number(p, nbuf, sizeof(nbuf))) {
        return false;
    }
    if (!vault_parse_nonneg_int(nbuf, INT_MAX, out_val)) {
        jp_fail(p, "Invalid integer KDF parameter in Bitwarden JSON.");
        return false;
    }
    *out_is_null = false;
    return true;
}

bool transfer_import_bitwarden_json_encrypted_buf(sqlite3 *db,
                                                  const uint8_t dek[VAULT_KEY_LEN],
                                                  const uint8_t *buf,
                                                  size_t len,
                                                  const char *backup_password,
                                                  TransferStats *out_stats,
                                                  char *err_buf,
                                                  size_t err_cap) {
    if (!db || !dek || !backup_password || !out_stats || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid encrypted Bitwarden JSON import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;

    if (len > BW_JSON_MAX_FILE_LEN) {
        transfer_int_set_err(err_buf, err_cap, "Bitwarden JSON input is too large.");
        return false;
    }
    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        transfer_int_set_err(err_buf, err_cap, "JSON file contains invalid NUL bytes.");
        return false;
    }

    const uint8_t *raw = buf ? buf : (const uint8_t *)"";
    size_t start_pos = (len >= 3U && raw[0] == 0xEFU && raw[1] == 0xBBU && raw[2] == 0xBFU) ? 3U : 0U;

    JsonParser parser;
    memset(&parser, 0, sizeof(parser));
    parser.src = (const char *)raw;
    parser.len = len;
    parser.pos = start_pos;
    parser.err_buf = err_buf;
    parser.err_cap = err_cap;

    bool has_enc = false;
    bool enc_val = false;
    bool has_pw_prot = false;
    bool pw_prot_val = false;
    bool has_salt = false;
    bool has_kdf_type = false;
    bool has_kdf_iter = false;
    bool has_kdf_mem = false;
    bool kdf_mem_null = true;
    bool has_kdf_par = false;
    bool kdf_par_null = true;
    bool has_enc_validation = false;
    bool has_data = false;

    int kdf_type = -1;
    int kdf_iter = 0;
    int kdf_mem = 0;
    int kdf_par = 0;
    char key_buf[64];
    char salt_str[257];
    char enc_validation[513];
    char *enc_data = NULL;
    size_t enc_data_cap = 0U;
    memset(salt_str, 0, sizeof(salt_str));
    memset(enc_validation, 0, sizeof(enc_validation));

    bool parse_ok = true;
    if (!jp_consume(&parser, '{')) {
        jp_fail(&parser, "Expected top-level JSON object.");
        parse_ok = false;
    } else if (!jp_consume(&parser, '}')) {
        for (;;) {
            if (!jp_parse_string(&parser, key_buf, sizeof(key_buf), true, NULL) ||
                !jp_consume(&parser, ':')) {
                if (!parser.has_err) {
                    jp_fail(&parser, "Malformed encrypted Bitwarden JSON object.");
                }
                parse_ok = false;
                break;
            }

            if (strcmp(key_buf, "encrypted") == 0) {
                if (!jp_parse_bool(&parser, &enc_val)) {
                    parse_ok = false;
                    break;
                }
                has_enc = true;
            } else if (strcmp(key_buf, "passwordProtected") == 0) {
                char ch = '\0';
                if (!jp_peek_char(&parser, &ch)) {
                    jp_fail(&parser, "Unexpected end of JSON input.");
                    parse_ok = false;
                    break;
                }
                if (ch == 'n') {
                    if (!jp_parse_null(&parser)) {
                        parse_ok = false;
                        break;
                    }
                    pw_prot_val = false;
                } else if (!jp_parse_bool(&parser, &pw_prot_val)) {
                    parse_ok = false;
                    break;
                }
                has_pw_prot = true;
            } else if (strcmp(key_buf, "salt") == 0) {
                if (has_salt || !jp_parse_string(&parser, salt_str, sizeof(salt_str), false, NULL)) {
                    if (!parser.has_err) {
                        jp_fail(&parser, "Invalid or duplicate 'salt' in encrypted Bitwarden JSON.");
                    }
                    parse_ok = false;
                    break;
                }
                has_salt = true;
            } else if (strcmp(key_buf, "kdfType") == 0) {
                bool is_null = false;
                if (has_kdf_type || !jp_parse_int_or_null(&parser, &kdf_type, &is_null) || is_null) {
                    if (!parser.has_err) {
                        jp_fail(&parser, "Invalid 'kdfType' in encrypted Bitwarden JSON.");
                    }
                    parse_ok = false;
                    break;
                }
                has_kdf_type = true;
            } else if (strcmp(key_buf, "kdfIterations") == 0) {
                bool is_null = false;
                if (has_kdf_iter || !jp_parse_int_or_null(&parser, &kdf_iter, &is_null) || is_null) {
                    if (!parser.has_err) {
                        jp_fail(&parser, "Invalid 'kdfIterations' in encrypted Bitwarden JSON.");
                    }
                    parse_ok = false;
                    break;
                }
                has_kdf_iter = true;
            } else if (strcmp(key_buf, "kdfMemory") == 0) {
                if (has_kdf_mem || !jp_parse_int_or_null(&parser, &kdf_mem, &kdf_mem_null)) {
                    if (!parser.has_err) {
                        jp_fail(&parser, "Invalid 'kdfMemory' in encrypted Bitwarden JSON.");
                    }
                    parse_ok = false;
                    break;
                }
                has_kdf_mem = true;
            } else if (strcmp(key_buf, "kdfParallelism") == 0) {
                if (has_kdf_par || !jp_parse_int_or_null(&parser, &kdf_par, &kdf_par_null)) {
                    if (!parser.has_err) {
                        jp_fail(&parser, "Invalid 'kdfParallelism' in encrypted Bitwarden JSON.");
                    }
                    parse_ok = false;
                    break;
                }
                has_kdf_par = true;
            } else if (strcmp(key_buf, "encKeyValidation_DO_NOT_EDIT") == 0) {
                if (has_enc_validation ||
                    !jp_parse_string(&parser, enc_validation, sizeof(enc_validation), false, NULL)) {
                    if (!parser.has_err) {
                        jp_fail(&parser, "Invalid 'encKeyValidation_DO_NOT_EDIT' in encrypted Bitwarden JSON.");
                    }
                    parse_ok = false;
                    break;
                }
                has_enc_validation = true;
            } else if (strcmp(key_buf, "data") == 0) {
                if (has_data) {
                    jp_fail(&parser, "Duplicate 'data' field in encrypted Bitwarden JSON.");
                    parse_ok = false;
                    break;
                }
                size_t rem = (parser.len > parser.pos) ? (parser.len - parser.pos) : 0U;
                enc_data_cap = rem + 1U;
                enc_data = malloc(enc_data_cap);
                if (!enc_data) {
                    jp_fail(&parser, "Out of memory parsing encrypted Bitwarden JSON.");
                    parse_ok = false;
                    break;
                }
                if (!jp_parse_string(&parser, enc_data, enc_data_cap, false, NULL)) {
                    parse_ok = false;
                    break;
                }
                has_data = true;
            } else {
                if (!jp_skip_value(&parser, 1U)) {
                    parse_ok = false;
                    break;
                }
            }

            if (jp_consume(&parser, ',')) {
                continue;
            }
            if (jp_consume(&parser, '}')) {
                break;
            }
            jp_fail(&parser, "Expected ',' or '}' in encrypted Bitwarden JSON.");
            parse_ok = false;
            break;
        }
    }

    if (parse_ok) {
        jp_skip_ws(&parser);
        if (parser.pos != parser.len) {
            jp_fail(&parser, "Unexpected trailing data after JSON root object.");
            parse_ok = false;
        }
    }

    bool ok = false;
    uint8_t *enc_key = NULL;
    uint8_t *mac_key = NULL;
    uint8_t *pt_json = NULL;
    size_t pt_json_len = 0U;

    if (!parse_ok) {
        goto cleanup;
    }
    if (!has_enc || !enc_val) {
        transfer_int_set_err(err_buf, err_cap, "Bitwarden JSON is not encrypted.");
        goto cleanup;
    }
    if (!has_pw_prot || !pw_prot_val) {
        transfer_int_set_err(err_buf,
                             err_cap,
                             "Account-restricted Bitwarden encrypted JSON cannot be imported; export a Password-protected JSON from Vaultwarden/Bitwarden instead.");
        goto cleanup;
    }
    if (!has_salt || salt_str[0] == '\0' || !has_kdf_type || !has_kdf_iter ||
        !has_enc_validation || enc_validation[0] == '\0' ||
        !has_data || !enc_data || enc_data[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Encrypted Bitwarden JSON is missing required fields.");
        goto cleanup;
    }
    if (kdf_type == BW_KDF_ARGON2ID &&
        (!has_kdf_mem || kdf_mem_null || !has_kdf_par || kdf_par_null)) {
        transfer_int_set_err(err_buf, err_cap, "Argon2id Bitwarden JSON is missing kdfMemory/kdfParallelism.");
        goto cleanup;
    }

    BwKdfParams kdf;
    kdf.kdf_type = kdf_type;
    kdf.iterations = (uint32_t)kdf_iter;
    kdf.memory_mib = (kdf_type == BW_KDF_ARGON2ID) ? (uint32_t)kdf_mem : 0U;
    kdf.parallelism = (kdf_type == BW_KDF_ARGON2ID) ? (uint32_t)kdf_par : 0U;
    if (!bw_kdf_params_valid(&kdf)) {
        transfer_int_set_err(err_buf, err_cap, "Unsupported or out-of-bounds Bitwarden KDF parameters.");
        goto cleanup;
    }

    enc_key = sodium_malloc(BW_KEY_LEN);
    mac_key = sodium_malloc(BW_KEY_LEN);
    if (!enc_key || !mac_key) {
        transfer_int_set_err(err_buf, err_cap, "Out of locked memory.");
        goto cleanup;
    }

    if (!bw_derive_keys(backup_password,
                        strlen(backup_password),
                        salt_str,
                        strlen(salt_str),
                        &kdf,
                        enc_key,
                        mac_key)) {
        transfer_int_set_err(err_buf, err_cap, "Failed to derive Bitwarden backup encryption keys.");
        goto cleanup;
    }

    uint8_t *val_pt = NULL;
    size_t val_pt_len = 0U;
    if (!bw_encstring_decrypt(enc_key,
                              mac_key,
                              enc_validation,
                              strlen(enc_validation),
                              &val_pt,
                              &val_pt_len)) {
        transfer_int_set_err(err_buf, err_cap, "Wrong Bitwarden backup password (key validation failed).");
        goto cleanup;
    }
    lockfast_secret_free(val_pt);

    if (!bw_encstring_decrypt(enc_key,
                              mac_key,
                              enc_data,
                              strlen(enc_data),
                              &pt_json,
                              &pt_json_len)) {
        transfer_int_set_err(err_buf, err_cap, "Failed to decrypt Bitwarden backup data (corrupted payload).");
        goto cleanup;
    }

    lockfast_secret_free(enc_key);
    enc_key = NULL;
    lockfast_secret_free(mac_key);
    mac_key = NULL;
    crypto_wipe(salt_str, sizeof(salt_str));
    crypto_wipe(enc_validation, sizeof(enc_validation));
    crypto_wipe(enc_data, enc_data_cap);
    free(enc_data);
    enc_data = NULL;

    ok = transfer_import_bitwarden_json_buf(db, dek, pt_json, pt_json_len, out_stats, err_buf, err_cap);

cleanup:
    lockfast_secret_free(pt_json);
    lockfast_secret_free(enc_key);
    lockfast_secret_free(mac_key);
    crypto_wipe(salt_str, sizeof(salt_str));
    crypto_wipe(enc_validation, sizeof(enc_validation));
    if (enc_data) {
        crypto_wipe(enc_data, enc_data_cap);
        free(enc_data);
    }
    return ok;
}

bool transfer_import_bitwarden_json_encrypted(sqlite3 *db,
                                              const uint8_t dek[VAULT_KEY_LEN],
                                              const char *in_path,
                                              const char *backup_password,
                                              TransferStats *out_stats,
                                              char *err_buf,
                                              size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !backup_password || !out_stats) {
        transfer_int_set_err(err_buf, err_cap, "Invalid encrypted Bitwarden JSON import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path, BW_JSON_MAX_FILE_LEN, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }

    bool ok = transfer_import_bitwarden_json_encrypted_buf(db,
                                                         dek,
                                                         raw,
                                                         raw_len,
                                                         backup_password,
                                                         out_stats,
                                                         err_buf,
                                                         err_cap);
    lockfast_secret_free(raw);
    return ok;
}

static bool export_bitwarden_json_encrypted_common(sqlite3 *db,
                                                   const uint8_t dek[VAULT_KEY_LEN],
                                                   const char *out_path,
                                                   const char *backup_password,
                                                   bool org_mode,
                                                   size_t *out_exported_count,
                                                   char *err_buf,
                                                   size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0' ||
        !backup_password || backup_password[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid encrypted Bitwarden JSON export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    uint8_t *pt_json = NULL;
    size_t pt_len = 0U;
    size_t count = 0U;
    if (!serialize_bitwarden_json_locked(db, dek, org_mode, &pt_json, &pt_len, &count, err_buf, err_cap)) {
        return false;
    }

    uint8_t salt_raw[16];
    randombytes_buf(salt_raw, sizeof(salt_raw));
    char salt_b64[32];
    size_t salt_b64_len = 0U;
    bool salt_ok = bw_b64_encode(salt_raw, sizeof(salt_raw), salt_b64, sizeof(salt_b64), &salt_b64_len);
    crypto_wipe(salt_raw, sizeof(salt_raw));

    uint8_t *enc_key = sodium_malloc(BW_KEY_LEN);
    uint8_t *mac_key = sodium_malloc(BW_KEY_LEN);
    if (!salt_ok || !enc_key || !mac_key) {
        lockfast_secret_free(enc_key);
        lockfast_secret_free(mac_key);
        lockfast_secret_free(pt_json);
        crypto_wipe(salt_b64, sizeof(salt_b64));
        transfer_int_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    BwKdfParams params;
    params.kdf_type = BW_KDF_ARGON2ID;
    params.iterations = BW_EXPORT_ARGON2_ITER;
    params.memory_mib = BW_EXPORT_ARGON2_MEM_MIB;
    params.parallelism = BW_EXPORT_ARGON2_PAR;

    char val_uuid[37];
    generate_uuid_v4(val_uuid);
    char *enc_validation = NULL;
    size_t enc_validation_len = 0U;
    char *enc_data = NULL;
    size_t enc_data_len = 0U;

    bool enc_ok = bw_derive_keys(backup_password,
                                 strlen(backup_password),
                                 salt_b64,
                                 salt_b64_len,
                                 &params,
                                 enc_key,
                                 mac_key) &&
                  bw_encstring_encrypt(enc_key,
                                       mac_key,
                                       (const uint8_t *)val_uuid,
                                       strlen(val_uuid),
                                       &enc_validation,
                                       &enc_validation_len) &&
                  bw_encstring_encrypt(enc_key,
                                       mac_key,
                                       pt_json,
                                       pt_len,
                                       &enc_data,
                                       &enc_data_len);

    crypto_wipe(val_uuid, sizeof(val_uuid));
    lockfast_secret_free(pt_json);
    lockfast_secret_free(enc_key);
    lockfast_secret_free(mac_key);

    if (!enc_ok) {
        crypto_wipe(salt_b64, sizeof(salt_b64));
        free(enc_validation);
        free(enc_data);
        transfer_int_set_err(err_buf, err_cap, "Failed to encrypt Bitwarden JSON backup.");
        return false;
    }

    JsonWriter env;
    bool env_ok = false;
    if (!jw_init_locked(&env)) {
        transfer_int_set_err(err_buf, err_cap, "Out of locked memory.");
    } else {
        char kdf_hdr[256];
        snprintf(kdf_hdr,
                 sizeof(kdf_hdr),
                 "  \"kdfType\": %d,\n  \"kdfIterations\": %u,\n  \"kdfMemory\": %u,\n  \"kdfParallelism\": %u,\n",
                 BW_KDF_ARGON2ID,
                 BW_EXPORT_ARGON2_ITER,
                 BW_EXPORT_ARGON2_MEM_MIB,
                 BW_EXPORT_ARGON2_PAR);
        env_ok = jw_str(&env, "{\n  \"encrypted\": true,\n  \"passwordProtected\": true,\n") &&
                 jw_str(&env, "  \"salt\": ") && jw_json_str(&env, salt_b64) && jw_str(&env, ",\n") &&
                 jw_str(&env, kdf_hdr) &&
                 jw_str(&env, "  \"encKeyValidation_DO_NOT_EDIT\": ") &&
                 jw_json_str(&env, enc_validation) && jw_str(&env, ",\n") &&
                 jw_str(&env, "  \"data\": ") && jw_json_str(&env, enc_data) && jw_str(&env, "\n}\n");
        if (!env_ok) {
            transfer_int_set_err(err_buf, err_cap, "Failed serializing encrypted Bitwarden JSON envelope.");
        }
    }

    crypto_wipe(salt_b64, sizeof(salt_b64));
    if (enc_validation) {
        crypto_wipe(enc_validation, enc_validation_len);
        free(enc_validation);
    }
    if (enc_data) {
        crypto_wipe(enc_data, enc_data_len);
        free(enc_data);
    }

    bool wr_ok = false;
    if (env_ok) {
        wr_ok = write_new_exclusive_file(out_path,
                                         env.buf,
                                         env.len,
                                         "Failed writing encrypted Bitwarden JSON output",
                                         err_buf,
                                         err_cap);
    }
    jw_free_locked(&env);

    if (!wr_ok) {
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = count;
    }
    return true;
}

bool transfer_export_bitwarden_json_encrypted(sqlite3 *db,
                                              const uint8_t dek[VAULT_KEY_LEN],
                                              const char *out_path,
                                              const char *backup_password,
                                              size_t *out_exported_count,
                                              char *err_buf,
                                              size_t err_cap) {
    return export_bitwarden_json_encrypted_common(db,
                                                  dek,
                                                  out_path,
                                                  backup_password,
                                                  false,
                                                  out_exported_count,
                                                  err_buf,
                                                  err_cap);
}

bool transfer_export_bitwarden_org_json_encrypted(sqlite3 *db,
                                                  const uint8_t dek[VAULT_KEY_LEN],
                                                  const char *out_path,
                                                  const char *backup_password,
                                                  size_t *out_exported_count,
                                                  char *err_buf,
                                                  size_t err_cap) {
    return export_bitwarden_json_encrypted_common(db,
                                                  dek,
                                                  out_path,
                                                  backup_password,
                                                  true,
                                                  out_exported_count,
                                                  err_buf,
                                                  err_cap);
}

/* ---------------- Shared JSON / Buffer Helpers (transfer_internal.h) ---------------- */

void transfer_int_jp_init(TransferJsonParser *p,
                          const uint8_t *buf,
                          size_t len,
                          char *err_buf,
                          size_t err_cap) {
    memset(p, 0, sizeof(*p));
    const uint8_t *raw = buf ? buf : (const uint8_t *)"";
    size_t start_pos = (len >= 3U && raw[0] == 0xEFU && raw[1] == 0xBBU && raw[2] == 0xBFU) ? 3U : 0U;
    p->src = (const char *)raw;
    p->len = len;
    p->pos = start_pos;
    p->err_buf = err_buf;
    p->err_cap = err_cap;
}

void transfer_int_jp_fail(TransferJsonParser *p, const char *msg) {
    jp_fail(p, msg);
}

void transfer_int_jp_skip_ws(TransferJsonParser *p) {
    jp_skip_ws(p);
}

bool transfer_int_jp_consume(TransferJsonParser *p, char expected) {
    return jp_consume(p, expected);
}

bool transfer_int_jp_peek_char(TransferJsonParser *p, char *out_ch) {
    return jp_peek_char(p, out_ch);
}

bool transfer_int_jp_parse_string(TransferJsonParser *p,
                                  char *dst,
                                  size_t dst_cap,
                                  bool allow_truncate,
                                  bool *out_truncated) {
    return jp_parse_string(p, dst, dst_cap, allow_truncate, out_truncated);
}

bool transfer_int_jp_parse_string_or_null(TransferJsonParser *p,
                                          char *dst,
                                          size_t dst_cap,
                                          bool allow_truncate,
                                          bool *out_truncated) {
    return jp_parse_string_or_null(p, dst, dst_cap, allow_truncate, out_truncated);
}

bool transfer_int_jp_parse_null(TransferJsonParser *p) {
    return jp_parse_null(p);
}

bool transfer_int_jp_parse_bool(TransferJsonParser *p, bool *out_val) {
    return jp_parse_bool(p, out_val);
}

bool transfer_int_jp_parse_number(TransferJsonParser *p, char *out_buf, size_t out_cap) {
    return jp_parse_number(p, out_buf, out_cap);
}

bool transfer_int_jp_skip_value(TransferJsonParser *p, size_t depth) {
    return jp_skip_value(p, depth);
}

bool transfer_int_jw_init_locked(TransferJsonWriter *w) {
    return jw_init_locked(w);
}

void transfer_int_jw_free_locked(TransferJsonWriter *w) {
    jw_free_locked(w);
}

bool transfer_int_jw_bytes(TransferJsonWriter *w, const char *s, size_t n) {
    return jw_bytes(w, s, n);
}

bool transfer_int_jw_str(TransferJsonWriter *w, const char *s) {
    return jw_str(w, s);
}

bool transfer_int_jw_json_str(TransferJsonWriter *w, const char *s) {
    return jw_json_str(w, s);
}

bool transfer_int_jw_json_str_or_null(TransferJsonWriter *w, const char *s) {
    return jw_json_str_or_null(w, s);
}

bool transfer_int_append_entry_locked(VaultEntry **entries,
                                      size_t *count,
                                      size_t *cap,
                                      const VaultEntry *e) {
    return bw_append_entry(entries, count, cap, e);
}

bool transfer_int_push_passkey_locked(VaultPasskey **creds,
                                      size_t *count,
                                      size_t *cap,
                                      const VaultPasskey *pk) {
    if (*count >= BW_MAX_CREDS_ITEM) {
        return false;
    }
    if (*count == *cap) {
        size_t new_cap = (*cap == 0) ? 4U : (*cap * 2U);
        if (new_cap > BW_MAX_CREDS_ITEM) {
            new_cap = BW_MAX_CREDS_ITEM;
        }
        VaultPasskey *next = sodium_malloc(new_cap * sizeof(VaultPasskey));
        if (!next) {
            return false;
        }
        memset(next, 0, new_cap * sizeof(VaultPasskey));
        if (*creds && *count > 0) {
            memcpy(next, *creds, (*count) * sizeof(VaultPasskey));
        }
        lockfast_secret_free(*creds);
        *creds = next;
        *cap = new_cap;
    }
    memcpy(&(*creds)[(*count)++], pk, sizeof(*pk));
    return true;
}

bool transfer_int_write_new_exclusive_file(const char *out_path,
                                           const uint8_t *buf,
                                           size_t len,
                                           const char *fail_prefix,
                                           char *err_buf,
                                           size_t err_cap) {
    return write_new_exclusive_file(out_path, buf, len, fail_prefix, err_buf, err_cap);
}

bool transfer_int_emit_passkey_siblings(const VaultEntry *base_entry,
                                        const VaultPasskey *creds,
                                        size_t cred_count,
                                        VaultEntry **entries,
                                        size_t *entry_count,
                                        size_t *entry_cap) {
    for (size_t k = 1U; k < cred_count; k++) {
        VaultEntry sib;
        memset(&sib, 0, sizeof(sib));
        char suffix[32];
        snprintf(suffix, sizeof(suffix), " (Passkey %zu)", k + 1U);
        size_t suf_len = strlen(suffix);
        size_t max_base = (sizeof(sib.title) - 1U > suf_len) ? (sizeof(sib.title) - 1U - suf_len) : 0U;
        size_t pfx_len = transfer_int_utf8_safe_prefix_len(base_entry->title, max_base);
        if (pfx_len > 0U) {
            memcpy(sib.title, base_entry->title, pfx_len);
        }
        memcpy(sib.title + pfx_len, suffix, suf_len + 1U);
        memcpy(sib.username, base_entry->username, sizeof(sib.username));
        memcpy(sib.url, base_entry->url, sizeof(sib.url));
        memcpy(&sib.passkey, &creds[k], sizeof(VaultPasskey));

        bool app_ok = bw_append_entry(entries, entry_count, entry_cap, &sib);
        crypto_wipe(&sib, sizeof(sib));
        if (!app_ok) {
            return false;
        }
    }
    return true;
}

BwJsonKind transfer_int_probe_bitwarden_json_buf(const uint8_t *buf,
                                                 size_t len,
                                                 char *err_buf,
                                                 size_t err_cap) {
    return probe_bitwarden_json_buf(buf, len, err_buf, err_cap);
}
