#define _POSIX_C_SOURCE 200809L

#include "transfer_internal.h"
#include "bw_crypto.h"
#include "db.h"
#include "pgp_sym.h"
#include "proton_crypto.h"
#include "runtime.h"
#include "totp.h"
#include "vault.h"
#include "zip_mini.h"
#include <limits.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PROTON_PK_CONTENT_SCRATCH       16384U
#define PROTON_MAX_PK_STR               512U
#define PROTON_CONTENT_FORMAT_SUPPORTED 8

typedef struct {
    bool          has_state;
    int64_t       state;
    bool          has_content_format_version;
    int64_t       content_format_version;
    bool          has_data;
    bool          pk_decode_failed;
    char          pk_decode_err[256];
    char          type[64];
    char          name_raw[TRANSFER_JSON_TEXT_SCRATCH];
    char          notes_raw[TRANSFER_JSON_TEXT_SCRATCH];
    char          email_raw[TRANSFER_JSON_TEXT_SCRATCH];
    char          user_raw[TRANSFER_JSON_TEXT_SCRATCH];
    char          url[MAX_URL_LEN];
    char          password[MAX_PASS_LEN];
    char          totp_raw[TRANSFER_JSON_TOTP_SCRATCH];
    bool          totp_trunc;
    VaultPasskey *creds;
    size_t        cred_count;
    size_t        cred_cap;
    char          key_buf[64];
    char          str_scratch[TRANSFER_JSON_TEXT_SCRATCH];
    char          pk_content[PROTON_PK_CONTENT_SCRATCH];
} ProtonItemBuf;

static void proton_reset_item(ProtonItemBuf *item) {
    VaultPasskey *saved_creds = item->creds;
    size_t saved_cap = item->cred_cap;
    if (saved_creds && saved_cap > 0U) {
        crypto_wipe(saved_creds, saved_cap * sizeof(VaultPasskey));
    }
    crypto_wipe(item, sizeof(*item));
    item->creds = saved_creds;
    item->cred_cap = saved_cap;
}

static bool parse_int64_str(const char *s, int64_t *out) {
    if (!s || s[0] == '\0') {
        return false;
    }
    size_t i = 0U;
    bool neg = false;
    if (s[0] == '-') {
        neg = true;
        i = 1U;
    }
    if (s[i] < '0' || s[i] > '9') {
        return false;
    }
    uint64_t acc = 0U;
    for (; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(s[i] - '0');
        uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
        if (acc > (limit - d) / 10U) {
            return false;
        }
        acc = (acc * 10U) + d;
    }
    if (neg) {
        *out = (acc == (uint64_t)INT64_MAX + 1ULL) ? INT64_MIN : -(int64_t)acc;
    } else {
        *out = (int64_t)acc;
    }
    return true;
}

static void format_unix_iso8601(int64_t unix_sec, char out[MAX_PK_DATE_LEN]) {
    out[0] = '\0';
    if (unix_sec <= 0 || unix_sec > INT64_C(4102444800)) {
        return;
    }
    time_t t = (time_t)unix_sec;
    struct tm tm_utc;
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &t) != 0) {
        return;
    }
#else
    if (gmtime_r(&t, &tm_utc) == NULL) {
        return;
    }
#endif
    (void)snprintf(out,
                   MAX_PK_DATE_LEN,
                   "%04d-%02d-%02dT%02d:%02d:%02d.000Z",
                   tm_utc.tm_year + 1900,
                   tm_utc.tm_mon + 1,
                   tm_utc.tm_mday,
                   tm_utc.tm_hour,
                   tm_utc.tm_min,
                   tm_utc.tm_sec);
}

static bool parse_2digits(const char *s, int *out) {
    if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9') {
        return false;
    }
    *out = (s[0] - '0') * 10 + (s[1] - '0');
    return true;
}

static int64_t parse_iso8601_unix_or_fallback(const char *s, int64_t fallback) {
    if (!s || strlen(s) < 19U) {
        return fallback;
    }
    int y_hi = 0, y_lo = 0, mon = 0, day = 0, hour = 0, min = 0, sec = 0;
    if (!parse_2digits(s, &y_hi) || !parse_2digits(s + 2U, &y_lo) ||
        s[4] != '-' || !parse_2digits(s + 5U, &mon) ||
        s[7] != '-' || !parse_2digits(s + 8U, &day) ||
        (s[10] != 'T' && s[10] != ' ') || !parse_2digits(s + 11U, &hour) ||
        s[13] != ':' || !parse_2digits(s + 14U, &min) ||
        s[16] != ':' || !parse_2digits(s + 17U, &sec)) {
        return fallback;
    }
    int year = y_hi * 100 + y_lo;
    if (year < 1970 || year > 2100 || mon < 1 || mon > 12 ||
        day < 1 || day > 31 || hour < 0 || hour > 23 ||
        min < 0 || min > 59 || sec < 0 || sec > 59) {
        return fallback;
    }

    int64_t y = (int64_t)year - (mon <= 2 ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (int64_t)(mon + (mon > 2 ? -3 : 9)) + 2) / 5 + (int64_t)day - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    return days * 86400 + (int64_t)hour * 3600 + (int64_t)min * 60 + (int64_t)sec;
}

/* ---------------- JSON Format Auto-Probing ---------------- */

static JsonExportFormat probe_json_buf(const uint8_t *buf,
                                       size_t len,
                                       char *err_buf,
                                       size_t err_cap) {
    if (len > TRANSFER_JSON_MAX_FILE_LEN || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid JSON input buffer.");
        return JSON_FMT_UNKNOWN;
    }
    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        transfer_int_set_err(err_buf, err_cap, "JSON file contains invalid NUL bytes.");
        return JSON_FMT_UNKNOWN;
    }

    TransferJsonParser parser;
    transfer_int_jp_init(&parser, buf, len, err_buf, err_cap);

    bool saw_vaults_obj = false;
    bool has_encrypted = false;
    bool encrypted_val = false;
    char key_buf[64];

    if (!transfer_int_jp_consume(&parser, '{')) {
        transfer_int_jp_fail(&parser, "Expected top-level JSON object.");
        return JSON_FMT_UNKNOWN;
    }
    if (!transfer_int_jp_consume(&parser, '}')) {
        for (;;) {
            if (!transfer_int_jp_parse_string(&parser, key_buf, sizeof(key_buf), true, NULL) ||
                !transfer_int_jp_consume(&parser, ':')) {
                if (!parser.has_err) {
                    transfer_int_jp_fail(&parser, "Malformed top-level JSON object.");
                }
                return JSON_FMT_UNKNOWN;
            }
            if (strcmp(key_buf, "vaults") == 0) {
                char ch = '\0';
                if (!transfer_int_jp_peek_char(&parser, &ch)) {
                    transfer_int_jp_fail(&parser, "Unexpected end of JSON input.");
                    return JSON_FMT_UNKNOWN;
                }
                if (ch == '{') {
                    saw_vaults_obj = true;
                }
                if (!transfer_int_jp_skip_value(&parser, 1U)) {
                    return JSON_FMT_UNKNOWN;
                }
            } else if (strcmp(key_buf, "encrypted") == 0) {
                if (!transfer_int_jp_parse_bool(&parser, &encrypted_val)) {
                    return JSON_FMT_UNKNOWN;
                }
                has_encrypted = true;
            } else {
                if (!transfer_int_jp_skip_value(&parser, 1U)) {
                    return JSON_FMT_UNKNOWN;
                }
            }

            if (transfer_int_jp_consume(&parser, ',')) {
                continue;
            }
            if (transfer_int_jp_consume(&parser, '}')) {
                break;
            }
            transfer_int_jp_fail(&parser, "Expected ',' or '}' in top-level JSON object.");
            return JSON_FMT_UNKNOWN;
        }
    }

    transfer_int_jp_skip_ws(&parser);
    if (parser.pos != parser.len) {
        transfer_int_jp_fail(&parser, "Unexpected trailing data after JSON root object.");
        return JSON_FMT_UNKNOWN;
    }

    if (saw_vaults_obj) {
        if (has_encrypted && encrypted_val) {
            transfer_int_set_err(err_buf,
                                 err_cap,
                                 "Encrypted Proton Pass JSON exports are not supported; export an unencrypted Proton Pass archive.");
            return JSON_FMT_UNKNOWN;
        }
        return JSON_FMT_PROTON_PASS;
    }

    BwJsonKind bw = transfer_int_probe_bitwarden_json_buf(buf, len, err_buf, err_cap);
    switch (bw) {
    case BW_JSON_PLAINTEXT:
        return JSON_FMT_BITWARDEN_PLAINTEXT;
    case BW_JSON_PASSWORD_ENCRYPTED:
        return JSON_FMT_BITWARDEN_ENCRYPTED;
    case BW_JSON_ACCOUNT_RESTRICTED:
        return JSON_FMT_BITWARDEN_ACCOUNT_RESTRICTED;
    default:
        return JSON_FMT_UNKNOWN;
    }
}

JsonExportFormat transfer_probe_json_file(const char *in_path,
                                          char *err_buf,
                                          size_t err_cap) {
    if (!in_path || in_path[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid input file path.");
        return JSON_FMT_UNKNOWN;
    }
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path,
                                       TRANSFER_JSON_MAX_FILE_LEN,
                                       &raw,
                                       &raw_len,
                                       err_buf,
                                       err_cap)) {
        return JSON_FMT_UNKNOWN;
    }
    JsonExportFormat fmt = probe_json_buf(raw, raw_len, err_buf, err_cap);
    lockfast_secret_free(raw);
    return fmt;
}

/* ---------------- Proton Pass JSON / ZIP Import ---------------- */

static bool proton_parse_urls(TransferJsonParser *p, size_t depth, ProtonItemBuf *item) {
    char ch = '\0';
    if (!transfer_int_jp_peek_char(p, &ch)) {
        transfer_int_jp_fail(p, "Unexpected end of JSON in Proton urls.");
        return false;
    }
    if (ch == 'n') {
        return transfer_int_jp_parse_null(p);
    }
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '[')) {
        transfer_int_jp_fail(p, "Expected array for Proton content.urls.");
        return false;
    }
    if (transfer_int_jp_consume(p, ']')) {
        return true;
    }

    for (;;) {
        if (!transfer_int_jp_parse_string_or_null(p,
                                                  item->str_scratch,
                                                  sizeof(item->str_scratch),
                                                  true,
                                                  NULL)) {
            return false;
        }
        if (item->url[0] == '\0' && item->str_scratch[0] != '\0') {
            char sanitized[MAX_URL_LEN];
            transfer_int_sanitize_text(item->str_scratch, sanitized, sizeof(sanitized));
            if (sanitized[0] != '\0') {
                memcpy(item->url, sanitized, sizeof(item->url));
            }
            crypto_wipe(sanitized, sizeof(sanitized));
        }
        crypto_wipe(item->str_scratch, sizeof(item->str_scratch));

        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, ']')) {
            return true;
        }
        transfer_int_jp_fail(p, "Expected ',' or ']' in Proton urls array.");
        return false;
    }
}

static bool proton_parse_passkey_obj(TransferJsonParser *p,
                                     size_t depth,
                                     ProtonItemBuf *item,
                                     VaultPasskey *out_pk) {
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '{')) {
        transfer_int_jp_fail(p, "Expected passkey object in Proton content.passkeys.");
        return false;
    }

    memset(out_pk, 0, sizeof(*out_pk));
    item->pk_content[0] = '\0';

    char fb_rp_id[MAX_PK_FIELD_LEN] = "";
    char fb_rp_name[MAX_PK_FIELD_LEN] = "";
    char fb_user_name[MAX_PK_FIELD_LEN] = "";
    char fb_user_disp[MAX_PK_FIELD_LEN] = "";
    bool has_create_time = false;
    int64_t create_time = 0;

    if (!transfer_int_jp_consume(p, '}')) {
        for (;;) {
            if (!transfer_int_jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
                !transfer_int_jp_consume(p, ':')) {
                if (!p->has_err) {
                    transfer_int_jp_fail(p, "Malformed Proton passkey object.");
                }
                crypto_wipe(item->pk_content, sizeof(item->pk_content));
                return false;
            }

            if (strcmp(item->key_buf, "content") == 0) {
                char c_ch = '\0';
                if (!transfer_int_jp_peek_char(p, &c_ch)) {
                    transfer_int_jp_fail(p, "Unexpected end of JSON in passkey content.");
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
                if (c_ch == '"' || c_ch == 'n') {
                    if (!transfer_int_jp_parse_string_or_null(p,
                                                              item->pk_content,
                                                              sizeof(item->pk_content),
                                                              false,
                                                              NULL)) {
                        crypto_wipe(item->pk_content, sizeof(item->pk_content));
                        return false;
                    }
                } else {
                    if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                        crypto_wipe(item->pk_content, sizeof(item->pk_content));
                        return false;
                    }
                    item->pk_content[0] = '\0';
                }
            } else if (strcmp(item->key_buf, "rpId") == 0) {
                if (!transfer_int_jp_parse_string_or_null(p,
                                                          item->str_scratch,
                                                          sizeof(item->str_scratch),
                                                          true,
                                                          NULL)) {
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
                transfer_int_sanitize_text(item->str_scratch, fb_rp_id, sizeof(fb_rp_id));
                crypto_wipe(item->str_scratch, sizeof(item->str_scratch));
            } else if (strcmp(item->key_buf, "rpName") == 0) {
                if (!transfer_int_jp_parse_string_or_null(p,
                                                          item->str_scratch,
                                                          sizeof(item->str_scratch),
                                                          true,
                                                          NULL)) {
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
                transfer_int_sanitize_text(item->str_scratch, fb_rp_name, sizeof(fb_rp_name));
                crypto_wipe(item->str_scratch, sizeof(item->str_scratch));
            } else if (strcmp(item->key_buf, "userName") == 0) {
                if (!transfer_int_jp_parse_string_or_null(p,
                                                          item->str_scratch,
                                                          sizeof(item->str_scratch),
                                                          true,
                                                          NULL)) {
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
                transfer_int_sanitize_text(item->str_scratch, fb_user_name, sizeof(fb_user_name));
                crypto_wipe(item->str_scratch, sizeof(item->str_scratch));
            } else if (strcmp(item->key_buf, "userDisplayName") == 0) {
                if (!transfer_int_jp_parse_string_or_null(p,
                                                          item->str_scratch,
                                                          sizeof(item->str_scratch),
                                                          true,
                                                          NULL)) {
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
                transfer_int_sanitize_text(item->str_scratch, fb_user_disp, sizeof(fb_user_disp));
                crypto_wipe(item->str_scratch, sizeof(item->str_scratch));
            } else if (strcmp(item->key_buf, "createTime") == 0) {
                char ch = '\0';
                if (!transfer_int_jp_peek_char(p, &ch)) {
                    transfer_int_jp_fail(p, "Unexpected end of JSON in passkey createTime.");
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
                if (ch == 'n') {
                    if (!transfer_int_jp_parse_null(p)) {
                        crypto_wipe(item->pk_content, sizeof(item->pk_content));
                        return false;
                    }
                } else {
                    char nbuf[TRANSFER_JSON_NUM_BUF_CAP];
                    if (!transfer_int_jp_parse_number(p, nbuf, sizeof(nbuf))) {
                        crypto_wipe(item->pk_content, sizeof(item->pk_content));
                        return false;
                    }
                    if (parse_int64_str(nbuf, &create_time) && create_time > 0) {
                        has_create_time = true;
                    }
                }
            } else {
                if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                    crypto_wipe(item->pk_content, sizeof(item->pk_content));
                    return false;
                }
            }

            if (transfer_int_jp_consume(p, ',')) {
                continue;
            }
            if (transfer_int_jp_consume(p, '}')) {
                break;
            }
            transfer_int_jp_fail(p, "Expected ',' or '}' in Proton passkey object.");
            crypto_wipe(item->pk_content, sizeof(item->pk_content));
            return false;
        }
    }

    if (item->pk_content[0] == '\0') {
        if (!item->pk_decode_failed) {
            item->pk_decode_failed = true;
            snprintf(item->pk_decode_err,
                     sizeof(item->pk_decode_err),
                     "Proton passkey object is missing 'content'.");
        }
        crypto_wipe(fb_rp_id, sizeof(fb_rp_id));
        crypto_wipe(fb_rp_name, sizeof(fb_rp_name));
        crypto_wipe(fb_user_name, sizeof(fb_user_name));
        crypto_wipe(fb_user_disp, sizeof(fb_user_disp));
        return true;
    }

    char pk_err[256];
    pk_err[0] = '\0';
    bool dec_ok = proton_passkey_decode_content(item->pk_content, out_pk, pk_err, sizeof(pk_err));
    crypto_wipe(item->pk_content, sizeof(item->pk_content));
    if (!dec_ok) {
        if (!item->pk_decode_failed) {
            item->pk_decode_failed = true;
            snprintf(item->pk_decode_err,
                     sizeof(item->pk_decode_err),
                     "%s",
                     pk_err[0] != '\0' ? pk_err : "Failed to decode Proton passkey content.");
        }
        crypto_wipe(out_pk, sizeof(*out_pk));
        crypto_wipe(fb_rp_id, sizeof(fb_rp_id));
        crypto_wipe(fb_rp_name, sizeof(fb_rp_name));
        crypto_wipe(fb_user_name, sizeof(fb_user_name));
        crypto_wipe(fb_user_disp, sizeof(fb_user_disp));
        return true;
    }

    if (out_pk->rp_id[0] == '\0' && fb_rp_id[0] != '\0') {
        memcpy(out_pk->rp_id, fb_rp_id, sizeof(out_pk->rp_id));
    }
    if (out_pk->rp_name[0] == '\0' && fb_rp_name[0] != '\0') {
        memcpy(out_pk->rp_name, fb_rp_name, sizeof(out_pk->rp_name));
    }
    if (out_pk->user_name[0] == '\0' && fb_user_name[0] != '\0') {
        memcpy(out_pk->user_name, fb_user_name, sizeof(out_pk->user_name));
    }
    if (out_pk->user_display_name[0] == '\0' && fb_user_disp[0] != '\0') {
        memcpy(out_pk->user_display_name, fb_user_disp, sizeof(out_pk->user_display_name));
    }
    if (has_create_time && out_pk->creation_date[0] == '\0') {
        format_unix_iso8601(create_time, out_pk->creation_date);
    }

    crypto_wipe(fb_rp_id, sizeof(fb_rp_id));
    crypto_wipe(fb_rp_name, sizeof(fb_rp_name));
    crypto_wipe(fb_user_name, sizeof(fb_user_name));
    crypto_wipe(fb_user_disp, sizeof(fb_user_disp));

    if (!vault_passkey_is_valid(out_pk)) {
        if (!item->pk_decode_failed) {
            item->pk_decode_failed = true;
            snprintf(item->pk_decode_err,
                     sizeof(item->pk_decode_err),
                     "Decoded Proton passkey failed validation.");
        }
        crypto_wipe(out_pk, sizeof(*out_pk));
        return true;
    }
    return true;
}

static bool proton_parse_passkeys_array(TransferJsonParser *p, size_t depth, ProtonItemBuf *item) {
    char ch = '\0';
    if (!transfer_int_jp_peek_char(p, &ch)) {
        transfer_int_jp_fail(p, "Unexpected end of JSON in Proton passkeys.");
        return false;
    }
    if (ch == 'n') {
        return transfer_int_jp_parse_null(p);
    }
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '[')) {
        transfer_int_jp_fail(p, "Expected array for Proton content.passkeys.");
        return false;
    }
    if (transfer_int_jp_consume(p, ']')) {
        return true;
    }

    VaultPasskey *tmp_pk = sodium_malloc(sizeof(*tmp_pk));
    if (!tmp_pk) {
        transfer_int_jp_fail(p, "Out of locked memory.");
        return false;
    }

    bool ok = true;
    for (;;) {
        memset(tmp_pk, 0, sizeof(*tmp_pk));
        if (!proton_parse_passkey_obj(p, depth + 1U, item, tmp_pk)) {
            ok = false;
            break;
        }
        if (tmp_pk->present &&
            !transfer_int_push_passkey_locked(&item->creds, &item->cred_count, &item->cred_cap, tmp_pk)) {
            transfer_int_jp_fail(p, "Too many passkeys on a single Proton item or out of locked memory.");
            ok = false;
            break;
        }
        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, ']')) {
            break;
        }
        transfer_int_jp_fail(p, "Expected ',' or ']' in Proton passkeys array.");
        ok = false;
        break;
    }

    lockfast_secret_free(tmp_pk);
    return ok;
}

static bool proton_parse_metadata_obj(TransferJsonParser *p, size_t depth, ProtonItemBuf *item) {
    char ch = '\0';
    if (!transfer_int_jp_peek_char(p, &ch)) {
        transfer_int_jp_fail(p, "Unexpected end of JSON in Proton metadata.");
        return false;
    }
    if (ch == 'n') {
        return transfer_int_jp_parse_null(p);
    }
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '{')) {
        transfer_int_jp_fail(p, "Expected object for Proton data.metadata.");
        return false;
    }
    if (transfer_int_jp_consume(p, '}')) {
        return true;
    }

    for (;;) {
        if (!transfer_int_jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !transfer_int_jp_consume(p, ':')) {
            if (!p->has_err) {
                transfer_int_jp_fail(p, "Malformed Proton metadata object.");
            }
            return false;
        }
        if (strcmp(item->key_buf, "name") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p, item->name_raw, sizeof(item->name_raw), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "note") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p, item->notes_raw, sizeof(item->notes_raw), true, NULL)) {
                return false;
            }
        } else {
            if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                return false;
            }
        }

        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, '}')) {
            return true;
        }
        transfer_int_jp_fail(p, "Expected ',' or '}' in Proton metadata object.");
        return false;
    }
}

static bool proton_parse_content_obj(TransferJsonParser *p, size_t depth, ProtonItemBuf *item) {
    char ch = '\0';
    if (!transfer_int_jp_peek_char(p, &ch)) {
        transfer_int_jp_fail(p, "Unexpected end of JSON in Proton content.");
        return false;
    }
    if (ch == 'n') {
        return transfer_int_jp_parse_null(p);
    }
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '{')) {
        transfer_int_jp_fail(p, "Expected object for Proton data.content.");
        return false;
    }
    if (transfer_int_jp_consume(p, '}')) {
        return true;
    }

    for (;;) {
        if (!transfer_int_jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !transfer_int_jp_consume(p, ':')) {
            if (!p->has_err) {
                transfer_int_jp_fail(p, "Malformed Proton content object.");
            }
            return false;
        }
        if (strcmp(item->key_buf, "itemEmail") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p, item->email_raw, sizeof(item->email_raw), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "itemUsername") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p, item->user_raw, sizeof(item->user_raw), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "password") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p, item->password, sizeof(item->password), false, NULL)) {
                return false;
            }
            if (vault_str_has_ctrl(item->password)) {
                transfer_int_jp_fail(p, "Password in Proton Pass JSON contains disallowed control characters.");
                return false;
            }
        } else if (strcmp(item->key_buf, "urls") == 0) {
            if (!proton_parse_urls(p, depth + 1U, item)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "totpUri") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p,
                                                      item->totp_raw,
                                                      sizeof(item->totp_raw),
                                                      true,
                                                      &item->totp_trunc)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "passkeys") == 0) {
            if (!proton_parse_passkeys_array(p, depth + 1U, item)) {
                return false;
            }
        } else {
            if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                return false;
            }
        }

        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, '}')) {
            return true;
        }
        transfer_int_jp_fail(p, "Expected ',' or '}' in Proton content object.");
        return false;
    }
}

static bool proton_parse_data_obj(TransferJsonParser *p, size_t depth, ProtonItemBuf *item) {
    char ch = '\0';
    if (!transfer_int_jp_peek_char(p, &ch)) {
        transfer_int_jp_fail(p, "Unexpected end of JSON in Proton data.");
        return false;
    }
    if (ch == 'n') {
        return transfer_int_jp_parse_null(p);
    }
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '{')) {
        transfer_int_jp_fail(p, "Expected object for Proton item.data.");
        return false;
    }
    item->has_data = true;
    if (transfer_int_jp_consume(p, '}')) {
        return true;
    }

    for (;;) {
        if (!transfer_int_jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !transfer_int_jp_consume(p, ':')) {
            if (!p->has_err) {
                transfer_int_jp_fail(p, "Malformed Proton item.data object.");
            }
            return false;
        }
        if (strcmp(item->key_buf, "type") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p, item->type, sizeof(item->type), true, NULL)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "metadata") == 0) {
            if (!proton_parse_metadata_obj(p, depth + 1U, item)) {
                return false;
            }
        } else if (strcmp(item->key_buf, "content") == 0) {
            if (!proton_parse_content_obj(p, depth + 1U, item)) {
                return false;
            }
        } else {
            if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                return false;
            }
        }

        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, '}')) {
            return true;
        }
        transfer_int_jp_fail(p, "Expected ',' or '}' in Proton item.data object.");
        return false;
    }
}

static bool proton_parse_item(TransferJsonParser *p, size_t depth, ProtonItemBuf *item) {
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '{')) {
        transfer_int_jp_fail(p, "Expected item object in Proton vault items array.");
        return false;
    }
    if (transfer_int_jp_consume(p, '}')) {
        return true;
    }

    for (;;) {
        if (!transfer_int_jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !transfer_int_jp_consume(p, ':')) {
            if (!p->has_err) {
                transfer_int_jp_fail(p, "Malformed Proton item object.");
            }
            return false;
        }
        if (strcmp(item->key_buf, "state") == 0) {
            char nbuf[TRANSFER_JSON_NUM_BUF_CAP];
            if (!transfer_int_jp_parse_number(p, nbuf, sizeof(nbuf)) ||
                !parse_int64_str(nbuf, &item->state)) {
                if (!p->has_err) {
                    transfer_int_jp_fail(p, "Invalid 'state' integer in Proton item.");
                }
                return false;
            }
            item->has_state = true;
        } else if (strcmp(item->key_buf, "contentFormatVersion") == 0) {
            char nbuf[TRANSFER_JSON_NUM_BUF_CAP];
            if (!transfer_int_jp_parse_number(p, nbuf, sizeof(nbuf)) ||
                !parse_int64_str(nbuf, &item->content_format_version)) {
                if (!p->has_err) {
                    transfer_int_jp_fail(p, "Invalid 'contentFormatVersion' in Proton item.");
                }
                return false;
            }
            item->has_content_format_version = true;
        } else if (strcmp(item->key_buf, "data") == 0) {
            if (!proton_parse_data_obj(p, depth + 1U, item)) {
                return false;
            }
        } else {
            if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                return false;
            }
        }

        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, '}')) {
            if (item->pk_decode_failed) {
                if (!item->has_content_format_version ||
                    item->content_format_version <= PROTON_CONTENT_FORMAT_SUPPORTED) {
                    transfer_int_jp_fail(p,
                                         item->pk_decode_err[0] != '\0'
                                             ? item->pk_decode_err
                                             : "Failed to decode Proton passkey content.");
                    return false;
                }
                if (!p->has_err && p->err_buf && p->err_cap > 0U && p->err_buf[0] == '\0') {
                    transfer_int_set_err(
                        p->err_buf,
                        p->err_cap,
                        "Skipped passkey using unsupported Proton contentFormatVersion %lld (> %d); imported other fields.",
                        (long long)item->content_format_version,
                        PROTON_CONTENT_FORMAT_SUPPORTED);
                }
            }
            return true;
        }
        transfer_int_jp_fail(p, "Expected ',' or '}' in Proton item object.");
        return false;
    }
}

static bool proton_emit_item_entries(const ProtonItemBuf *item,
                                     VaultEntry *scratch_entry,
                                     VaultEntry **entries,
                                     size_t *entry_count,
                                     size_t *entry_cap,
                                     size_t *pre_skipped,
                                     TransferJsonParser *p) {
    if ((item->has_state && item->state != 1) ||
        !item->has_data ||
        strcmp(item->type, "login") != 0) {
        (*pre_skipped)++;
        return true;
    }

    memset(scratch_entry, 0, sizeof(*scratch_entry));
    transfer_int_sanitize_text(item->name_raw, scratch_entry->title, sizeof(scratch_entry->title));

    const char *raw_user = (item->email_raw[0] != '\0') ? item->email_raw : item->user_raw;
    transfer_int_sanitize_text(raw_user, scratch_entry->username, sizeof(scratch_entry->username));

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
        transfer_int_extract_url_hostname(scratch_entry->url,
                                          scratch_entry->title,
                                          sizeof(scratch_entry->title));
    }
    if (scratch_entry->title[0] == '\0' && item->cred_count > 0U) {
        transfer_int_sanitize_text(item->creds[0].rp_name,
                                   scratch_entry->title,
                                   sizeof(scratch_entry->title));
        if (scratch_entry->title[0] == '\0') {
            transfer_int_sanitize_text(item->creds[0].rp_id,
                                       scratch_entry->title,
                                       sizeof(scratch_entry->title));
        }
    }
    if (scratch_entry->title[0] == '\0') {
        (*pre_skipped)++;
        return true;
    }

    if (item->cred_count > 0U) {
        memcpy(&scratch_entry->passkey, &item->creds[0], sizeof(VaultPasskey));
    }
    if (!transfer_int_append_entry_locked(entries, entry_count, entry_cap, scratch_entry)) {
        transfer_int_jp_fail(p, "Out of locked memory storing imported Proton entries.");
        return false;
    }

    if (item->cred_count > 1U &&
        !transfer_int_emit_passkey_siblings(scratch_entry,
                                            item->creds,
                                            item->cred_count,
                                            entries,
                                            entry_count,
                                            entry_cap)) {
        transfer_int_jp_fail(p, "Out of locked memory storing imported Proton passkey entry.");
        return false;
    }
    return true;
}

static bool proton_parse_vault_obj(TransferJsonParser *p,
                                   size_t depth,
                                   ProtonItemBuf *item,
                                   VaultEntry *scratch_entry,
                                   VaultEntry **entries,
                                   size_t *entry_count,
                                   size_t *entry_cap,
                                   size_t *pre_skipped) {
    if (depth >= TRANSFER_JSON_MAX_DEPTH) {
        transfer_int_jp_fail(p, "JSON nesting depth exceeds maximum.");
        return false;
    }
    if (!transfer_int_jp_consume(p, '{')) {
        transfer_int_jp_fail(p, "Expected vault object inside Proton 'vaults'.");
        return false;
    }
    if (transfer_int_jp_consume(p, '}')) {
        return true;
    }

    size_t vault_start = *entry_count;
    char vault_name[MAX_FOLDER_LEN];
    memset(vault_name, 0, sizeof(vault_name));

    for (;;) {
        if (!transfer_int_jp_parse_string(p, item->key_buf, sizeof(item->key_buf), true, NULL) ||
            !transfer_int_jp_consume(p, ':')) {
            if (!p->has_err) {
                transfer_int_jp_fail(p, "Malformed Proton vault object.");
            }
            crypto_wipe(vault_name, sizeof(vault_name));
            return false;
        }

        if (strcmp(item->key_buf, "name") == 0) {
            if (!transfer_int_jp_parse_string_or_null(p,
                                                      item->str_scratch,
                                                      sizeof(item->str_scratch),
                                                      true,
                                                      NULL)) {
                crypto_wipe(vault_name, sizeof(vault_name));
                return false;
            }
            transfer_int_sanitize_text(item->str_scratch, vault_name, sizeof(vault_name));
            crypto_wipe(item->str_scratch, sizeof(item->str_scratch));
        } else if (strcmp(item->key_buf, "items") == 0) {
            char ch = '\0';
            if (!transfer_int_jp_peek_char(p, &ch)) {
                transfer_int_jp_fail(p, "Unexpected end of JSON in Proton vault items.");
                crypto_wipe(vault_name, sizeof(vault_name));
                return false;
            }
            if (ch == 'n') {
                if (!transfer_int_jp_parse_null(p)) {
                    crypto_wipe(vault_name, sizeof(vault_name));
                    return false;
                }
            } else {
                if (!transfer_int_jp_consume(p, '[')) {
                    transfer_int_jp_fail(p, "Expected 'items' array in Proton vault.");
                    crypto_wipe(vault_name, sizeof(vault_name));
                    return false;
                }
                if (!transfer_int_jp_consume(p, ']')) {
                    for (;;) {
                        proton_reset_item(item);
                        if (!proton_parse_item(p, depth + 2U, item) ||
                            !proton_emit_item_entries(item,
                                                      scratch_entry,
                                                      entries,
                                                      entry_count,
                                                      entry_cap,
                                                      pre_skipped,
                                                      p)) {
                            crypto_wipe(vault_name, sizeof(vault_name));
                            return false;
                        }
                        if (transfer_int_jp_consume(p, ',')) {
                            continue;
                        }
                        if (transfer_int_jp_consume(p, ']')) {
                            break;
                        }
                        transfer_int_jp_fail(p, "Expected ',' or ']' in Proton 'items' array.");
                        crypto_wipe(vault_name, sizeof(vault_name));
                        return false;
                    }
                }
            }
        } else {
            if (!transfer_int_jp_skip_value(p, depth + 1U)) {
                crypto_wipe(vault_name, sizeof(vault_name));
                return false;
            }
        }

        if (transfer_int_jp_consume(p, ',')) {
            continue;
        }
        if (transfer_int_jp_consume(p, '}')) {
            if (vault_name[0] != '\0' && *entries) {
                for (size_t k = vault_start; k < *entry_count; k++) {
                    memcpy((*entries)[k].folder, vault_name, sizeof((*entries)[k].folder));
                }
            }
            crypto_wipe(vault_name, sizeof(vault_name));
            return true;
        }
        transfer_int_jp_fail(p, "Expected ',' or '}' in Proton vault object.");
        crypto_wipe(vault_name, sizeof(vault_name));
        return false;
    }
}

bool transfer_import_proton_json_buf(sqlite3 *db,
                                     const uint8_t dek[VAULT_KEY_LEN],
                                     const uint8_t *buf,
                                     size_t len,
                                     TransferStats *out_stats,
                                     char *err_buf,
                                     size_t err_cap) {
    if (!db || !dek || !out_stats || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass JSON import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    if (len > TRANSFER_JSON_MAX_FILE_LEN) {
        transfer_int_set_err(err_buf, err_cap, "Proton Pass JSON input is too large.");
        return false;
    }
    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        transfer_int_set_err(err_buf, err_cap, "JSON file contains invalid NUL bytes.");
        return false;
    }

    TransferJsonParser parser;
    transfer_int_jp_init(&parser, buf, len, err_buf, err_cap);

    ProtonItemBuf *item = sodium_malloc(sizeof(*item));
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
    size_t entry_count = 0U;
    size_t entry_cap = 0U;
    size_t pre_skipped = 0U;
    bool has_vaults = false;
    bool ok = true;

    if (!transfer_int_jp_consume(&parser, '{')) {
        transfer_int_jp_fail(&parser, "Expected top-level JSON object.");
        ok = false;
    } else if (!transfer_int_jp_consume(&parser, '}')) {
        for (;;) {
            if (!transfer_int_jp_parse_string(&parser, item->key_buf, sizeof(item->key_buf), true, NULL) ||
                !transfer_int_jp_consume(&parser, ':')) {
                if (!parser.has_err) {
                    transfer_int_jp_fail(&parser, "Malformed top-level Proton Pass JSON object.");
                }
                ok = false;
                break;
            }

            if (strcmp(item->key_buf, "encrypted") == 0) {
                bool enc = false;
                if (!transfer_int_jp_parse_bool(&parser, &enc)) {
                    ok = false;
                    break;
                }
                if (enc) {
                    transfer_int_jp_fail(&parser,
                                         "Encrypted Proton Pass JSON exports are not supported; export an unencrypted Proton Pass archive.");
                    ok = false;
                    break;
                }
            } else if (strcmp(item->key_buf, "vaults") == 0) {
                if (has_vaults) {
                    transfer_int_jp_fail(&parser, "Duplicate 'vaults' map in Proton Pass JSON.");
                    ok = false;
                    break;
                }
                has_vaults = true;
                if (!transfer_int_jp_consume(&parser, '{')) {
                    transfer_int_jp_fail(&parser, "Expected 'vaults' to be a JSON object.");
                    ok = false;
                    break;
                }
                if (!transfer_int_jp_consume(&parser, '}')) {
                    for (;;) {
                        if (!transfer_int_jp_parse_string(&parser, item->key_buf, sizeof(item->key_buf), true, NULL) ||
                            !transfer_int_jp_consume(&parser, ':') ||
                            !proton_parse_vault_obj(&parser,
                                                    2U,
                                                    item,
                                                    scratch_entry,
                                                    &entries,
                                                    &entry_count,
                                                    &entry_cap,
                                                    &pre_skipped)) {
                            ok = false;
                            break;
                        }
                        if (transfer_int_jp_consume(&parser, ',')) {
                            continue;
                        }
                        if (transfer_int_jp_consume(&parser, '}')) {
                            break;
                        }
                        transfer_int_jp_fail(&parser, "Expected ',' or '}' in Proton 'vaults' map.");
                        ok = false;
                        break;
                    }
                    if (!ok) {
                        break;
                    }
                }
            } else {
                if (!transfer_int_jp_skip_value(&parser, 1U)) {
                    ok = false;
                    break;
                }
            }

            if (transfer_int_jp_consume(&parser, ',')) {
                continue;
            }
            if (transfer_int_jp_consume(&parser, '}')) {
                break;
            }
            transfer_int_jp_fail(&parser, "Expected ',' or '}' in top-level Proton Pass JSON.");
            ok = false;
            break;
        }
    }

    if (ok) {
        transfer_int_jp_skip_ws(&parser);
        if (parser.pos != parser.len) {
            transfer_int_jp_fail(&parser, "Unexpected trailing data after JSON root object.");
            ok = false;
        } else if (!has_vaults) {
            transfer_int_jp_fail(&parser, "Missing 'vaults' object in Proton Pass JSON.");
            ok = false;
        }
    }

    lockfast_secret_free(item->creds);
    item->creds = NULL;
    lockfast_secret_free(item);
    lockfast_secret_free(scratch_entry);

    if (ok) {
        if (entry_count == 0U) {
            out_stats->imported = 0U;
            out_stats->skipped = pre_skipped;
        } else {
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

    lockfast_secret_free(entries);
    return ok;
}

bool transfer_import_proton_json(sqlite3 *db,
                                 const uint8_t dek[VAULT_KEY_LEN],
                                 const char *in_path,
                                 TransferStats *out_stats,
                                 char *err_buf,
                                 size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !out_stats) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass JSON import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path,
                                       TRANSFER_JSON_MAX_FILE_LEN,
                                       &raw,
                                       &raw_len,
                                       err_buf,
                                       err_cap)) {
        return false;
    }

    bool ok = transfer_import_proton_json_buf(db, dek, raw, raw_len, out_stats, err_buf, err_cap);
    lockfast_secret_free(raw);
    return ok;
}

bool transfer_import_proton_zip_buf(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const uint8_t *buf,
                                    size_t len,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap) {
    if (!db || !dek || !out_stats || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass ZIP import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    if (!zip_extract_file_locked(buf,
                                 len,
                                 "Proton Pass/data.json",
                                 &json_buf,
                                 &json_len,
                                 err_buf,
                                 err_cap)) {
        return false;
    }

    bool ok = transfer_import_proton_json_buf(db,
                                              dek,
                                              json_buf,
                                              json_len,
                                              out_stats,
                                              err_buf,
                                              err_cap);
    lockfast_secret_free(json_buf);
    return ok;
}

bool transfer_import_proton_zip(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *in_path,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !out_stats) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass ZIP import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path,
                                       TRANSFER_JSON_MAX_FILE_LEN,
                                       &raw,
                                       &raw_len,
                                       err_buf,
                                       err_cap)) {
        return false;
    }

    bool ok = transfer_import_proton_zip_buf(db, dek, raw, raw_len, out_stats, err_buf, err_cap);
    lockfast_secret_free(raw);
    return ok;
}

/* ---------------- Proton Pass JSON / ZIP Export ---------------- */

static void gen_random_b64_id(char out[128]) {
    uint8_t raw[64];
    randombytes_buf(raw, sizeof(raw));
    (void)bw_b64_encode(raw, sizeof(raw), out, 128U, NULL);
    crypto_wipe(raw, sizeof(raw));
}

static void gen_random_hex8(char out[9]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t b[4];
    randombytes_buf(b, sizeof(b));
    for (size_t i = 0U; i < 4U; i++) {
        out[i * 2U] = hex[(b[i] >> 4) & 0x0FU];
        out[i * 2U + 1U] = hex[b[i] & 0x0FU];
    }
    out[8] = '\0';
}

static bool jw_write_proton_passkeys(TransferJsonWriter *w,
                                     const VaultPasskey *pk,
                                     int64_t now_sec,
                                     char *err_buf,
                                     size_t err_cap) {
    if (!pk->present) {
        return transfer_int_jw_str(w, "[]");
    }

    char *content_b64 = NULL;
    char key_id[MAX_PK_ID_LEN * 2U];
    char cred_b64[MAX_PK_ID_LEN * 2U];
    char uh_b64[MAX_PK_FIELD_LEN * 2U];
    if (!proton_passkey_encode_content(pk,
                                       &content_b64,
                                       key_id,
                                       sizeof(key_id),
                                       cred_b64,
                                       sizeof(cred_b64),
                                       uh_b64,
                                       sizeof(uh_b64),
                                       err_buf,
                                       err_cap)) {
        return false;
    }

    int64_t ctime = parse_iso8601_unix_or_fallback(pk->creation_date, now_sec);
    char ctime_buf[32];
    snprintf(ctime_buf, sizeof(ctime_buf), "%lld", (long long)ctime);

    const char *rp_name = (pk->rp_name[0] != '\0') ? pk->rp_name : pk->rp_id;

    bool ok = transfer_int_jw_str(w, "[\n              {\n") &&
              transfer_int_jw_str(w, "                \"keyId\": ") && transfer_int_jw_json_str(w, key_id) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"content\": ") && transfer_int_jw_json_str(w, content_b64) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"domain\": ") && transfer_int_jw_json_str(w, pk->rp_id) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"rpId\": ") && transfer_int_jw_json_str(w, pk->rp_id) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"rpName\": ") && transfer_int_jw_json_str(w, rp_name) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"userName\": ") && transfer_int_jw_json_str(w, pk->user_name) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"userDisplayName\": ") && transfer_int_jw_json_str(w, pk->user_display_name) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"userId\": ") && transfer_int_jw_json_str(w, uh_b64) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"createTime\": ") && transfer_int_jw_str(w, ctime_buf) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"note\": \"\",\n") &&
              transfer_int_jw_str(w, "                \"credentialId\": ") && transfer_int_jw_json_str(w, cred_b64) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"userHandle\": ") && transfer_int_jw_json_str(w, uh_b64) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "                \"creationData\": {\n") &&
              transfer_int_jw_str(w, "                  \"osName\": \"Linux\",\n") &&
              transfer_int_jw_str(w, "                  \"osVersion\": \"\",\n") &&
              transfer_int_jw_str(w, "                  \"deviceName\": \"lockfast\",\n") &&
              transfer_int_jw_str(w, "                  \"appVersion\": \"lockfast@2.5.0\"\n") &&
              transfer_int_jw_str(w, "                }\n") &&
              transfer_int_jw_str(w, "              }\n            ]");

    lockfast_secret_free(content_b64);
    crypto_wipe(key_id, sizeof(key_id));
    crypto_wipe(cred_b64, sizeof(cred_b64));
    crypto_wipe(uh_b64, sizeof(uh_b64));
    return ok;
}

static bool jw_write_proton_entry(TransferJsonWriter *w,
                                  const VaultEntry *entry,
                                  const char *share_id,
                                  int64_t now_sec,
                                  bool trailing_comma,
                                  char *err_buf,
                                  size_t err_cap) {
    char item_id[128];
    char item_uuid[9];
    gen_random_b64_id(item_id);
    gen_random_hex8(item_uuid);

    char now_buf[32];
    snprintf(now_buf, sizeof(now_buf), "%lld", (long long)now_sec);

    bool is_email = (strchr(entry->username, '@') != NULL);
    const char *item_email = is_email ? entry->username : "";
    const char *item_user = is_email ? "" : entry->username;

    bool ok = transfer_int_jw_str(w, "        {\n") &&
              transfer_int_jw_str(w, "          \"itemId\": ") && transfer_int_jw_json_str(w, item_id) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "          \"shareId\": ") && transfer_int_jw_json_str(w, share_id) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "          \"data\": {\n") &&
              transfer_int_jw_str(w, "            \"metadata\": {\n") &&
              transfer_int_jw_str(w, "              \"name\": ") && transfer_int_jw_json_str(w, entry->title) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "              \"note\": ") && transfer_int_jw_json_str(w, entry->notes) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "              \"itemUuid\": ") && transfer_int_jw_json_str(w, item_uuid) && transfer_int_jw_str(w, "\n") &&
              transfer_int_jw_str(w, "            },\n") &&
              transfer_int_jw_str(w, "            \"extraFields\": [],\n") &&
              transfer_int_jw_str(w, "            \"type\": \"login\",\n") &&
              transfer_int_jw_str(w, "            \"content\": {\n") &&
              transfer_int_jw_str(w, "              \"itemEmail\": ") && transfer_int_jw_json_str(w, item_email) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "              \"itemUsername\": ") && transfer_int_jw_json_str(w, item_user) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "              \"password\": ") && transfer_int_jw_json_str(w, entry->password) && transfer_int_jw_str(w, ",\n") &&
              transfer_int_jw_str(w, "              \"urls\": ");

    if (ok) {
        if (entry->url[0] != '\0') {
            ok = transfer_int_jw_str(w, "[") &&
                 transfer_int_jw_json_str(w, entry->url) &&
                 transfer_int_jw_str(w, "],\n");
        } else {
            ok = transfer_int_jw_str(w, "[],\n");
        }
    }

    if (ok) {
        ok = transfer_int_jw_str(w, "              \"autofillUrls\": ");
        if (ok) {
            if (entry->url[0] != '\0') {
                ok = transfer_int_jw_str(w, "[{\"url\": ") &&
                     transfer_int_jw_json_str(w, entry->url) &&
                     transfer_int_jw_str(w, ", \"mode\": 0}],\n");
            } else {
                ok = transfer_int_jw_str(w, "[],\n");
            }
        }
    }

    if (ok) {
        ok = transfer_int_jw_str(w, "              \"totpUri\": ") &&
             transfer_int_jw_json_str(w, entry->totp) &&
             transfer_int_jw_str(w, ",\n") &&
             transfer_int_jw_str(w, "              \"passkeys\": ") &&
             jw_write_proton_passkeys(w, &entry->passkey, now_sec, err_buf, err_cap) &&
             transfer_int_jw_str(w, "\n") &&
             transfer_int_jw_str(w, "            }\n") &&
             transfer_int_jw_str(w, "          },\n") &&
             transfer_int_jw_str(w, "          \"state\": 1,\n") &&
             transfer_int_jw_str(w, "          \"aliasEmail\": null,\n") &&
             transfer_int_jw_str(w, "          \"contentFormatVersion\": 8,\n") &&
             transfer_int_jw_str(w, "          \"createTime\": ") && transfer_int_jw_str(w, now_buf) && transfer_int_jw_str(w, ",\n") &&
             transfer_int_jw_str(w, "          \"modifyTime\": ") && transfer_int_jw_str(w, now_buf) && transfer_int_jw_str(w, ",\n") &&
             transfer_int_jw_str(w, "          \"pinned\": false,\n") &&
             transfer_int_jw_str(w, "          \"shareCount\": 0,\n") &&
             transfer_int_jw_str(w, "          \"files\": [],\n") &&
             transfer_int_jw_str(w, "          \"folderId\": null\n") &&
             transfer_int_jw_str(w, trailing_comma ? "        },\n" : "        }\n");
    }

    return ok;
}

static bool serialize_proton_json_locked(sqlite3 *db,
                                         const uint8_t dek[VAULT_KEY_LEN],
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
    TransferJsonWriter w;
    if (!entry || !transfer_int_jw_init_locked(&w)) {
        lockfast_secret_free(entry);
        transfer_int_jw_free_locked(&w);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        transfer_int_set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    char user_id[128];
    char share_id[128];
    gen_random_b64_id(user_id);
    gen_random_b64_id(share_id);

    time_t t_now = time(NULL);
    int64_t now_sec = (t_now != (time_t)-1 && (int64_t)t_now > 0) ? (int64_t)t_now : INT64_C(1767225600);

    bool ok = transfer_int_jw_str(&w, "{\n  \"encrypted\": false,\n  \"userId\": ") &&
              transfer_int_jw_json_str(&w, user_id) &&
              transfer_int_jw_str(&w, ",\n  \"version\": \"1.45.0\",\n  \"vaults\": {\n    ") &&
              transfer_int_jw_json_str(&w, share_id) &&
              transfer_int_jw_str(&w, ": {\n      \"name\": \"Personal\",\n      \"description\": \"\",\n") &&
              transfer_int_jw_str(&w, "      \"display\": {\n        \"color\": 0,\n        \"icon\": 0\n      },\n") &&
              transfer_int_jw_str(&w, "      \"folders\": [],\n      \"items\": [");
    if (ok && count > 0U) {
        ok = transfer_int_jw_str(&w, "\n");
    }

    for (size_t i = 0U; ok && i < count; i++) {
        memset(entry, 0, sizeof(*entry));
        if (!db_get_entry(db, dek, list[i].id, entry)) {
            transfer_int_set_err(err_buf, err_cap, "Failed to decrypt entry during Proton Pass export.");
            ok = false;
            break;
        }
        if (!jw_write_proton_entry(&w, entry, share_id, now_sec, i + 1U < count, err_buf, err_cap)) {
            if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
                transfer_int_set_err(err_buf, err_cap, "Failed serializing Proton Pass JSON entries.");
            }
            ok = false;
            break;
        }
        crypto_wipe(entry, sizeof(*entry));
    }

    if (ok) {
        ok = transfer_int_jw_str(&w, (count > 0U) ? "      ]\n    }\n  }\n}\n" : "]\n    }\n  }\n}\n");
        if (!ok) {
            transfer_int_set_err(err_buf, err_cap, "Out of locked memory serializing Proton Pass JSON.");
        }
    }

    lockfast_secret_free(entry);
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (!ok) {
        transfer_int_jw_free_locked(&w);
        return false;
    }

    *out_json = w.buf;
    *out_len = w.len;
    if (out_count) {
        *out_count = count;
    }
    return true;
}

bool transfer_export_proton_json(sqlite3 *db,
                                 const uint8_t dek[VAULT_KEY_LEN],
                                 const char *out_path,
                                 size_t *out_exported_count,
                                 char *err_buf,
                                 size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass JSON export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    size_t count = 0U;
    if (!serialize_proton_json_locked(db, dek, &json_buf, &json_len, &count, err_buf, err_cap)) {
        return false;
    }

    bool wr_ok = transfer_int_write_new_exclusive_file(out_path,
                                                       json_buf,
                                                       json_len,
                                                       "Failed writing Proton Pass JSON output",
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

bool transfer_export_proton_zip(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *out_path,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass ZIP export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    size_t count = 0U;
    if (!serialize_proton_json_locked(db, dek, &json_buf, &json_len, &count, err_buf, err_cap)) {
        return false;
    }

    bool wr_ok = zip_write_single_store_file(out_path,
                                             "Proton Pass/data.json",
                                             json_buf,
                                             json_len,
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

/* ---------------- Proton Pass PGP / PGP-ZIP Bridge ---------------- */

ProtonZipKind transfer_probe_proton_zip_file(const char *in_path,
                                             char *err_buf,
                                             size_t err_cap) {
    if (!in_path || in_path[0] == '\0') {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass ZIP file path.");
        return PROTON_ZIP_INVALID;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path,
                                       TRANSFER_JSON_MAX_FILE_LEN,
                                       &raw,
                                       &raw_len,
                                       err_buf,
                                       err_cap)) {
        return PROTON_ZIP_INVALID;
    }

    ProtonZipKind kind = PROTON_ZIP_INVALID;
    if (zip_has_entry(raw, raw_len, "Proton Pass/data.pgp", "/data.pgp")) {
        kind = PROTON_ZIP_PGP;
    } else if (zip_has_entry(raw, raw_len, "Proton Pass/data.json", "/data.json")) {
        kind = PROTON_ZIP_PLAINTEXT;
    } else {
        transfer_int_set_err(err_buf,
                             err_cap,
                             "ZIP archive does not contain Proton Pass data.pgp or data.json.");
    }

    lockfast_secret_free(raw);
    return kind;
}

bool transfer_import_proton_pgp_buf(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const uint8_t *buf,
                                    size_t len,
                                    const char *pgp_password,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap) {
    if (!db || !dek || !pgp_password || !out_stats || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass PGP import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    if (!pgp_sym_decrypt_locked(buf ? buf : (const uint8_t *)"",
                                len,
                                pgp_password,
                                strlen(pgp_password),
                                &json_buf,
                                &json_len,
                                err_buf,
                                err_cap)) {
        return false;
    }

    bool ok = transfer_import_proton_json_buf(db,
                                              dek,
                                              json_buf,
                                              json_len,
                                              out_stats,
                                              err_buf,
                                              err_cap);
    lockfast_secret_free(json_buf);
    return ok;
}

static bool import_proton_pgp_file_common(sqlite3 *db,
                                          const uint8_t dek[VAULT_KEY_LEN],
                                          const char *in_path,
                                          const char *pgp_password,
                                          bool as_zip,
                                          TransferStats *out_stats,
                                          char *err_buf,
                                          size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !pgp_password || !out_stats) {
        transfer_int_set_err(err_buf,
                             err_cap,
                             as_zip ? "Invalid Proton Pass PGP ZIP import arguments."
                                    : "Invalid Proton Pass PGP import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    size_t max_len = as_zip
                         ? TRANSFER_JSON_MAX_FILE_LEN
                         : (TRANSFER_JSON_MAX_FILE_LEN + (TRANSFER_JSON_MAX_FILE_LEN / 2U));
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    if (!transfer_int_read_file_locked(in_path, max_len, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }

    bool ok = as_zip
                  ? transfer_import_proton_pgp_zip_buf(db,
                                                       dek,
                                                       raw,
                                                       raw_len,
                                                       pgp_password,
                                                       out_stats,
                                                       err_buf,
                                                       err_cap)
                  : transfer_import_proton_pgp_buf(db,
                                                   dek,
                                                   raw,
                                                   raw_len,
                                                   pgp_password,
                                                   out_stats,
                                                   err_buf,
                                                   err_cap);
    lockfast_secret_free(raw);
    return ok;
}

bool transfer_import_proton_pgp(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *in_path,
                                const char *pgp_password,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap) {
    return import_proton_pgp_file_common(db,
                                         dek,
                                         in_path,
                                         pgp_password,
                                         false,
                                         out_stats,
                                         err_buf,
                                         err_cap);
}

bool transfer_import_proton_pgp_zip_buf(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const uint8_t *buf,
                                        size_t len,
                                        const char *pgp_password,
                                        TransferStats *out_stats,
                                        char *err_buf,
                                        size_t err_cap) {
    if (!db || !dek || !pgp_password || !out_stats || (len > 0U && !buf)) {
        transfer_int_set_err(err_buf, err_cap, "Invalid Proton Pass PGP ZIP import arguments.");
        return false;
    }
    out_stats->imported = 0U;
    out_stats->skipped = 0U;
    if (err_buf && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    uint8_t *pgp_buf = NULL;
    size_t pgp_len = 0U;
    if (!zip_extract_file_locked(buf ? buf : (const uint8_t *)"",
                                 len,
                                 "Proton Pass/data.pgp",
                                 &pgp_buf,
                                 &pgp_len,
                                 err_buf,
                                 err_cap)) {
        return false;
    }

    bool ok = transfer_import_proton_pgp_buf(db,
                                             dek,
                                             pgp_buf,
                                             pgp_len,
                                             pgp_password,
                                             out_stats,
                                             err_buf,
                                             err_cap);
    lockfast_secret_free(pgp_buf);
    return ok;
}

bool transfer_import_proton_pgp_zip(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *in_path,
                                    const char *pgp_password,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap) {
    return import_proton_pgp_file_common(db,
                                         dek,
                                         in_path,
                                         pgp_password,
                                         true,
                                         out_stats,
                                         err_buf,
                                         err_cap);
}

static bool serialize_proton_pgp_armored(sqlite3 *db,
                                         const uint8_t dek[VAULT_KEY_LEN],
                                         const char *pgp_password,
                                         char **out_armored,
                                         size_t *out_armored_len,
                                         size_t *out_count,
                                         char *err_buf,
                                         size_t err_cap) {
    *out_armored = NULL;
    *out_armored_len = 0U;
    if (out_count) {
        *out_count = 0U;
    }

    uint8_t *json_buf = NULL;
    size_t json_len = 0U;
    size_t count = 0U;
    if (!serialize_proton_json_locked(db, dek, &json_buf, &json_len, &count, err_buf, err_cap)) {
        return false;
    }

    time_t now_t = time(NULL);
    uint32_t ts = (now_t > 0 && (uint64_t)now_t <= (uint64_t)UINT32_MAX) ? (uint32_t)now_t : 0U;
    bool ok = pgp_sym_encrypt_armored(json_buf,
                                      json_len,
                                      pgp_password,
                                      strlen(pgp_password),
                                      PGP_S2K_COUNT_PROTON,
                                      ts,
                                      out_armored,
                                      out_armored_len,
                                      err_buf,
                                      err_cap);
    lockfast_secret_free(json_buf);
    if (!ok) {
        return false;
    }
    if (out_count) {
        *out_count = count;
    }
    return true;
}

static bool export_proton_pgp_common(sqlite3 *db,
                                     const uint8_t dek[VAULT_KEY_LEN],
                                     const char *out_path,
                                     const char *pgp_password,
                                     bool as_zip,
                                     size_t *out_exported_count,
                                     char *err_buf,
                                     size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0' ||
        !pgp_password || pgp_password[0] == '\0') {
        transfer_int_set_err(err_buf,
                             err_cap,
                             as_zip ? "Invalid Proton Pass PGP ZIP export arguments."
                                    : "Invalid Proton Pass PGP export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0U;
    }

    char *armored = NULL;
    size_t armored_len = 0U;
    size_t count = 0U;
    if (!serialize_proton_pgp_armored(db,
                                      dek,
                                      pgp_password,
                                      &armored,
                                      &armored_len,
                                      &count,
                                      err_buf,
                                      err_cap)) {
        return false;
    }

    bool wr_ok = as_zip
                     ? zip_write_single_store_file(out_path,
                                                   "Proton Pass/data.pgp",
                                                   (const uint8_t *)armored,
                                                   armored_len,
                                                   err_buf,
                                                   err_cap)
                     : transfer_int_write_new_exclusive_file(out_path,
                                                             (const uint8_t *)armored,
                                                             armored_len,
                                                             "Failed writing Proton Pass PGP output",
                                                             err_buf,
                                                             err_cap);
    crypto_wipe(armored, armored_len);
    free(armored);

    if (!wr_ok) {
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = count;
    }
    return true;
}

bool transfer_export_proton_pgp(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *out_path,
                                const char *pgp_password,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap) {
    return export_proton_pgp_common(db,
                                    dek,
                                    out_path,
                                    pgp_password,
                                    false,
                                    out_exported_count,
                                    err_buf,
                                    err_cap);
}

bool transfer_export_proton_pgp_zip(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *out_path,
                                    const char *pgp_password,
                                    size_t *out_exported_count,
                                    char *err_buf,
                                    size_t err_cap) {
    return export_proton_pgp_common(db,
                                    dek,
                                    out_path,
                                    pgp_password,
                                    true,
                                    out_exported_count,
                                    err_buf,
                                    err_cap);
}
