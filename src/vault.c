#include "vault.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool vault_is_ascii_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return (uc < 0x20U) || (uc == 0x7FU);
}

bool vault_buf_has_ctrl(const char *buf, size_t len) {
    if (!buf && len > 0) {
        return true;
    }
    for (size_t i = 0; i < len; i++) {
        if (vault_is_ascii_ctrl(buf[i])) {
            return true;
        }
    }
    return false;
}

bool vault_str_has_ctrl(const char *s) {
    if (!s) {
        return false;
    }
    return vault_buf_has_ctrl(s, strlen(s));
}

bool vault_utf8_next_cp(const char *s, size_t *offset, uint32_t *out_cp, bool *out_valid) {
    if (!s || !offset || !out_cp || !out_valid) {
        return false;
    }

    const unsigned char *p = (const unsigned char *)s + *offset;
    if (*p == '\0') {
        return false;
    }

    uint32_t cp = 0;
    size_t seq_len = 1U;
    bool valid = true;

    unsigned char b0 = p[0];
    if (b0 < 0x80U) {
        cp = b0;
        seq_len = 1U;
    } else if ((b0 & 0xE0U) == 0xC0U) {
        if (b0 >= 0xC2U && (p[1] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(p[1] & 0x3FU);
            seq_len = 2U;
        } else {
            valid = false;
        }
    } else if ((b0 & 0xF0U) == 0xE0U) {
        if ((p[1] & 0xC0U) == 0x80U && (p[2] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(b0 & 0x0FU) << 12) |
                 ((uint32_t)(p[1] & 0x3FU) << 6) |
                 (uint32_t)(p[2] & 0x3FU);
            if (cp >= 0x800U && !(cp >= 0xD800U && cp <= 0xDFFFU)) {
                seq_len = 3U;
            } else {
                valid = false;
            }
        } else {
            valid = false;
        }
    } else if ((b0 & 0xF8U) == 0xF0U) {
        if (b0 <= 0xF4U &&
            (p[1] & 0xC0U) == 0x80U &&
            (p[2] & 0xC0U) == 0x80U &&
            (p[3] & 0xC0U) == 0x80U) {
            cp = ((uint32_t)(b0 & 0x07U) << 18) |
                 ((uint32_t)(p[1] & 0x3FU) << 12) |
                 ((uint32_t)(p[2] & 0x3FU) << 6) |
                 (uint32_t)(p[3] & 0x3FU);
            if (cp >= 0x10000U && cp <= 0x10FFFFU) {
                seq_len = 4U;
            } else {
                valid = false;
            }
        } else {
            valid = false;
        }
    } else {
        valid = false;
    }

    *offset += seq_len;
    *out_cp = cp;
    *out_valid = valid;
    return true;
}

bool vault_is_disallowed_cp(uint32_t cp) {
    if (cp < 0x20U || cp == 0x7FU) {
        return true;
    }
    if (cp >= 0x80U && cp <= 0x9FU) {
        return true;
    }
    if ((cp >= 0x202AU && cp <= 0x202EU) || (cp >= 0x2066U && cp <= 0x2069U)) {
        return true;
    }
    return false;
}

bool vault_parse_nonneg_int(const char *str, int max_val, int *out_val) {
    if (!str || str[0] < '0' || str[0] > '9' || !out_val || max_val < 0) {
        return false;
    }
    errno = 0;
    char *endptr = NULL;
    long val = strtol(str, &endptr, 10);
    if (errno != 0 || endptr == str || *endptr != '\0' || val < 0 || val > (long)max_val) {
        return false;
    }
    *out_val = (int)val;
    return true;
}

bool vault_parse_entry_id(const char *str, int64_t *out_id) {
    if (!str || str[0] < '0' || str[0] > '9' || !out_id) {
        return false;
    }
    errno = 0;
    char *endptr = NULL;
    long long val = strtoll(str, &endptr, 10);
    if (errno != 0 || endptr == str || *endptr != '\0' || val <= 0) {
        return false;
    }
    *out_id = (int64_t)val;
    return true;
}

typedef struct {
    size_t offset;
    size_t cap;
} VaultPasskeyFieldDesc;

static const VaultPasskeyFieldDesc PK_FIELDS[VAULT_PASSKEY_FIELD_COUNT] = {
    {offsetof(VaultPasskey, credential_id),     MAX_PK_ID_LEN},
    {offsetof(VaultPasskey, key_type),          MAX_PK_SHORT_LEN},
    {offsetof(VaultPasskey, key_algorithm),     MAX_PK_SHORT_LEN},
    {offsetof(VaultPasskey, key_curve),         MAX_PK_SHORT_LEN},
    {offsetof(VaultPasskey, key_value),         MAX_PK_KEYVAL_LEN},
    {offsetof(VaultPasskey, rp_id),             MAX_PK_FIELD_LEN},
    {offsetof(VaultPasskey, user_handle),       MAX_PK_FIELD_LEN},
    {offsetof(VaultPasskey, user_name),         MAX_PK_FIELD_LEN},
    {offsetof(VaultPasskey, counter),           MAX_PK_COUNTER_LEN},
    {offsetof(VaultPasskey, rp_name),           MAX_PK_FIELD_LEN},
    {offsetof(VaultPasskey, user_display_name), MAX_PK_FIELD_LEN},
    {offsetof(VaultPasskey, discoverable),      MAX_PK_BOOL_LEN},
    {offsetof(VaultPasskey, creation_date),     MAX_PK_DATE_LEN}
};

_Static_assert(sizeof(PK_FIELDS) / sizeof(PK_FIELDS[0]) == VAULT_PASSKEY_FIELD_COUNT,
               "PK_FIELDS count mismatch");

bool vault_passkey_field_meta(size_t index, size_t *out_offset, size_t *out_cap) {
    if (index >= VAULT_PASSKEY_FIELD_COUNT || !out_offset || !out_cap) {
        return false;
    }
    *out_offset = PK_FIELDS[index].offset;
    *out_cap = PK_FIELDS[index].cap;
    return true;
}

bool vault_passkey_is_valid(const VaultPasskey *pk) {
    if (!pk) {
        return false;
    }
    if (!pk->present) {
        return true;
    }
    for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
        const char *field = (const char *)pk + PK_FIELDS[i].offset;
        if (memchr(field, '\0', PK_FIELDS[i].cap) == NULL) {
            return false;
        }
        if (vault_str_has_ctrl(field)) {
            return false;
        }
    }
    return pk->credential_id[0] != '\0' &&
           pk->key_value[0] != '\0' &&
           pk->rp_id[0] != '\0';
}

void vault_passkey_format_summary(const VaultPasskey *pk, char *out, size_t cap) {
    if (!out || cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!pk || !pk->present) {
        return;
    }

    char alg_curve[MAX_PK_SHORT_LEN * 2U + 2U];
    if (pk->key_algorithm[0] != '\0' && pk->key_curve[0] != '\0') {
        snprintf(alg_curve, sizeof(alg_curve), "%s/%s", pk->key_algorithm, pk->key_curve);
    } else if (pk->key_algorithm[0] != '\0') {
        snprintf(alg_curve, sizeof(alg_curve), "%s", pk->key_algorithm);
    } else if (pk->key_curve[0] != '\0') {
        snprintf(alg_curve, sizeof(alg_curve), "%s", pk->key_curve);
    } else {
        alg_curve[0] = '\0';
    }

    const char *parts[3] = {pk->user_name, alg_curve, pk->creation_date};
    char details[MAX_PK_FIELD_LEN + sizeof(alg_curve) + MAX_PK_DATE_LEN + 8U];
    size_t d_off = 0;
    details[0] = '\0';
    for (size_t i = 0; i < 3U; i++) {
        if (parts[i][0] == '\0') {
            continue;
        }
        int n = snprintf(details + d_off,
                         sizeof(details) - d_off,
                         "%s%s",
                         (d_off > 0) ? ", " : "",
                         parts[i]);
        if (n > 0 && (size_t)n < sizeof(details) - d_off) {
            d_off += (size_t)n;
        }
    }

    if (details[0] != '\0') {
        (void)snprintf(out, cap, "%s (%s)", pk->rp_id, details);
    } else {
        (void)snprintf(out, cap, "%s", pk->rp_id);
    }
}

static bool text_field_valid(const char *s, size_t cap) {
    return s != NULL && memchr(s, '\0', cap) != NULL && !vault_str_has_ctrl(s);
}

bool vault_summary_is_valid(const VaultSummary *summary) {
    if (!summary) {
        return false;
    }
    return text_field_valid(summary->title, sizeof(summary->title)) &&
           text_field_valid(summary->username, sizeof(summary->username)) &&
           text_field_valid(summary->url, sizeof(summary->url)) &&
           text_field_valid(summary->folder, sizeof(summary->folder)) &&
           text_field_valid(summary->collection, sizeof(summary->collection));
}

bool vault_entry_is_valid(const VaultEntry *entry) {
    if (!entry) {
        return false;
    }
    return text_field_valid(entry->title, sizeof(entry->title)) &&
           text_field_valid(entry->username, sizeof(entry->username)) &&
           text_field_valid(entry->url, sizeof(entry->url)) &&
           text_field_valid(entry->folder, sizeof(entry->folder)) &&
           text_field_valid(entry->collection, sizeof(entry->collection)) &&
           text_field_valid(entry->password, sizeof(entry->password)) &&
           text_field_valid(entry->notes, sizeof(entry->notes)) &&
           text_field_valid(entry->totp, sizeof(entry->totp)) &&
           vault_passkey_is_valid(&entry->passkey);
}
