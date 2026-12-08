#include "vault.h"
#include <errno.h>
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
