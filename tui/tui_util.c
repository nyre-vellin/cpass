#include "tui_util.h"
#include "term.h"
#include <string.h>

static unsigned char ascii_tolower_uc(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

bool tui_str_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') {
        return true;
    }
    if (!haystack) {
        return false;
    }

    for (size_t i = 0U; haystack[i] != '\0'; i++) {
        size_t j = 0U;
        while (needle[j] != '\0' && haystack[i + j] != '\0') {
            if (ascii_tolower_uc((unsigned char)haystack[i + j]) !=
                ascii_tolower_uc((unsigned char)needle[j])) {
                break;
            }
            j++;
        }
        if (needle[j] == '\0') {
            return true;
        }
        if (haystack[i + j] == '\0') {
            return false;
        }
    }
    return false;
}

size_t tui_filter_summaries(const VaultSummary *entries,
                            size_t count,
                            const char *query,
                            size_t *out_idx) {
    if (!entries || count == 0U || !out_idx) {
        return 0U;
    }

    size_t matched = 0U;
    bool has_query = (query != NULL && query[0] != '\0');
    for (size_t i = 0U; i < count; i++) {
        const VaultSummary *e = &entries[i];
        if (!has_query ||
            tui_str_contains_ci(e->title, query) ||
            tui_str_contains_ci(e->username, query) ||
            tui_str_contains_ci(e->url, query) ||
            tui_str_contains_ci(e->folder, query) ||
            tui_str_contains_ci(e->collection, query)) {
            out_idx[matched++] = i;
        }
    }
    return matched;
}

size_t tui_utf8_count_cps(const char *buf, size_t len) {
    if (!buf) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < len; i++) {
        if (((unsigned char)buf[i] & 0xC0U) != 0x80U) {
            count++;
        }
    }
    return count;
}

uint32_t tui_totp_extract_period(const char *totp_spec) {
    if (!totp_spec) {
        return 30U;
    }
    const char *q = strchr(totp_spec, '?');
    if (!q) {
        return 30U;
    }
    const char *p = q + 1;
    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len > 7U &&
            ascii_tolower_uc((unsigned char)p[0]) == 'p' &&
            ascii_tolower_uc((unsigned char)p[1]) == 'e' &&
            ascii_tolower_uc((unsigned char)p[2]) == 'r' &&
            ascii_tolower_uc((unsigned char)p[3]) == 'i' &&
            ascii_tolower_uc((unsigned char)p[4]) == 'o' &&
            ascii_tolower_uc((unsigned char)p[5]) == 'd' &&
            p[6] == '=') {
            uint32_t per = 0U;
            bool ok = true;
            for (size_t i = 7U; i < seg_len; i++) {
                if (p[i] < '0' || p[i] > '9' || per > 1000U) {
                    ok = false;
                    break;
                }
                per = per * 10U + (uint32_t)(p[i] - '0');
            }
            if (ok && per >= 15U && per <= 120U) {
                return per;
            }
        }
        if (!amp) {
            break;
        }
        p = amp + 1;
    }
    return 30U;
}

size_t tui_clamp_selection(size_t prev_sel,
                           size_t filtered_count,
                           const VaultSummary *entries,
                           const size_t *filtered_idx,
                           int64_t prefer_id) {
    if (filtered_count == 0U) {
        return 0U;
    }
    if (prefer_id > 0 && entries && filtered_idx) {
        for (size_t i = 0U; i < filtered_count; i++) {
            if (entries[filtered_idx[i]].id == prefer_id) {
                return i;
            }
        }
    }
    return (prev_sel < filtered_count) ? prev_sel : (filtered_count - 1U);
}

bool tui_wrap_next_line(const char *s,
                        size_t *io_off,
                        size_t max_cols,
                        bool is_last_row,
                        size_t *out_end,
                        bool *out_ellipsis) {
    if (!s || !io_off || !out_end || !out_ellipsis || max_cols == 0U) {
        return false;
    }
    size_t start = *io_off;
    if (s[start] == '\0') {
        return false;
    }

    *out_ellipsis = false;
    size_t scan = start;
    size_t used = 0U;
    uint32_t cp = 0U;
    bool valid = false;

    while (true) {
        size_t prev = scan;
        if (!vault_utf8_next_cp(s, &scan, &cp, &valid)) {
            *out_end = prev;
            *io_off = prev;
            return true;
        }
        size_t w = term_cp_width(cp, valid);
        if (used + w > max_cols) {
            if (!is_last_row) {
                if (prev == start) {
                    /* Single wide codepoint wider than max_cols: emit '?' replacement advance */
                    *out_end = scan;
                    *io_off = scan;
                    return true;
                }
                *out_end = prev;
                *io_off = prev;
                return true;
            }

            /* Final visible row with overflow: reserve 3 columns for "..." when possible */
            size_t limit = (max_cols > 3U) ? (max_cols - 3U) : max_cols;
            size_t tscan = start;
            size_t tused = 0U;
            size_t tend = start;
            while (true) {
                size_t tprev = tscan;
                if (!vault_utf8_next_cp(s, &tscan, &cp, &valid)) {
                    tend = tprev;
                    break;
                }
                size_t tw = term_cp_width(cp, valid);
                if (tused + tw > limit) {
                    tend = tprev;
                    break;
                }
                tused += tw;
                tend = tscan;
            }
            *out_end = tend;
            *out_ellipsis = (max_cols > 3U);
            while (s[scan] != '\0') {
                scan++;
            }
            *io_off = scan;
            return true;
        }
        used += w;
    }
}
