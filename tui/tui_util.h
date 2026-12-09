#ifndef TUI_UTIL_H
#define TUI_UTIL_H

#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Case-insensitive ASCII substring search */
bool tui_str_contains_ci(const char *haystack, const char *needle);

/* Zero-allocation in-memory VaultSummary filter into preallocated out_idx */
size_t tui_filter_summaries(const VaultSummary *entries,
                            size_t count,
                            const char *query,
                            size_t *out_idx);

/* Counts UTF-8 codepoints in a byte slice */
size_t tui_utf8_count_cps(const char *buf, size_t len);

/* Extracts TOTP period (15..120s, default 30) from secret/otpauth spec */
uint32_t tui_totp_extract_period(const char *totp_spec);

/* Chooses safe selected index after cache refresh */
size_t tui_clamp_selection(size_t prev_sel,
                           size_t filtered_count,
                           const VaultSummary *entries,
                           const size_t *filtered_idx,
                           int64_t prefer_id);

/* Computes next wrapped display-column segment of s starting at *io_off.
 * Returns true if a segment was produced (advancing *io_off); sets *out_end
 * to the exclusive byte end of the rendered slice and *out_ellipsis if
 * truncated on the final visible row. */
bool tui_wrap_next_line(const char *s,
                        size_t *io_off,
                        size_t max_cols,
                        bool is_last_row,
                        size_t *out_end,
                        bool *out_ellipsis);

#endif /* TUI_UTIL_H */
