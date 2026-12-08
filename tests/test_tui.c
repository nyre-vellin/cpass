#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include "crypto.h"
#include "term.h"
#include "tui_util.h"
#include "vault.h"
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_TRUE(expr)                                                                   \
do {                                                                                    \
    if (!(expr)) {                                                                      \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);                 \
        abort();                                                                        \
    }                                                                                   \
} while (0)

static void test_framebuf_sanitization_and_width(void) {
    ASSERT_TRUE(crypto_init());

    FrameBuf fb;
    ASSERT_TRUE(fb_init(&fb));
    ASSERT_TRUE(fb.cap == 65536U);
    ASSERT_TRUE(fb.data != NULL);

    fb_begin_frame(&fb);
    ASSERT_TRUE(fb.len == 11U);
    ASSERT_TRUE(memcmp(fb.data, "\x1b[?2026h\x1b[H", 11U) == 0);

    fb.len = 0U;
    fb_move_to(&fb, -5, 0);
    fb_clear_eol(&fb);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(strcmp(fb.data, "\x1b[1;1H\x1b[K") == 0);

    /* Sanitize C0 ANSI escapes, C1 CSI (U+009B), BiDi U+202E / U+2066, invalid UTF-8 */
    fb.len = 0U;
    fb_append_sanitized(&fb, "A\x1b[31mB\r\n\t\x7f\xC2\x80\xC2\x9B\xE2\x80\xAE\xE2\x81\xA6\xFF\x80Z");
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(strchr(fb.data, '\x1b') == NULL);
    ASSERT_TRUE(strchr(fb.data, '\r') == NULL);
    ASSERT_TRUE(strchr(fb.data, '\n') == NULL);
    ASSERT_TRUE(strchr(fb.data, '\t') == NULL);
    ASSERT_TRUE(strstr(fb.data, "\xC2\x9B") == NULL);
    ASSERT_TRUE(strstr(fb.data, "\xE2\x80\xAE") == NULL);
    ASSERT_TRUE(strstr(fb.data, "\xE2\x81\xA6") == NULL);
    ASSERT_TRUE(strcmp(fb.data, "A?[31mB??????????Z") == 0);

    /* Exact width padding and truncation on ASCII */
    fb.len = 0U;
    fb_append_col(&fb, "git", 6U);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(strcmp(fb.data, "git   ") == 0);
    ASSERT_TRUE(fb_sanitized_width(fb.data) == 6U);

    fb.len = 0U;
    fb_append_col(&fb, "abcdefgh", 6U);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(strcmp(fb.data, "abc...") == 0);
    ASSERT_TRUE(fb_sanitized_width(fb.data) == 6U);

    fb.len = 0U;
    fb_append_col(&fb, "abcdef", 3U);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(strcmp(fb.data, "abc") == 0);

    fb.len = 0U;
    fb_append_col(&fb, "a", 0U);
    ASSERT_TRUE(fb.len == 0U);

    /* Multi-byte UTF-8 and wide CJK characters */
    size_t cjk_w = term_cp_width(0x65E5U, true);
    ASSERT_TRUE(cjk_w == 2U || cjk_w == 1U);

    fb.len = 0U;
    fb_append_col(&fb, "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E" "abc", 6U);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(fb_sanitized_width(fb.data) == 6U);
    if (cjk_w == 2U) {
        /* 2 + "..."(3) = 5 + 1 padding space = 6 */
        ASSERT_TRUE(strcmp(fb.data, "\xE6\x97\xA5... ") == 0);
    }

    /* 2-byte UTF-8 accent + 4-byte emoji never split mid-codepoint */
    fb.len = 0U;
    fb_append_col(&fb, "caf\xC3\xA9" "1234", 6U);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(strcmp(fb.data, "caf...") == 0);
    ASSERT_TRUE(fb_sanitized_width(fb.data) == 6U);

    fb.len = 0U;
    fb_append_col(&fb, "\xF0\x9F\x94\x91vault", 8U);
    fb.data[fb.len] = '\0';
    ASSERT_TRUE(fb_sanitized_width(fb.data) == 8U);

    /* Sanitized width of malicious string containing escape sequences */
    ASSERT_TRUE(fb_sanitized_width("\x1b[31mhi\xE2\x80\xAE") == 8U);

    /* Geometric growth beyond 64 KiB */
    ASSERT_TRUE(fb_reserve(&fb, 90000U));
    ASSERT_TRUE(fb.cap >= 90000U);

    fb_free(&fb);
    ASSERT_TRUE(fb.data == NULL && fb.cap == 0U && fb.len == 0U);

    printf("PASS: test_framebuf_sanitization_and_width\n");
}

static void assert_seq_kind(const uint8_t *buf, size_t len, TermKeyKind expected_kind, size_t expected_consumed) {
    TermKey k;
    size_t used = term_parse_key_seq(buf, len, &k);
    ASSERT_TRUE(used == expected_consumed);
    ASSERT_TRUE(k.kind == expected_kind);
}

static void test_term_parse_key_seq(void) {
    TermKey k;

    /* Empty/NULL handling */
    ASSERT_TRUE(term_parse_key_seq(NULL, 0U, &k) == 0U);
    ASSERT_TRUE(k.kind == KEY_NONE);
    ASSERT_TRUE(term_parse_key_seq((const uint8_t *)"a", 0U, &k) == 0U);
    ASSERT_TRUE(term_parse_key_seq((const uint8_t *)"a", 1U, NULL) == 0U);

    /* Printable ASCII */
    assert_seq_kind((const uint8_t *)"x", 1U, KEY_CHAR, 1U);
    (void)term_parse_key_seq((const uint8_t *)"x", 1U, &k);
    ASSERT_TRUE(k.utf8_len == 1U && k.utf8[0] == 'x' && k.cp == (uint32_t)'x');

    /* Multi-byte UTF-8 */
    const uint8_t utf8_2b[] = {0xC3U, 0xA9U}; /* U+00E9 */
    ASSERT_TRUE(term_parse_key_seq(utf8_2b, sizeof(utf8_2b), &k) == 2U);
    ASSERT_TRUE(k.kind == KEY_CHAR && k.utf8_len == 2U && k.cp == 0x00E9U);

    const uint8_t utf8_3b[] = {0xE6U, 0x97U, 0xA5U}; /* U+65E5 */
    ASSERT_TRUE(term_parse_key_seq(utf8_3b, sizeof(utf8_3b), &k) == 3U);
    ASSERT_TRUE(k.kind == KEY_CHAR && k.utf8_len == 3U && k.cp == 0x65E5U);

    const uint8_t utf8_4b[] = {0xF0U, 0x9FU, 0x94U, 0x91U}; /* U+1F511 */
    ASSERT_TRUE(term_parse_key_seq(utf8_4b, sizeof(utf8_4b), &k) == 4U);
    ASSERT_TRUE(k.kind == KEY_CHAR && k.utf8_len == 4U && k.cp == 0x1F511U);

    /* Disallowed UTF-8 codepoints (C1 CSI U+009B, BiDi U+202E) and invalid bytes */
    const uint8_t c1_csi[] = {0xC2U, 0x9BU};
    assert_seq_kind(c1_csi, sizeof(c1_csi), KEY_NONE, 2U);
    const uint8_t bidi_rlo[] = {0xE2U, 0x80U, 0xAEU};
    assert_seq_kind(bidi_rlo, sizeof(bidi_rlo), KEY_NONE, 3U);
    const uint8_t bad_ff[] = {0xFFU};
    assert_seq_kind(bad_ff, sizeof(bad_ff), KEY_NONE, 1U);
    const uint8_t trunc_3b[] = {0xE2U, 0x82U};
    assert_seq_kind(trunc_3b, sizeof(trunc_3b), KEY_NONE, 2U);

    /* Control combos & basic keys */
    assert_seq_kind((const uint8_t *)"\x03", 1U, KEY_CTRL_C, 1U);
    assert_seq_kind((const uint8_t *)"\x04", 1U, KEY_CTRL_D, 1U);
    assert_seq_kind((const uint8_t *)"\x07", 1U, KEY_CTRL_G, 1U);
    assert_seq_kind((const uint8_t *)"\x0c", 1U, KEY_CTRL_L, 1U);
    assert_seq_kind((const uint8_t *)"\x12", 1U, KEY_CTRL_R, 1U);
    assert_seq_kind((const uint8_t *)"\x13", 1U, KEY_CTRL_S, 1U);
    assert_seq_kind((const uint8_t *)"\x15", 1U, KEY_CTRL_U, 1U);
    assert_seq_kind((const uint8_t *)"\r", 1U, KEY_ENTER, 1U);
    assert_seq_kind((const uint8_t *)"\n", 1U, KEY_ENTER, 1U);
    assert_seq_kind((const uint8_t *)"\t", 1U, KEY_TAB, 1U);
    assert_seq_kind((const uint8_t *)"\x7f", 1U, KEY_BACKSPACE, 1U);
    assert_seq_kind((const uint8_t *)"\x08", 1U, KEY_BACKSPACE, 1U);

    /* Bare Esc and double Esc followed by CSI arrow */
    assert_seq_kind((const uint8_t *)"\x1b", 1U, KEY_ESC, 1U);
    const uint8_t dbl_esc_arrow[] = "\x1b\x1b[A";
    size_t off = 0U;
    size_t c1 = term_parse_key_seq(dbl_esc_arrow + off, 4U - off, &k);
    ASSERT_TRUE(c1 == 1U && k.kind == KEY_ESC);
    off += c1;
    size_t c2 = term_parse_key_seq(dbl_esc_arrow + off, 4U - off, &k);
    ASSERT_TRUE(c2 == 3U && k.kind == KEY_UP);

    /* CSI & SS3 navigation sequences */
    assert_seq_kind((const uint8_t *)"\x1b[A", 3U, KEY_UP, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[B", 3U, KEY_DOWN, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[C", 3U, KEY_RIGHT, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[D", 3U, KEY_LEFT, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[1;5A", 6U, KEY_UP, 6U);
    assert_seq_kind((const uint8_t *)"\x1b[H", 3U, KEY_HOME, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[F", 3U, KEY_END, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[Z", 3U, KEY_SHIFT_TAB, 3U);
    assert_seq_kind((const uint8_t *)"\x1b[1~", 4U, KEY_HOME, 4U);
    assert_seq_kind((const uint8_t *)"\x1b[7~", 4U, KEY_HOME, 4U);
    assert_seq_kind((const uint8_t *)"\x1b[4~", 4U, KEY_END, 4U);
    assert_seq_kind((const uint8_t *)"\x1b[8~", 4U, KEY_END, 4U);
    assert_seq_kind((const uint8_t *)"\x1b[5~", 4U, KEY_PGUP, 4U);
    assert_seq_kind((const uint8_t *)"\x1b[6~", 4U, KEY_PGDN, 4U);
    assert_seq_kind((const uint8_t *)"\x1bOA", 3U, KEY_UP, 3U);
    assert_seq_kind((const uint8_t *)"\x1bOB", 3U, KEY_DOWN, 3U);
    assert_seq_kind((const uint8_t *)"\x1bOC", 3U, KEY_RIGHT, 3U);
    assert_seq_kind((const uint8_t *)"\x1bOD", 3U, KEY_LEFT, 3U);
    assert_seq_kind((const uint8_t *)"\x1bOH", 3U, KEY_HOME, 3U);
    assert_seq_kind((const uint8_t *)"\x1bOF", 3U, KEY_END, 3U);

    /* Unrecognized or incomplete CSI sequences do not leak characters */
    assert_seq_kind((const uint8_t *)"\x1b[3~", 4U, KEY_NONE, 4U);
    assert_seq_kind((const uint8_t *)"\x1b[15~", 5U, KEY_NONE, 5U);
    assert_seq_kind((const uint8_t *)"\x1b[1;5", 5U, KEY_NONE, 5U);

    printf("PASS: test_term_parse_key_seq\n");
}

static void test_tui_summary_filter_and_helpers(void) {
    ASSERT_TRUE(tui_str_contains_ci("GitHub", ""));
    ASSERT_TRUE(tui_str_contains_ci("GitHub", NULL));
    ASSERT_TRUE(tui_str_contains_ci("GitHub", "gItH"));
    ASSERT_TRUE(!tui_str_contains_ci("GitHub", "gitlab"));
    ASSERT_TRUE(!tui_str_contains_ci(NULL, "git"));

    VaultSummary rows[4];
    memset(rows, 0, sizeof(rows));
    rows[0].id = 10;
    snprintf(rows[0].title, sizeof(rows[0].title), "AWS Console");
    snprintf(rows[0].username, sizeof(rows[0].username), "ops@corp.io");
    snprintf(rows[0].url, sizeof(rows[0].url), "https://console.aws.amazon.com");

    rows[1].id = 20;
    snprintf(rows[1].title, sizeof(rows[1].title), "GitHub");
    snprintf(rows[1].username, sizeof(rows[1].username), "alice@example.com");
    snprintf(rows[1].url, sizeof(rows[1].url), "https://github.com");

    rows[2].id = 30;
    snprintf(rows[2].title, sizeof(rows[2].title), "Mail");
    snprintf(rows[2].username, sizeof(rows[2].username), "bob@GitLab.ORG");
    snprintf(rows[2].url, sizeof(rows[2].url), "https://mail.example.net");

    rows[3].id = 40;
    snprintf(rows[3].title, sizeof(rows[3].title), "Bank");
    snprintf(rows[3].username, sizeof(rows[3].username), "checking");
    snprintf(rows[3].url, sizeof(rows[3].url), "https://my-git-mirror.local");

    size_t idx[4] = {99U, 99U, 99U, 99U};

    /* Empty filter returns all */
    ASSERT_TRUE(tui_filter_summaries(rows, 4U, "", idx) == 4U);
    ASSERT_TRUE(idx[0] == 0U && idx[1] == 1U && idx[2] == 2U && idx[3] == 3U);

    /* Filter across title, username, and url */
    ASSERT_TRUE(tui_filter_summaries(rows, 4U, "GIT", idx) == 3U);
    ASSERT_TRUE(idx[0] == 1U && idx[1] == 2U && idx[2] == 3U);

    ASSERT_TRUE(tui_filter_summaries(rows, 4U, "CORP.IO", idx) == 1U);
    ASSERT_TRUE(idx[0] == 0U);

    ASSERT_TRUE(tui_filter_summaries(rows, 4U, "amazon", idx) == 1U);
    ASSERT_TRUE(idx[0] == 0U);

    ASSERT_TRUE(tui_filter_summaries(rows, 4U, "nonexistent", idx) == 0U);
    ASSERT_TRUE(tui_filter_summaries(NULL, 0U, "git", idx) == 0U);

    /* UTF-8 codepoint counting */
    ASSERT_TRUE(tui_utf8_count_cps("abc\xC3\xA9\xF0\x9F\x94\x91", 9U) == 5U);

    /* TOTP period extraction */
    ASSERT_TRUE(tui_totp_extract_period("JBSWY3DPEHPK3PXP") == 30U);
    ASSERT_TRUE(tui_totp_extract_period("otpauth://totp/?secret=JBSW&PERIOD=60&digits=6") == 60U);
    ASSERT_TRUE(tui_totp_extract_period("otpauth://totp/?secret=JBSW&period=15") == 15U);
    ASSERT_TRUE(tui_totp_extract_period("otpauth://totp/?secret=JBSW&period=5") == 30U);
    ASSERT_TRUE(tui_totp_extract_period("otpauth://totp/?secret=JBSW&period=200") == 30U);

    /* Selection clamping and preferred-ID tracking */
    size_t match_cnt = tui_filter_summaries(rows, 4U, "git", idx);
    ASSERT_TRUE(match_cnt == 3U);
    ASSERT_TRUE(tui_clamp_selection(0U, match_cnt, rows, idx, 30) == 1U);
    ASSERT_TRUE(tui_clamp_selection(2U, match_cnt, rows, idx, 999) == 2U);
    ASSERT_TRUE(tui_clamp_selection(5U, match_cnt, rows, idx, 0) == 2U);
    ASSERT_TRUE(tui_clamp_selection(3U, 0U, rows, idx, 10) == 0U);

    printf("PASS: test_tui_summary_filter_and_helpers\n");
}

int main(void) {
    if (!setlocale(LC_CTYPE, "C.UTF-8")) {
        (void)setlocale(LC_CTYPE, "");
    }

    test_framebuf_sanitization_and_width();
    test_term_parse_key_seq();
    test_tui_summary_filter_and_helpers();
    printf("ALL TUI TESTS PASSED\n");
    return 0;
}
