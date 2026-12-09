#include "crypto.h"
#include "term.h"
#include "tui_util.h"
#include "vault.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void assert_no_ctrl_or_esc(const char *buf, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        unsigned char uc = (unsigned char)buf[i];
        if (uc == 0x1BU || uc < 0x20U || uc == 0x7FU) {
            abort();
        }
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    if (!crypto_init()) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t pos = 0U;
    while (pos < size) {
        TermKey key;
        size_t consumed = term_parse_key_seq(data + pos, size - pos, &key);
        if (consumed == 0U || consumed > size - pos) {
            abort();
        }
        if (key.kind == KEY_CHAR) {
            if (key.utf8_len == 0U || key.utf8_len > 4U || vault_is_disallowed_cp(key.cp)) {
                abort();
            }
        }
        pos += consumed;
    }

    char text[4097];
    size_t n = (size < sizeof(text) - 1U) ? size : (sizeof(text) - 1U);
    if (n > 0U && data) {
        memcpy(text, data, n);
    }
    text[n] = '\0';

    FrameBuf fb;
    if (!fb_init(&fb)) {
        abort();
    }

    fb_append_sanitized(&fb, text);
    if (fb.error) {
        abort();
    }
    assert_no_ctrl_or_esc(fb.data, fb.len);

    static const size_t widths[] = {0U, 1U, 3U, 12U, 80U};
    for (size_t i = 0U; i < sizeof(widths) / sizeof(widths[0]); i++) {
        fb.len = 0U;
        fb.error = false;
        fb_append_col(&fb, text, widths[i]);
        if (fb.error) {
            abort();
        }
        assert_no_ctrl_or_esc(fb.data, fb.len);
    }

    static const size_t wrap_widths[] = {1U, 3U, 12U, 40U};
    for (size_t i = 0U; i < sizeof(wrap_widths) / sizeof(wrap_widths[0]); i++) {
        size_t off = 0U;
        for (size_t line = 0U; text[off] != '\0'; line++) {
            size_t prev = off;
            size_t end = off;
            bool ellipsis = false;
            bool is_last = (line >= 7U);
            if (!tui_wrap_next_line(text, &off, wrap_widths[i], is_last, &end, &ellipsis)) {
                break;
            }
            if (off <= prev) {
                abort();
            }
            if (is_last) {
                break;
            }
        }
    }

    fb_free(&fb);
    return 0;
}
