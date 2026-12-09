#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include "term.h"
#include "crypto.h"
#include "tui_util.h"
#include "vault.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

#define FB_INITIAL_CAP    65536U
#define ESC_TIMEOUT_MS    15
#define CSI_MAX_SEQ_LEN   31U

static bool    g_has_pushback = false;
static uint8_t g_pushback_byte = 0U;

static bool write_all_retry(int fd, const char *buf, size_t len) {
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, 50);
                if (prc < 0 && errno != EINTR) {
                    return false;
                }
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

static void fill_term_sigset(sigset_t *set) {
    sigemptyset(set);
    sigaddset(set, SIGINT);
    sigaddset(set, SIGTERM);
    sigaddset(set, SIGHUP);
}

static int tcgetattr_retry(int fd, struct termios *t) {
    int rc;
    do {
        rc = tcgetattr(fd, t);
    } while (rc != 0 && errno == EINTR);
    return rc;
}

static int tcsetattr_retry(int fd, int actions, const struct termios *t) {
    int rc;
    do {
        rc = tcsetattr(fd, actions, t);
    } while (rc != 0 && errno == EINTR);
    return rc;
}

bool term_get_size(int *out_rows, int *out_cols) {
    int rows = 24;
    int cols = 80;
    bool ok = false;

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        rows = (int)ws.ws_row;
        cols = (int)ws.ws_col;
        ok = true;
    }

    if (out_rows) {
        *out_rows = rows;
    }
    if (out_cols) {
        *out_cols = cols;
    }
    return ok;
}

bool term_enter(TermState *ts) {
    if (!ts) {
        return false;
    }
    memset(ts, 0, sizeof(*ts));

    if (isatty(STDIN_FILENO) != 1 || isatty(STDOUT_FILENO) != 1) {
        return false;
    }

    sigset_t block_set;
    sigset_t old_set;
    fill_term_sigset(&block_set);
    if (sigprocmask(SIG_BLOCK, &block_set, &old_set) != 0) {
        return false;
    }

    if (tcgetattr_retry(STDIN_FILENO, &ts->orig_termios) != 0) {
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return false;
    }

    struct termios raw = ts->orig_termios;
    raw.c_iflag &= ~(tcflag_t)(IXON | ICRNL | INLCR | IGNCR | ISTRIP | BRKINT | INPCK);
    raw.c_oflag &= ~(tcflag_t)(OPOST);
    raw.c_lflag &= ~(tcflag_t)(ECHO | ICANON | ISIG | IEXTEN);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr_retry(STDIN_FILENO, TCSAFLUSH, &raw) != 0) {
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return false;
    }

    static const char enter_seq[] = "\x1b[?1049h\x1b[?25l";
    if (!write_all_retry(STDOUT_FILENO, enter_seq, sizeof(enter_seq) - 1U)) {
        (void)tcsetattr_retry(STDIN_FILENO, TCSAFLUSH, &ts->orig_termios);
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        return false;
    }

    ts->active = true;
    g_has_pushback = false;
    (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
    (void)term_get_size(&ts->rows, &ts->cols);
    return true;
}

void term_leave(TermState *ts) {
    if (!ts || !ts->active) {
        return;
    }
    ts->active = false;

    sigset_t block_set;
    sigset_t old_set;
    fill_term_sigset(&block_set);
    (void)sigprocmask(SIG_BLOCK, &block_set, &old_set);

    static const char leave_seq[] = "\x1b[0m\x1b[?25h\x1b[?1049l";
    (void)write_all_retry(STDOUT_FILENO, leave_seq, sizeof(leave_seq) - 1U);
    (void)tcsetattr_retry(STDIN_FILENO, TCSAFLUSH, &ts->orig_termios);
    (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
}

bool fb_init(FrameBuf *fb) {
    if (!fb) {
        return false;
    }
    fb->data = malloc(FB_INITIAL_CAP);
    if (!fb->data) {
        fb->len = 0U;
        fb->cap = 0U;
        fb->error = true;
        return false;
    }
    fb->len = 0U;
    fb->cap = FB_INITIAL_CAP;
    fb->error = false;
    return true;
}

bool fb_reserve(FrameBuf *fb, size_t extra) {
    if (!fb || fb->error) {
        return false;
    }
    if (extra > SIZE_MAX - fb->len) {
        fb->error = true;
        return false;
    }
    size_t needed = fb->len + extra;
    if (needed <= fb->cap) {
        return true;
    }

    size_t new_cap = (fb->cap > 0U) ? fb->cap : FB_INITIAL_CAP;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }

    char *next = malloc(new_cap);
    if (!next) {
        fb->error = true;
        return false;
    }
    if (fb->data && fb->len > 0U) {
        memcpy(next, fb->data, fb->len);
    }
    if (fb->data) {
        crypto_wipe(fb->data, fb->cap);
        free(fb->data);
    }
    fb->data = next;
    fb->cap = new_cap;
    return true;
}

void fb_free(FrameBuf *fb) {
    if (!fb) {
        return;
    }
    if (fb->data) {
        crypto_wipe(fb->data, fb->cap);
        free(fb->data);
    }
    fb->data = NULL;
    fb->len = 0U;
    fb->cap = 0U;
    fb->error = false;
}

void fb_begin_frame(FrameBuf *fb) {
    if (!fb) {
        return;
    }
    fb->len = 0U;
    fb->error = (fb->data == NULL);
    fb_append_str(fb, "\x1b[?2026h\x1b[H");
}

bool fb_end_and_flush(FrameBuf *fb) {
    if (!fb || fb->error) {
        return false;
    }
    fb_append_str(fb, "\x1b[0m\x1b[?2026l");
    if (fb->error) {
        return false;
    }
    bool ok = write_all_retry(STDOUT_FILENO, fb->data, fb->len);
    crypto_wipe(fb->data, fb->len);
    fb->len = 0U;
    return ok;
}

void fb_append_bytes(FrameBuf *fb, const char *bytes, size_t n) {
    if (!fb || n == 0U || !bytes) {
        return;
    }
    if (!fb_reserve(fb, n)) {
        return;
    }
    memcpy(fb->data + fb->len, bytes, n);
    fb->len += n;
}

void fb_append_str(FrameBuf *fb, const char *s) {
    if (!s) {
        return;
    }
    fb_append_bytes(fb, s, strlen(s));
}

void fb_append_char(FrameBuf *fb, char c) {
    if (!fb) {
        return;
    }
    if (!fb_reserve(fb, 1U)) {
        return;
    }
    fb->data[fb->len++] = c;
}

void fb_append_repeat(FrameBuf *fb, char c, size_t count) {
    if (!fb || count == 0U) {
        return;
    }
    if (!fb_reserve(fb, count)) {
        return;
    }
    memset(fb->data + fb->len, (unsigned char)c, count);
    fb->len += count;
}

void fb_move_to(FrameBuf *fb, int row, int col) {
    int r = (row < 1) ? 1 : row;
    int c = (col < 1) ? 1 : col;
    char seq[32];
    int n = snprintf(seq, sizeof(seq), "\x1b[%d;%dH", r, c);
    if (n > 0 && (size_t)n < sizeof(seq)) {
        fb_append_bytes(fb, seq, (size_t)n);
    }
}

void fb_clear_eol(FrameBuf *fb) {
    fb_append_str(fb, "\x1b[K");
}

size_t term_cp_width(uint32_t cp, bool valid) {
    if (!valid || vault_is_disallowed_cp(cp)) {
        return 1U;
    }
    if (cp >= 0x20U && cp <= 0x7EU) {
        return 1U;
    }
    int w = wcwidth((wchar_t)cp);
    if (w >= 0) {
        return (size_t)w;
    }
    return 1U;
}

size_t fb_sanitized_width(const char *s) {
    if (!s) {
        return 0U;
    }
    size_t off = 0U;
    size_t total = 0U;
    uint32_t cp = 0U;
    bool valid = false;

    while (vault_utf8_next_cp(s, &off, &cp, &valid)) {
        total += term_cp_width(cp, valid);
    }
    return total;
}

void fb_append_sanitized(FrameBuf *fb, const char *s) {
    if (!fb || !s) {
        return;
    }
    size_t off = 0U;
    uint32_t cp = 0U;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            fb_append_char(fb, '?');
        } else {
            fb_append_bytes(fb, s + prev, off - prev);
        }
    }
}

size_t fb_append_sanitized_trunc(FrameBuf *fb, const char *s, size_t max_cols) {
    if (!fb || max_cols == 0U) {
        return 0U;
    }
    if (!s) {
        s = "";
    }

    size_t total_cols = fb_sanitized_width(s);
    if (total_cols <= max_cols) {
        fb_append_sanitized(fb, s);
        return total_cols;
    }

    size_t limit = (max_cols > 3U) ? (max_cols - 3U) : max_cols;
    size_t off = 0U;
    size_t used = 0U;
    uint32_t cp = 0U;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        size_t w = term_cp_width(cp, valid);
        if (used + w > limit) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            fb_append_char(fb, '?');
        } else {
            fb_append_bytes(fb, s + prev, off - prev);
        }
        used += w;
    }

    if (max_cols > 3U) {
        fb_append_str(fb, "...");
        used += 3U;
    }
    return used;
}

void fb_append_col(FrameBuf *fb, const char *s, size_t max_cols) {
    if (!fb || max_cols == 0U) {
        return;
    }
    size_t used = fb_append_sanitized_trunc(fb, s, max_cols);
    if (used < max_cols) {
        fb_append_repeat(fb, ' ', max_cols - used);
    }
}

static void fb_append_sanitized_slice(FrameBuf *fb, const char *s, size_t start, size_t end) {
    size_t off = start;
    uint32_t cp = 0U;
    bool valid = false;

    while (off < end) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        if (off > end) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            fb_append_char(fb, '?');
        } else {
            fb_append_bytes(fb, s + prev, off - prev);
        }
    }
}

void fb_draw_wrapped_field(FrameBuf *fb,
                           int *io_row,
                           int max_row,
                           int pane_left_col,
                           int pane_width,
                           const char *label,
                           const char *value,
                           const char *value_style) {
    if (!fb || !io_row || *io_row >= max_row || pane_width <= 2) {
        return;
    }

    const char *lbl = label ? label : "";
    const char *val = (value && value[0] != '\0') ? value : "(none)";
    size_t label_w = fb_sanitized_width(lbl);

    fb_move_to(fb, *io_row, pane_left_col);
    fb_append_str(fb, "\x1b[2m");
    size_t lused = fb_append_sanitized_trunc(fb, lbl, (size_t)pane_width);
    fb_append_str(fb, "\x1b[0m");

    if ((int)lused >= pane_width || (int)label_w >= pane_width) {
        fb_clear_eol(fb);
        (*io_row)++;
        return;
    }

    size_t val_w = (size_t)(pane_width - (int)label_w);
    size_t off = 0U;
    bool has_style = (value_style != NULL && value_style[0] != '\0');
    bool first_line = true;

    while (val[off] != '\0' && *io_row < max_row) {
        size_t seg_start = off;
        size_t seg_end = off;
        bool ellipsis = false;
        bool is_last = (*io_row + 1 >= max_row);

        if (!tui_wrap_next_line(val, &off, val_w, is_last, &seg_end, &ellipsis)) {
            break;
        }
        if (!first_line) {
            fb_move_to(fb, *io_row, pane_left_col + (int)label_w);
        }
        if (has_style) {
            fb_append_str(fb, value_style);
        }
        fb_append_sanitized_slice(fb, val, seg_start, seg_end);
        if (ellipsis) {
            fb_append_str(fb, "...");
        }
        if (has_style) {
            fb_append_str(fb, "\x1b[0m");
        }
        fb_clear_eol(fb);
        (*io_row)++;
        first_line = false;
    }
}

static int64_t monotonic_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * INT64_C(1000) + (int64_t)(ts.tv_nsec / 1000000L);
}

/* Returns: 1 on byte read, 0 on timeout, -2 on EOF, -1 on error */
static int read_byte_timeout(uint8_t *out_byte, int timeout_ms) {
    if (g_has_pushback) {
        *out_byte = g_pushback_byte;
        g_has_pushback = false;
        return 1;
    }
    int64_t deadline = monotonic_ms_now() + (int64_t)timeout_ms;

    for (;;) {
        int64_t rem64 = deadline - monotonic_ms_now();
        int rem = (rem64 <= 0) ? 0 : (rem64 > (int64_t)INT_MAX ? INT_MAX : (int)rem64);

        struct pollfd pfd;
        pfd.fd = STDIN_FILENO;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, rem);
        if (prc < 0) {
            if (errno == EINTR) {
                if (rem <= 0) {
                    return 0;
                }
                continue;
            }
            return -1;
        }
        if (prc == 0) {
            return 0;
        }
        if (pfd.revents & POLLIN) {
            ssize_t n = read(STDIN_FILENO, out_byte, 1U);
            if (n == 1) {
                return 1;
            }
            if (n == 0) {
                return -2;
            }
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                if (rem <= 0) {
                    return 0;
                }
                continue;
            }
            return -1;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            return -2;
        }
        return 0;
    }
}

static TermKeyKind decode_csi_tilde(const char *params, size_t len) {
    unsigned int val = 0U;
    bool have_digit = false;

    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)params[i];
        if (c >= '0' && c <= '9') {
            have_digit = true;
            if (val <= 1000U) {
                val = val * 10U + (unsigned int)(c - '0');
            }
        } else {
            break;
        }
    }

    if (!have_digit) {
        return KEY_NONE;
    }
    switch (val) {
    case 1U:
    case 7U:
        return KEY_HOME;
    case 4U:
    case 8U:
        return KEY_END;
    case 5U:
        return KEY_PGUP;
    case 6U:
        return KEY_PGDN;
    default:
        return KEY_NONE;
    }
}

size_t term_parse_key_seq(const uint8_t *buf, size_t len, TermKey *out_key) {
    if (!out_key) {
        return 0U;
    }
    memset(out_key, 0, sizeof(*out_key));
    out_key->kind = KEY_NONE;

    if (!buf || len == 0U) {
        return 0U;
    }

    uint8_t b0 = buf[0];
    switch (b0) {
    case 0x03U:
        out_key->kind = KEY_CTRL_C;
        return 1U;
    case 0x04U:
        out_key->kind = KEY_CTRL_D;
        return 1U;
    case 0x07U:
        out_key->kind = KEY_CTRL_G;
        return 1U;
    case 0x0CU:
        out_key->kind = KEY_CTRL_L;
        return 1U;
    case 0x12U:
        out_key->kind = KEY_CTRL_R;
        return 1U;
    case 0x13U:
        out_key->kind = KEY_CTRL_S;
        return 1U;
    case 0x15U:
        out_key->kind = KEY_CTRL_U;
        return 1U;
    case 0x0DU:
    case 0x0AU:
        out_key->kind = KEY_ENTER;
        return 1U;
    case 0x09U:
        out_key->kind = KEY_TAB;
        return 1U;
    case 0x7FU:
    case 0x08U:
        out_key->kind = KEY_BACKSPACE;
        return 1U;
    case 0x1BU:
        if (len == 1U) {
            out_key->kind = KEY_ESC;
            return 1U;
        }
        if (buf[1] == '[') {
            size_t limit = len;
            if (limit > 2U + CSI_MAX_SEQ_LEN) {
                limit = 2U + CSI_MAX_SEQ_LEN;
            }
            for (size_t i = 2U; i < limit; i++) {
                uint8_t ch = buf[i];
                if (ch >= 0x40U && ch <= 0x7EU) {
                    switch (ch) {
                    case 'A':
                        out_key->kind = KEY_UP;
                        break;
                    case 'B':
                        out_key->kind = KEY_DOWN;
                        break;
                    case 'C':
                        out_key->kind = KEY_RIGHT;
                        break;
                    case 'D':
                        out_key->kind = KEY_LEFT;
                        break;
                    case 'H':
                        out_key->kind = KEY_HOME;
                        break;
                    case 'F':
                        out_key->kind = KEY_END;
                        break;
                    case 'Z':
                        out_key->kind = KEY_SHIFT_TAB;
                        break;
                    case '~':
                        out_key->kind = decode_csi_tilde((const char *)(buf + 2U), i - 2U);
                        break;
                    default:
                        out_key->kind = KEY_NONE;
                        break;
                    }
                    return i + 1U;
                }
            }
            out_key->kind = KEY_NONE;
            return limit;
        }
        if (buf[1] == 'O') {
            if (len < 3U) {
                out_key->kind = KEY_NONE;
                return len;
            }
            switch (buf[2]) {
            case 'A':
                out_key->kind = KEY_UP;
                break;
            case 'B':
                out_key->kind = KEY_DOWN;
                break;
            case 'C':
                out_key->kind = KEY_RIGHT;
                break;
            case 'D':
                out_key->kind = KEY_LEFT;
                break;
            case 'H':
                out_key->kind = KEY_HOME;
                break;
            case 'F':
                out_key->kind = KEY_END;
                break;
            default:
                out_key->kind = KEY_NONE;
                break;
            }
            return 3U;
        }
        if (buf[1] == 0x1BU) {
            out_key->kind = KEY_ESC;
            return 1U;
        }
        out_key->kind = KEY_NONE;
        return 2U;
    default:
        break;
    }

    if (b0 < 0x20U) {
        out_key->kind = KEY_NONE;
        return 1U;
    }
    if (b0 <= 0x7EU) {
        out_key->kind = KEY_CHAR;
        out_key->utf8[0] = (char)b0;
        out_key->utf8[1] = '\0';
        out_key->utf8_len = 1U;
        out_key->cp = (uint32_t)b0;
        return 1U;
    }

    size_t expected = 0U;
    if ((b0 & 0xE0U) == 0xC0U && b0 >= 0xC2U) {
        expected = 2U;
    } else if ((b0 & 0xF0U) == 0xE0U) {
        expected = 3U;
    } else if ((b0 & 0xF8U) == 0xF0U && b0 <= 0xF4U) {
        expected = 4U;
    } else {
        out_key->kind = KEY_NONE;
        return 1U;
    }

    if (len < expected) {
        out_key->kind = KEY_NONE;
        return len;
    }

    char tmp[5];
    memset(tmp, 0, sizeof(tmp));
    tmp[0] = (char)b0;
    for (size_t i = 1U; i < expected; i++) {
        if ((buf[i] & 0xC0U) != 0x80U) {
            out_key->kind = KEY_NONE;
            return 1U;
        }
        tmp[i] = (char)buf[i];
    }

    size_t off = 0U;
    uint32_t cp = 0U;
    bool valid = false;
    if (vault_utf8_next_cp(tmp, &off, &cp, &valid) && valid && off == expected) {
        if (!vault_is_disallowed_cp(cp)) {
            out_key->kind = KEY_CHAR;
            memcpy(out_key->utf8, tmp, expected + 1U);
            out_key->utf8_len = expected;
            out_key->cp = cp;
        }
        return expected;
    }

    out_key->kind = KEY_NONE;
    return 1U;
}

TermReadStatus term_read_key(TermKey *out_key) {
    if (!out_key) {
        return TERM_READ_ERROR;
    }
    memset(out_key, 0, sizeof(*out_key));
    out_key->kind = KEY_NONE;

    uint8_t b0 = 0U;
    ssize_t n = 0;
    if (g_has_pushback) {
        b0 = g_pushback_byte;
        g_has_pushback = false;
        n = 1;
    } else {
        n = read(STDIN_FILENO, &b0, 1U);
    }
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return TERM_READ_NONE;
        }
        return TERM_READ_ERROR;
    }
    if (n == 0) {
        struct pollfd pfd;
        pfd.fd = STDIN_FILENO;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 0);
        if (prc > 0) {
            if (pfd.revents & POLLIN) {
                n = read(STDIN_FILENO, &b0, 1U);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        return TERM_READ_NONE;
                    }
                    return TERM_READ_ERROR;
                }
                if (n == 0) {
                    return TERM_READ_EOF;
                }
            } else if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
                return TERM_READ_EOF;
            } else {
                return TERM_READ_NONE;
            }
        } else {
            return TERM_READ_NONE;
        }
    }

    uint8_t seq[2U + CSI_MAX_SEQ_LEN + 2U];
    size_t slen = 0U;
    seq[slen++] = b0;

    if (b0 == 0x1BU) {
        uint8_t b1 = 0U;
        if (read_byte_timeout(&b1, ESC_TIMEOUT_MS) > 0) {
            if (b1 == 0x1BU) {
                g_pushback_byte = b1;
                g_has_pushback = true;
            } else if (b1 == '[') {
                seq[slen++] = b1;
                while (slen < 2U + CSI_MAX_SEQ_LEN) {
                    uint8_t ch = 0U;
                    if (read_byte_timeout(&ch, ESC_TIMEOUT_MS) <= 0) {
                        break;
                    }
                    seq[slen++] = ch;
                    if (ch >= 0x40U && ch <= 0x7EU) {
                        break;
                    }
                }
            } else if (b1 == 'O') {
                seq[slen++] = b1;
                uint8_t b2 = 0U;
                if (read_byte_timeout(&b2, ESC_TIMEOUT_MS) > 0) {
                    seq[slen++] = b2;
                }
            } else {
                seq[slen++] = b1;
            }
        }
    } else if (b0 >= 0x80U) {
        size_t expected = 0U;
        if ((b0 & 0xE0U) == 0xC0U && b0 >= 0xC2U) {
            expected = 2U;
        } else if ((b0 & 0xF0U) == 0xE0U) {
            expected = 3U;
        } else if ((b0 & 0xF8U) == 0xF0U && b0 <= 0xF4U) {
            expected = 4U;
        }
        for (size_t i = 1U; i < expected; i++) {
            uint8_t bi = 0U;
            if (read_byte_timeout(&bi, ESC_TIMEOUT_MS) <= 0) {
                break;
            }
            seq[slen++] = bi;
            if ((bi & 0xC0U) != 0x80U) {
                break;
            }
        }
    }

    (void)term_parse_key_seq(seq, slen, out_key);
    return TERM_READ_OK;
}
