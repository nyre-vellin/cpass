#ifndef TERM_H
#define TERM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <termios.h>

/* Raw terminal and alternate-screen lifecycle state */
typedef struct {
    struct termios orig_termios;
    bool           active;
    int            rows;
    int            cols;
} TermState;

bool term_enter(TermState *ts);
void term_leave(TermState *ts);
bool term_get_size(int *out_rows, int *out_cols);

/* Preallocated single-syscall ANSI frame buffer */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   error;
} FrameBuf;

bool fb_init(FrameBuf *fb);
bool fb_reserve(FrameBuf *fb, size_t extra);
void fb_free(FrameBuf *fb);
void fb_begin_frame(FrameBuf *fb);
bool fb_end_and_flush(FrameBuf *fb);

void fb_append_bytes(FrameBuf *fb, const char *bytes, size_t n);
void fb_append_str(FrameBuf *fb, const char *s);
void fb_append_char(FrameBuf *fb, char c);
void fb_append_repeat(FrameBuf *fb, char c, size_t count);
void fb_move_to(FrameBuf *fb, int row, int col);
void fb_clear_eol(FrameBuf *fb);

/* Terminal-safe UTF-8 sanitization and column alignment */
size_t term_cp_width(uint32_t cp, bool valid);
size_t fb_sanitized_width(const char *s);
void   fb_append_sanitized(FrameBuf *fb, const char *s);
size_t fb_append_sanitized_trunc(FrameBuf *fb, const char *s, size_t max_cols);
void   fb_append_col(FrameBuf *fb, const char *s, size_t max_cols);
void   fb_draw_wrapped_field(FrameBuf *fb,
                             int *io_row,
                             int max_row,
                             int pane_left_col,
                             int pane_width,
                             const char *label,
                             const char *value,
                             const char *value_style);

/* Non-blocking terminal key decoder */
typedef enum {
    KEY_NONE = 0,
    KEY_CHAR,
    KEY_ENTER,
    KEY_ESC,
    KEY_BACKSPACE,
    KEY_TAB,
    KEY_SHIFT_TAB,
    KEY_UP,
    KEY_DOWN,
    KEY_LEFT,
    KEY_RIGHT,
    KEY_HOME,
    KEY_END,
    KEY_PGUP,
    KEY_PGDN,
    KEY_CTRL_C,
    KEY_CTRL_D,
    KEY_CTRL_G,
    KEY_CTRL_L,
    KEY_CTRL_R,
    KEY_CTRL_S,
    KEY_CTRL_U
} TermKeyKind;

typedef struct {
    TermKeyKind kind;
    char        utf8[5];
    size_t      utf8_len;
    uint32_t    cp;
} TermKey;

typedef enum {
    TERM_READ_OK = 0,
    TERM_READ_NONE,
    TERM_READ_EOF,
    TERM_READ_ERROR
} TermReadStatus;

size_t         term_parse_key_seq(const uint8_t *buf, size_t len, TermKey *out_key);
TermReadStatus term_read_key(TermKey *out_key);

#endif /* TERM_H */
