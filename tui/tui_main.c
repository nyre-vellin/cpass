#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include "agent.h"
#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "session.h"
#include "term.h"
#include "totp.h"
#include "tui_util.h"
#include "vault.h"
#include <errno.h>
#include <inttypes.h>
#include <langinfo.h>
#include <limits.h>
#include <locale.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MIN_MASTER_PASS_LEN      8U
#define MAX_UNLOCK_ATTEMPTS      3
#define DEFAULT_IDLE_TIMEOUT_SEC 300
#define MAX_IDLE_TIMEOUT_SEC     86400
#define TUI_SPLIT_MIN_COLS       76
#define TUI_FILTER_CAP           128U
#define TUI_TOAST_CAP            160U

typedef struct {
    const char *vault_override;
    int         timeout_sec;
    bool        no_agent;
    bool        show_help;
} TuiOptions;

typedef enum {
    EXIT_NONE = 0,
    EXIT_QUIT,
    EXIT_SIGNAL,
    EXIT_TIMEOUT,
    EXIT_UNLOCK_FAILED,
    EXIT_ERROR
} ExitReason;

typedef enum {
    WAIT_INPUT = 0,
    WAIT_RESIZE,
    WAIT_TICK,
    WAIT_WAKE,
    WAIT_EXIT
} WaitEvent;

typedef enum {
    MODAL_NONE = 0,
    MODAL_ADD,
    MODAL_EDIT,
    MODAL_DELETE
} ModalMode;

typedef enum {
    FORM_TITLE = 0,
    FORM_USER,
    FORM_URL,
    FORM_PASS,
    FORM_NOTES,
    FORM_TOTP,
    FORM_FIELD_COUNT
} FormField;

typedef struct {
    const char *label;
    size_t      offset;
    size_t      cap;
    bool        required;
    bool        is_secret;
} FormFieldDesc;

static const FormFieldDesc FORM_FIELDS[FORM_FIELD_COUNT] = {
    {"Title",    offsetof(VaultEntry, title),    MAX_TITLE_LEN, true,  false},
    {"Username", offsetof(VaultEntry, username), MAX_USER_LEN,  false, false},
    {"URL",      offsetof(VaultEntry, url),      MAX_URL_LEN,   false, false},
    {"Password", offsetof(VaultEntry, password), MAX_PASS_LEN,  false, true},
    {"Notes",    offsetof(VaultEntry, notes),    MAX_NOTES_LEN, false, false},
    {"TOTP",     offsetof(VaultEntry, totp),     MAX_TOTP_LEN,  false, true}
};

typedef struct {
    VaultEntry entry;
    size_t     len[FORM_FIELD_COUNT];
    FormField  active;
    bool       reveal_pass;
    bool       reveal_totp;
    char       err[128];
} EntryForm;

typedef struct {
    TermState     term;
    FrameBuf      fb;
    CpassSession  session;
    const char   *vault_path;
    int           timeout_sec;
    bool          use_utf8;
    bool          use_agent;
    char          agent_sock[128];

    VaultSummary *all_entries;
    size_t        all_count;
    size_t       *filtered_idx;
    size_t        filtered_count;

    VaultEntry   *inspected;
    bool          has_inspected;
    bool          reveal_password;

    ModalMode     modal;
    EntryForm    *form;
    int64_t       delete_id;
    char          delete_title[MAX_TITLE_LEN];

    char          filter[TUI_FILTER_CAP];
    size_t        filter_len;
    bool          filter_focused;

    size_t        selected;
    size_t        scroll_top;

    bool          force_clear;
    bool          relock_requested;
    char          toast[TUI_TOAST_CAP];
    bool          toast_is_error;

    ExitReason    exit_reason;
    int           term_sig;
    const char   *fatal_msg;
} TuiApp;

static void print_usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s [OPTIONS]                       Launch interactive vault TUI\n\n", prog);
    printf("Options:\n");
    printf("  --vault <path>       Path to vault database (default: $XDG_DATA_HOME/cpass/vault.db)\n");
    printf("  --timeout <seconds>  Idle auto-lock timeout in seconds (0 disables, default: %d)\n",
           DEFAULT_IDLE_TIMEOUT_SEC);
    printf("  --no-agent           Disable cpass-agent key caching (or set CPASS_NO_AGENT=1)\n");
    printf("  -h, --help           Show this help message and exit\n");
}

static bool parse_tui_args(int argc, char **argv, TuiOptions *out_opts) {
    memset(out_opts, 0, sizeof(*out_opts));
    out_opts->timeout_sec = DEFAULT_IDLE_TIMEOUT_SEC;

    const char *env_timeout = getenv("CPASS_TIMEOUT");
    if (env_timeout && env_timeout[0] != '\0') {
        int val = 0;
        if (vault_parse_nonneg_int(env_timeout, MAX_IDLE_TIMEOUT_SEC, &val)) {
            out_opts->timeout_sec = val;
        }
    }
    const char *env_no_agent = getenv("CPASS_NO_AGENT");
    if (env_no_agent && strcmp(env_no_agent, "1") == 0) {
        out_opts->no_agent = true;
    }

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            out_opts->show_help = true;
            return true;
        }
        if (strcmp(arg, "--vault") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Option --vault requires a non-empty path.\n");
                return false;
            }
            out_opts->vault_override = argv[++i];
        } else if (strncmp(arg, "--vault=", 8) == 0) {
            if (arg[8] == '\0') {
                fprintf(stderr, "Option --vault= requires a non-empty path.\n");
                return false;
            }
            out_opts->vault_override = arg + 8;
        } else if (strcmp(arg, "--timeout") == 0) {
            int val = 0;
            if (i + 1 >= argc || !vault_parse_nonneg_int(argv[i + 1], MAX_IDLE_TIMEOUT_SEC, &val)) {
                fprintf(stderr, "Option --timeout requires an integer between 0 and %d.\n",
                        MAX_IDLE_TIMEOUT_SEC);
                return false;
            }
            out_opts->timeout_sec = val;
            i++;
        } else if (strncmp(arg, "--timeout=", 10) == 0) {
            int val = 0;
            if (!vault_parse_nonneg_int(arg + 10, MAX_IDLE_TIMEOUT_SEC, &val)) {
                fprintf(stderr, "Option --timeout= requires an integer between 0 and %d.\n",
                        MAX_IDLE_TIMEOUT_SEC);
                return false;
            }
            out_opts->timeout_sec = val;
        } else if (strcmp(arg, "--no-agent") == 0) {
            out_opts->no_agent = true;
        } else if (arg[0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return false;
        } else {
            fprintf(stderr, "Unexpected argument: %s\n", arg);
            return false;
        }
    }

    return true;
}

static bool utf8_buf_append(char *buf, size_t cap, size_t *io_len, const TermKey *key) {
    if (!buf || !io_len || !key || key->kind != KEY_CHAR || key->utf8_len == 0U) {
        return false;
    }
    if (*io_len + key->utf8_len >= cap) {
        return false;
    }
    memcpy(buf + *io_len, key->utf8, key->utf8_len);
    *io_len += key->utf8_len;
    buf[*io_len] = '\0';
    return true;
}

static bool utf8_buf_backspace(char *buf, size_t *io_len, bool wipe_removed) {
    if (!buf || !io_len || *io_len == 0U) {
        return false;
    }
    size_t pos = *io_len - 1U;
    while (pos > 0U && (((unsigned char)buf[pos] & 0xC0U) == 0x80U)) {
        pos--;
    }
    if (wipe_removed) {
        crypto_wipe(buf + pos, *io_len - pos);
    }
    buf[pos] = '\0';
    *io_len = pos;
    return true;
}

static int ms_until_next_second(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 1000;
    }
    int ms = 1000 - (int)(ts.tv_nsec / 1000000L);
    if (ms < 1) {
        ms = 1;
    } else if (ms > 1000) {
        ms = 1000;
    }
    return ms;
}

static void app_set_toast(TuiApp *app, bool is_error, const char *msg) {
    if (!app) {
        return;
    }
    app->toast_is_error = is_error;
    if (!msg) {
        app->toast[0] = '\0';
        return;
    }
    snprintf(app->toast, sizeof(app->toast), "%s", msg);
}

static void app_clear_toast(TuiApp *app) {
    if (app) {
        app->toast[0] = '\0';
        app->toast_is_error = false;
    }
}

static void app_close_inspected(TuiApp *app) {
    if (!app) {
        return;
    }
    if (app->inspected) {
        crypto_wipe(app->inspected, sizeof(*app->inspected));
    }
    app->has_inspected = false;
    app->reveal_password = false;
}

static void app_free_entries_cache(TuiApp *app) {
    if (!app) {
        return;
    }
    if (app->all_entries) {
        crypto_wipe(app->all_entries, app->all_count * sizeof(VaultSummary));
        free(app->all_entries);
        app->all_entries = NULL;
    }
    app->all_count = 0U;
    free(app->filtered_idx);
    app->filtered_idx = NULL;
    app->filtered_count = 0U;
}

static char *form_field_ptr(EntryForm *form, FormField idx) {
    return (char *)(&form->entry) + FORM_FIELDS[idx].offset;
}

static void form_destroy(TuiApp *app) {
    if (!app || !app->form) {
        return;
    }
    crypto_wipe(app->form, sizeof(*app->form));
    cpass_secret_free(app->form);
    app->form = NULL;
}

static void app_apply_filter(TuiApp *app) {
    if (!app || app->all_count == 0U || !app->filtered_idx) {
        if (app) {
            app->filtered_count = 0U;
            app->selected = 0U;
            app->scroll_top = 0U;
        }
        return;
    }

    app->filtered_count = tui_filter_summaries(app->all_entries,
                                               app->all_count,
                                               app->filter,
                                               app->filtered_idx);
    app->selected = 0U;
    app->scroll_top = 0U;
    app_close_inspected(app);
}

static bool app_refresh_entries(TuiApp *app, int64_t prefer_id) {
    if (!app) {
        return false;
    }
    size_t prev_sel = app->selected;
    app_close_inspected(app);
    app_free_entries_cache(app);

    if (!session_list_entries(&app->session, NULL, &app->all_entries, &app->all_count)) {
        if (session_is_expired(&app->session)) {
            app->exit_reason = EXIT_TIMEOUT;
        }
        return false;
    }

    if (app->all_count > 0U) {
        app->filtered_idx = malloc(app->all_count * sizeof(size_t));
        if (!app->filtered_idx) {
            app_free_entries_cache(app);
            app->exit_reason = EXIT_ERROR;
            app->fatal_msg = "Fatal: out of memory allocating index cache.";
            return false;
        }
    }

    app->filtered_count = tui_filter_summaries(app->all_entries,
                                               app->all_count,
                                               app->filter,
                                               app->filtered_idx);
    app->selected = tui_clamp_selection(prev_sel,
                                        app->filtered_count,
                                        app->all_entries,
                                        app->filtered_idx,
                                        prefer_id);
    app->scroll_top = 0U;
    return true;
}

static void app_adjust_scroll(TuiApp *app, int list_rows) {
    if (!app) {
        return;
    }
    if (app->filtered_count == 0U || list_rows <= 0) {
        app->selected = 0U;
        app->scroll_top = 0U;
        return;
    }

    size_t visible = (size_t)list_rows;
    if (app->selected >= app->filtered_count) {
        app->selected = app->filtered_count - 1U;
    }
    if (app->selected < app->scroll_top) {
        app->scroll_top = app->selected;
    }
    if (app->selected >= app->scroll_top + visible) {
        app->scroll_top = app->selected - visible + 1U;
    }
    if (app->filtered_count <= visible) {
        app->scroll_top = 0U;
    } else if (app->scroll_top + visible > app->filtered_count) {
        app->scroll_top = app->filtered_count - visible;
    }
}

static WaitEvent wait_for_event(TuiApp *app, int timeout_ms) {
    int sig = cpass_signals_term_sig();
    if (sig != 0) {
        app->exit_reason = EXIT_SIGNAL;
        app->term_sig = sig;
        return WAIT_EXIT;
    }
    if (cpass_signals_consume_winch()) {
        (void)term_get_size(&app->term.rows, &app->term.cols);
        app->force_clear = true;
        return WAIT_RESIZE;
    }
    if (session_is_expired(&app->session)) {
        app->exit_reason = EXIT_TIMEOUT;
        return WAIT_EXIT;
    }

    struct pollfd fds[2];
    nfds_t nfds = 1U;
    fds[0].fd = STDIN_FILENO;
    fds[0].events = POLLIN;
    fds[0].revents = 0;

    int sig_fd = cpass_signals_fd();
    if (sig_fd >= 0) {
        fds[1].fd = sig_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;
        nfds = 2U;
    }

    int prc = poll(fds, nfds, timeout_ms);
    if (sig_fd >= 0 && (fds[1].revents & POLLIN)) {
        cpass_signals_drain();
    }
    clipboard_reap_cleaner(false);

    sig = cpass_signals_term_sig();
    if (sig != 0) {
        app->exit_reason = EXIT_SIGNAL;
        app->term_sig = sig;
        return WAIT_EXIT;
    }
    if (cpass_signals_consume_winch()) {
        (void)term_get_size(&app->term.rows, &app->term.cols);
        app->force_clear = true;
        return WAIT_RESIZE;
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
        if (session_is_expired(&app->session)) {
            app->exit_reason = EXIT_TIMEOUT;
            return WAIT_EXIT;
        }
        return WAIT_INPUT;
    }
    if (prc == 0) {
        if (session_is_expired(&app->session)) {
            app->exit_reason = EXIT_TIMEOUT;
            return WAIT_EXIT;
        }
        return WAIT_TICK;
    }
    if (prc < 0 && errno != EINTR) {
        app->exit_reason = EXIT_ERROR;
        app->fatal_msg = "Fatal: poll() failed on terminal input.";
        return WAIT_EXIT;
    }
    return WAIT_WAKE;
}

static void draw_hline(FrameBuf *fb, int cols, bool use_utf8, int tee_col, bool tee_down) {
    if (cols <= 0) {
        return;
    }
    const char *dash = use_utf8 ? "\xE2\x94\x80" : "-";
    const char *tee = use_utf8 ? (tee_down ? "\xE2\x94\xAC" : "\xE2\x94\xB4") : "+";

    for (int c = 1; c <= cols; c++) {
        if (tee_col > 0 && c == tee_col) {
            fb_append_str(fb, tee);
        } else {
            fb_append_str(fb, dash);
        }
    }
}

static void draw_top_bar(TuiApp *app, const char *status_tag) {
    FrameBuf *fb = &app->fb;
    int cols = app->term.cols;
    if (cols <= 0) {
        return;
    }

    fb_move_to(fb, 1, 1);
    fb_append_str(fb, "\x1b[1;7m");

    char left[64];
    int n = snprintf(left, sizeof(left), " cpass-tui | %s | ", status_tag);
    size_t left_len = (n > 0) ? (size_t)n : 0U;

    if ((int)left_len >= cols) {
        fb_append_col(fb, left, (size_t)cols);
        fb_append_str(fb, "\x1b[0m");
        return;
    }

    fb_append_bytes(fb, left, left_len);
    size_t rem = (size_t)cols - left_len;
    size_t path_used = fb_append_sanitized_trunc(fb, app->vault_path, rem > 1U ? rem - 1U : rem);
    if (left_len + path_used < (size_t)cols) {
        fb_append_repeat(fb, ' ', (size_t)cols - (left_len + path_used));
    }
    fb_append_str(fb, "\x1b[0m");
}

static void draw_auth_screen(TuiApp *app,
                             bool create_mode,
                             int step,
                             size_t mask_count,
                             const char *err_msg,
                             const char *busy_msg) {
    FrameBuf *fb = &app->fb;
    int rows = app->term.rows;
    int cols = app->term.cols;

    fb_begin_frame(fb);
    if (app->force_clear) {
        fb_append_str(fb, "\x1b[2J");
        app->force_clear = false;
    }

    draw_top_bar(app, create_mode ? "Create Vault" : "Unlock Vault");

    if (rows >= 4) {
        fb_move_to(fb, 2, 1);
        fb_clear_eol(fb);

        int cur_row = 3;
        if (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            fb_append_str(fb, "\x1b[1;36m  ");
            fb_append_str(fb, create_mode ? "Create New Encrypted Vault" : "Unlock Encrypted Vault");
            fb_append_str(fb, "\x1b[0m");
            fb_clear_eol(fb);
        }

        if (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            fb_append_str(fb, "\x1b[2m  Vault: \x1b[0m");
            if (cols > 9) {
                (void)fb_append_sanitized_trunc(fb, app->vault_path, (size_t)(cols - 9));
            }
            fb_clear_eol(fb);
        }

        if (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            fb_clear_eol(fb);
        }

        if (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            const char *prompt = create_mode
                ? (step == 0 ? "  Set master password (min 8 chars): "
                             : "  Confirm master password:           ")
                : "  Master password: ";
            fb_append_str(fb, "\x1b[1m");
            fb_append_str(fb, prompt);
            fb_append_str(fb, "\x1b[0m");

            size_t prompt_cols = strlen(prompt);
            size_t avail = ((int)prompt_cols < cols) ? (size_t)(cols - (int)prompt_cols) : 0U;
            size_t shown = mask_count;
            if (avail > 1U && shown > avail - 1U) {
                shown = avail - 1U;
            } else if (avail <= 1U) {
                shown = 0U;
            }
            fb_append_repeat(fb, '*', shown);
            if (!busy_msg && avail > shown) {
                fb_append_str(fb, "\x1b[7m \x1b[0m");
            }
            fb_clear_eol(fb);
        }

        if (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            fb_clear_eol(fb);
        }

        if (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            if (busy_msg) {
                fb_append_str(fb, "\x1b[33m  ");
                if (cols > 2) {
                    (void)fb_append_sanitized_trunc(fb, busy_msg, (size_t)(cols - 2));
                }
                fb_append_str(fb, "\x1b[0m");
            } else if (err_msg && err_msg[0] != '\0') {
                fb_append_str(fb, "\x1b[31m  ");
                if (cols > 2) {
                    (void)fb_append_sanitized_trunc(fb, err_msg, (size_t)(cols - 2));
                }
                fb_append_str(fb, "\x1b[0m");
            }
            fb_clear_eol(fb);
        }

        while (cur_row < rows) {
            fb_move_to(fb, cur_row++, 1);
            fb_clear_eol(fb);
        }
    }

    if (rows >= 2) {
        fb_move_to(fb, rows, 1);
        fb_append_str(fb, "\x1b[7m");
        fb_append_col(fb, " Enter: submit  Backspace: delete  Ctrl+U: clear  Esc/Ctrl+C: quit",
                      (size_t)cols);
        fb_append_str(fb, "\x1b[0m");
    }

    (void)fb_end_and_flush(fb);
}

static bool run_auth_loop(TuiApp *app, bool initialized) {
    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!pass1 || !pass2) {
        cpass_secret_free(pass2);
        cpass_secret_free(pass1);
        app->exit_reason = EXIT_ERROR;
        app->fatal_msg = "Fatal: failed to allocate locked memory.";
        return false;
    }
    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);

    size_t len1 = 0U;
    size_t len2 = 0U;
    int step = 0;
    int attempts_left = MAX_UNLOCK_ATTEMPTS;
    char err_msg[128];
    err_msg[0] = '\0';

    bool unlocked = false;
    bool create_mode = !initialized;

    while (!unlocked && app->exit_reason == EXIT_NONE) {
        size_t mask_count = (step == 0) ? tui_utf8_count_cps(pass1, len1)
                                        : tui_utf8_count_cps(pass2, len2);
        draw_auth_screen(app, create_mode, step, mask_count, err_msg, NULL);

        int rem_ms = session_remaining_ms(&app->session);
        WaitEvent ev = wait_for_event(app, rem_ms);
        if (ev == WAIT_EXIT) {
            break;
        }
        if (ev != WAIT_INPUT) {
            continue;
        }

        TermKey key;
        while (app->exit_reason == EXIT_NONE) {
            TermReadStatus rst = term_read_key(&key);
            if (rst == TERM_READ_EOF || rst == TERM_READ_ERROR) {
                app->exit_reason = EXIT_QUIT;
                break;
            }
            if (rst == TERM_READ_NONE) {
                break;
            }
            int sig_now = cpass_signals_term_sig();
            if (sig_now != 0) {
                app->exit_reason = EXIT_SIGNAL;
                app->term_sig = sig_now;
                break;
            }

            session_touch(&app->session);
            if (key.kind == KEY_NONE) {
                continue;
            }
            if (key.kind == KEY_CTRL_C || key.kind == KEY_CTRL_D || key.kind == KEY_ESC) {
                app->exit_reason = EXIT_QUIT;
                break;
            }
            if (key.kind == KEY_CTRL_L) {
                app->force_clear = true;
                continue;
            }

            char *cur_buf = (step == 0) ? pass1 : pass2;
            size_t *cur_len = (step == 0) ? &len1 : &len2;

            if (key.kind == KEY_CHAR) {
                err_msg[0] = '\0';
                (void)utf8_buf_append(cur_buf, MAX_PASS_LEN, cur_len, &key);
            } else if (key.kind == KEY_BACKSPACE) {
                err_msg[0] = '\0';
                (void)utf8_buf_backspace(cur_buf, cur_len, true);
            } else if (key.kind == KEY_CTRL_U) {
                err_msg[0] = '\0';
                crypto_wipe(cur_buf, MAX_PASS_LEN);
                *cur_len = 0U;
            } else if (key.kind == KEY_ENTER) {
                if (create_mode) {
                    if (step == 0) {
                        if (len1 < MIN_MASTER_PASS_LEN) {
                            snprintf(err_msg, sizeof(err_msg),
                                     "Master password must be at least %u characters.",
                                     MIN_MASTER_PASS_LEN);
                            crypto_wipe(pass1, MAX_PASS_LEN);
                            len1 = 0U;
                        } else {
                            err_msg[0] = '\0';
                            step = 1;
                        }
                    } else {
                        if (strcmp(pass1, pass2) != 0) {
                            snprintf(err_msg, sizeof(err_msg), "Passwords did not match. Try again.");
                            crypto_wipe(pass1, MAX_PASS_LEN);
                            crypto_wipe(pass2, MAX_PASS_LEN);
                            len1 = 0U;
                            len2 = 0U;
                            step = 0;
                        } else {
                            draw_auth_screen(app, true, step, 0U, NULL,
                                             "Deriving KEK and initializing vault (Argon2id)...");
                            bool ok = session_create(&app->session, pass1);
                            crypto_wipe(pass1, MAX_PASS_LEN);
                            crypto_wipe(pass2, MAX_PASS_LEN);
                            len1 = 0U;
                            len2 = 0U;
                            step = 0;

                            int sig = cpass_signals_term_sig();
                            if (sig != 0) {
                                app->exit_reason = EXIT_SIGNAL;
                                app->term_sig = sig;
                                break;
                            }
                            if (ok) {
                                unlocked = true;
                                break;
                            }
                            snprintf(err_msg, sizeof(err_msg), "Failed to initialize vault.");
                        }
                    }
                } else {
                    draw_auth_screen(app, false, 0, 0U, NULL, "Unlocking vault (Argon2id)...");
                    bool ok = session_unlock(&app->session, pass1);
                    crypto_wipe(pass1, MAX_PASS_LEN);
                    len1 = 0U;

                    int sig = cpass_signals_term_sig();
                    if (sig != 0) {
                        app->exit_reason = EXIT_SIGNAL;
                        app->term_sig = sig;
                        break;
                    }
                    if (ok) {
                        unlocked = true;
                        break;
                    }
                    attempts_left--;
                    if (attempts_left <= 0) {
                        app->exit_reason = EXIT_UNLOCK_FAILED;
                        break;
                    }
                    snprintf(err_msg, sizeof(err_msg),
                             "Wrong master password (%d attempt%s remaining).",
                             attempts_left, attempts_left == 1 ? "" : "s");
                }
            }
        }
    }

    cpass_secret_free(pass2);
    cpass_secret_free(pass1);
    return unlocked;
}

static size_t append_sanitized_segment(FrameBuf *fb,
                                       const char *s,
                                       size_t *io_off,
                                       size_t max_cols) {
    if (!s || max_cols == 0U) {
        return 0U;
    }
    size_t used = 0U;
    uint32_t cp = 0U;
    bool valid = false;

    while (true) {
        size_t prev = *io_off;
        size_t next = prev;
        if (!vault_utf8_next_cp(s, &next, &cp, &valid)) {
            *io_off = next;
            break;
        }
        size_t w = term_cp_width(cp, valid);
        if (used + w > max_cols) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            fb_append_char(fb, '?');
        } else {
            fb_append_bytes(fb, s + prev, next - prev);
        }
        *io_off = next;
        used += w;
    }
    return used;
}

static void draw_wrapped_field(FrameBuf *fb,
                               int start_row,
                               int start_col,
                               int pane_w,
                               int pane_h,
                               int *io_row,
                               const char *label,
                               const char *value,
                               const char *value_style) {
    if (*io_row >= pane_h || pane_w <= 2) {
        return;
    }

    const char *val = (value && value[0] != '\0') ? value : "(none)";
    size_t label_w = fb_sanitized_width(label);

    fb_move_to(fb, start_row + *io_row, start_col);
    fb_append_str(fb, "\x1b[2m");
    size_t lused = fb_append_sanitized_trunc(fb, label, (size_t)pane_w);
    fb_append_str(fb, "\x1b[0m");

    if ((int)lused >= pane_w) {
        fb_clear_eol(fb);
        (*io_row)++;
        return;
    }

    size_t avail = (size_t)pane_w - lused;
    size_t off = 0U;
    if (value_style && value_style[0] != '\0') {
        fb_append_str(fb, value_style);
    }
    (void)append_sanitized_segment(fb, val, &off, avail);
    if (value_style && value_style[0] != '\0') {
        fb_append_str(fb, "\x1b[0m");
    }
    fb_clear_eol(fb);
    (*io_row)++;

    while (val[off] != '\0' && *io_row < pane_h) {
        fb_move_to(fb, start_row + *io_row, start_col);
        size_t indent = (label_w < (size_t)(pane_w - 2)) ? label_w : 2U;
        fb_append_repeat(fb, ' ', indent);
        size_t cont_avail = (size_t)pane_w - indent;
        size_t before = off;
        if (value_style && value_style[0] != '\0') {
            fb_append_str(fb, value_style);
        }
        (void)append_sanitized_segment(fb, val, &off, cont_avail);
        if (value_style && value_style[0] != '\0') {
            fb_append_str(fb, "\x1b[0m");
        }
        fb_clear_eol(fb);
        (*io_row)++;
        if (off == before) {
            break;
        }
    }
}

static bool draw_detail_pane(TuiApp *app, int start_row, int start_col, int pane_w, int pane_h) {
    FrameBuf *fb = &app->fb;
    bool live_totp = false;

    for (int r = 0; r < pane_h; r++) {
        fb_move_to(fb, start_row + r, start_col);
        fb_clear_eol(fb);
    }

    if (pane_h <= 0 || pane_w <= 2) {
        return false;
    }

    int row = 0;
    if (app->filtered_count == 0U) {
        if (row < pane_h) {
            fb_move_to(fb, start_row + row, start_col);
            fb_append_str(fb, "\x1b[2m");
            (void)fb_append_sanitized_trunc(
                fb,
                (app->all_count == 0U) ? " Vault is empty." : " No matching entries.",
                (size_t)pane_w);
            fb_append_str(fb, "\x1b[0m");
            fb_clear_eol(fb);
        }
        return false;
    }

    const VaultSummary *sum = &app->all_entries[app->filtered_idx[app->selected]];

    if (!app->has_inspected) {
        fb_move_to(fb, start_row + row++, start_col);
        fb_append_str(fb, "\x1b[1;36m ");
        char id_suffix[32];
        int idn = snprintf(id_suffix, sizeof(id_suffix), " (#%" PRId64 ")", sum->id);
        size_t id_len = (idn > 0) ? (size_t)idn : 0U;
        size_t title_budget = (pane_w > (int)id_len + 2) ? (size_t)(pane_w - (int)id_len - 2) : 1U;
        (void)fb_append_sanitized_trunc(fb, sum->title, title_budget);
        fb_append_str(fb, "\x1b[0m\x1b[2m");
        if ((int)id_len < pane_w) {
            fb_append_bytes(fb, id_suffix, id_len);
        }
        fb_append_str(fb, "\x1b[0m");
        fb_clear_eol(fb);

        if (row < pane_h) {
            row++;
        }

        draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                           " Username: ", sum->username, "");
        draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                           " URL:      ", sum->url, "\x1b[34m");

        if (row < pane_h) {
            row++;
        }
        if (row < pane_h) {
            fb_move_to(fb, start_row + row++, start_col);
            fb_append_str(fb, "\x1b[2m ");
            (void)fb_append_sanitized_trunc(fb, "Secret fields encrypted at rest.", (size_t)(pane_w - 1));
            fb_append_str(fb, "\x1b[0m");
            fb_clear_eol(fb);
        }
        if (row < pane_h) {
            fb_move_to(fb, start_row + row++, start_col);
            fb_append_str(fb, "\x1b[33m ");
            (void)fb_append_sanitized_trunc(fb, "Press Enter or 'l' to decrypt & inspect.",
                                            (size_t)(pane_w - 1));
            fb_append_str(fb, "\x1b[0m");
            fb_clear_eol(fb);
        }
        if (row < pane_h) {
            fb_move_to(fb, start_row + row++, start_col);
            fb_append_str(fb, "\x1b[2m ");
            (void)fb_append_sanitized_trunc(fb, "Quick copy: [y] password  [u] username  [t] TOTP",
                                            (size_t)(pane_w - 1));
            fb_append_str(fb, "\x1b[0m");
            fb_clear_eol(fb);
        }
        return false;
    }

    const VaultEntry *e = app->inspected;
    fb_move_to(fb, start_row + row++, start_col);
    fb_append_str(fb, "\x1b[1;36m ");
    char id_suffix[32];
    int idn = snprintf(id_suffix, sizeof(id_suffix), " (#%" PRId64 ")", e->id);
    size_t id_len = (idn > 0) ? (size_t)idn : 0U;
    size_t title_budget = (pane_w > (int)id_len + 2) ? (size_t)(pane_w - (int)id_len - 2) : 1U;
    (void)fb_append_sanitized_trunc(fb, e->title, title_budget);
    fb_append_str(fb, "\x1b[0m\x1b[2m");
    if ((int)id_len < pane_w) {
        fb_append_bytes(fb, id_suffix, id_len);
    }
    fb_append_str(fb, "\x1b[0m");
    fb_clear_eol(fb);

    if (row < pane_h) {
        row++;
    }

    draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                       " Username: ", e->username, "");
    draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                       " URL:      ", e->url, "\x1b[34m");

    if (!app->reveal_password) {
        draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                           " Password: ", "************  [r: reveal]", "\x1b[2m");
    } else {
        const char *pw_show = (e->password[0] != '\0') ? e->password : "(empty)";
        draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                           " Password: ", pw_show, "\x1b[1;32m");
    }

    draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                       " Notes:    ", e->notes, "");

    if (row < pane_h) {
        row++;
    }

    if (row < pane_h) {
        if (e->totp[0] == '\0') {
            draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                               " TOTP:     ", "(not configured)", "\x1b[2m");
        } else {
            char code[16];
            memset(code, 0, sizeof(code));
            uint32_t rem_sec = 0U;
            time_t now = time(NULL);
            if (now >= 0 && totp_generate(e->totp, (int64_t)now, code, sizeof(code), &rem_sec)) {
                live_totp = true;
                uint32_t period = tui_totp_extract_period(e->totp);
                size_t clen = strlen(code);
                char fmt_code[32];
                if (clen == 6U) {
                    snprintf(fmt_code, sizeof(fmt_code), "%.3s %.3s  (%us)",
                             code, code + 3U, rem_sec);
                } else if (clen == 8U) {
                    snprintf(fmt_code, sizeof(fmt_code), "%.4s %.4s  (%us)",
                             code, code + 4U, rem_sec);
                } else {
                    snprintf(fmt_code, sizeof(fmt_code), "%s  (%us)", code, rem_sec);
                }
                const char *totp_color = (rem_sec <= 5U) ? "\x1b[1;31m"
                                       : (rem_sec <= 10U) ? "\x1b[1;33m"
                                                          : "\x1b[1;32m";
                draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                                   " TOTP:     ", fmt_code, totp_color);
                crypto_wipe(code, sizeof(code));
                crypto_wipe(fmt_code, sizeof(fmt_code));

                if (row < pane_h && pane_w > 15) {
                    fb_move_to(fb, start_row + row++, start_col);
                    fb_append_str(fb, "           [");
                    int max_bar = pane_w - 13;
                    if (max_bar > 24) {
                        max_bar = 24;
                    }
                    uint32_t filled = (uint32_t)(((uint64_t)rem_sec * (uint64_t)max_bar) / (uint64_t)period);
                    if (rem_sec > 0U && filled == 0U) {
                        filled = 1U;
                    }
                    if (filled > (uint32_t)max_bar) {
                        filled = (uint32_t)max_bar;
                    }
                    const char *full_ch = app->use_utf8 ? "\xE2\x96\x88" : "#";
                    const char *empty_ch = app->use_utf8 ? "\xE2\x96\x91" : ".";
                    fb_append_str(fb, totp_color);
                    for (uint32_t b = 0U; b < filled; b++) {
                        fb_append_str(fb, full_ch);
                    }
                    fb_append_str(fb, "\x1b[0m\x1b[2m");
                    for (uint32_t b = filled; b < (uint32_t)max_bar; b++) {
                        fb_append_str(fb, empty_ch);
                    }
                    fb_append_str(fb, "\x1b[0m]");
                    fb_clear_eol(fb);
                }
            } else {
                crypto_wipe(code, sizeof(code));
                draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                                   " TOTP:     ", "[invalid TOTP configuration]", "\x1b[31m");
            }
        }
    }

    if (row < pane_h && e->passkey.present) {
        char pk_summary[1024];
        vault_passkey_format_summary(&e->passkey, pk_summary, sizeof(pk_summary));
        draw_wrapped_field(fb, start_row, start_col, pane_w, pane_h, &row,
                           " Passkey:  ", pk_summary, "\x1b[36m");
        crypto_wipe(pk_summary, sizeof(pk_summary));
    }

    return live_totp;
}

static void draw_list_pane(TuiApp *app, int start_row, int pane_w, int pane_h) {
    FrameBuf *fb = &app->fb;
    if (pane_h <= 0 || pane_w <= 0) {
        return;
    }

    if (app->filtered_count == 0U) {
        for (int r = 0; r < pane_h; r++) {
            fb_move_to(fb, start_row + r, 1);
            if (r == 0) {
                fb_append_str(fb, "\x1b[2m");
                fb_append_col(fb,
                              (app->all_count == 0U) ? " (vault is empty)" : " (no matches)",
                              (size_t)pane_w);
                fb_append_str(fb, "\x1b[0m");
            } else {
                fb_append_repeat(fb, ' ', (size_t)pane_w);
            }
        }
        return;
    }

    int inner_w = (pane_w > 2) ? (pane_w - 2) : 0;
    int title_w = (inner_w * 58) / 100;
    if (inner_w > 0 && title_w < 1) {
        title_w = 1;
    }
    int gap = (inner_w > title_w + 1) ? 1 : 0;
    int user_w = inner_w - title_w - gap;

    for (int r = 0; r < pane_h; r++) {
        fb_move_to(fb, start_row + r, 1);
        size_t idx = app->scroll_top + (size_t)r;
        if (idx >= app->filtered_count) {
            fb_append_repeat(fb, ' ', (size_t)pane_w);
            continue;
        }

        const VaultSummary *e = &app->all_entries[app->filtered_idx[idx]];
        bool is_sel = (idx == app->selected);
        if (is_sel) {
            fb_append_str(fb, "\x1b[1;7m");
        }

        if (pane_w >= 2) {
            fb_append_str(fb, is_sel ? "> " : "  ");
            if (title_w > 0) {
                fb_append_col(fb, e->title, (size_t)title_w);
            }
            if (gap > 0) {
                fb_append_char(fb, ' ');
            }
            if (user_w > 0) {
                if (!is_sel) {
                    fb_append_str(fb, "\x1b[2m");
                }
                fb_append_col(fb, e->username, (size_t)user_w);
                if (!is_sel) {
                    fb_append_str(fb, "\x1b[0m");
                }
            }
        } else {
            fb_append_col(fb, e->title, (size_t)pane_w);
        }

        if (is_sel) {
            fb_append_str(fb, "\x1b[0m");
        }
    }
}

static bool draw_browser_screen(TuiApp *app) {
    FrameBuf *fb = &app->fb;
    int rows = app->term.rows;
    int cols = app->term.cols;

    fb_begin_frame(fb);
    if (app->force_clear) {
        fb_append_str(fb, "\x1b[2J");
        app->force_clear = false;
    }

    char count_tag[48];
    snprintf(count_tag, sizeof(count_tag), "%zu/%zu", app->filtered_count, app->all_count);
    draw_top_bar(app, count_tag);

    if (rows >= 2) {
        fb_move_to(fb, 2, 1);
        if (app->filter_focused) {
            fb_append_str(fb, "\x1b[1;36m / \x1b[0m");
        } else {
            fb_append_str(fb, "\x1b[2m / \x1b[0m");
        }
        int avail = (cols > 3) ? (cols - 3) : 0;
        if (app->filter_len > 0U) {
            size_t used = fb_append_sanitized_trunc(fb, app->filter, (size_t)avail);
            if (app->filter_focused && (int)used < avail) {
                fb_append_str(fb, "\x1b[7m \x1b[0m");
            }
        } else if (app->filter_focused) {
            if (avail > 0) {
                fb_append_str(fb, "\x1b[7m \x1b[0m");
            }
            if (avail > 1) {
                fb_append_str(fb, "\x1b[2m");
                (void)fb_append_sanitized_trunc(fb, "type to filter title/username/url",
                                                (size_t)(avail - 1));
                fb_append_str(fb, "\x1b[0m");
            }
        } else {
            fb_append_str(fb, "\x1b[2m");
            (void)fb_append_sanitized_trunc(fb, "press / to search", (size_t)avail);
            fb_append_str(fb, "\x1b[0m");
        }
        fb_clear_eol(fb);
    }

    bool split_mode = (cols >= TUI_SPLIT_MIN_COLS);
    int left_w = cols;
    int sep_col = 0;
    int right_col = 1;
    int right_w = cols;

    if (split_mode) {
        left_w = (cols * 42) / 100;
        if (left_w < 28) {
            left_w = 28;
        }
        if (left_w > cols - 30) {
            left_w = cols - 30;
        }
        sep_col = left_w + 1;
        right_col = left_w + 2;
        right_w = cols - left_w - 1;
    }

    int body_top = 4;
    int body_rows = (rows >= 6) ? (rows - 5) : 0;
    app_adjust_scroll(app, body_rows);

    if (rows >= 5) {
        fb_move_to(fb, 3, 1);
        draw_hline(fb, cols, app->use_utf8, split_mode ? sep_col : 0, true);
    }

    bool live_totp = false;
    if (body_rows > 0) {
        if (split_mode) {
            draw_list_pane(app, body_top, left_w, body_rows);
            const char *vbar = app->use_utf8 ? "\xE2\x94\x82" : "|";
            for (int r = 0; r < body_rows; r++) {
                fb_move_to(fb, body_top + r, sep_col);
                fb_append_str(fb, "\x1b[2m");
                fb_append_str(fb, vbar);
                fb_append_str(fb, "\x1b[0m");
            }
            live_totp = draw_detail_pane(app, body_top, right_col, right_w, body_rows);
        } else if (app->has_inspected) {
            live_totp = draw_detail_pane(app, body_top, 1, cols, body_rows);
        } else {
            draw_list_pane(app, body_top, cols, body_rows);
        }
    }

    if (rows >= 5) {
        fb_move_to(fb, rows - 1, 1);
        draw_hline(fb, cols, app->use_utf8, split_mode ? sep_col : 0, false);
    }

    if (rows >= 4) {
        fb_move_to(fb, rows, 1);
        if (app->toast[0] != '\0') {
            fb_append_str(fb, app->toast_is_error ? "\x1b[1;31m " : "\x1b[1;32m ");
            if (cols > 1) {
                (void)fb_append_sanitized_trunc(fb, app->toast, (size_t)(cols - 1));
            }
            fb_append_str(fb, "\x1b[0m");
            fb_clear_eol(fb);
        } else {
            const char *hints = app->filter_focused
                ? " [Filter] Type to match  Backspace: del  Ctrl+U: clear  Enter/Esc: navigate"
                : (app->has_inspected
                    ? " j/k: nav  r: reveal  y: pw  u: user  t: totp  e: edit  d: del  Esc: close  q: quit"
                    : " j/k: nav  /: search  Enter: view  a: add  e: edit  d: del  p: gen  L: lock  q: quit");
            fb_append_str(fb, "\x1b[7m");
            fb_append_col(fb, hints, (size_t)cols);
            fb_append_str(fb, "\x1b[0m");
        }
    }

    (void)fb_end_and_flush(fb);
    return live_totp;
}

static size_t append_sanitized_tail(FrameBuf *fb, const char *s, size_t max_cols) {
    if (!fb || max_cols == 0U) {
        return 0U;
    }
    if (!s) {
        s = "";
    }
    size_t total_w = fb_sanitized_width(s);
    if (total_w <= max_cols) {
        fb_append_sanitized(fb, s);
        return total_w;
    }
    if (max_cols <= 2U) {
        return fb_append_sanitized_trunc(fb, s, max_cols);
    }

    size_t budget = max_cols - 1U;
    size_t off = 0U;
    size_t rem_w = total_w;
    uint32_t cp = 0U;
    bool valid = false;

    while (rem_w > budget) {
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        size_t w = term_cp_width(cp, valid);
        rem_w = (rem_w >= w) ? (rem_w - w) : 0U;
    }

    fb_append_char(fb, '<');
    fb_append_sanitized(fb, s + off);
    return 1U + rem_w;
}

static void draw_modal_border_line(FrameBuf *fb,
                                   int row,
                                   int col,
                                   int box_w,
                                   bool use_utf8,
                                   bool top) {
    if (box_w < 2) {
        return;
    }
    const char *lc = use_utf8 ? (top ? "\xE2\x94\x8C" : "\xE2\x94\x94") : "+";
    const char *hc = use_utf8 ? "\xE2\x94\x80" : "-";
    const char *rc = use_utf8 ? (top ? "\xE2\x94\x90" : "\xE2\x94\x98") : "+";
    fb_move_to(fb, row, col);
    fb_append_str(fb, "\x1b[36m");
    fb_append_str(fb, lc);
    for (int i = 0; i < box_w - 2; i++) {
        fb_append_str(fb, hc);
    }
    fb_append_str(fb, rc);
    fb_append_str(fb, "\x1b[0m");
}

static void draw_entry_modal(TuiApp *app) {
    FrameBuf *fb = &app->fb;
    EntryForm *form = app->form;
    int rows = app->term.rows;
    int cols = app->term.cols;

    fb_begin_frame(fb);
    if (app->force_clear) {
        fb_append_str(fb, "\x1b[2J");
        app->force_clear = false;
    } else {
        for (int r = 1; r <= rows; r++) {
            fb_move_to(fb, r, 1);
            fb_clear_eol(fb);
        }
    }

    draw_top_bar(app, (app->modal == MODAL_EDIT) ? "Edit Entry" : "Add Entry");
    if (rows < 4 || cols < 20 || !form) {
        (void)fb_end_and_flush(fb);
        return;
    }

    int box_w = (cols > 6) ? (cols - 4) : cols;
    if (box_w > 76) {
        box_w = 76;
    }
    int box_h = 13;
    int start_row = (rows - 2 > box_h) ? (2 + (rows - 2 - box_h) / 2) : 2;
    int start_col = (cols > box_w) ? (1 + (cols - box_w) / 2) : 1;
    int inner_w = (box_w > 2) ? (box_w - 2) : 0;
    const char *vbar = app->use_utf8 ? "\xE2\x94\x82" : "|";

    int r = start_row;
    if (r < rows) {
        draw_modal_border_line(fb, r++, start_col, box_w, app->use_utf8, true);
    }

    if (r < rows && inner_w > 0) {
        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m\x1b[1m");
        fb_append_col(fb,
                      (app->modal == MODAL_EDIT) ? " Edit Vault Entry" : " Add New Vault Entry",
                      (size_t)inner_w);
        fb_append_str(fb, "\x1b[0m\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }

    if (r < rows && inner_w > 0) {
        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
        fb_append_repeat(fb, ' ', (size_t)inner_w);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }

    for (size_t i = 0U; i < FORM_FIELD_COUNT && r < rows; i++) {
        const FormFieldDesc *fd = &FORM_FIELDS[i];
        bool is_active = ((FormField)i == form->active);
        const char *val = form_field_ptr(form, (FormField)i);

        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");

        if (inner_w <= 12) {
            fb_append_col(fb, fd->label, (size_t)inner_w);
        } else {
            char lbl[16];
            snprintf(lbl, sizeof(lbl), "%s:", fd->label);
            fb_append_str(fb, is_active ? "\x1b[1;36m> " : "  ");
            fb_append_col(fb, lbl, 10U);
            fb_append_str(fb, "\x1b[0m");

            size_t val_w = (size_t)(inner_w - 12);
            size_t text_budget = (is_active && val_w > 1U) ? (val_w - 1U) : val_w;
            bool masked = (i == FORM_PASS && !form->reveal_pass) ||
                          (i == FORM_TOTP && !form->reveal_totp);

            size_t used = 0U;
            if (masked) {
                size_t cps = tui_utf8_count_cps(val, form->len[i]);
                size_t stars = (cps > text_budget) ? text_budget : cps;
                fb_append_repeat(fb, '*', stars);
                used = stars;
            } else {
                used = append_sanitized_tail(fb, val, text_budget);
            }

            if (is_active && used < val_w) {
                fb_append_str(fb, "\x1b[7m \x1b[0m");
                used++;
            }
            if (used < val_w) {
                fb_append_repeat(fb, ' ', val_w - used);
            }
        }

        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }

    if (r < rows && inner_w > 0) {
        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
        if (form->err[0] != '\0') {
            fb_append_str(fb, "\x1b[1;31m");
            fb_append_col(fb, form->err, (size_t)inner_w);
            fb_append_str(fb, "\x1b[0m");
        } else {
            fb_append_str(fb, "\x1b[2m");
            const char *note = (form->active == FORM_PASS)
                ? " Ctrl+G: gen 24-char pw  Ctrl+R: toggle mask  Ctrl+S: save"
                : (form->active == FORM_TOTP
                    ? " Base32 secret or otpauth:// URI  Ctrl+R: mask  Ctrl+S: save"
                    : " Tab/Down: next  Shift+Tab/Up: prev  Ctrl+U: clear  Ctrl+S: save");
            fb_append_col(fb, note, (size_t)inner_w);
            fb_append_str(fb, "\x1b[0m");
        }
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }

    if (r < rows) {
        draw_modal_border_line(fb, r++, start_col, box_w, app->use_utf8, false);
    }

    if (rows >= 2) {
        fb_move_to(fb, rows, 1);
        fb_append_str(fb, "\x1b[7m");
        fb_append_col(fb,
                      " Tab/Down: next  Shift+Tab/Up: prev  Ctrl+G: gen pw  Ctrl+R: mask  Ctrl+S: save  Esc: cancel",
                      (size_t)cols);
        fb_append_str(fb, "\x1b[0m");
    }

    (void)fb_end_and_flush(fb);
}

static void draw_delete_modal(TuiApp *app) {
    FrameBuf *fb = &app->fb;
    int rows = app->term.rows;
    int cols = app->term.cols;

    fb_begin_frame(fb);
    if (app->force_clear) {
        fb_append_str(fb, "\x1b[2J");
        app->force_clear = false;
    } else {
        for (int r = 1; r <= rows; r++) {
            fb_move_to(fb, r, 1);
            fb_clear_eol(fb);
        }
    }

    draw_top_bar(app, "Confirm Delete");
    if (rows < 4 || cols < 20) {
        (void)fb_end_and_flush(fb);
        return;
    }

    int box_w = (cols > 6) ? (cols - 4) : cols;
    if (box_w > 64) {
        box_w = 64;
    }
    int box_h = 6;
    int start_row = (rows - 2 > box_h) ? (2 + (rows - 2 - box_h) / 2) : 2;
    int start_col = (cols > box_w) ? (1 + (cols - box_w) / 2) : 1;
    int inner_w = (box_w > 2) ? (box_w - 2) : 0;
    const char *vbar = app->use_utf8 ? "\xE2\x94\x82" : "|";

    int r = start_row;
    if (r < rows) {
        draw_modal_border_line(fb, r++, start_col, box_w, app->use_utf8, true);
    }
    if (r < rows && inner_w > 0) {
        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m\x1b[1;31m");
        fb_append_col(fb, " Confirm Deletion", (size_t)inner_w);
        fb_append_str(fb, "\x1b[0m\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }
    if (r < rows && inner_w > 0) {
        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
        if (inner_w > 18) {
            fb_append_str(fb, " Delete '");
            size_t t_budget = (size_t)(inner_w - 16);
            size_t used = fb_append_sanitized_trunc(fb, app->delete_title, t_budget);
            fb_append_str(fb, "'? [y/N]");
            size_t total = 9U + used + 7U;
            if (total < (size_t)inner_w) {
                fb_append_repeat(fb, ' ', (size_t)inner_w - total);
            }
        } else {
            fb_append_col(fb, " Delete? [y/N]", (size_t)inner_w);
        }
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }
    if (r < rows && inner_w > 0) {
        fb_move_to(fb, r++, start_col);
        fb_append_str(fb, "\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m\x1b[2m");
        fb_append_col(fb, " Only 'y' deletes permanently; any other key cancels.", (size_t)inner_w);
        fb_append_str(fb, "\x1b[0m\x1b[36m");
        fb_append_str(fb, vbar);
        fb_append_str(fb, "\x1b[0m");
    }
    if (r < rows) {
        draw_modal_border_line(fb, r++, start_col, box_w, app->use_utf8, false);
    }

    if (rows >= 2) {
        fb_move_to(fb, rows, 1);
        fb_append_str(fb, "\x1b[7m");
        fb_append_col(fb, " y/Y: confirm delete  Any other key: cancel", (size_t)cols);
        fb_append_str(fb, "\x1b[0m");
    }

    (void)fb_end_and_flush(fb);
}

static bool verify_session_or_expire(TuiApp *app) {
    if (session_is_expired(&app->session)) {
        app->exit_reason = EXIT_TIMEOUT;
        return false;
    }
    return true;
}

static void action_inspect_selected(TuiApp *app) {
    if (app->filtered_count == 0U || !app->inspected) {
        return;
    }
    int64_t target_id = app->all_entries[app->filtered_idx[app->selected]].id;
    if (app->has_inspected && app->inspected->id == target_id) {
        return;
    }

    app_close_inspected(app);
    if (!session_get_entry(&app->session, target_id, app->inspected)) {
        crypto_wipe(app->inspected, sizeof(*app->inspected));
        if (!verify_session_or_expire(app)) {
            return;
        }
        app_set_toast(app, true, "Failed to decrypt selected entry.");
        return;
    }
    app->has_inspected = true;
    app->reveal_password = false;
}

static bool copy_secret_safe(const char *secret) {
    sigset_t block_set;
    sigset_t old_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, SIGINT);
    sigaddset(&block_set, SIGTERM);
    sigaddset(&block_set, SIGHUP);
    bool masked = (sigprocmask(SIG_BLOCK, &block_set, &old_set) == 0);
    bool copied = clipboard_copy_secret(secret);
    if (masked) {
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
    }
    return copied;
}

static void action_copy_password(TuiApp *app) {
    if (app->filtered_count == 0U || !app->inspected) {
        return;
    }
    int64_t target_id = app->all_entries[app->filtered_idx[app->selected]].id;
    bool already_open = (app->has_inspected && app->inspected->id == target_id);

    if (!already_open) {
        crypto_wipe(app->inspected, sizeof(*app->inspected));
        if (!session_get_entry(&app->session, target_id, app->inspected)) {
            crypto_wipe(app->inspected, sizeof(*app->inspected));
            if (!verify_session_or_expire(app)) {
                return;
            }
            app_set_toast(app, true, "Failed to decrypt selected entry.");
            return;
        }
    } else if (!verify_session_or_expire(app)) {
        return;
    }

    bool copied = copy_secret_safe(app->inspected->password);
    if (!already_open) {
        crypto_wipe(app->inspected, sizeof(*app->inspected));
    }

    if (copied) {
        char msg[TUI_TOAST_CAP];
        snprintf(msg, sizeof(msg), "Password copied (auto-clears in %ds)", CLIPBOARD_CLEAR_SEC);
        app_set_toast(app, false, msg);
    } else {
        app_set_toast(app, true, "Clipboard unavailable (install wl-copy or xclip)");
    }
}

static void action_copy_username(TuiApp *app) {
    if (app->filtered_count == 0U) {
        return;
    }
    if (!verify_session_or_expire(app)) {
        return;
    }
    const VaultSummary *e = &app->all_entries[app->filtered_idx[app->selected]];
    if (e->username[0] == '\0') {
        app_set_toast(app, true, "Selected entry has no username");
        return;
    }
    if (copy_secret_safe(e->username)) {
        char msg[TUI_TOAST_CAP];
        snprintf(msg, sizeof(msg), "Username copied (auto-clears in %ds)", CLIPBOARD_CLEAR_SEC);
        app_set_toast(app, false, msg);
    } else {
        app_set_toast(app, true, "Clipboard unavailable (install wl-copy or xclip)");
    }
}

static void action_copy_totp(TuiApp *app) {
    if (app->filtered_count == 0U || !app->inspected) {
        return;
    }
    int64_t target_id = app->all_entries[app->filtered_idx[app->selected]].id;
    bool already_open = (app->has_inspected && app->inspected->id == target_id);

    if (!already_open) {
        crypto_wipe(app->inspected, sizeof(*app->inspected));
        if (!session_get_entry(&app->session, target_id, app->inspected)) {
            crypto_wipe(app->inspected, sizeof(*app->inspected));
            if (!verify_session_or_expire(app)) {
                return;
            }
            app_set_toast(app, true, "Failed to decrypt selected entry.");
            return;
        }
    } else if (!verify_session_or_expire(app)) {
        return;
    }

    if (app->inspected->totp[0] == '\0') {
        if (!already_open) {
            crypto_wipe(app->inspected, sizeof(*app->inspected));
        }
        app_set_toast(app, true, "No TOTP secret configured for this entry");
        return;
    }

    char code[16];
    memset(code, 0, sizeof(code));
    uint32_t rem_sec = 0U;
    time_t now = time(NULL);
    bool gen_ok = (now >= 0 && totp_generate(app->inspected->totp, (int64_t)now,
                                             code, sizeof(code), &rem_sec));
    if (!already_open) {
        crypto_wipe(app->inspected, sizeof(*app->inspected));
    }

    if (!gen_ok) {
        crypto_wipe(code, sizeof(code));
        app_set_toast(app, true, "Failed to generate TOTP code");
        return;
    }

    bool copied = copy_secret_safe(code);
    crypto_wipe(code, sizeof(code));

    if (copied) {
        char msg[TUI_TOAST_CAP];
        snprintf(msg, sizeof(msg), "TOTP copied (%us left; auto-clears in %ds)",
                 rem_sec, CLIPBOARD_CLEAR_SEC);
        app_set_toast(app, false, msg);
    } else {
        app_set_toast(app, true, "Clipboard unavailable (install wl-copy or xclip)");
    }
}

static EntryForm *form_alloc(void) {
    EntryForm *form = sodium_malloc(sizeof(*form));
    if (!form) {
        return NULL;
    }
    memset(form, 0, sizeof(*form));
    return form;
}

static void action_open_add(TuiApp *app) {
    if (!verify_session_or_expire(app)) {
        return;
    }
    form_destroy(app);
    EntryForm *form = form_alloc();
    if (!form) {
        app_set_toast(app, true, "Out of locked memory");
        return;
    }
    app->form = form;
    app->modal = MODAL_ADD;
    app->force_clear = true;
}

static void action_open_edit(TuiApp *app) {
    if (app->filtered_count == 0U || !verify_session_or_expire(app)) {
        return;
    }
    int64_t target_id = app->all_entries[app->filtered_idx[app->selected]].id;
    form_destroy(app);
    EntryForm *form = form_alloc();
    if (!form) {
        app_set_toast(app, true, "Out of locked memory");
        return;
    }
    if (!session_get_entry(&app->session, target_id, &form->entry)) {
        crypto_wipe(form, sizeof(*form));
        cpass_secret_free(form);
        if (!verify_session_or_expire(app)) {
            return;
        }
        app_set_toast(app, true, "Failed to decrypt entry for editing");
        return;
    }
    for (size_t i = 0U; i < FORM_FIELD_COUNT; i++) {
        form->len[i] = strlen(form_field_ptr(form, (FormField)i));
    }
    app->form = form;
    app->modal = MODAL_EDIT;
    app->force_clear = true;
}

static void action_open_delete(TuiApp *app) {
    if (app->filtered_count == 0U || !verify_session_or_expire(app)) {
        return;
    }
    const VaultSummary *sum = &app->all_entries[app->filtered_idx[app->selected]];
    app->delete_id = sum->id;
    snprintf(app->delete_title, sizeof(app->delete_title), "%s", sum->title);
    app->modal = MODAL_DELETE;
    app->force_clear = true;
}

static void action_quick_gen_password(TuiApp *app) {
    if (!verify_session_or_expire(app)) {
        return;
    }
    char *gen = sodium_malloc(25U);
    if (!gen) {
        app_set_toast(app, true, "Out of locked memory");
        return;
    }
    crypto_generate_password(gen, 24U);
    bool copied = copy_secret_safe(gen);
    crypto_wipe(gen, 25U);
    cpass_secret_free(gen);

    if (copied) {
        char msg[TUI_TOAST_CAP];
        snprintf(msg, sizeof(msg),
                 "Generated 24-char password copied (auto-clears in %ds)",
                 CLIPBOARD_CLEAR_SEC);
        app_set_toast(app, false, msg);
    } else {
        app_set_toast(app, true, "Clipboard unavailable (install wl-copy or xclip)");
    }
}

static void action_manual_lock(TuiApp *app) {
    form_destroy(app);
    app->modal = MODAL_NONE;
    app->delete_id = 0;
    crypto_wipe(app->delete_title, sizeof(app->delete_title));
    app_close_inspected(app);
    app_free_entries_cache(app);
    crypto_wipe(app->filter, sizeof(app->filter));
    app->filter_len = 0U;
    app->filter_focused = false;
    app->selected = 0U;
    app->scroll_top = 0U;
    app_clear_toast(app);
    if (app->use_agent) {
        (void)session_lock_in_agent(&app->session, app->vault_path, app->agent_sock);
    }
    session_lock(&app->session);
    app->relock_requested = true;
    app->force_clear = true;
}

static void form_submit(TuiApp *app) {
    EntryForm *form = app->form;
    if (!form) {
        return;
    }
    if (form->entry.title[0] == '\0') {
        snprintf(form->err, sizeof(form->err), "Title cannot be empty.");
        form->active = FORM_TITLE;
        return;
    }
    for (size_t i = 0U; i < FORM_FIELD_COUNT; i++) {
        const char *val = form_field_ptr(form, (FormField)i);
        if (vault_str_has_ctrl(val)) {
            snprintf(form->err, sizeof(form->err),
                     "%s contains disallowed control characters.", FORM_FIELDS[i].label);
            form->active = (FormField)i;
            return;
        }
    }

    if (form->entry.totp[0] != '\0') {
        char *norm_totp = sodium_malloc(MAX_TOTP_LEN);
        if (!norm_totp) {
            snprintf(form->err, sizeof(form->err), "Out of locked memory.");
            return;
        }
        memset(norm_totp, 0, MAX_TOTP_LEN);
        if (!totp_normalize_spec(form->entry.totp, norm_totp, MAX_TOTP_LEN)) {
            cpass_secret_free(norm_totp);
            snprintf(form->err, sizeof(form->err), "Invalid TOTP secret or otpauth:// URI.");
            form->active = FORM_TOTP;
            return;
        }
        crypto_wipe(form->entry.totp, MAX_TOTP_LEN);
        snprintf(form->entry.totp, MAX_TOTP_LEN, "%s", norm_totp);
        form->len[FORM_TOTP] = strlen(form->entry.totp);
        crypto_wipe(norm_totp, MAX_TOTP_LEN);
        cpass_secret_free(norm_totp);
    }

    bool is_add = (app->modal == MODAL_ADD);
    int64_t target_id = form->entry.id;
    bool ok = false;
    if (is_add) {
        int64_t new_id = 0;
        ok = session_add_entry(&app->session, &form->entry, &new_id);
        if (ok) {
            target_id = new_id;
        }
    } else {
        bool updated = false;
        ok = session_update_entry(&app->session, &form->entry, &updated) && updated;
    }

    form_destroy(app);
    app->modal = MODAL_NONE;
    app->force_clear = true;

    if (!ok) {
        if (!verify_session_or_expire(app)) {
            return;
        }
        app_set_toast(app, true, is_add ? "Failed to add entry." : "Failed to update entry.");
        return;
    }

    if (!app_refresh_entries(app, target_id)) {
        if (app->exit_reason == EXIT_NONE) {
            app_set_toast(app, true, "Saved entry, but failed to refresh entry list.");
        }
        return;
    }
    app_set_toast(app, false, is_add ? "Entry added to vault" : "Entry updated");
}

static void handle_form_key(TuiApp *app, const TermKey *key) {
    EntryForm *form = app->form;
    if (!form) {
        app->modal = MODAL_NONE;
        return;
    }

    FormField idx = form->active;
    char *buf = form_field_ptr(form, idx);
    size_t cap = FORM_FIELDS[idx].cap;

    switch (key->kind) {
    case KEY_ESC:
        form_destroy(app);
        app->modal = MODAL_NONE;
        app->force_clear = true;
        return;
    case KEY_CTRL_L:
        app->force_clear = true;
        return;
    case KEY_TAB:
    case KEY_DOWN:
        form->active = (FormField)((idx + 1) % FORM_FIELD_COUNT);
        return;
    case KEY_SHIFT_TAB:
    case KEY_UP:
        form->active = (FormField)((idx + FORM_FIELD_COUNT - 1) % FORM_FIELD_COUNT);
        return;
    case KEY_ENTER:
        if (idx + 1 < FORM_FIELD_COUNT) {
            form->active = (FormField)(idx + 1);
        } else {
            form_submit(app);
        }
        return;
    case KEY_CTRL_S:
        form_submit(app);
        return;
    case KEY_CTRL_G: {
        char *pw = form_field_ptr(form, FORM_PASS);
        crypto_wipe(pw, MAX_PASS_LEN);
        crypto_generate_password(pw, 24U);
        form->len[FORM_PASS] = 24U;
        form->err[0] = '\0';
        return;
    }
    case KEY_CTRL_R:
        if (idx == FORM_TOTP) {
            form->reveal_totp = !form->reveal_totp;
        } else {
            form->reveal_pass = !form->reveal_pass;
        }
        return;
    case KEY_BACKSPACE:
        form->err[0] = '\0';
        (void)utf8_buf_backspace(buf, &form->len[idx], FORM_FIELDS[idx].is_secret);
        return;
    case KEY_CTRL_U:
        form->err[0] = '\0';
        crypto_wipe(buf, cap);
        form->len[idx] = 0U;
        return;
    case KEY_CHAR:
        form->err[0] = '\0';
        if (!utf8_buf_append(buf, cap, &form->len[idx], key)) {
            snprintf(form->err, sizeof(form->err), "%s reached maximum length.",
                     FORM_FIELDS[idx].label);
        }
        return;
    default:
        return;
    }
}

static void handle_delete_key(TuiApp *app, const TermKey *key) {
    bool confirm = (key->kind == KEY_CHAR && key->utf8_len == 1U &&
                    (key->utf8[0] == 'y' || key->utf8[0] == 'Y'));
    int64_t target_id = app->delete_id;
    app->delete_id = 0;
    crypto_wipe(app->delete_title, sizeof(app->delete_title));
    app->modal = MODAL_NONE;
    app->force_clear = true;

    if (!confirm) {
        app_set_toast(app, false, "Deletion cancelled");
        return;
    }

    bool deleted = false;
    bool ok = session_delete_entry(&app->session, target_id, &deleted);
    if (!ok || !deleted) {
        if (!verify_session_or_expire(app)) {
            return;
        }
        app_set_toast(app, true, "Failed to delete entry");
        return;
    }

    if (!app_refresh_entries(app, 0)) {
        if (app->exit_reason == EXIT_NONE) {
            app_set_toast(app, true, "Entry deleted, but failed to refresh list.");
        }
        return;
    }
    app_set_toast(app, false, "Entry deleted");
}

static void move_selection(TuiApp *app, size_t new_sel) {
    if (app->filtered_count == 0U) {
        app->selected = 0U;
        return;
    }
    if (new_sel >= app->filtered_count) {
        new_sel = app->filtered_count - 1U;
    }
    if (new_sel != app->selected) {
        app->selected = new_sel;
        app_close_inspected(app);
    }
}

static void handle_filter_key(TuiApp *app, const TermKey *key) {
    if (key->kind == KEY_ENTER) {
        app->filter_focused = false;
        return;
    }
    if (key->kind == KEY_ESC) {
        app->filter_focused = false;
        return;
    }
    if (key->kind == KEY_BACKSPACE) {
        if (utf8_buf_backspace(app->filter, &app->filter_len, false)) {
            app_apply_filter(app);
        }
        return;
    }
    if (key->kind == KEY_CTRL_U) {
        if (app->filter_len > 0U) {
            app->filter[0] = '\0';
            app->filter_len = 0U;
            app_apply_filter(app);
        }
        return;
    }
    if (key->kind == KEY_UP && app->selected > 0U) {
        move_selection(app, app->selected - 1U);
        return;
    }
    if (key->kind == KEY_DOWN && app->selected + 1U < app->filtered_count) {
        move_selection(app, app->selected + 1U);
        return;
    }
    if (key->kind == KEY_CHAR) {
        if (utf8_buf_append(app->filter, sizeof(app->filter), &app->filter_len, key)) {
            app_apply_filter(app);
        }
    }
}

static void handle_nav_key(TuiApp *app, const TermKey *key) {
    int body_rows = (app->term.rows >= 6) ? (app->term.rows - 5) : 1;
    size_t half_page = (body_rows >= 2) ? (size_t)(body_rows / 2) : 1U;
    size_t full_page = (body_rows >= 1) ? (size_t)body_rows : 1U;

    switch (key->kind) {
    case KEY_CTRL_C:
        app->exit_reason = EXIT_QUIT;
        return;
    case KEY_CTRL_L:
        app->force_clear = true;
        return;
    case KEY_UP:
        if (app->selected > 0U) {
            move_selection(app, app->selected - 1U);
        }
        return;
    case KEY_DOWN:
        if (app->selected + 1U < app->filtered_count) {
            move_selection(app, app->selected + 1U);
        }
        return;
    case KEY_HOME:
        move_selection(app, 0U);
        return;
    case KEY_END:
        if (app->filtered_count > 0U) {
            move_selection(app, app->filtered_count - 1U);
        }
        return;
    case KEY_PGUP:
        move_selection(app, (app->selected > full_page) ? (app->selected - full_page) : 0U);
        return;
    case KEY_PGDN:
        if (app->filtered_count > 0U) {
            size_t target = app->selected + full_page;
            move_selection(app, (target >= app->filtered_count) ? (app->filtered_count - 1U) : target);
        }
        return;
    case KEY_CTRL_U:
        move_selection(app, (app->selected > half_page) ? (app->selected - half_page) : 0U);
        return;
    case KEY_CTRL_D:
        if (app->filtered_count > 0U) {
            size_t target = app->selected + half_page;
            move_selection(app, (target >= app->filtered_count) ? (app->filtered_count - 1U) : target);
        }
        return;
    case KEY_ENTER:
    case KEY_RIGHT:
        action_inspect_selected(app);
        return;
    case KEY_LEFT:
        if (app->has_inspected) {
            app_close_inspected(app);
            if (app->term.cols < TUI_SPLIT_MIN_COLS) {
                app->force_clear = true;
            }
        }
        return;
    case KEY_ESC:
        if (app->has_inspected) {
            app_close_inspected(app);
            if (app->term.cols < TUI_SPLIT_MIN_COLS) {
                app->force_clear = true;
            }
        } else if (app->filter_len > 0U) {
            app->filter[0] = '\0';
            app->filter_len = 0U;
            app_apply_filter(app);
        }
        return;
    case KEY_CHAR:
        if (key->utf8_len != 1U) {
            return;
        }
        switch (key->utf8[0]) {
        case 'q':
            app->exit_reason = EXIT_QUIT;
            return;
        case '/':
            app->filter_focused = true;
            return;
        case 'j':
            if (app->selected + 1U < app->filtered_count) {
                move_selection(app, app->selected + 1U);
            }
            return;
        case 'k':
            if (app->selected > 0U) {
                move_selection(app, app->selected - 1U);
            }
            return;
        case 'g':
            move_selection(app, 0U);
            return;
        case 'G':
            if (app->filtered_count > 0U) {
                move_selection(app, app->filtered_count - 1U);
            }
            return;
        case 'l':
            action_inspect_selected(app);
            return;
        case 'h':
            if (app->has_inspected) {
                app_close_inspected(app);
                if (app->term.cols < TUI_SPLIT_MIN_COLS) {
                    app->force_clear = true;
                }
            }
            return;
        case 'r':
            if (app->has_inspected) {
                app->reveal_password = !app->reveal_password;
            } else {
                app_set_toast(app, true, "Inspect entry first (Enter) to toggle password");
            }
            return;
        case 'y':
            action_copy_password(app);
            return;
        case 'u':
            action_copy_username(app);
            return;
        case 't':
            action_copy_totp(app);
            return;
        case 'a':
            action_open_add(app);
            return;
        case 'e':
            action_open_edit(app);
            return;
        case 'd':
            action_open_delete(app);
            return;
        case 'p':
            action_quick_gen_password(app);
            return;
        case 'L':
            action_manual_lock(app);
            return;
        default:
            return;
        }
    default:
        return;
    }
}

static void run_browser_loop(TuiApp *app) {
    app->force_clear = true;

    while (app->exit_reason == EXIT_NONE && !app->relock_requested) {
        bool live_totp = false;
        if (app->modal == MODAL_ADD || app->modal == MODAL_EDIT) {
            draw_entry_modal(app);
        } else if (app->modal == MODAL_DELETE) {
            draw_delete_modal(app);
        } else {
            live_totp = draw_browser_screen(app);
        }

        int poll_ms = session_remaining_ms(&app->session);
        if (live_totp) {
            int tick_ms = ms_until_next_second();
            if (poll_ms < 0 || poll_ms > tick_ms) {
                poll_ms = tick_ms;
            }
        }

        WaitEvent ev = wait_for_event(app, poll_ms);
        if (ev == WAIT_EXIT) {
            break;
        }
        if (ev != WAIT_INPUT) {
            continue;
        }

        TermKey key;
        while (app->exit_reason == EXIT_NONE && !app->relock_requested) {
            TermReadStatus rst = term_read_key(&key);
            if (rst == TERM_READ_EOF || rst == TERM_READ_ERROR) {
                app->exit_reason = EXIT_QUIT;
                break;
            }
            if (rst == TERM_READ_NONE) {
                break;
            }
            int sig_now = cpass_signals_term_sig();
            if (sig_now != 0) {
                app->exit_reason = EXIT_SIGNAL;
                app->term_sig = sig_now;
                break;
            }

            session_touch(&app->session);
            if (key.kind == KEY_NONE) {
                continue;
            }

            app_clear_toast(app);

            if (key.kind == KEY_CTRL_C) {
                app->exit_reason = EXIT_QUIT;
                break;
            }

            if (app->modal == MODAL_ADD || app->modal == MODAL_EDIT) {
                handle_form_key(app, &key);
            } else if (app->modal == MODAL_DELETE) {
                handle_delete_key(app, &key);
            } else if (app->filter_focused) {
                handle_filter_key(app, &key);
            } else {
                handle_nav_key(app, &key);
            }
        }
    }
}

static void app_cleanup(TuiApp *app) {
    term_leave(&app->term);

    form_destroy(app);
    app->modal = MODAL_NONE;
    app->delete_id = 0;
    crypto_wipe(app->delete_title, sizeof(app->delete_title));

    if (app->inspected) {
        cpass_secret_free(app->inspected);
        app->inspected = NULL;
    }
    app->has_inspected = false;
    app->reveal_password = false;

    app_free_entries_cache(app);

    crypto_wipe(app->filter, sizeof(app->filter));
    crypto_wipe(app->toast, sizeof(app->toast));

    fb_free(&app->fb);
    session_lock(&app->session);
    cpass_signals_cleanup();
    clipboard_reap_cleaner(false);
}

int main(int argc, char **argv) {
    (void)setlocale(LC_CTYPE, "");

    TuiOptions opts;
    if (!parse_tui_args(argc, argv, &opts)) {
        print_usage(argc > 0 ? argv[0] : "cpass-tui");
        return 1;
    }
    if (opts.show_help) {
        print_usage(argc > 0 ? argv[0] : "cpass-tui");
        return 0;
    }

    if (isatty(STDIN_FILENO) != 1 || isatty(STDOUT_FILENO) != 1) {
        fprintf(stderr, "Error: cpass-tui requires an interactive terminal (TTY) for stdin and stdout.\n");
        return 1;
    }

    if (!cpass_harden_process(true)) {
        fprintf(stderr, "Fatal: failed to apply process security hardening.\n");
        return 1;
    }

    if (!crypto_init()) {
        fprintf(stderr, "Fatal: failed to initialize libsodium.\n");
        cpass_signals_cleanup();
        return 1;
    }

    TuiApp app;
    memset(&app, 0, sizeof(app));
    const char *codeset = nl_langinfo(CODESET);
    app.use_utf8 = (codeset != NULL && strcmp(codeset, "UTF-8") == 0);
    app.timeout_sec = opts.timeout_sec;
    if (!opts.no_agent &&
        agent_default_socket_path(app.agent_sock, sizeof(app.agent_sock))) {
        app.use_agent = true;
    } else {
        app.use_agent = false;
        app.agent_sock[0] = '\0';
    }
    session_init(&app.session, opts.timeout_sec);

    char default_vault_path[4096];
    const char *vault_path = opts.vault_override;
    if (!vault_path) {
        if (!db_default_vault_path(default_vault_path, sizeof(default_vault_path))) {
            cpass_signals_cleanup();
            return 1;
        }
        vault_path = default_vault_path;
    }
    app.vault_path = vault_path;

    bool initialized = false;
    if (!session_open(&app.session, vault_path, &initialized)) {
        fprintf(stderr, "Fatal: failed to open vault '%s'.\n", vault_path);
        app_cleanup(&app);
        return 1;
    }

    if (!fb_init(&app.fb)) {
        fprintf(stderr, "Fatal: failed to allocate frame buffer.\n");
        app_cleanup(&app);
        return 1;
    }

    app.inspected = sodium_malloc(sizeof(*app.inspected));
    if (!app.inspected) {
        fprintf(stderr, "Fatal: failed to allocate locked memory.\n");
        app_cleanup(&app);
        return 1;
    }
    memset(app.inspected, 0, sizeof(*app.inspected));

    if (!term_enter(&app.term)) {
        fprintf(stderr, "Fatal: failed to enter raw terminal mode.\n");
        app_cleanup(&app);
        return 1;
    }
    app.force_clear = true;

    bool cur_initialized = initialized;
    bool allow_agent_unlock = app.use_agent;
    while (app.exit_reason == EXIT_NONE) {
        bool unlocked_via_agent = false;
        if (cur_initialized && allow_agent_unlock &&
            session_unlock_via_agent(&app.session, app.vault_path, app.agent_sock)) {
            unlocked_via_agent = true;
        } else {
            if (!run_auth_loop(&app, cur_initialized)) {
                break;
            }
            if (app.use_agent) {
                (void)session_cache_in_agent(&app.session, app.vault_path, app.agent_sock);
            }
        }
        allow_agent_unlock = app.use_agent;

        if (!app_refresh_entries(&app, 0)) {
            if (app.exit_reason == EXIT_NONE) {
                app.exit_reason = EXIT_ERROR;
                app.fatal_msg = "Fatal: failed to load vault entries.";
            }
            break;
        }
        if (unlocked_via_agent) {
            app_set_toast(&app, false, "Unlocked via cpass-agent");
        }

        app.relock_requested = false;
        run_browser_loop(&app);
        if (!app.relock_requested || app.exit_reason != EXIT_NONE) {
            break;
        }

        allow_agent_unlock = false;
        app.relock_requested = false;
        session_init(&app.session, app.timeout_sec);
        if (!session_open(&app.session, app.vault_path, &cur_initialized)) {
            app.exit_reason = EXIT_ERROR;
            app.fatal_msg = "Fatal: failed to reopen vault.";
            break;
        }
        app.force_clear = true;
    }

    app_cleanup(&app);

    switch (app.exit_reason) {
    case EXIT_TIMEOUT:
        printf("Idle timeout reached; vault locked and memory wiped.\n");
        return 0;
    case EXIT_SIGNAL:
        printf("Interrupted; vault locked and memory wiped.\n");
        return 128 + app.term_sig;
    case EXIT_QUIT:
        printf("Vault locked and memory wiped.\n");
        return 0;
    case EXIT_UNLOCK_FAILED:
        fprintf(stderr, "Access denied: maximum unlock attempts exceeded.\n");
        return 1;
    case EXIT_ERROR:
    default:
        if (app.fatal_msg) {
            fprintf(stderr, "%s\n", app.fatal_msg);
        }
        return 1;
    }
}
