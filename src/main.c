#define _XOPEN_SOURCE 700

#include "agent.h"
#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "sandbox.h"
#include "session.h"
#include "sss.h"
#include "totp.h"
#include "transfer.h"
#include "vault.h"
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <conio.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <wchar.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#define MIN_MASTER_PASS_LEN      8U
#define MAX_UNLOCK_ATTEMPTS      3
#define DEFAULT_IDLE_TIMEOUT_SEC 300
#define MAX_IDLE_TIMEOUT_SEC     86400
#define GEN_PASS_MIN             8
#define GEN_PASS_MAX             128
#define GEN_PASS_DEFAULT         24

typedef enum {
    INPUT_OK = 0,
    INPUT_EOF,
    INPUT_TOO_LONG,
    INPUT_INTERRUPTED,
    INPUT_TIMEOUT,
    INPUT_INVALID_CHAR,
    INPUT_ERROR
} InputStatus;

static volatile sig_atomic_t g_term_signal = 0;
static bool g_timed_out = false;
static int g_idle_timeout_sec = DEFAULT_IDLE_TIMEOUT_SEC;
static LockfastSession *g_active_session = NULL;

#ifndef _WIN32
static int g_sig_pipe[2] = {-1, -1};

static void handle_term_signal(int sig) {
    int saved_errno = errno;
    if (g_term_signal == 0) {
        g_term_signal = (sig_atomic_t)sig;
    }
    if (g_sig_pipe[1] >= 0) {
        uint8_t byte = 1;
        ssize_t wr = write(g_sig_pipe[1], &byte, 1);
        (void)wr;
    }
    errno = saved_errno;
}

static bool set_fd_cloexec_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0) {
        return false;
    }
    int status_flags = fcntl(fd, F_GETFL);
    if (status_flags < 0 || fcntl(fd, F_SETFL, status_flags | O_NONBLOCK) != 0) {
        return false;
    }
    return true;
}

static bool install_signal_handlers(void) {
    if (pipe(g_sig_pipe) != 0) {
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
        return false;
    }
    if (!set_fd_cloexec_nonblock(g_sig_pipe[0]) ||
        !set_fd_cloexec_nonblock(g_sig_pipe[1])) {
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
        return false;
    }

    struct sigaction sa_pipe;
    memset(&sa_pipe, 0, sizeof(sa_pipe));
    sa_pipe.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa_pipe, NULL) != 0) {
        return false;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_term_signal;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so blocking syscalls wake cleanly */

    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGHUP, &sa, NULL) != 0) {
        return false;
    }
    return true;
}

static bool harden_process(void) {
    umask(0077);

    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        return false;
    }

#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return false;
    }
#endif

    return install_signal_handlers();
}

static void cleanup_signal_pipe(void) {
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
}
#else
static bool harden_process(void) {
    return true;
}

static void cleanup_signal_pipe(void) {
}
#endif

static void free_secret(void *ptr) {
    if (ptr) {
        (void)sodium_mprotect_readwrite(ptr);
        sodium_free(ptr);
    }
}

static size_t cp_display_width(uint32_t cp, bool valid) {
    if (!valid || vault_is_disallowed_cp(cp)) {
        return 1U;
    }
    if (cp >= 0x20U && cp <= 0x7EU) {
        return 1U;
    }
#ifndef _WIN32
    int w = wcwidth((wchar_t)cp);
    if (w >= 0) {
        return (size_t)w;
    }
#endif
    return 1U;
}

static size_t sanitized_display_width(const char *s) {
    size_t off = 0;
    size_t total = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (vault_utf8_next_cp(s, &off, &cp, &valid)) {
        total += cp_display_width(cp, valid);
    }
    return total;
}

static void fprint_sanitized(FILE *stream, const char *s) {
    if (!s) {
        return;
    }
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            fputc('?', stream);
        } else {
            fwrite(s + prev, 1U, off - prev, stream);
        }
    }
}

static void print_sanitized(const char *s) {
    fprint_sanitized(stdout, s);
}

static void print_utf8_col(const char *s, size_t col_width) {
    if (!s) {
        s = "";
    }
    size_t total_cols = sanitized_display_width(s);
    if (total_cols <= col_width) {
        print_sanitized(s);
        for (size_t i = total_cols; i < col_width; i++) {
            putchar(' ');
        }
        return;
    }

    size_t limit = (col_width > 3U) ? (col_width - 3U) : col_width;
    size_t off = 0;
    size_t used = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!vault_utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        size_t w = cp_display_width(cp, valid);
        if (used + w > limit) {
            break;
        }
        if (!valid || vault_is_disallowed_cp(cp)) {
            putchar('?');
        } else {
            fwrite(s + prev, 1U, off - prev, stdout);
        }
        used += w;
    }

    if (col_width > 3U) {
        fputs("...", stdout);
        used += 3U;
    }
    for (size_t i = used; i < col_width; i++) {
        putchar(' ');
    }
}

#ifndef _WIN32
static int compute_poll_timeout_ms(const struct timespec *deadline, int timeout_sec) {
    if (timeout_sec <= 0) {
        return -1;
    }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return timeout_sec * 1000;
    }

    int64_t diff_ms = (int64_t)(deadline->tv_sec - now.tv_sec) * 1000 +
                      (int64_t)(deadline->tv_nsec - now.tv_nsec) / 1000000;
    if (diff_ms <= 0) {
        return 0;
    }
    if (diff_ms > (int64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)diff_ms;
}
#endif

static InputStatus read_line(char *buf, size_t size) {
    if (!buf || size == 0) {
        return INPUT_ERROR;
    }
    buf[0] = '\0';

#ifdef _WIN32
    size_t idx = 0;
    bool overflow = false;
    bool has_nul = false;
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {
        if (ch == '\0') {
            has_nul = true;
            continue;
        }
        if (!overflow && idx + 1U < size) {
            buf[idx++] = (char)ch;
        } else {
            overflow = true;
        }
    }
    if (ch == EOF && idx == 0 && !overflow && !has_nul) {
        return INPUT_EOF;
    }
    if (idx > 0 && buf[idx - 1] == '\r') {
        idx--;
    }
    if (has_nul) {
        crypto_wipe(buf, size);
        return INPUT_ERROR;
    }
    if (vault_buf_has_ctrl(buf, idx)) {
        crypto_wipe(buf, size);
        return INPUT_INVALID_CHAR;
    }
    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }
    buf[idx] = '\0';
    return INPUT_OK;
#else
    size_t idx = 0;
    bool overflow = false;
    bool has_nul = false;
    struct timespec deadline;
    memset(&deadline, 0, sizeof(deadline));
    if (g_idle_timeout_sec > 0 && clock_gettime(CLOCK_MONOTONIC, &deadline) == 0) {
        deadline.tv_sec += (time_t)g_idle_timeout_sec;
    }

    for (;;) {
        if (g_term_signal != 0) {
            crypto_wipe(buf, size);
            return INPUT_INTERRUPTED;
        }

        struct pollfd fds[2];
        fds[0].fd = STDIN_FILENO;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        nfds_t nfds = 1U;
        if (g_sig_pipe[0] >= 0) {
            fds[1].fd = g_sig_pipe[0];
            fds[1].events = POLLIN;
            fds[1].revents = 0;
            nfds = 2U;
        }

        int timeout_ms = compute_poll_timeout_ms(&deadline, g_idle_timeout_sec);
        int prc = poll(fds, nfds, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_term_signal != 0) {
                    crypto_wipe(buf, size);
                    return INPUT_INTERRUPTED;
                }
                continue;
            }
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }
        if (prc == 0) {
            crypto_wipe(buf, size);
            g_timed_out = true;
            return INPUT_TIMEOUT;
        }
        if (nfds == 2U && (fds[1].revents & POLLIN) != 0) {
            uint8_t drain[16];
            ssize_t rd = read(g_sig_pipe[0], drain, sizeof(drain));
            (void)rd;
            if (g_term_signal != 0) {
                crypto_wipe(buf, size);
                return INPUT_INTERRUPTED;
            }
        }
        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) {
            continue;
        }

        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_term_signal != 0) {
                    crypto_wipe(buf, size);
                    return INPUT_INTERRUPTED;
                }
                continue;
            }
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }

        if (n == 0) {
            if (idx == 0 && !overflow && !has_nul) {
                return INPUT_EOF;
            }
            break;
        }

        if (g_active_session) {
            session_touch(g_active_session);
        }

        if (ch == '\n') {
            break;
        }

        if (ch == '\0') {
            has_nul = true;
            continue;
        }

        if (!overflow && idx + 1U < size) {
            buf[idx++] = ch;
        } else {
            overflow = true;
        }
    }

    if (idx > 0 && buf[idx - 1] == '\r') {
        idx--;
    }

    if (has_nul) {
        crypto_wipe(buf, size);
        return INPUT_ERROR;
    }

    if (vault_buf_has_ctrl(buf, idx)) {
        crypto_wipe(buf, size);
        return INPUT_INVALID_CHAR;
    }

    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }

    buf[idx] = '\0';
    return INPUT_OK;
#endif
}

/* Cross-platform hidden password prompt (disables terminal echo, bypasses stdio buffers) */
static InputStatus read_password(const char *prompt, char *buf, size_t size) {
    if (!buf || size == 0) {
        return INPUT_ERROR;
    }
    buf[0] = '\0';

    printf("%s", prompt);
    fflush(stdout);

#ifdef _WIN32
    size_t idx = 0;
    bool overflow = false;
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n' && ch != EOF) {
        if (ch == 3) {
            printf("\n");
            crypto_wipe(buf, size);
            return INPUT_INTERRUPTED;
        }
        if (ch == 0 || ch == 0xE0) {
            (void)_getch();
            continue;
        }
        if (ch == '\b' || ch == 127) {
            if (idx > 0 && !overflow) {
                idx--;
            }
        } else if (ch >= 32 && ch != 127) {
            if (!overflow && idx + 1U < size) {
                buf[idx++] = (char)ch;
            } else {
                overflow = true;
            }
        }
    }
    printf("\n");
    if (ch == EOF && idx == 0 && !overflow) {
        return INPUT_EOF;
    }
    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }
    buf[idx] = '\0';
    return INPUT_OK;
#else
    sigset_t term_sigs, orig_sigs;
    sigemptyset(&term_sigs);
    sigaddset(&term_sigs, SIGINT);
    sigaddset(&term_sigs, SIGTERM);
    sigaddset(&term_sigs, SIGHUP);

    if (sigprocmask(SIG_BLOCK, &term_sigs, &orig_sigs) != 0) {
        return INPUT_ERROR;
    }

    if (g_term_signal != 0) {
        (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);
        crypto_wipe(buf, size);
        return INPUT_INTERRUPTED;
    }

    struct termios old_t, new_t;
    bool has_tty = (tcgetattr(STDIN_FILENO, &old_t) == 0);
    if (has_tty) {
        new_t = old_t;
        new_t.c_lflag &= ~(tcflag_t)ECHO;
        while (tcsetattr(STDIN_FILENO, TCSANOW, &new_t) != 0) {
            if (errno == EINTR) {
                continue;
            }
            while (tcsetattr(STDIN_FILENO, TCSANOW, &old_t) != 0 && errno == EINTR) {
            }
            (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }
    }

    (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);

    InputStatus status = read_line(buf, size);

    (void)sigprocmask(SIG_BLOCK, &term_sigs, &orig_sigs);
    if (has_tty) {
        while (tcsetattr(STDIN_FILENO, TCSANOW, &old_t) != 0 && errno == EINTR) {
        }
    }
    (void)sigprocmask(SIG_SETMASK, &orig_sigs, NULL);

    printf("\n");
    return status;
#endif
}

static bool report_bad_input(InputStatus status, const char *label, size_t max_chars) {
    if (status == INPUT_EOF || status == INPUT_INTERRUPTED ||
        status == INPUT_TIMEOUT || status == INPUT_ERROR) {
        return false;
    }
    if (status == INPUT_INVALID_CHAR) {
        printf("%s contains disallowed control characters.\n", label);
        return true;
    }
    if (status == INPUT_TOO_LONG) {
        printf("%s too long (maximum %zu characters).\n", label, max_chars);
    }
    return true;
}

static bool present_entry_actions(const char *password, const char *totp_code) {
    if (clipboard_available()) {
        if (totp_code) {
            printf("Action: [c] Copy password  [t] Copy TOTP  [r] Reveal password  [Enter] Skip (auto-clears in %ds): ",
                   CLIPBOARD_CLEAR_SEC);
        } else {
            printf("Password action: [c] Copy to clipboard (auto-clears in %ds)  [r] Reveal  [Enter] Skip: ",
                   CLIPBOARD_CLEAR_SEC);
        }
        fflush(stdout);

        char choice[8];
        InputStatus st = read_line(choice, sizeof(choice));
        if (st != INPUT_OK) {
            return report_bad_input(st, "Choice", sizeof(choice) - 1U);
        }

        if (choice[0] == 'c' || choice[0] == 'C') {
            if (clipboard_copy_secret(password)) {
                printf("Password copied to clipboard (will auto-clear in %d seconds).\n",
                       CLIPBOARD_CLEAR_SEC);
                return true;
            }
            printf("Clipboard copy failed. Reveal password on screen? [y/N]: ");
            fflush(stdout);
            InputStatus rst = read_line(choice, sizeof(choice));
            if (rst != INPUT_OK) {
                return report_bad_input(rst, "Choice", sizeof(choice) - 1U);
            }
            if (choice[0] == 'y' || choice[0] == 'Y') {
                printf("Password: ");
                print_sanitized(password);
                printf("\n");
            }
            return true;
        }
        if (totp_code && (choice[0] == 't' || choice[0] == 'T')) {
            if (clipboard_copy_secret(totp_code)) {
                printf("TOTP code copied to clipboard (will auto-clear in %d seconds).\n",
                       CLIPBOARD_CLEAR_SEC);
            } else {
                printf("Clipboard copy failed.\n");
            }
            return true;
        }
        if (choice[0] == 'r' || choice[0] == 'R') {
            printf("Password: ");
            print_sanitized(password);
            printf("\n");
        }
        return true;
    }

    printf("Reveal password on screen? [y/N]: ");
    fflush(stdout);
    char choice[8];
    InputStatus st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Choice", sizeof(choice) - 1U);
    }
    if (choice[0] == 'y' || choice[0] == 'Y') {
        printf("Password: ");
        print_sanitized(password);
        printf("\n");
    }
    return true;
}

static bool present_secret_password(const char *password) {
    return present_entry_actions(password, NULL);
}

static bool prompt_totp_spec(char *out_totp, size_t out_cap, bool *out_keep_running) {
    char *raw = sodium_malloc(512U);
    if (!raw) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return false;
    }
    memset(raw, 0, 512U);

    for (;;) {
        InputStatus st = read_password("TOTP secret or otpauth:// URI (optional, Enter to skip): ",
                                       raw,
                                       512U);
        if (st != INPUT_OK) {
            *out_keep_running = report_bad_input(st, "TOTP", 511U);
            if (!*out_keep_running) {
                free_secret(raw);
                return false;
            }
            crypto_wipe(raw, 512U);
            continue;
        }
        if (raw[0] == '\0') {
            out_totp[0] = '\0';
            free_secret(raw);
            return true;
        }
        if (!totp_normalize_spec(raw, out_totp, out_cap)) {
            crypto_wipe(raw, 512U);
            printf("Invalid TOTP secret or otpauth:// URI. Try again or press Enter to skip.\n");
            continue;
        }
        free_secret(raw);
        return true;
    }
}

static bool handle_add(LockfastSession *session) {
    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(entry, 0, sizeof(*entry));

    bool keep_running = true;
    InputStatus st;

    printf("Title (e.g., GitHub): ");
    fflush(stdout);
    st = read_line(entry->title, sizeof(entry->title));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Title", sizeof(entry->title) - 1U);
        goto cleanup;
    }
    if (entry->title[0] == '\0') {
        printf("Title cannot be empty.\n");
        goto cleanup;
    }

    printf("Username / Email: ");
    fflush(stdout);
    st = read_line(entry->username, sizeof(entry->username));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Username", sizeof(entry->username) - 1U);
        goto cleanup;
    }

    printf("URL: ");
    fflush(stdout);
    st = read_line(entry->url, sizeof(entry->url));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "URL", sizeof(entry->url) - 1U);
        goto cleanup;
    }

    printf("Folder (optional): ");
    fflush(stdout);
    st = read_line(entry->folder, sizeof(entry->folder));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Folder", sizeof(entry->folder) - 1U);
        goto cleanup;
    }

    printf("Collection (optional): ");
    fflush(stdout);
    st = read_line(entry->collection, sizeof(entry->collection));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Collection", sizeof(entry->collection) - 1U);
        goto cleanup;
    }

    char choice[8];
    printf("Generate strong random password? [Y/n]: ");
    fflush(stdout);
    st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
        goto cleanup;
    }

    bool generated = false;
    if (choice[0] == 'n' || choice[0] == 'N') {
        st = read_password("Password: ", entry->password, sizeof(entry->password));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Password", sizeof(entry->password) - 1U);
            goto cleanup;
        }
    } else {
        crypto_generate_password(entry->password, 20U);
        generated = true;
    }

    printf("Notes (optional): ");
    fflush(stdout);
    st = read_line(entry->notes, sizeof(entry->notes));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Notes", sizeof(entry->notes) - 1U);
        goto cleanup;
    }

    if (!prompt_totp_spec(entry->totp, sizeof(entry->totp), &keep_running)) {
        goto cleanup;
    }

    int64_t new_id = 0;
    bool saved = session_add_entry(session, entry, &new_id);
    if (saved) {
        printf("Saved '");
        print_sanitized(entry->title);
        printf("' (#%" PRId64 ") to vault.\n", new_id);
        if (generated) {
            keep_running = present_secret_password(entry->password);
        }
    } else {
        printf("Error: could not save entry.\n");
    }

    if (g_term_signal != 0 || g_timed_out) {
        keep_running = false;
    }

cleanup:
    free_secret(entry);
    return keep_running;
}

static void print_summary_table(const VaultSummary *list, size_t count) {
    printf("\n%-5s | %-22s | %-24s | %s\n", "ID", "Title", "Username", "URL");
    printf("------+------------------------+--------------------------+--------------------\n");
    for (size_t i = 0; i < count; i++) {
        printf("%-5" PRId64 " | ", list[i].id);
        print_utf8_col(list[i].title, 22U);
        printf(" | ");
        print_utf8_col(list[i].username, 24U);
        printf(" | ");
        print_sanitized(list[i].url);
        printf("\n");
    }
    printf("\n");
}

static bool handle_list(LockfastSession *session, const char *filter) {
    VaultSummary *list = NULL;
    size_t count = 0;

    bool ok = session_list_entries(session, filter, &list, &count);
    if (!ok) {
        printf("Error reading vault entries.\n");
        return g_term_signal == 0;
    }

    if (count == 0) {
        printf("No entries found.\n");
        free(list);
        return g_term_signal == 0;
    }

    print_summary_table(list, count);

    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    return g_term_signal == 0;
}

static bool handle_view(LockfastSession *session) {
    char id_buf[32];
    printf("Enter entry ID to decrypt: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!vault_parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(entry, 0, sizeof(*entry));

    bool keep_running = true;
    bool ok = session_get_entry(session, id, entry);

    if (g_term_signal != 0) {
        keep_running = false;
        goto cleanup;
    }

    if (!ok) {
        printf("Entry #%" PRId64 " not found or decryption failed.\n", id);
        goto cleanup;
    }

    printf("\n--- Entry #%" PRId64 " ---\n", entry->id);
    printf("Title:    ");
    print_sanitized(entry->title);
    printf("\nUsername: ");
    print_sanitized(entry->username);
    printf("\nURL:      ");
    print_sanitized(entry->url);
    printf("\n");
    if (entry->folder[0] != '\0') {
        printf("Folder:   ");
        print_sanitized(entry->folder);
        printf("\n");
    }
    if (entry->collection[0] != '\0') {
        printf("Collection: ");
        print_sanitized(entry->collection);
        printf("\n");
    }
    if (entry->notes[0] != '\0') {
        printf("Notes:    ");
        print_sanitized(entry->notes);
        printf("\n");
    }

    char totp_code[16];
    memset(totp_code, 0, sizeof(totp_code));
    bool has_totp_code = false;
    if (entry->totp[0] != '\0') {
        uint32_t rem_sec = 0;
        time_t now = time(NULL);
        if (now >= 0 && totp_generate(entry->totp, (int64_t)now, totp_code, sizeof(totp_code), &rem_sec)) {
            size_t clen = strlen(totp_code);
            if (clen == 6U) {
                printf("TOTP:     %.3s %.3s (%us left)\n", totp_code, totp_code + 3U, rem_sec);
            } else if (clen == 8U) {
                printf("TOTP:     %.4s %.4s (%us left)\n", totp_code, totp_code + 4U, rem_sec);
            } else {
                printf("TOTP:     %s (%us left)\n", totp_code, rem_sec);
            }
            has_totp_code = true;
        } else {
            printf("TOTP:     [invalid TOTP configuration]\n");
        }
    }
    if (entry->passkey.present) {
        char pk_summary[1024];
        vault_passkey_format_summary(&entry->passkey, pk_summary, sizeof(pk_summary));
        printf("Passkey:  ");
        print_sanitized(pk_summary);
        printf("\n");
        crypto_wipe(pk_summary, sizeof(pk_summary));
    }
    printf("----------------\n");

    keep_running = present_entry_actions(entry->password, has_totp_code ? totp_code : NULL);
    crypto_wipe(totp_code, sizeof(totp_code));

cleanup:
    free_secret(entry);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool prompt_edit_field(const char *label,
                              const char *current_val,
                              char *out_val,
                              size_t cap,
                              bool required,
                              bool *out_keep_running) {
    printf("%s [", label);
    print_sanitized(current_val);
    printf("] (Enter to keep): ");
    fflush(stdout);

    InputStatus st = read_line(out_val, cap);
    if (st != INPUT_OK) {
        *out_keep_running = report_bad_input(st, label, cap - 1U);
        return false;
    }
    if (out_val[0] == '\0') {
        memcpy(out_val, current_val, cap);
        if (required && out_val[0] == '\0') {
            printf("%s cannot be empty.\n", label);
            return false;
        }
    }
    return true;
}

static bool handle_edit(LockfastSession *session) {
    char id_buf[32];
    printf("Enter entry ID to edit: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!vault_parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultEntry *cur = sodium_malloc(sizeof(*cur));
    VaultEntry *upd = sodium_malloc(sizeof(*upd));
    if (!cur || !upd) {
        fprintf(stderr, "Error: out of locked memory.\n");
        free_secret(cur);
        free_secret(upd);
        return true;
    }
    memset(cur, 0, sizeof(*cur));
    memset(upd, 0, sizeof(*upd));

    bool keep_running = true;
    if (!session_get_entry(session, id, cur)) {
        printf("Entry #%" PRId64 " not found or decryption failed.\n", id);
        goto cleanup;
    }

    upd->id = cur->id;
    memcpy(&upd->passkey, &cur->passkey, sizeof(upd->passkey));

    if (!prompt_edit_field("Title", cur->title, upd->title, sizeof(upd->title), true, &keep_running) ||
        !prompt_edit_field("Username", cur->username, upd->username, sizeof(upd->username), false, &keep_running) ||
        !prompt_edit_field("URL", cur->url, upd->url, sizeof(upd->url), false, &keep_running) ||
        !prompt_edit_field("Folder", cur->folder, upd->folder, sizeof(upd->folder), false, &keep_running) ||
        !prompt_edit_field("Collection", cur->collection, upd->collection, sizeof(upd->collection), false, &keep_running)) {
        goto cleanup;
    }

    char choice[8];
    printf("Change password? [y/N]: ");
    fflush(stdout);
    st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
        goto cleanup;
    }

    bool generated = false;
    if (choice[0] == 'y' || choice[0] == 'Y') {
        printf("Generate strong random password? [Y/n]: ");
        fflush(stdout);
        st = read_line(choice, sizeof(choice));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
            goto cleanup;
        }
        if (choice[0] == 'n' || choice[0] == 'N') {
            st = read_password("New password: ", upd->password, sizeof(upd->password));
            if (st != INPUT_OK) {
                keep_running = report_bad_input(st, "Password", sizeof(upd->password) - 1U);
                goto cleanup;
            }
        } else {
            crypto_generate_password(upd->password, 20U);
            generated = true;
        }
    } else {
        memcpy(upd->password, cur->password, sizeof(upd->password));
    }

    if (!prompt_edit_field("Notes", cur->notes, upd->notes, sizeof(upd->notes), false, &keep_running)) {
        goto cleanup;
    }

    if (cur->totp[0] == '\0') {
        if (!prompt_totp_spec(upd->totp, sizeof(upd->totp), &keep_running)) {
            goto cleanup;
        }
    } else {
        printf("TOTP is configured. [k] Keep  [u] Update  [c] Clear: ");
        fflush(stdout);
        st = read_line(choice, sizeof(choice));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1U);
            goto cleanup;
        }
        if (choice[0] == 'u' || choice[0] == 'U') {
            if (!prompt_totp_spec(upd->totp, sizeof(upd->totp), &keep_running)) {
                goto cleanup;
            }
        } else if (choice[0] == 'c' || choice[0] == 'C') {
            upd->totp[0] = '\0';
        } else {
            memcpy(upd->totp, cur->totp, sizeof(upd->totp));
        }
    }

    bool updated = false;
    if (session_update_entry(session, upd, &updated) && updated) {
        printf("Updated entry #%" PRId64 " ('", upd->id);
        print_sanitized(upd->title);
        printf("').\n");
        if (generated) {
            keep_running = present_secret_password(upd->password);
        }
    } else {
        printf("Error: could not update entry #%" PRId64 ".\n", upd->id);
    }

cleanup:
    free_secret(upd);
    free_secret(cur);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool handle_delete(LockfastSession *session) {
    char id_buf[32];
    printf("Enter entry ID to delete: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!vault_parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultSummary *summary = sodium_malloc(sizeof(*summary));
    if (!summary) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(summary, 0, sizeof(*summary));

    bool keep_running = true;
    if (!session_get_entry_summary(session, id, summary)) {
        printf("Entry #%" PRId64 " not found.\n", id);
        goto cleanup;
    }

    printf("Delete entry #%" PRId64 " ('", summary->id);
    print_sanitized(summary->title);
    printf("')? [y/N]: ");
    fflush(stdout);

    char confirm[8];
    st = read_line(confirm, sizeof(confirm));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Confirmation", sizeof(confirm) - 1U);
        goto cleanup;
    }

    bool confirmed = ((confirm[0] == 'y' || confirm[0] == 'Y') &&
                      (confirm[1] == '\0' || strcmp(confirm + 1, "es") == 0 ||
                       strcmp(confirm + 1, "ES") == 0));
    if (!confirmed) {
        printf("Deletion cancelled.\n");
        goto cleanup;
    }

    bool deleted = false;
    bool ok = session_delete_entry(session, id, &deleted);
    if (ok && deleted) {
        printf("Deleted entry #%" PRId64 ".\n", id);
    } else {
        printf("Entry #%" PRId64 " not found.\n", id);
    }

cleanup:
    free_secret(summary);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool prompt_confirmed_password(const char *prompt1,
                                      const char *prompt2,
                                      const char *label,
                                      char *pass1,
                                      char *pass2,
                                      size_t cap,
                                      bool *out_stream_abort) {
    *out_stream_abort = false;
    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st1 = read_password(prompt1, pass1, cap);
        if (st1 != INPUT_OK) {
            if (!report_bad_input(st1, label, cap - 1U)) {
                *out_stream_abort = true;
                return false;
            }
            crypto_wipe(pass1, cap);
            continue;
        }

        if (strlen(pass1) < MIN_MASTER_PASS_LEN) {
            printf("%s must be at least %u characters.\n", label, MIN_MASTER_PASS_LEN);
            crypto_wipe(pass1, cap);
            continue;
        }

        InputStatus st2 = read_password(prompt2, pass2, cap);
        if (st2 != INPUT_OK) {
            crypto_wipe(pass1, cap);
            if (!report_bad_input(st2, label, cap - 1U)) {
                *out_stream_abort = true;
                return false;
            }
            continue;
        }

        if (strcmp(pass1, pass2) != 0) {
            printf("Passwords did not match.\n");
            crypto_wipe(pass1, cap);
            crypto_wipe(pass2, cap);
            continue;
        }

        crypto_wipe(pass2, cap);
        return true;
    }

    printf("Too many failed password attempts.\n");
    return false;
}

static bool prompt_new_master_password(char *pass1,
                                       char *pass2,
                                       size_t cap,
                                       bool *out_stream_abort) {
    return prompt_confirmed_password("Set master password: ",
                                     "Confirm master password: ",
                                     "Master password",
                                     pass1,
                                     pass2,
                                     cap,
                                     out_stream_abort);
}

static bool handle_change_master_password(LockfastSession *session,
                                         const char *vault_path,
                                         bool use_agent,
                                         const char *sock_path) {
    char *old_pass = sodium_malloc(MAX_PASS_LEN);
    char *new_pass1 = sodium_malloc(MAX_PASS_LEN);
    char *new_pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!old_pass || !new_pass1 || !new_pass2) {
        fprintf(stderr, "Error: out of locked memory.\n");
        free_secret(old_pass);
        free_secret(new_pass1);
        free_secret(new_pass2);
        return true;
    }
    memset(old_pass, 0, MAX_PASS_LEN);
    memset(new_pass1, 0, MAX_PASS_LEN);
    memset(new_pass2, 0, MAX_PASS_LEN);

    bool keep_running = true;
    InputStatus st = read_password("Current master password: ", old_pass, MAX_PASS_LEN);
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Current password", MAX_PASS_LEN - 1U);
        goto cleanup;
    }

    bool stream_abort = false;
    if (!prompt_new_master_password(new_pass1, new_pass2, MAX_PASS_LEN, &stream_abort)) {
        keep_running = !stream_abort && g_term_signal == 0 && !g_timed_out;
        goto cleanup;
    }

    uint8_t old_salt[VAULT_SALT_LEN];
    uint8_t old_vid[AGENT_VAULT_ID_LEN];
    bool have_old_vid = (use_agent &&
                         session_get_vault_salt(session, old_salt) &&
                         agent_compute_vault_id(vault_path, old_salt, old_vid));
    crypto_wipe(old_salt, sizeof(old_salt));

    printf("Re-wrapping DEK with new master password...\n");
    if (session_change_master_password(session, old_pass, new_pass1)) {
        printf("Master password updated.\n");
        if (use_agent) {
            if (have_old_vid) {
                (void)agent_lock_vault(sock_path, old_vid);
            }
            (void)session_cache_in_agent(session, vault_path, sock_path);
        }
    } else {
        printf("Failed to update master password (incorrect current password).\n");
    }
    crypto_wipe(old_vid, sizeof(old_vid));

cleanup:
    free_secret(new_pass2);
    free_secret(new_pass1);
    free_secret(old_pass);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

typedef enum {
    CMD_INTERACTIVE = 0,
    CMD_GEN,
    CMD_GET,
    CMD_TOTP,
    CMD_EXPORT,
    CMD_IMPORT,
    CMD_AGENT,
    CMD_EMERGENCY
} CliCommand;

typedef enum {
    AGENT_SUB_STATUS = 0,
    AGENT_SUB_LOCK,
    AGENT_SUB_STOP
} AgentSubCmd;

typedef enum {
    EM_SUB_SETUP = 0,
    EM_SUB_STATUS,
    EM_SUB_REVOKE,
    EM_SUB_RECOVER
} EmergencySubCmd;

typedef enum {
    XFER_FMT_AUTO = 0,
    XFER_FMT_LOCKFAST,
    XFER_FMT_CSV,
    XFER_FMT_JSON_AUTO,
    XFER_FMT_ZIP_AUTO,
    XFER_FMT_BW_JSON,
    XFER_FMT_BW_ENC_JSON,
    XFER_FMT_BW_ORG_JSON,
    XFER_FMT_BW_ORG_ENC_JSON,
    XFER_FMT_PROTON_ZIP,
    XFER_FMT_PROTON_JSON,
    XFER_FMT_PROTON_PGP_ZIP,
    XFER_FMT_PROTON_PGP
} CliTransferFmt;

typedef struct {
    CliCommand      cmd;
    const char     *vault_override;
    bool            show_help;
    bool            show_version;
    bool            reveal;
    bool            no_agent;
    bool            no_sandbox;
    int             gen_len;
    const char     *target;
    CliTransferFmt  xfer_fmt;
    AgentSubCmd     agent_sub;
    EmergencySubCmd em_sub;
    int             em_threshold;
    int             em_shares;
    const char     *em_label;
    bool            em_rotate_dek;
    int64_t         em_slot_id;
} CliOptions;

static bool ascii_streq_ci(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (unsigned char)(ca + ('a' - 'A'));
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (unsigned char)(cb + ('a' - 'A'));
        }
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static bool ends_with_ci(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    if (slen < suflen) {
        return false;
    }
    return ascii_streq_ci(s + (slen - suflen), suffix);
}

static void report_plaintext_export(size_t exported,
                                  const char *path,
                                  const char *kind_label) {
    printf("Exported %zu entr%s to '", exported, exported == 1U ? "y" : "ies");
    print_sanitized(path);
    printf("'.\n");
    printf("WARNING: %s files expose unencrypted passwords, TOTP secrets, and passkeys. Securely delete '",
           kind_label);
    print_sanitized(path);
    printf("' after importing elsewhere.\n");
}

static bool exec_export_file(LockfastSession *session,
                             CliTransferFmt fmt,
                             const char *path,
                             bool *out_stream_abort,
                             bool *out_success) {
    *out_stream_abort = false;
    *out_success = false;

    size_t exported = 0;
    char err[256];
    err[0] = '\0';

    if (fmt == XFER_FMT_BW_JSON || fmt == XFER_FMT_BW_ORG_JSON ||
        fmt == XFER_FMT_PROTON_ZIP || fmt == XFER_FMT_PROTON_JSON) {
        const char *label = (fmt == XFER_FMT_BW_JSON)
                                ? "Plaintext Bitwarden JSON"
                            : (fmt == XFER_FMT_BW_ORG_JSON)
                                ? "Plaintext Bitwarden Organization JSON"
                            : (fmt == XFER_FMT_PROTON_ZIP
                                ? "Plaintext Proton Pass ZIP"
                                : "Plaintext Proton Pass JSON");
        const char *fail_pfx = (fmt == XFER_FMT_BW_JSON || fmt == XFER_FMT_BW_ORG_JSON)
                                   ? "Bitwarden JSON export failed"
                                   : (fmt == XFER_FMT_PROTON_ZIP ? "Proton Pass ZIP export failed"
                                                                 : "Proton Pass JSON export failed");
        bool ok = (fmt == XFER_FMT_BW_JSON)
                      ? session_export_bitwarden_json(session, path, &exported, err, sizeof(err))
                  : (fmt == XFER_FMT_BW_ORG_JSON)
                      ? session_export_bitwarden_org_json(session, path, &exported, err, sizeof(err))
                  : (fmt == XFER_FMT_PROTON_ZIP)
                      ? session_export_proton_zip(session, path, &exported, err, sizeof(err))
                      : session_export_proton_json(session, path, &exported, err, sizeof(err));
        if (ok) {
            report_plaintext_export(exported, path, label);
            *out_success = true;
        } else {
            fprintf(stderr, "%s: ", fail_pfx);
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
        return g_term_signal == 0 && !g_timed_out;
    }

    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!pass1 || !pass2) {
        fprintf(stderr, "Error: out of locked memory.\n");
        free_secret(pass1);
        free_secret(pass2);
        return true;
    }
    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);

    bool keep_running = true;
    bool is_bw_enc = (fmt == XFER_FMT_BW_ENC_JSON || fmt == XFER_FMT_BW_ORG_ENC_JSON);
    bool is_bw_org_enc = (fmt == XFER_FMT_BW_ORG_ENC_JSON);
    bool is_proton_pgp = (fmt == XFER_FMT_PROTON_PGP_ZIP || fmt == XFER_FMT_PROTON_PGP);
    const char *p1 = is_bw_enc      ? "Set Bitwarden backup password: "
                   : is_proton_pgp  ? "Set Proton Pass PGP password: "
                                    : "Set backup password: ";
    const char *p2 = is_bw_enc      ? "Confirm Bitwarden backup password: "
                   : is_proton_pgp  ? "Confirm Proton Pass PGP password: "
                                    : "Confirm backup password: ";
    const char *plabel = is_bw_enc      ? "Bitwarden backup password"
                       : is_proton_pgp  ? "Proton Pass PGP password"
                                        : "Backup password";

    if (!prompt_confirmed_password(p1, p2, plabel, pass1, pass2, MAX_PASS_LEN, out_stream_abort)) {
        keep_running = !(*out_stream_abort) && g_term_signal == 0 && !g_timed_out;
        goto cleanup;
    }

    if (is_bw_enc) {
        printf("Encrypting Bitwarden%s backup with Argon2id...\n", is_bw_org_enc ? " Organization" : "");
        bool ok = is_bw_org_enc
                      ? session_export_bitwarden_org_json_encrypted(session, path, pass1, &exported, err, sizeof(err))
                      : session_export_bitwarden_json_encrypted(session, path, pass1, &exported, err, sizeof(err));
        if (ok) {
            printf("Exported %zu entr%s (encrypted Bitwarden%s JSON, Argon2id) to '",
                   exported,
                   exported == 1U ? "y" : "ies",
                   is_bw_org_enc ? " Organization" : "");
            print_sanitized(path);
            printf("'.\n");
            *out_success = true;
        } else {
            fprintf(stderr, "Encrypted Bitwarden JSON export failed: ");
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
    } else if (is_proton_pgp) {
        printf("Encrypting Proton Pass backup with OpenPGP (AES-256 + SHA-256 S2K)...\n");
        bool as_zip = (fmt == XFER_FMT_PROTON_PGP_ZIP);
        bool ok = as_zip
                      ? session_export_proton_pgp_zip(session, path, pass1, &exported, err, sizeof(err))
                      : session_export_proton_pgp(session, path, pass1, &exported, err, sizeof(err));
        if (ok) {
            printf("Exported %zu entr%s (encrypted Proton Pass PGP%s) to '",
                   exported,
                   exported == 1U ? "y" : "ies",
                   as_zip ? " ZIP" : "");
            print_sanitized(path);
            printf("'.\n");
            *out_success = true;
        } else {
            fprintf(stderr, "Proton Pass PGP%s export failed: ", as_zip ? " ZIP" : "");
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
    } else {
        printf("Encrypting backup with Argon2id...\n");
        if (session_export_lockfast(session, path, pass1, &exported, err, sizeof(err))) {
            printf("Exported %zu entr%s to '", exported, exported == 1U ? "y" : "ies");
            print_sanitized(path);
            printf("'.\n");
            *out_success = true;
        } else {
            fprintf(stderr, "Export failed: ");
            fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
            fprintf(stderr, "\n");
        }
    }

cleanup:
    free_secret(pass2);
    free_secret(pass1);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool handle_export(LockfastSession *session) {
    char fmt_in[32];
    printf("Export format ([1] Encrypted .lockfast  [2] Encrypted Bitwarden JSON  [3] Encrypted Bitwarden Org JSON  [4] Encrypted Proton Pass PGP ZIP  [5] Encrypted Proton Pass .pgp  [6] Plaintext Bitwarden JSON  [7] Plaintext Bitwarden Org JSON  [8] Plaintext Proton Pass ZIP  [9] Plaintext Proton Pass JSON): ");
    fflush(stdout);
    InputStatus st = read_line(fmt_in, sizeof(fmt_in));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Format", sizeof(fmt_in) - 1U);
    }

    CliTransferFmt fmt;
    if (strcmp(fmt_in, "1") == 0 || ascii_streq_ci(fmt_in, "lockfast")) {
        fmt = XFER_FMT_LOCKFAST;
    } else if (strcmp(fmt_in, "2") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-enc-json") ||
               ascii_streq_ci(fmt_in, "bw-enc-json")) {
        fmt = XFER_FMT_BW_ENC_JSON;
    } else if (strcmp(fmt_in, "3") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-org-enc-json") ||
               ascii_streq_ci(fmt_in, "bw-org-enc-json")) {
        fmt = XFER_FMT_BW_ORG_ENC_JSON;
    } else if (strcmp(fmt_in, "4") == 0 ||
               ascii_streq_ci(fmt_in, "proton-pgp-zip") ||
               ascii_streq_ci(fmt_in, "proton-enc-zip")) {
        fmt = XFER_FMT_PROTON_PGP_ZIP;
    } else if (strcmp(fmt_in, "5") == 0 || ascii_streq_ci(fmt_in, "proton-pgp")) {
        fmt = XFER_FMT_PROTON_PGP;
    } else if (strcmp(fmt_in, "6") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-json") ||
               ascii_streq_ci(fmt_in, "bw-json") ||
               ascii_streq_ci(fmt_in, "json")) {
        fmt = XFER_FMT_BW_JSON;
    } else if (strcmp(fmt_in, "7") == 0 ||
               ascii_streq_ci(fmt_in, "bitwarden-org-json") ||
               ascii_streq_ci(fmt_in, "bw-org-json")) {
        fmt = XFER_FMT_BW_ORG_JSON;
    } else if (strcmp(fmt_in, "8") == 0 || ascii_streq_ci(fmt_in, "proton-zip")) {
        fmt = XFER_FMT_PROTON_ZIP;
    } else if (strcmp(fmt_in, "9") == 0 || ascii_streq_ci(fmt_in, "proton-json")) {
        fmt = XFER_FMT_PROTON_JSON;
    } else {
        printf("Unknown export format.\n");
        return true;
    }

    char path[4096];
    const char *path_prompt = (fmt == XFER_FMT_BW_JSON || fmt == XFER_FMT_BW_ENC_JSON ||
                               fmt == XFER_FMT_BW_ORG_JSON || fmt == XFER_FMT_BW_ORG_ENC_JSON)
                                  ? "Bitwarden JSON output path (.json): "
                              : (fmt == XFER_FMT_PROTON_PGP_ZIP)
                                  ? "Proton Pass PGP ZIP output path (.zip): "
                              : (fmt == XFER_FMT_PROTON_PGP)
                                  ? "Proton Pass PGP output path (.pgp): "
                              : (fmt == XFER_FMT_PROTON_ZIP)
                                  ? "Proton Pass ZIP output path (.zip): "
                              : (fmt == XFER_FMT_PROTON_JSON)
                                  ? "Proton Pass JSON output path (.json): "
                                  : "Backup output path (.lockfast): ";
    printf("%s", path_prompt);
    fflush(stdout);
    st = read_line(path, sizeof(path));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Output path", sizeof(path) - 1U);
    }
    if (path[0] == '\0') {
        printf("Export cancelled.\n");
        return true;
    }

    bool stream_abort = false;
    bool success = false;
    (void)success;
    return exec_export_file(session, fmt, path, &stream_abort, &success);
}

static void report_import_outcome(bool ok,
                                  const char *path,
                                  const char *fail_pfx,
                                  const char *plaintext_desc,
                                  const TransferStats *stats,
                                  const char *err,
                                  bool *out_success) {
    if (ok) {
        printf("Imported %zu entr%s (%zu skipped).\n",
               stats->imported,
               stats->imported == 1U ? "y" : "ies",
               stats->skipped);
        if (plaintext_desc != NULL) {
            printf("WARNING: %s. Securely delete '", plaintext_desc);
            print_sanitized(path);
            printf("' now.\n");
        }
        if (err != NULL && err[0] != '\0') {
            printf("Warning: ");
            print_sanitized(err);
            printf("\n");
        }
        *out_success = true;
    } else {
        fprintf(stderr, "%s: ", fail_pfx);
        fprint_sanitized(stderr, err[0] != '\0' ? err : "unknown error");
        fprintf(stderr, "\n");
    }
}

static bool prompt_import_password(const char *prompt,
                                   const char *label,
                                   char **out_pass,
                                   bool *out_stream_abort,
                                   bool *out_keep_running) {
    char *pass = sodium_malloc(MAX_PASS_LEN);
    if (!pass) {
        fprintf(stderr, "Error: out of locked memory.\n");
        *out_pass = NULL;
        *out_keep_running = true;
        return false;
    }
    memset(pass, 0, MAX_PASS_LEN);

    InputStatus st = read_password(prompt, pass, MAX_PASS_LEN);
    if (st != INPUT_OK) {
        bool keep = report_bad_input(st, label, MAX_PASS_LEN - 1U);
        *out_stream_abort = !keep;
        free_secret(pass);
        *out_pass = NULL;
        *out_keep_running = keep && g_term_signal == 0 && !g_timed_out;
        return false;
    }

    *out_pass = pass;
    return true;
}

static bool import_bitwarden_encrypted_interactive(LockfastSession *session,
                                                 const char *path,
                                                 TransferStats *stats,
                                                 char *err,
                                                 size_t err_cap,
                                                 bool *out_stream_abort,
                                                 bool *out_success,
                                                 bool *out_keep_running) {
    char *pass = NULL;
    if (!prompt_import_password("Bitwarden backup password: ",
                                "Bitwarden backup password",
                                &pass,
                                out_stream_abort,
                                out_keep_running)) {
        return false;
    }
    printf("Decrypting and importing Bitwarden backup...\n");
    bool ok = session_import_bitwarden_json_encrypted(session, path, pass, stats, err, err_cap);
    free_secret(pass);
    report_import_outcome(ok, path, "Encrypted Bitwarden JSON import failed", NULL, stats, err, out_success);
    *out_keep_running = g_term_signal == 0 && !g_timed_out;
    return true;
}

static bool import_proton_pgp_interactive(LockfastSession *session,
                                            const char *path,
                                            bool as_zip,
                                            TransferStats *stats,
                                            char *err,
                                            size_t err_cap,
                                            bool *out_stream_abort,
                                            bool *out_success,
                                            bool *out_keep_running) {
    char *pass = NULL;
    if (!prompt_import_password("Proton Pass PGP password: ",
                                "Proton Pass PGP password",
                                &pass,
                                out_stream_abort,
                                out_keep_running)) {
        return false;
    }
    printf("Decrypting and importing Proton Pass PGP%s backup...\n", as_zip ? " ZIP" : "");
    bool ok = as_zip
                  ? session_import_proton_pgp_zip(session, path, pass, stats, err, err_cap)
                  : session_import_proton_pgp(session, path, pass, stats, err, err_cap);
    free_secret(pass);
    report_import_outcome(ok,
                          path,
                          as_zip ? "Proton Pass PGP ZIP import failed"
                                 : "Proton Pass PGP import failed",
                          NULL,
                          stats,
                          err,
                          out_success);
    *out_keep_running = g_term_signal == 0 && !g_timed_out;
    return true;
}

static bool exec_import_file(LockfastSession *session,
                             CliTransferFmt fmt,
                             const char *path,
                             bool *out_stream_abort,
                             bool *out_success) {
    *out_stream_abort = false;
    *out_success = false;

    TransferStats stats = {0, 0};
    char err[256];
    err[0] = '\0';

    if (fmt == XFER_FMT_LOCKFAST) {
        char *pass = NULL;
        bool keep = true;
        if (!prompt_import_password("Backup password: ",
                                    "Backup password",
                                    &pass,
                                    out_stream_abort,
                                    &keep)) {
            return keep;
        }
        printf("Decrypting and importing backup...\n");
        bool ok = session_import_lockfast(session, path, pass, &stats, err, sizeof(err));
        free_secret(pass);
        report_import_outcome(ok, path, "Import failed", NULL, &stats, err, out_success);
    } else if (fmt == XFER_FMT_CSV) {
        bool ok = session_import_csv(session, path, &stats, err, sizeof(err));
        report_import_outcome(ok,
                              path,
                              "CSV import failed",
                              "Plaintext CSV files expose unencrypted passwords",
                              &stats,
                              err,
                              out_success);
    } else if (fmt == XFER_FMT_PROTON_PGP) {
        bool keep = true;
        (void)import_proton_pgp_interactive(session,
                                            path,
                                            false,
                                            &stats,
                                            err,
                                            sizeof(err),
                                            out_stream_abort,
                                            out_success,
                                            &keep);
        return keep;
    } else if (fmt == XFER_FMT_ZIP_AUTO || fmt == XFER_FMT_PROTON_ZIP || fmt == XFER_FMT_PROTON_PGP_ZIP) {
        ProtonZipKind zkind = transfer_probe_proton_zip_file(path, err, sizeof(err));
        if (zkind == PROTON_ZIP_INVALID) {
            const char *pfx = (fmt == XFER_FMT_PROTON_PGP_ZIP)
                                  ? "Proton Pass PGP ZIP import failed"
                                  : "Proton Pass ZIP import failed";
            report_import_outcome(false, path, pfx, NULL, &stats, err, out_success);
        } else if (zkind == PROTON_ZIP_PGP) {
            if (fmt == XFER_FMT_PROTON_ZIP) {
                fprintf(stderr, "Error: '");
                fprint_sanitized(stderr, path);
                fprintf(stderr,
                        "' is a PGP-encrypted Proton Pass ZIP, not plaintext (use --format proton-pgp-zip).\n");
            } else {
                bool keep = true;
                (void)import_proton_pgp_interactive(session,
                                                    path,
                                                    true,
                                                    &stats,
                                                    err,
                                                    sizeof(err),
                                                    out_stream_abort,
                                                    out_success,
                                                    &keep);
                return keep;
            }
        } else {
            if (fmt == XFER_FMT_PROTON_PGP_ZIP) {
                fprintf(stderr, "Error: '");
                fprint_sanitized(stderr, path);
                fprintf(stderr,
                        "' is an unencrypted plaintext Proton Pass ZIP, not a PGP-encrypted ZIP (use --format proton-zip).\n");
            } else {
                bool ok = session_import_proton_zip(session, path, &stats, err, sizeof(err));
                report_import_outcome(
                    ok,
                    path,
                    "Proton Pass ZIP import failed",
                    "Plaintext Proton Pass ZIP files expose unencrypted passwords, TOTP secrets, and passkeys",
                    &stats,
                    err,
                    out_success);
            }
        }
    } else if (fmt == XFER_FMT_PROTON_JSON) {
        bool ok = session_import_proton_json(session, path, &stats, err, sizeof(err));
        report_import_outcome(
            ok,
            path,
            "Proton Pass JSON import failed",
            "Plaintext Proton Pass JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
            &stats,
            err,
            out_success);
    } else if (fmt == XFER_FMT_JSON_AUTO) {
        JsonExportFormat jfmt = transfer_probe_json_file(path, err, sizeof(err));
        if (jfmt == JSON_FMT_PROTON_PASS) {
            bool ok = session_import_proton_json(session, path, &stats, err, sizeof(err));
            report_import_outcome(
                ok,
                path,
                "Proton Pass JSON import failed",
                "Plaintext Proton Pass JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
                &stats,
                err,
                out_success);
        } else if (jfmt == JSON_FMT_BITWARDEN_ENCRYPTED) {
            bool keep = true;
            (void)import_bitwarden_encrypted_interactive(session,
                                                         path,
                                                         &stats,
                                                         err,
                                                         sizeof(err),
                                                         out_stream_abort,
                                                         out_success,
                                                         &keep);
            return keep;
        } else if (jfmt == JSON_FMT_BITWARDEN_ACCOUNT_RESTRICTED) {
            fprintf(stderr,
                    "Error: Account-restricted Bitwarden encrypted JSON cannot be imported; export a Password-protected JSON from Vaultwarden/Bitwarden instead.\n");
        } else if (jfmt == JSON_FMT_BITWARDEN_PLAINTEXT) {
            bool ok = session_import_bitwarden_json(session, path, &stats, err, sizeof(err));
            report_import_outcome(
                ok,
                path,
                "Bitwarden JSON import failed",
                "Plaintext Bitwarden JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
                &stats,
                err,
                out_success);
        } else {
            report_import_outcome(false, path, "JSON import failed", NULL, &stats, err, out_success);
        }
    } else {
        BwJsonKind kind = transfer_probe_bitwarden_json_file(path, err, sizeof(err));
        if (kind == BW_JSON_PASSWORD_ENCRYPTED) {
            bool keep = true;
            (void)import_bitwarden_encrypted_interactive(session,
                                                         path,
                                                         &stats,
                                                         err,
                                                         sizeof(err),
                                                         out_stream_abort,
                                                         out_success,
                                                         &keep);
            return keep;
        } else if (kind == BW_JSON_ACCOUNT_RESTRICTED) {
            fprintf(stderr,
                    "Error: Account-restricted Bitwarden encrypted JSON cannot be imported; export a Password-protected JSON from Vaultwarden/Bitwarden instead.\n");
        } else if (kind == BW_JSON_PLAINTEXT) {
            if (fmt == XFER_FMT_BW_ENC_JSON || fmt == XFER_FMT_BW_ORG_ENC_JSON) {
                fprintf(stderr, "Error: '");
                fprint_sanitized(stderr, path);
                fprintf(stderr, "' is plaintext Bitwarden JSON, not password-protected encrypted JSON.\n");
            } else {
                bool ok = session_import_bitwarden_json(session, path, &stats, err, sizeof(err));
                report_import_outcome(
                    ok,
                    path,
                    "Bitwarden JSON import failed",
                    "Plaintext Bitwarden JSON files expose unencrypted passwords, TOTP secrets, and passkeys",
                    &stats,
                    err,
                    out_success);
            }
        } else {
            report_import_outcome(false, path, "Bitwarden JSON import failed", NULL, &stats, err, out_success);
        }
    }

    return g_term_signal == 0 && !g_timed_out;
}

static bool handle_import(LockfastSession *session) {
    char fmt_in[32];
    printf("Import format ([1] Encrypted .lockfast  [2] Plaintext CSV  [3] JSON (auto-detects Bitwarden/Proton)  [4] Proton Pass ZIP (auto-detects PGP/plaintext)  [5] Encrypted Proton Pass .pgp  [6] Plaintext Proton Pass JSON): ");
    fflush(stdout);
    InputStatus st = read_line(fmt_in, sizeof(fmt_in));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Format", sizeof(fmt_in) - 1U);
    }

    CliTransferFmt fmt;
    if (strcmp(fmt_in, "1") == 0 || ascii_streq_ci(fmt_in, "lockfast")) {
        fmt = XFER_FMT_LOCKFAST;
    } else if (strcmp(fmt_in, "2") == 0 || ascii_streq_ci(fmt_in, "csv")) {
        fmt = XFER_FMT_CSV;
    } else if (strcmp(fmt_in, "3") == 0 || ascii_streq_ci(fmt_in, "json")) {
        fmt = XFER_FMT_JSON_AUTO;
    } else if (ascii_streq_ci(fmt_in, "bitwarden-json") || ascii_streq_ci(fmt_in, "bw-json")) {
        fmt = XFER_FMT_BW_JSON;
    } else if (ascii_streq_ci(fmt_in, "bitwarden-enc-json") || ascii_streq_ci(fmt_in, "bw-enc-json")) {
        fmt = XFER_FMT_BW_ENC_JSON;
    } else if (strcmp(fmt_in, "4") == 0 || ascii_streq_ci(fmt_in, "zip")) {
        fmt = XFER_FMT_ZIP_AUTO;
    } else if (ascii_streq_ci(fmt_in, "proton-pgp-zip") || ascii_streq_ci(fmt_in, "proton-enc-zip")) {
        fmt = XFER_FMT_PROTON_PGP_ZIP;
    } else if (ascii_streq_ci(fmt_in, "proton-zip")) {
        fmt = XFER_FMT_PROTON_ZIP;
    } else if (strcmp(fmt_in, "5") == 0 || ascii_streq_ci(fmt_in, "proton-pgp")) {
        fmt = XFER_FMT_PROTON_PGP;
    } else if (strcmp(fmt_in, "6") == 0 || ascii_streq_ci(fmt_in, "proton-json")) {
        fmt = XFER_FMT_PROTON_JSON;
    } else {
        printf("Unknown import format.\n");
        return true;
    }

    char path[4096];
    printf("Input file path: ");
    fflush(stdout);
    st = read_line(path, sizeof(path));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Input path", sizeof(path) - 1U);
    }
    if (path[0] == '\0') {
        printf("Import cancelled.\n");
        return true;
    }

    bool stream_abort = false;
    bool success = false;
    (void)success;
    return exec_import_file(session, fmt, path, &stream_abort, &success);
}

static void print_usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s [OPTIONS]                       Launch interactive vault session\n", prog);
    printf("  %s gen [length] [--reveal]         Generate random password (%d..%d, default %d)\n",
           prog, GEN_PASS_MIN, GEN_PASS_MAX, GEN_PASS_DEFAULT);
    printf("  %s get <query> [--reveal]          Copy (or reveal) password for single match\n", prog);
    printf("  %s totp <query> [--reveal]         Copy (or reveal) TOTP code for single match\n", prog);
    printf("  %s export <file> [--format lockfast|bitwarden-json|bitwarden-enc-json|bitwarden-org-json|bitwarden-org-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n", prog);
    printf("                                     Export encrypted .lockfast (default), Bitwarden Personal/Org JSON, or Proton Pass PGP/ZIP/JSON\n");
    printf("  %s import <file> [--format lockfast|csv|bitwarden-json|bitwarden-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n", prog);
    printf("                                     Import .lockfast, CSV, Bitwarden JSON, or Proton Pass PGP/ZIP/JSON (auto-detected)\n");
    printf("  %s emergency setup [--threshold M] [--shares N] [--label TEXT]\n", prog);
    printf("                                     Create revocable M-of-N Shamir (or 1-of-1) recovery shares (default: 2-of-3)\n");
    printf("  %s emergency status              List active emergency recovery keyslots\n", prog);
    printf("  %s emergency revoke <id> [--rotate-dek]\n", prog);
    printf("                                     Revoke keyslot (and optionally rotate vault DEK / re-encrypt all entries)\n");
    printf("  %s emergency recover             Recover vault access from emergency shares and reset master password\n", prog);
    printf("  %s agent [status|lock|stop]        Query, lock, or stop lockfast-agent\n\n", prog);
    printf("Options:\n");
    printf("  --vault <path>       Path to vault database (default: $XDG_DATA_HOME/lockfast/vault.db)\n");
    printf("  --timeout <seconds>  Idle auto-lock timeout in seconds (0 disables, default: %d)\n",
           DEFAULT_IDLE_TIMEOUT_SEC);
    printf("  --reveal             Print generated/fetched secret to stdout instead of clipboard\n");
    printf("  --format <type>      Transfer format: lockfast, csv (import), bitwarden-json, bitwarden-enc-json, bitwarden-org-json, bitwarden-org-enc-json, proton-pgp-zip, proton-pgp, proton-zip, or proton-json\n");
    printf("  --threshold <M>      Threshold shares required for 'emergency setup' (1 or 2..%u, default: 2)\n", SSS_MAX_SHARES);
    printf("  --shares <N>         Total shares generated by 'emergency setup' (1 or 2..%u, default: 3)\n", SSS_MAX_SHARES);
    printf("  --label <text>       Label for the new emergency keyslot (max %u chars)\n", DB_KEYSLOT_LABEL_MAX - 1U);
    printf("  --rotate-dek         Rotate vault DEK and purge all keyslots during 'emergency revoke'\n");
    printf("  --no-agent           Disable lockfast-agent key caching (or set LOCKFAST_NO_AGENT=1)\n");
    printf("  --no-sandbox         Disable Linux Landlock sandbox (or set LOCKFAST_NO_SANDBOX=1)\n");
    printf("  -V, --version        Show version information and exit\n");
    printf("  -h, --help           Show this help message and exit\n");
}

static bool parse_cli_args(int argc, char **argv, CliOptions *out_opts) {
    memset(out_opts, 0, sizeof(*out_opts));
    out_opts->cmd = CMD_INTERACTIVE;
    out_opts->gen_len = GEN_PASS_DEFAULT;
    out_opts->xfer_fmt = XFER_FMT_AUTO;
    out_opts->em_threshold = 2;
    out_opts->em_shares = 3;

    const char *env_timeout = getenv("LOCKFAST_TIMEOUT");
    if (env_timeout && env_timeout[0] != '\0') {
        int val = 0;
        if (vault_parse_nonneg_int(env_timeout, MAX_IDLE_TIMEOUT_SEC, &val)) {
            g_idle_timeout_sec = val;
        }
    }

    const char *env_no_agent = getenv("LOCKFAST_NO_AGENT");
    if (env_no_agent && strcmp(env_no_agent, "1") == 0) {
        out_opts->no_agent = true;
    }
    out_opts->no_sandbox = lockfast_sandbox_disabled_by_env();

    const char *pos[4];
    size_t pos_count = 0;
    bool has_format_flag = false;
    bool has_thresh_flag = false;
    bool has_shares_flag = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            out_opts->show_help = true;
            return true;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            out_opts->show_version = true;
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
            g_idle_timeout_sec = val;
            i++;
        } else if (strncmp(arg, "--timeout=", 10) == 0) {
            int val = 0;
            if (!vault_parse_nonneg_int(arg + 10, MAX_IDLE_TIMEOUT_SEC, &val)) {
                fprintf(stderr, "Option --timeout= requires an integer between 0 and %d.\n",
                        MAX_IDLE_TIMEOUT_SEC);
                return false;
            }
            g_idle_timeout_sec = val;
        } else if (strcmp(arg, "--threshold") == 0 || strncmp(arg, "--threshold=", 12) == 0) {
            const char *tval = NULL;
            if (strncmp(arg, "--threshold=", 12) == 0) {
                tval = arg + 12;
            } else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Option --threshold requires an integer between 1 and %u.\n",
                            SSS_MAX_SHARES);
                    return false;
                }
                tval = argv[++i];
            }
            int val = 0;
            if (!vault_parse_nonneg_int(tval, (int)SSS_MAX_SHARES, &val) || val < 1) {
                fprintf(stderr, "Option --threshold requires an integer between 1 and %u.\n",
                        SSS_MAX_SHARES);
                return false;
            }
            out_opts->em_threshold = val;
            has_thresh_flag = true;
        } else if (strcmp(arg, "--shares") == 0 || strncmp(arg, "--shares=", 9) == 0) {
            const char *sval = NULL;
            if (strncmp(arg, "--shares=", 9) == 0) {
                sval = arg + 9;
            } else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Option --shares requires an integer between 1 and %u.\n",
                            SSS_MAX_SHARES);
                    return false;
                }
                sval = argv[++i];
            }
            int val = 0;
            if (!vault_parse_nonneg_int(sval, (int)SSS_MAX_SHARES, &val) || val < 1) {
                fprintf(stderr, "Option --shares requires an integer between 1 and %u.\n",
                        SSS_MAX_SHARES);
                return false;
            }
            out_opts->em_shares = val;
            has_shares_flag = true;
        } else if (strcmp(arg, "--label") == 0 || strncmp(arg, "--label=", 8) == 0) {
            const char *lval = NULL;
            if (strncmp(arg, "--label=", 8) == 0) {
                lval = arg + 8;
            } else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Option --label requires non-empty text.\n");
                    return false;
                }
                lval = argv[++i];
            }
            if (lval[0] == '\0' || strlen(lval) >= DB_KEYSLOT_LABEL_MAX) {
                fprintf(stderr, "Option --label must be 1..%u bytes.\n", DB_KEYSLOT_LABEL_MAX - 1U);
                return false;
            }
            out_opts->em_label = lval;
        } else if (strcmp(arg, "--rotate-dek") == 0) {
            out_opts->em_rotate_dek = true;
        } else if (strcmp(arg, "--reveal") == 0) {
            out_opts->reveal = true;
        } else if (strcmp(arg, "--no-agent") == 0) {
            out_opts->no_agent = true;
        } else if (strcmp(arg, "--no-sandbox") == 0) {
            out_opts->no_sandbox = true;
        } else if (strcmp(arg, "--format") == 0 || strncmp(arg, "--format=", 9) == 0) {
            const char *fval = NULL;
            if (strncmp(arg, "--format=", 9) == 0) {
                fval = arg + 9;
            } else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Option --format requires 'lockfast', 'csv', 'bitwarden-json', 'bitwarden-enc-json', 'bitwarden-org-json', 'bitwarden-org-enc-json', 'proton-pgp-zip', 'proton-pgp', 'proton-zip', or 'proton-json'.\n");
                    return false;
                }
                fval = argv[++i];
            }
            if (ascii_streq_ci(fval, "lockfast")) {
                out_opts->xfer_fmt = XFER_FMT_LOCKFAST;
            } else if (ascii_streq_ci(fval, "csv")) {
                out_opts->xfer_fmt = XFER_FMT_CSV;
            } else if (ascii_streq_ci(fval, "bitwarden-json") || ascii_streq_ci(fval, "bw-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_JSON;
            } else if (ascii_streq_ci(fval, "bitwarden-enc-json") || ascii_streq_ci(fval, "bw-enc-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_ENC_JSON;
            } else if (ascii_streq_ci(fval, "bitwarden-org-json") || ascii_streq_ci(fval, "bw-org-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_ORG_JSON;
            } else if (ascii_streq_ci(fval, "bitwarden-org-enc-json") || ascii_streq_ci(fval, "bw-org-enc-json")) {
                out_opts->xfer_fmt = XFER_FMT_BW_ORG_ENC_JSON;
            } else if (ascii_streq_ci(fval, "proton-pgp-zip") || ascii_streq_ci(fval, "proton-enc-zip")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_PGP_ZIP;
            } else if (ascii_streq_ci(fval, "proton-pgp")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_PGP;
            } else if (ascii_streq_ci(fval, "proton-zip")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_ZIP;
            } else if (ascii_streq_ci(fval, "proton-json")) {
                out_opts->xfer_fmt = XFER_FMT_PROTON_JSON;
            } else {
                fprintf(stderr,
                        "Invalid format '%s' (expected 'lockfast', 'csv', 'bitwarden-json', 'bitwarden-enc-json', 'bitwarden-org-json', 'bitwarden-org-enc-json', 'proton-pgp-zip', 'proton-pgp', 'proton-zip', or 'proton-json').\n",
                        fval);
                return false;
            }
            has_format_flag = true;
        } else if (arg[0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return false;
        } else {
            if (pos_count >= sizeof(pos) / sizeof(pos[0])) {
                fprintf(stderr, "Too many arguments.\n");
                return false;
            }
            pos[pos_count++] = arg;
        }
    }

    bool has_em_flags = has_thresh_flag || has_shares_flag ||
                        (out_opts->em_label != NULL) || out_opts->em_rotate_dek;

    if (pos_count == 0) {
        if (out_opts->reveal || has_format_flag || has_em_flags) {
            fprintf(stderr, "Subcommand flags require a subcommand.\n");
            return false;
        }
        return true;
    }

    const char *sub = pos[0];
    if (strcmp(sub, "emergency") == 0) {
        out_opts->cmd = CMD_EMERGENCY;
        if (out_opts->reveal || has_format_flag || pos_count < 2U) {
            fprintf(stderr, "Usage: lockfast emergency <setup|status|revoke|recover> ...\n");
            return false;
        }
        const char *emsub = pos[1];
        if (strcmp(emsub, "setup") == 0) {
            out_opts->em_sub = EM_SUB_SETUP;
            if (pos_count != 2U || out_opts->em_rotate_dek) {
                fprintf(stderr, "Usage: lockfast emergency setup [--threshold M] [--shares N] [--label TEXT]\n");
                return false;
            }
            if (has_thresh_flag && !has_shares_flag && out_opts->em_threshold == 1) {
                out_opts->em_shares = 1;
            }
            bool valid_pair =
                (out_opts->em_threshold == 1 && out_opts->em_shares == 1) ||
                (out_opts->em_threshold >= (int)SSS_MIN_THRESHOLD &&
                 out_opts->em_threshold <= out_opts->em_shares &&
                 out_opts->em_shares <= (int)SSS_MAX_SHARES);
            if (!valid_pair) {
                fprintf(stderr,
                        "Emergency scheme must be 1-of-1 or M-of-N with %u <= M <= N <= %u.\n",
                        SSS_MIN_THRESHOLD,
                        SSS_MAX_SHARES);
                return false;
            }
        } else if (strcmp(emsub, "status") == 0) {
            out_opts->em_sub = EM_SUB_STATUS;
            if (pos_count != 2U || has_em_flags) {
                fprintf(stderr, "Usage: lockfast emergency status\n");
                return false;
            }
        } else if (strcmp(emsub, "revoke") == 0) {
            out_opts->em_sub = EM_SUB_REVOKE;
            if (pos_count != 3U || has_thresh_flag || has_shares_flag || out_opts->em_label != NULL ||
                !vault_parse_entry_id(pos[2], &out_opts->em_slot_id)) {
                fprintf(stderr, "Usage: lockfast emergency revoke <slot_id> [--rotate-dek]\n");
                return false;
            }
        } else if (strcmp(emsub, "recover") == 0) {
            out_opts->em_sub = EM_SUB_RECOVER;
            if (pos_count != 2U || has_em_flags) {
                fprintf(stderr, "Usage: lockfast emergency recover\n");
                return false;
            }
        } else {
            fprintf(stderr, "Unknown emergency subcommand: %s\n", emsub);
            return false;
        }
        return true;
    }

    if (has_em_flags) {
        fprintf(stderr, "Flags --threshold/--shares/--label/--rotate-dek require 'emergency'.\n");
        return false;
    }

    if (strcmp(sub, "gen") == 0) {
        out_opts->cmd = CMD_GEN;
        if (has_format_flag || pos_count > 2U) {
            fprintf(stderr, "Usage: lockfast gen [length] [--reveal]\n");
            return false;
        }
        if (pos_count == 2U) {
            int len = 0;
            if (!vault_parse_nonneg_int(pos[1], GEN_PASS_MAX, &len) || len < GEN_PASS_MIN) {
                fprintf(stderr, "Password length must be between %d and %d.\n",
                        GEN_PASS_MIN, GEN_PASS_MAX);
                return false;
            }
            out_opts->gen_len = len;
        }
    } else if (strcmp(sub, "get") == 0 || strcmp(sub, "totp") == 0) {
        out_opts->cmd = (strcmp(sub, "get") == 0) ? CMD_GET : CMD_TOTP;
        if (has_format_flag || pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast %s <query> [--reveal]\n", sub);
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "export") == 0) {
        out_opts->cmd = CMD_EXPORT;
        if (out_opts->reveal || out_opts->xfer_fmt == XFER_FMT_CSV ||
            pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast export <file> [--format lockfast|bitwarden-json|bitwarden-enc-json|bitwarden-org-json|bitwarden-org-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n");
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "import") == 0) {
        out_opts->cmd = CMD_IMPORT;
        if (out_opts->reveal || pos_count != 2U || pos[1][0] == '\0') {
            fprintf(stderr, "Usage: lockfast import <file> [--format lockfast|csv|bitwarden-json|bitwarden-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]\n");
            return false;
        }
        out_opts->target = pos[1];
    } else if (strcmp(sub, "agent") == 0) {
        out_opts->cmd = CMD_AGENT;
        if (out_opts->reveal || has_format_flag || pos_count > 2U) {
            fprintf(stderr, "Usage: lockfast agent [status|lock|stop]\n");
            return false;
        }
        if (pos_count == 1U || strcmp(pos[1], "status") == 0) {
            out_opts->agent_sub = AGENT_SUB_STATUS;
        } else if (strcmp(pos[1], "lock") == 0) {
            out_opts->agent_sub = AGENT_SUB_LOCK;
        } else if (strcmp(pos[1], "stop") == 0) {
            out_opts->agent_sub = AGENT_SUB_STOP;
        } else {
            fprintf(stderr, "Usage: lockfast agent [status|lock|stop]\n");
            return false;
        }
    } else {
        fprintf(stderr, "Unknown subcommand: %s\n", sub);
        return false;
    }

    return true;
}

static bool resolve_single_entry(LockfastSession *session,
                                 const char *query,
                                 VaultEntry *out_entry) {
    int64_t exact_id = 0;
    if (vault_parse_entry_id(query, &exact_id) && session_get_entry(session, exact_id, out_entry)) {
        return true;
    }

    VaultSummary *list = NULL;
    size_t count = 0;
    if (!session_list_entries(session, query, &list, &count)) {
        fprintf(stderr, "Error reading vault entries.\n");
        return false;
    }

    if (count == 0) {
        fprintf(stderr, "No entries match '");
        fprint_sanitized(stderr, query);
        fprintf(stderr, "'.\n");
        free(list);
        return false;
    }

    if (count > 1U) {
        fprintf(stderr, "Multiple entries match '");
        fprint_sanitized(stderr, query);
        fprintf(stderr, "':\n");
        print_summary_table(list, count);
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
        return false;
    }

    int64_t matched_id = list[0].id;
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    if (!session_get_entry(session, matched_id, out_entry)) {
        fprintf(stderr, "Failed to decrypt matching entry #%" PRId64 ".\n", matched_id);
        return false;
    }
    return true;
}

static int run_cmd_agent(const CliOptions *opts) {
    if (opts->no_agent) {
        fprintf(stderr, "Agent communication disabled (--no-agent / LOCKFAST_NO_AGENT=1).\n");
        return 1;
    }

    char sock_path[108];
    if (!agent_default_socket_path(sock_path, sizeof(sock_path))) {
        fprintf(stderr,
                "Error: cannot resolve agent socket path (ensure XDG_RUNTIME_DIR is set or set LOCKFAST_AGENT_SOCK).\n");
        return 1;
    }

    if (opts->agent_sub == AGENT_SUB_STATUS) {
        AgentStatusInfo info;
        if (!agent_ping(sock_path, &info)) {
            fprintf(stderr, "lockfast-agent is not running.\n");
            return 1;
        }
        printf("lockfast-agent running (PID %u): cached_vaults=%u idle_timeout=%us max_ttl=%us\n",
               info.daemon_pid, info.cached_count, info.idle_timeout_sec, info.max_ttl_sec);
        return 0;
    }
    if (opts->agent_sub == AGENT_SUB_LOCK) {
        if (!agent_lock_all(sock_path)) {
            fprintf(stderr, "Failed to lock lockfast-agent (is it running?).\n");
            return 1;
        }
        printf("All cached vault keys wiped.\n");
        return 0;
    }
    if (!agent_shutdown(sock_path)) {
        fprintf(stderr, "Failed to stop lockfast-agent (is it running?).\n");
        return 1;
    }
    printf("lockfast-agent stopped.\n");
    return 0;
}

static int run_cmd_gen(const CliOptions *opts) {
    char *gen = sodium_malloc((size_t)opts->gen_len + 1U);
    if (!gen) {
        fprintf(stderr, "Fatal: failed to allocate locked memory.\n");
        return 1;
    }

    crypto_generate_password(gen, (size_t)opts->gen_len);
    int rc = 0;
    if (opts->reveal) {
        printf("%s\n", gen);
    } else if (clipboard_copy_secret(gen)) {
        printf("Generated password copied to clipboard (will auto-clear in %d seconds).\n",
               CLIPBOARD_CLEAR_SEC);
    } else {
        fprintf(stderr, "Error: clipboard unavailable or copy failed (pass --reveal to print).\n");
        rc = 1;
    }

    free_secret(gen);
    return rc;
}

static void format_keyslot_time(int64_t ts, char *out, size_t cap) {
    if (ts <= 0) {
        snprintf(out, cap, "-");
        return;
    }
    time_t t = (time_t)ts;
    struct tm tm_utc;
#ifdef _WIN32
    if (gmtime_s(&tm_utc, &t) != 0 ||
        strftime(out, cap, "%Y-%m-%d %H:%M UTC", &tm_utc) == 0) {
        snprintf(out, cap, "-");
    }
#else
    if (gmtime_r(&t, &tm_utc) == NULL ||
        strftime(out, cap, "%Y-%m-%d %H:%M UTC", &tm_utc) == 0) {
        snprintf(out, cap, "-");
    }
#endif
}

static int run_cmd_emergency_setup(LockfastSession *session, const CliOptions *opts) {
    char label[DB_KEYSLOT_LABEL_MAX];
    if (opts->em_label != NULL) {
        if (strlen(opts->em_label) >= sizeof(label) || vault_str_has_ctrl(opts->em_label)) {
            fprintf(stderr, "Error: invalid emergency keyslot label.\n");
            return 1;
        }
        snprintf(label, sizeof(label), "%s", opts->em_label);
    } else {
        snprintf(label, sizeof(label), "Emergency %d-of-%d", opts->em_threshold, opts->em_shares);
    }

    uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
    char *str_buf = sodium_malloc(SSS_SHARE_STR_MAX);
    SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
    if (!rec_key || !str_buf || !shares) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        free_secret(rec_key);
        free_secret(str_buf);
        free_secret(shares);
        return 1;
    }
    memset(rec_key, 0, SSS_SECRET_LEN);
    memset(str_buf, 0, SSS_SHARE_STR_MAX);
    memset(shares, 0, SSS_MAX_SHARES * sizeof(SssShare));
    randombytes_buf(rec_key, SSS_SECRET_LEN);

    int rc = 1;
    int64_t slot_id = 0;

    if (opts->em_threshold == 1 && opts->em_shares == 1) {
        if (!sss_recovery_key_encode(rec_key, str_buf, SSS_SHARE_STR_MAX) ||
            !session_add_keyslot(session,
                                 rec_key,
                                 KEYSLOT_TYPE_RECOVERY,
                                 1U,
                                 1U,
                                 label,
                                 &slot_id)) {
            fprintf(stderr, "Error: failed to register recovery keyslot (max %u slots).\n",
                    DB_MAX_KEYSLOTS);
            goto cleanup;
        }
        printf("Created emergency recovery keyslot #%" PRId64 " ('", slot_id);
        print_sanitized(label);
        printf("', 1-of-1).\n");
        printf("Recovery key: %s\n", str_buf);
        printf("Store this key offline in a secure physical location.\n");
        rc = 0;
        goto cleanup;
    }

    if (!sss_split(rec_key, (uint8_t)opts->em_threshold, (uint8_t)opts->em_shares, shares) ||
        !session_add_keyslot(session,
                             rec_key,
                             KEYSLOT_TYPE_SHAMIR,
                             (uint32_t)opts->em_threshold,
                             (uint32_t)opts->em_shares,
                             label,
                             &slot_id)) {
        fprintf(stderr, "Error: failed to register Shamir recovery keyslot (max %u slots).\n",
                DB_MAX_KEYSLOTS);
        goto cleanup;
    }

    printf("Created Shamir emergency keyslot #%" PRId64 " ('", slot_id);
    print_sanitized(label);
    printf("', %d-of-%d):\n", opts->em_threshold, opts->em_shares);
    for (int i = 0; i < opts->em_shares; i++) {
        memset(str_buf, 0, SSS_SHARE_STR_MAX);
        if (!sss_share_encode(&shares[i], str_buf, SSS_SHARE_STR_MAX)) {
            fprintf(stderr, "Error: failed encoding recovery share %d.\n", i + 1);
            goto cleanup;
        }
        printf("  Share %d/%d: %s\n", i + 1, opts->em_shares, str_buf);
        crypto_wipe(str_buf, SSS_SHARE_STR_MAX);
    }
    printf("Store each share in a separate physical location; any %d share%s recover%s vault access without the master password.\n",
           opts->em_threshold,
           opts->em_threshold == 1 ? "" : "s",
           opts->em_threshold == 1 ? "s" : "");
    rc = 0;

cleanup:
    free_secret(str_buf);
    free_secret(shares);
    free_secret(rec_key);
    return rc;
}

static int run_cmd_emergency_status(LockfastSession *session) {
    KeyslotInfo *slots = NULL;
    size_t count = 0U;
    if (!session_list_keyslots(session, &slots, &count)) {
        fprintf(stderr, "Error: failed to query emergency keyslots.\n");
        return 1;
    }
    if (count == 0U) {
        printf("No active emergency recovery keyslots.\n");
        free(slots);
        return 0;
    }

    printf("%-4s | %-10s | %-8s | %-20s | %s\n", "ID", "Type", "Scheme", "Created", "Label");
    printf("-----+------------+----------+----------------------+---------------------\n");
    for (size_t i = 0U; i < count; i++) {
        const char *type_s = (slots[i].slot_type == KEYSLOT_TYPE_SHAMIR) ? "Shamir" : "Recovery";
        char scheme[16];
        snprintf(scheme, sizeof(scheme), "%u-of-%u", slots[i].threshold, slots[i].total_shares);
        char cbuf[32];
        format_keyslot_time(slots[i].created_at, cbuf, sizeof(cbuf));
        printf("%-4" PRId64 " | %-10s | %-8s | %-20s | ",
               slots[i].slot_id,
               type_s,
               scheme,
               cbuf);
        print_sanitized(slots[i].label);
        printf("\n");
    }
    free(slots);
    return 0;
}

static int run_cmd_emergency_revoke(LockfastSession *session,
                                    const CliOptions *opts,
                                    const char *vault_path,
                                    bool use_agent,
                                    const char *sock_path) {
    if (!session_revoke_keyslot(session, opts->em_slot_id)) {
        fprintf(stderr, "Error: emergency keyslot #%" PRId64 " not found.\n", opts->em_slot_id);
        return 1;
    }
    printf("Revoked emergency keyslot #%" PRId64 ".\n", opts->em_slot_id);

    if (!opts->em_rotate_dek) {
        return 0;
    }

    char *master_pw = sodium_malloc(MAX_PASS_LEN);
    if (!master_pw) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        return 1;
    }
    memset(master_pw, 0, MAX_PASS_LEN);

    InputStatus st = read_password("Current master password: ", master_pw, MAX_PASS_LEN);
    if (st != INPUT_OK) {
        (void)report_bad_input(st, "Master password", MAX_PASS_LEN - 1U);
        free_secret(master_pw);
        if (g_term_signal != 0) {
            return 128 + (int)g_term_signal;
        }
        return g_timed_out ? 0 : 1;
    }

    printf("Rotating vault DEK and re-encrypting all entries...\n");
    bool rot_ok = session_rotate_dek(session,
                                     master_pw,
                                     vault_path,
                                     use_agent ? sock_path : NULL);
    free_secret(master_pw);

    if (!rot_ok) {
        fprintf(stderr, "Error: DEK rotation failed (incorrect current master password).\n");
        return 1;
    }
    printf("Rotated vault DEK, re-encrypted all entries, removed all old keyslots, and cleared agent cache.\n");
    return 0;
}

static int run_cmd_emergency_recover(LockfastSession *session,
                                     const char *vault_path,
                                     bool use_agent,
                                     const char *sock_path) {
    KeyslotInfo *existing = NULL;
    size_t existing_cnt = 0U;
    if (!db_list_keyslots(session->db, &existing, &existing_cnt)) {
        fprintf(stderr, "Error: failed to inspect vault recovery keyslots.\n");
        return 1;
    }
    free(existing);
    if (existing_cnt == 0U) {
        fprintf(stderr, "Error: no emergency recovery keyslots configured on this vault.\n");
        return 1;
    }

    char *in_buf = sodium_malloc(256U);
    SssShare *shares = sodium_malloc(SSS_MAX_SHARES * sizeof(SssShare));
    uint8_t *rec_key = sodium_malloc(SSS_SECRET_LEN);
    uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
    char *new_pass1 = sodium_malloc(MAX_PASS_LEN);
    char *new_pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!in_buf || !shares || !rec_key || !dek || !new_pass1 || !new_pass2) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        free_secret(in_buf);
        free_secret(shares);
        free_secret(rec_key);
        free_secret(dek);
        free_secret(new_pass1);
        free_secret(new_pass2);
        return 1;
    }
    memset(in_buf, 0, 256U);
    memset(shares, 0, SSS_MAX_SHARES * sizeof(SssShare));
    memset(rec_key, 0, SSS_SECRET_LEN);
    memset(dek, 0, VAULT_KEY_LEN);
    memset(new_pass1, 0, MAX_PASS_LEN);
    memset(new_pass2, 0, MAX_PASS_LEN);

    int rc = 1;
    bool got_rec_key = false;
    uint8_t need_m = 0U;
    uint8_t total_n = 0U;
    uint32_t seen_mask = 0U;

    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st = read_password("Enter recovery share 1 (or LOCKFAST-R1 key): ", in_buf, 256U);
        if (st != INPUT_OK) {
            bool cont = report_bad_input(st, "Recovery share", 255U);
            crypto_wipe(in_buf, 256U);
            if (!cont) {
                goto cleanup;
            }
            continue;
        }
        if (sss_recovery_key_decode(in_buf, rec_key)) {
            crypto_wipe(in_buf, 256U);
            got_rec_key = true;
            need_m = 1U;
            break;
        }
        if (sss_share_decode(in_buf, &shares[0])) {
            crypto_wipe(in_buf, 256U);
            need_m = shares[0].threshold;
            total_n = shares[0].total;
            seen_mask = UINT32_C(1) << (unsigned int)(shares[0].index - 1U);
            printf("Detected %u-of-%u recovery scheme (accepted share #%u).\n",
                   (unsigned int)need_m,
                   (unsigned int)total_n,
                   (unsigned int)shares[0].index);
            break;
        }
        crypto_wipe(in_buf, 256U);
        fprintf(stderr, "Invalid recovery share checksum or format.\n");
    }

    if (!got_rec_key && need_m == 0U) {
        fprintf(stderr, "Emergency recovery aborted.\n");
        goto cleanup;
    }

    if (!got_rec_key) {
        for (size_t k = 1U; k < (size_t)need_m; k++) {
            bool accepted = false;
            char prompt[64];
            snprintf(prompt, sizeof(prompt), "Enter recovery share %zu of %u: ",
                     k + 1U, (unsigned int)need_m);

            for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
                InputStatus st = read_password(prompt, in_buf, 256U);
                if (st != INPUT_OK) {
                    bool cont = report_bad_input(st, "Recovery share", 255U);
                    crypto_wipe(in_buf, 256U);
                    if (!cont) {
                        goto cleanup;
                    }
                    continue;
                }
                if (!sss_share_decode(in_buf, &shares[k])) {
                    crypto_wipe(in_buf, 256U);
                    fprintf(stderr, "Invalid recovery share checksum or format.\n");
                    continue;
                }
                crypto_wipe(in_buf, 256U);

                if (shares[k].threshold != need_m || shares[k].total != total_n) {
                    crypto_wipe(&shares[k], sizeof(shares[k]));
                    fprintf(stderr,
                            "Share scheme mismatch (expected %u-of-%u).\n",
                            (unsigned int)need_m,
                            (unsigned int)total_n);
                    continue;
                }
                uint32_t bit = UINT32_C(1) << (unsigned int)(shares[k].index - 1U);
                if ((seen_mask & bit) != 0U) {
                    fprintf(stderr, "Duplicate share index #%u.\n",
                            (unsigned int)shares[k].index);
                    crypto_wipe(&shares[k], sizeof(shares[k]));
                    continue;
                }
                seen_mask |= bit;
                printf("Accepted share #%u.\n", (unsigned int)shares[k].index);
                accepted = true;
                break;
            }
            if (!accepted) {
                fprintf(stderr, "Emergency recovery aborted.\n");
                goto cleanup;
            }
        }

        if (!sss_combine(shares, (size_t)need_m, rec_key)) {
            fprintf(stderr, "Failed to combine recovery shares.\n");
            goto cleanup;
        }
    }

    crypto_wipe(shares, SSS_MAX_SHARES * sizeof(SssShare));

    KeyslotInfo matched;
    if (!db_unlock_with_keyslot(session->db, rec_key, dek, &matched)) {
        fprintf(stderr, "Error: recovery shares do not match any active keyslot on this vault.\n");
        goto cleanup;
    }
    crypto_wipe(rec_key, SSS_SECRET_LEN);

    printf("Authenticated via recovery keyslot #%" PRId64 " ('", matched.slot_id);
    print_sanitized(matched.label);
    printf("').\n");

    uint8_t old_salt[VAULT_SALT_LEN];
    uint8_t old_vid[AGENT_VAULT_ID_LEN];
    bool have_old_vid = (use_agent &&
                         db_get_vault_salt(session->db, old_salt) &&
                         agent_compute_vault_id(vault_path, old_salt, old_vid));
    crypto_wipe(old_salt, sizeof(old_salt));

    bool fatal = false;
    if (!prompt_new_master_password(new_pass1, new_pass2, MAX_PASS_LEN, &fatal)) {
        crypto_wipe(old_vid, sizeof(old_vid));
        goto cleanup;
    }

    printf("Resetting master password with Argon2id...\n");
    if (!db_reset_master_password_with_dek(session->db, dek, new_pass1)) {
        crypto_wipe(old_vid, sizeof(old_vid));
        fprintf(stderr, "Error: failed to update master password.\n");
        goto cleanup;
    }

    if (use_agent && sock_path != NULL) {
        if (have_old_vid) {
            (void)agent_lock_vault(sock_path, old_vid);
        } else {
            (void)agent_lock_all(sock_path);
        }
    }
    crypto_wipe(old_vid, sizeof(old_vid));

    printf("Master password updated. Vault access restored.\n");
    rc = 0;

cleanup:
    free_secret(new_pass2);
    free_secret(new_pass1);
    free_secret(dek);
    free_secret(rec_key);
    free_secret(shares);
    free_secret(in_buf);
    if (g_term_signal != 0) {
        return 128 + (int)g_term_signal;
    }
    return g_timed_out ? 0 : rc;
}

static int run_cmd_get_or_totp(LockfastSession *session, const CliOptions *opts) {
    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Fatal: out of locked memory.\n");
        return 1;
    }
    memset(entry, 0, sizeof(*entry));

    int rc = 1;
    if (!resolve_single_entry(session, opts->target, entry)) {
        goto cleanup;
    }

    if (opts->cmd == CMD_GET) {
        if (opts->reveal) {
            print_sanitized(entry->password);
            printf("\n");
            rc = 0;
        } else if (clipboard_copy_secret(entry->password)) {
            printf("Password for '");
            print_sanitized(entry->title);
            printf("' (#%" PRId64 ") copied to clipboard (will auto-clear in %d seconds).\n",
                   entry->id, CLIPBOARD_CLEAR_SEC);
            rc = 0;
        } else {
            fprintf(stderr, "Error: clipboard unavailable or copy failed (pass --reveal to print).\n");
        }
    } else {
        if (entry->totp[0] == '\0') {
            fprintf(stderr, "Entry #%" PRId64 " ('", entry->id);
            fprint_sanitized(stderr, entry->title);
            fprintf(stderr, "') has no TOTP secret configured.\n");
            goto cleanup;
        }
        char code[16];
        memset(code, 0, sizeof(code));
        uint32_t rem_sec = 0;
        time_t now = time(NULL);
        if (now < 0 || !totp_generate(entry->totp, (int64_t)now, code, sizeof(code), &rem_sec)) {
            fprintf(stderr, "Error: failed to compute TOTP code for entry #%" PRId64 ".\n", entry->id);
            crypto_wipe(code, sizeof(code));
            goto cleanup;
        }
        if (opts->reveal) {
            printf("%s (%us left)\n", code, rem_sec);
            rc = 0;
        } else if (clipboard_copy_secret(code)) {
            printf("TOTP for '");
            print_sanitized(entry->title);
            printf("' copied to clipboard (%us left; auto-clears in %d seconds).\n",
                   rem_sec, CLIPBOARD_CLEAR_SEC);
            rc = 0;
        } else {
            fprintf(stderr, "Error: clipboard unavailable or copy failed (pass --reveal to print).\n");
        }
        crypto_wipe(code, sizeof(code));
    }

cleanup:
    free_secret(entry);
    return rc;
}

static bool unlock_existing_vault(LockfastSession *session,
                                  char *pass1,
                                  int *out_exit_code) {
    bool unlocked = false;
    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st = read_password("Enter master password: ", pass1, MAX_PASS_LEN);
        if (st != INPUT_OK) {
            if (!report_bad_input(st, "Master password", MAX_PASS_LEN - 1U)) {
                if (g_term_signal != 0) {
                    *out_exit_code = 128 + (int)g_term_signal;
                } else if (g_timed_out) {
                    *out_exit_code = 0;
                } else {
                    *out_exit_code = 1;
                }
                return false;
            }
            crypto_wipe(pass1, MAX_PASS_LEN);
            continue;
        }

        unlocked = session_unlock(session, pass1);
        crypto_wipe(pass1, MAX_PASS_LEN);

        if (g_term_signal != 0) {
            *out_exit_code = 128 + (int)g_term_signal;
            return false;
        }
        if (unlocked) {
            return true;
        }

        int remaining = MAX_UNLOCK_ATTEMPTS - attempt - 1;
        if (remaining > 0) {
            printf("Access denied: wrong master password (%d attempt%s remaining).\n",
                   remaining, remaining == 1 ? "" : "s");
        }
    }

    printf("Access denied: maximum unlock attempts exceeded.\n");
    *out_exit_code = 1;
    return false;
}

int main(int argc, char **argv) {
    (void)setlocale(LC_CTYPE, "");

    CliOptions opts;
    if (!parse_cli_args(argc, argv, &opts)) {
        print_usage(argc > 0 ? argv[0] : "lockfast");
        return 1;
    }
    if (opts.show_help) {
        print_usage(argc > 0 ? argv[0] : "lockfast");
        return 0;
    }
    if (opts.show_version) {
        printf("lockfast %s\n", LOCKFAST_VERSION);
        return 0;
    }

    if (!harden_process()) {
        fprintf(stderr, "Fatal: failed to apply process security hardening.\n");
        return 1;
    }

    if (!crypto_init()) {
        fprintf(stderr, "Fatal: failed to initialize libsodium.\n");
        cleanup_signal_pipe();
        return 1;
    }

    if (opts.cmd == CMD_GEN) {
        if (!opts.no_sandbox &&
            lockfast_sandbox_apply_client(NULL, NULL, NULL, NULL) == SANDBOX_ERROR) {
            fprintf(stderr, "Fatal: failed to apply Landlock sandbox.\n");
            cleanup_signal_pipe();
            return 1;
        }
        int gen_rc = run_cmd_gen(&opts);
        cleanup_signal_pipe();
        clipboard_reap_cleaner(false);
        return gen_rc;
    }
    if (opts.cmd == CMD_AGENT) {
        int agent_rc = run_cmd_agent(&opts);
        cleanup_signal_pipe();
        clipboard_reap_cleaner(false);
        return agent_rc;
    }

    char default_vault_path[4096];
    const char *vault_path = opts.vault_override;
    if (!vault_path) {
        if (!db_default_vault_path(default_vault_path, sizeof(default_vault_path))) {
            cleanup_signal_pipe();
            return 1;
        }
        vault_path = default_vault_path;
    }

    char sock_path[108];
    bool use_agent = (!opts.no_agent && agent_default_socket_path(sock_path, sizeof(sock_path)));

    LockfastSession session;
    session_init(&session, g_idle_timeout_sec);
    bool initialized = false;
    if (!session_open(&session, vault_path, &initialized)) {
        fprintf(stderr, "Fatal: failed to open or inspect %s.\n", vault_path);
        cleanup_signal_pipe();
        return 1;
    }
    g_active_session = &session;

    if (!initialized && opts.cmd != CMD_INTERACTIVE) {
        fprintf(stderr, "Vault '%s' is not initialized. Run 'lockfast' interactively first to create it.\n",
                vault_path);
        g_active_session = NULL;
        session_lock(&session);
        cleanup_signal_pipe();
        return 1;
    }

    if (opts.cmd != CMD_INTERACTIVE && !opts.no_sandbox) {
        char vault_dir[4096];
        char sock_dir[108];
        char target_dir[4096];
        const char *vdir = lockfast_sandbox_parent_dir(vault_path, vault_dir, sizeof(vault_dir))
                               ? vault_dir : NULL;
        const char *sdir = (use_agent &&
                            lockfast_sandbox_parent_dir(sock_path, sock_dir, sizeof(sock_dir)))
                               ? sock_dir : NULL;
        const char *extra_ro = NULL;
        const char *extra_rw = NULL;
        if (opts.cmd == CMD_IMPORT &&
            lockfast_sandbox_parent_dir(opts.target, target_dir, sizeof(target_dir))) {
            extra_ro = target_dir;
        } else if (opts.cmd == CMD_EXPORT &&
                   lockfast_sandbox_parent_dir(opts.target, target_dir, sizeof(target_dir))) {
            extra_rw = target_dir;
        }
        if (lockfast_sandbox_apply_client(vdir, sdir, extra_ro, extra_rw) == SANDBOX_ERROR) {
            fprintf(stderr, "Fatal: failed to apply Landlock sandbox.\n");
            g_active_session = NULL;
            session_lock(&session);
            cleanup_signal_pipe();
            return 1;
        }
    }

    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!pass1 || !pass2) {
        fprintf(stderr, "Fatal: failed to allocate locked memory.\n");
        free_secret(pass2);
        free_secret(pass1);
        g_active_session = NULL;
        session_lock(&session);
        cleanup_signal_pipe();
        return 1;
    }

    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);

    int exit_code = 0;

    if (opts.cmd == CMD_EMERGENCY && opts.em_sub == EM_SUB_RECOVER) {
        free_secret(pass2);
        free_secret(pass1);
        pass2 = NULL;
        pass1 = NULL;
        exit_code = run_cmd_emergency_recover(&session,
                                              vault_path,
                                              use_agent,
                                              use_agent ? sock_path : NULL);
        goto shutdown;
    }

    if (!initialized) {
        printf("Creating new encrypted vault (%s)\n", vault_path);
        bool fatal = false;
        if (!prompt_new_master_password(pass1, pass2, MAX_PASS_LEN, &fatal)) {
            if (g_term_signal != 0) {
                exit_code = 128 + (int)g_term_signal;
            } else if (g_timed_out) {
                exit_code = 0;
            } else {
                exit_code = 1;
            }
            goto shutdown;
        }
        free_secret(pass2);
        pass2 = NULL;

        printf("Deriving KEK and initializing DEK with Argon2id...\n");
        bool ok = session_create(&session, pass1);
        free_secret(pass1);
        pass1 = NULL;

        if (!ok || g_term_signal != 0) {
            if (!ok) {
                fprintf(stderr, "Failed to initialize vault.\n");
            }
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }
        if (use_agent) {
            (void)session_cache_in_agent(&session, vault_path, sock_path);
        }
        printf("Vault initialized and unlocked.\n");
    } else {
        free_secret(pass2);
        pass2 = NULL;

        if (use_agent && session_unlock_via_agent(&session, vault_path, sock_path)) {
            free_secret(pass1);
            pass1 = NULL;
            if (opts.cmd == CMD_INTERACTIVE) {
                printf("Vault unlocked via lockfast-agent.\n");
            }
        } else {
            bool ok = unlock_existing_vault(&session, pass1, &exit_code);
            free_secret(pass1);
            pass1 = NULL;
            if (!ok) {
                goto shutdown;
            }
            if (use_agent) {
                (void)session_cache_in_agent(&session, vault_path, sock_path);
            }
            if (opts.cmd == CMD_INTERACTIVE) {
                printf("Vault unlocked.\n");
            }
        }
    }

    if (opts.cmd == CMD_GET || opts.cmd == CMD_TOTP) {
        exit_code = run_cmd_get_or_totp(&session, &opts);
        goto shutdown;
    }
    if (opts.cmd == CMD_EMERGENCY) {
        switch (opts.em_sub) {
        case EM_SUB_SETUP:
            exit_code = run_cmd_emergency_setup(&session, &opts);
            break;
        case EM_SUB_STATUS:
            exit_code = run_cmd_emergency_status(&session);
            break;
        case EM_SUB_REVOKE:
            exit_code = run_cmd_emergency_revoke(&session,
                                                 &opts,
                                                 vault_path,
                                                 use_agent,
                                                 use_agent ? sock_path : NULL);
            break;
        case EM_SUB_RECOVER:
            exit_code = 1;
            break;
        }
        goto shutdown;
    }
    if (opts.cmd == CMD_EXPORT) {
        CliTransferFmt fmt = XFER_FMT_LOCKFAST;
        if (opts.xfer_fmt == XFER_FMT_BW_JSON ||
            opts.xfer_fmt == XFER_FMT_BW_ENC_JSON ||
            opts.xfer_fmt == XFER_FMT_BW_ORG_JSON ||
            opts.xfer_fmt == XFER_FMT_BW_ORG_ENC_JSON ||
            opts.xfer_fmt == XFER_FMT_PROTON_ZIP ||
            opts.xfer_fmt == XFER_FMT_PROTON_JSON ||
            opts.xfer_fmt == XFER_FMT_PROTON_PGP_ZIP ||
            opts.xfer_fmt == XFER_FMT_PROTON_PGP) {
            fmt = opts.xfer_fmt;
        }
        bool stream_abort = false;
        bool success = false;
        (void)exec_export_file(&session, fmt, opts.target, &stream_abort, &success);
        if (g_term_signal != 0) {
            exit_code = 128 + (int)g_term_signal;
        } else if (g_timed_out) {
            exit_code = 0;
        } else {
            exit_code = success ? 0 : 1;
        }
        goto shutdown;
    }
    if (opts.cmd == CMD_IMPORT) {
        CliTransferFmt fmt = opts.xfer_fmt;
        if (fmt == XFER_FMT_AUTO) {
            if (ends_with_ci(opts.target, ".csv")) {
                fmt = XFER_FMT_CSV;
            } else if (ends_with_ci(opts.target, ".zip")) {
                fmt = XFER_FMT_ZIP_AUTO;
            } else if (ends_with_ci(opts.target, ".pgp") || ends_with_ci(opts.target, ".asc")) {
                fmt = XFER_FMT_PROTON_PGP;
            } else if (ends_with_ci(opts.target, ".json")) {
                fmt = XFER_FMT_JSON_AUTO;
            } else {
                fmt = XFER_FMT_LOCKFAST;
            }
        }
        bool stream_abort = false;
        bool success = false;
        (void)exec_import_file(&session, fmt, opts.target, &stream_abort, &success);
        if (g_term_signal != 0) {
            exit_code = 128 + (int)g_term_signal;
        } else if (g_timed_out) {
            exit_code = 0;
        } else {
            exit_code = success ? 0 : 1;
        }
        goto shutdown;
    }

    for (;;) {
        if (g_term_signal != 0 || g_timed_out) {
            break;
        }

        printf("\n[1] Add  [2] List  [3] Search  [4] View  [5] Edit  [6] Delete  [7] Gen password  [8] Change master password  [9] Export  [10] Import  [0] Lock & Exit\n> ");
        fflush(stdout);

        char cmd[16];
        InputStatus st = read_line(cmd, sizeof(cmd));
        if (st == INPUT_EOF) {
            printf("\n");
            break;
        }
        if (st == INPUT_INTERRUPTED || st == INPUT_TIMEOUT || st == INPUT_ERROR) {
            break;
        }
        if (st == INPUT_INVALID_CHAR) {
            printf("Command contains disallowed control characters.\n");
            continue;
        }
        if (st == INPUT_TOO_LONG) {
            printf("Command too long.\n");
            continue;
        }

        if (strcmp(cmd, "1") == 0) {
            if (!handle_add(&session)) {
                break;
            }
        } else if (strcmp(cmd, "2") == 0) {
            if (!handle_list(&session, NULL)) {
                break;
            }
        } else if (strcmp(cmd, "3") == 0) {
            char query[128];
            printf("Search term: ");
            fflush(stdout);
            InputStatus qst = read_line(query, sizeof(query));
            if (qst == INPUT_EOF) {
                printf("\n");
                break;
            }
            if (qst == INPUT_INTERRUPTED || qst == INPUT_TIMEOUT || qst == INPUT_ERROR) {
                break;
            }
            if (qst == INPUT_INVALID_CHAR) {
                printf("Search term contains disallowed control characters.\n");
                continue;
            }
            if (qst == INPUT_TOO_LONG) {
                printf("Search term too long (maximum %zu characters).\n", sizeof(query) - 1U);
                continue;
            }
            if (!handle_list(&session, query)) {
                break;
            }
        } else if (strcmp(cmd, "4") == 0) {
            if (!handle_view(&session)) {
                break;
            }
        } else if (strcmp(cmd, "5") == 0) {
            if (!handle_edit(&session)) {
                break;
            }
        } else if (strcmp(cmd, "6") == 0) {
            if (!handle_delete(&session)) {
                break;
            }
        } else if (strcmp(cmd, "7") == 0) {
            char *gen = sodium_malloc(33U);
            if (!gen) {
                fprintf(stderr, "Error: out of locked memory.\n");
                continue;
            }
            crypto_generate_password(gen, 24U);
            bool cont = present_secret_password(gen);
            free_secret(gen);
            if (!cont) {
                break;
            }
        } else if (strcmp(cmd, "8") == 0) {
            if (!handle_change_master_password(&session, vault_path, use_agent, sock_path)) {
                break;
            }
        } else if (strcmp(cmd, "9") == 0) {
            if (!handle_export(&session)) {
                break;
            }
        } else if (strcmp(cmd, "10") == 0) {
            if (!handle_import(&session)) {
                break;
            }
        } else if (strcmp(cmd, "0") == 0) {
            break;
        } else {
            printf("Unknown option.\n");
        }
    }

shutdown:
    free_secret(pass2);
    free_secret(pass1);
    int sig = (int)g_term_signal;
    g_active_session = NULL;
    session_lock(&session);
    cleanup_signal_pipe();
    clipboard_reap_cleaner(false);

    if (sig != 0) {
        printf("\nInterrupted; vault locked and memory wiped.\n");
        return 128 + sig;
    }

    if (g_timed_out) {
        printf("\nIdle timeout reached; vault locked and memory wiped.\n");
        return 0;
    }

    if (opts.cmd == CMD_INTERACTIVE && exit_code == 0) {
        printf("Vault locked and memory wiped.\n");
    }
    return exit_code;
}
