#define _XOPEN_SOURCE 700

#include "crypto.h"
#include "db.h"
#include "vault.h"
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <conio.h>
#include <direct.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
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
#define CLIPBOARD_CLEAR_SEC      30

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

#ifndef _WIN32
static int g_sig_pipe[2] = {-1, -1};
static pid_t g_clip_cleaner_pid = -1;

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

static bool is_ascii_ctrl(char c) {
    unsigned char uc = (unsigned char)c;
    return (uc < 0x20U) || (uc == 0x7FU);
}

static bool buf_has_ctrl(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (is_ascii_ctrl(buf[i])) {
            return true;
        }
    }
    return false;
}

static bool utf8_next_cp(const char *s, size_t *offset, uint32_t *out_cp, bool *out_valid) {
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

static bool is_disallowed_cp(uint32_t cp) {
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

static size_t cp_display_width(uint32_t cp, bool valid) {
    if (!valid || is_disallowed_cp(cp)) {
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

    while (utf8_next_cp(s, &off, &cp, &valid)) {
        total += cp_display_width(cp, valid);
    }
    return total;
}

static void print_sanitized(const char *s) {
    if (!s) {
        return;
    }
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (true) {
        size_t prev = off;
        if (!utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        if (!valid || is_disallowed_cp(cp)) {
            putchar('?');
        } else {
            fwrite(s + prev, 1U, off - prev, stdout);
        }
    }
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
        if (!utf8_next_cp(s, &off, &cp, &valid)) {
            break;
        }
        size_t w = cp_display_width(cp, valid);
        if (used + w > limit) {
            break;
        }
        if (!valid || is_disallowed_cp(cp)) {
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
    if (buf_has_ctrl(buf, idx)) {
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

    if (buf_has_ctrl(buf, idx)) {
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

static bool parse_nonneg_int(const char *str, int max_val, int *out_val) {
    if (!str || str[0] < '0' || str[0] > '9' || !out_val) {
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

static bool parse_entry_id(const char *str, int64_t *out_id) {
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

#ifndef _WIN32
typedef enum {
    CLIP_NONE = 0,
    CLIP_WL_COPY,
    CLIP_XCLIP
} ClipBackend;

static bool cmd_in_path(const char *cmd) {
    const char *path_env = getenv("PATH");
    if (!path_env || path_env[0] == '\0') {
        return false;
    }

    size_t cmd_len = strlen(cmd);
    const char *p = path_env;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);
        if (dir_len > 0 && dir_len + 1U + cmd_len + 1U <= PATH_MAX) {
            char full[PATH_MAX];
            memcpy(full, p, dir_len);
            full[dir_len] = '/';
            memcpy(full + dir_len + 1U, cmd, cmd_len + 1U);
            if (access(full, X_OK) == 0) {
                return true;
            }
        }
        if (!colon) {
            break;
        }
        p = colon + 1;
    }
    return false;
}

static ClipBackend detect_clipboard_backend(void) {
    const char *wayland = getenv("WAYLAND_DISPLAY");
    if (wayland && wayland[0] != '\0' && cmd_in_path("wl-copy")) {
        return CLIP_WL_COPY;
    }
    const char *x11 = getenv("DISPLAY");
    if (x11 && x11[0] != '\0' && cmd_in_path("xclip")) {
        return CLIP_XCLIP;
    }
    return CLIP_NONE;
}

static void reap_clip_cleaner(bool kill_existing) {
    if (g_clip_cleaner_pid <= 0) {
        return;
    }
    if (kill_existing) {
        (void)kill(g_clip_cleaner_pid, SIGTERM);
        while (waitpid(g_clip_cleaner_pid, NULL, 0) < 0 && errno == EINTR) {
        }
        g_clip_cleaner_pid = -1;
    } else {
        pid_t rc = waitpid(g_clip_cleaner_pid, NULL, WNOHANG);
        if (rc == g_clip_cleaner_pid || (rc < 0 && errno == ECHILD)) {
            g_clip_cleaner_pid = -1;
        }
    }
}

static void reset_child_fds_and_signals(void) {
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    (void)sigaction(SIGPIPE, &sa_dfl, NULL);
    (void)sigaction(SIGINT, &sa_dfl, NULL);
    (void)sigaction(SIGTERM, &sa_dfl, NULL);
    (void)sigaction(SIGHUP, &sa_dfl, NULL);

    sigset_t empty;
    sigemptyset(&empty);
    (void)sigprocmask(SIG_SETMASK, &empty, NULL);
}

static void close_fds_from(int min_fd) {
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) {
        max_fd = 4096;
    }
    for (int fd = min_fd; fd < (int)max_fd; fd++) {
        (void)close(fd);
    }
}

static bool write_all_fd(int fd, const char *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

static bool clipboard_copy_secret(const char *secret) {
    ClipBackend backend = detect_clipboard_backend();
    if (backend == CLIP_NONE) {
        return false;
    }

    reap_clip_cleaner(true);

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return false;
    }
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }

    if (pid == 0) {
        reset_child_fds_and_signals();
        if (dup2(pipefd[0], STDIN_FILENO) < 0) {
            _exit(127);
        }
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        close_fds_from(STDERR_FILENO + 1);

        if (backend == CLIP_WL_COPY) {
            char *argv[] = {"wl-copy", NULL};
            execvp(argv[0], argv);
        } else {
            char *argv[] = {"xclip", "-selection", "clipboard", "-in", NULL};
            execvp(argv[0], argv);
        }
        _exit(127);
    }

    close(pipefd[0]);
    bool wrote = write_all_fd(pipefd[1], secret, strlen(secret));
    close(pipefd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    if (!wrote || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return false;
    }

    pid_t cleaner = fork();
    if (cleaner == 0) {
        reset_child_fds_and_signals();
        (void)setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        close_fds_from(STDERR_FILENO + 1);

        const char *clear_cmd = (backend == CLIP_WL_COPY)
            ? "sleep 30 && wl-copy --clear >/dev/null 2>&1"
            : "sleep 30 && xclip -selection clipboard -in </dev/null >/dev/null 2>&1";
        execl("/bin/sh", "sh", "-c", clear_cmd, (char *)NULL);
        _exit(127);
    }

    if (cleaner > 0) {
        g_clip_cleaner_pid = cleaner;
    }
    return true;
}

static bool clipboard_available(void) {
    return detect_clipboard_backend() != CLIP_NONE;
}
#else
static void reap_clip_cleaner(bool kill_existing) {
    (void)kill_existing;
}

static bool clipboard_copy_secret(const char *secret) {
    (void)secret;
    return false;
}

static bool clipboard_available(void) {
    return false;
}
#endif

static bool present_secret_password(const char *password) {
    if (clipboard_available()) {
        printf("Password action: [c] Copy to clipboard (auto-clears in %ds)  [r] Reveal  [Enter] Skip: ",
               CLIPBOARD_CLEAR_SEC);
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

static bool handle_add(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN]) {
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

    int64_t new_id = 0;
    bool saved = db_add_entry(db, dek, entry, &new_id);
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

static bool handle_list(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN], const char *filter) {
    VaultSummary *list = NULL;
    size_t count = 0;

    bool ok = db_list_entries(db, dek, filter, &list, &count);
    if (!ok) {
        printf("Error reading vault entries.\n");
        return g_term_signal == 0;
    }

    if (count == 0) {
        printf("No entries found.\n");
        free(list);
        return g_term_signal == 0;
    }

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

    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    return g_term_signal == 0;
}

static bool handle_view(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN]) {
    char id_buf[32];
    printf("Enter entry ID to decrypt: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!parse_entry_id(id_buf, &id)) {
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
    bool ok = db_get_entry(db, dek, id, entry);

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
    if (entry->notes[0] != '\0') {
        printf("Notes:    ");
        print_sanitized(entry->notes);
        printf("\n");
    }
    printf("----------------\n");

    keep_running = present_secret_password(entry->password);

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

static bool handle_edit(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN]) {
    char id_buf[32];
    printf("Enter entry ID to edit: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!parse_entry_id(id_buf, &id)) {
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
    if (!db_get_entry(db, dek, id, cur)) {
        printf("Entry #%" PRId64 " not found or decryption failed.\n", id);
        goto cleanup;
    }

    upd->id = cur->id;

    if (!prompt_edit_field("Title", cur->title, upd->title, sizeof(upd->title), true, &keep_running) ||
        !prompt_edit_field("Username", cur->username, upd->username, sizeof(upd->username), false, &keep_running) ||
        !prompt_edit_field("URL", cur->url, upd->url, sizeof(upd->url), false, &keep_running)) {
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

    bool updated = false;
    if (db_update_entry(db, dek, upd, &updated) && updated) {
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

static bool handle_delete(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN]) {
    char id_buf[32];
    printf("Enter entry ID to delete: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1U);
    }

    int64_t id = 0;
    if (!parse_entry_id(id_buf, &id)) {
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
    if (!db_get_entry_summary(db, dek, id, summary)) {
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
    bool ok = db_delete_entry(db, id, &deleted);
    if (ok && deleted) {
        printf("Deleted entry #%" PRId64 ".\n", id);
    } else {
        printf("Entry #%" PRId64 " not found.\n", id);
    }

cleanup:
    free_secret(summary);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

static bool prompt_new_master_password(char *pass1,
                                       char *pass2,
                                       size_t cap,
                                       bool *out_stream_abort) {
    *out_stream_abort = false;
    for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
        InputStatus st1 = read_password("Set master password: ", pass1, cap);
        if (st1 != INPUT_OK) {
            if (!report_bad_input(st1, "Master password", cap - 1U)) {
                *out_stream_abort = true;
                return false;
            }
            crypto_wipe(pass1, cap);
            continue;
        }

        if (strlen(pass1) < MIN_MASTER_PASS_LEN) {
            printf("Master password must be at least %u characters.\n", MIN_MASTER_PASS_LEN);
            crypto_wipe(pass1, cap);
            continue;
        }

        InputStatus st2 = read_password("Confirm master password: ", pass2, cap);
        if (st2 != INPUT_OK) {
            crypto_wipe(pass1, cap);
            if (!report_bad_input(st2, "Master password", cap - 1U)) {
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

    printf("Too many failed master password attempts.\n");
    return false;
}

static bool handle_change_master_password(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN]) {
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

    printf("Re-wrapping DEK with new master password...\n");
    if (db_change_master_password(db, old_pass, new_pass1, dek)) {
        printf("Master password updated.\n");
    } else {
        printf("Failed to update master password (incorrect current password).\n");
    }

cleanup:
    free_secret(new_pass2);
    free_secret(new_pass1);
    free_secret(old_pass);
    return keep_running && g_term_signal == 0 && !g_timed_out;
}

#ifndef _WIN32
static bool ensure_dir_exists(const char *path, bool enforce_private_0700) {
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "Fatal: '%s' exists and is not a directory.\n", path);
            return false;
        }
    } else {
        if (errno != ENOENT) {
            fprintf(stderr, "Fatal: cannot access '%s': %s\n", path, strerror(errno));
            return false;
        }
        if (mkdir(path, 0700) != 0 && errno != EEXIST) {
            fprintf(stderr, "Fatal: failed to create directory '%s': %s\n", path, strerror(errno));
            return false;
        }
    }

    if (enforce_private_0700) {
        int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (fd < 0) {
            fprintf(stderr, "Fatal: cannot open vault directory '%s': %s\n", path, strerror(errno));
            return false;
        }
        if (fstat(fd, &st) != 0) {
            close(fd);
            return false;
        }
        if (st.st_uid != getuid()) {
            fprintf(stderr, "Fatal: vault directory '%s' is not owned by current user.\n", path);
            close(fd);
            return false;
        }
        if ((st.st_mode & 0777) != 0700 && fchmod(fd, 0700) != 0) {
            fprintf(stderr, "Fatal: failed to enforce 0700 on '%s': %s\n", path, strerror(errno));
            close(fd);
            return false;
        }
        close(fd);
    }
    return true;
}

static bool mkdir_p_parents(const char *dir_path) {
    char tmp[PATH_MAX];
    size_t len = strlen(dir_path);
    if (len == 0 || len >= sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, dir_path, len + 1U);

    for (size_t i = 1U; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (!ensure_dir_exists(tmp, false)) {
                return false;
            }
            tmp[i] = '/';
        }
    }
    return ensure_dir_exists(tmp, false);
}

static bool resolve_default_vault_path(char *out_path, size_t cap) {
    char base_dir[PATH_MAX];
    const char *xdg = getenv("XDG_DATA_HOME");

    if (xdg && xdg[0] == '/') {
        int n = snprintf(base_dir, sizeof(base_dir), "%s", xdg);
        if (n < 0 || (size_t)n >= sizeof(base_dir)) {
            fprintf(stderr, "Fatal: XDG_DATA_HOME path too long.\n");
            return false;
        }
    } else {
        const char *home = getenv("HOME");
        if (!home || home[0] == '\0') {
            struct passwd *pw = getpwuid(getuid());
            home = pw ? pw->pw_dir : NULL;
        }
        if (!home || home[0] != '/') {
            fprintf(stderr, "Fatal: cannot resolve HOME directory for vault storage.\n");
            return false;
        }
        int n = snprintf(base_dir, sizeof(base_dir), "%s/.local/share", home);
        if (n < 0 || (size_t)n >= sizeof(base_dir)) {
            fprintf(stderr, "Fatal: HOME path too long.\n");
            return false;
        }
    }

    size_t base_len = strlen(base_dir);
    while (base_len > 1U && base_dir[base_len - 1U] == '/') {
        base_dir[--base_len] = '\0';
    }

    if (!mkdir_p_parents(base_dir)) {
        return false;
    }

    char app_dir[PATH_MAX];
    int n_dir = snprintf(app_dir, sizeof(app_dir), "%s/cpass", base_dir);
    if (n_dir < 0 || (size_t)n_dir >= sizeof(app_dir)) {
        fprintf(stderr, "Fatal: vault directory path too long.\n");
        return false;
    }
    if (!ensure_dir_exists(app_dir, true)) {
        return false;
    }

    int n_file = snprintf(out_path, cap, "%s/vault.db", app_dir);
    if (n_file < 0 || (size_t)n_file >= cap) {
        fprintf(stderr, "Fatal: vault file path too long.\n");
        return false;
    }
    return true;
}
#else
static bool resolve_default_vault_path(char *out_path, size_t cap) {
    const char *local_app = getenv("LOCALAPPDATA");
    if (local_app && local_app[0] != '\0') {
        char app_dir[1024];
        int nd = snprintf(app_dir, sizeof(app_dir), "%s\\cpass", local_app);
        if (nd > 0 && (size_t)nd < sizeof(app_dir)) {
            (void)_mkdir(app_dir);
            int nf = snprintf(out_path, cap, "%s\\vault.db", app_dir);
            return nf > 0 && (size_t)nf < cap;
        }
    }
    int nf = snprintf(out_path, cap, "vault.db");
    return nf > 0 && (size_t)nf < cap;
}
#endif

static void print_usage(const char *prog) {
    printf("Usage: %s [--vault <path>] [--timeout <seconds>] [--help]\n", prog);
    printf("  --vault <path>       Path to vault database (default: $XDG_DATA_HOME/cpass/vault.db)\n");
    printf("  --timeout <seconds>  Idle auto-lock timeout in seconds (0 disables, default: %d)\n",
           DEFAULT_IDLE_TIMEOUT_SEC);
}

static bool parse_cli_args(int argc,
                           char **argv,
                           const char **out_vault_override,
                           bool *out_show_help) {
    *out_vault_override = NULL;
    *out_show_help = false;

    const char *env_timeout = getenv("CPASS_TIMEOUT");
    if (env_timeout && env_timeout[0] != '\0') {
        int val = 0;
        if (parse_nonneg_int(env_timeout, MAX_IDLE_TIMEOUT_SEC, &val)) {
            g_idle_timeout_sec = val;
        }
    }

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            *out_show_help = true;
            return true;
        }
        if (strcmp(arg, "--vault") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Option --vault requires a non-empty path.\n");
                return false;
            }
            *out_vault_override = argv[++i];
        } else if (strncmp(arg, "--vault=", 8) == 0) {
            if (arg[8] == '\0') {
                fprintf(stderr, "Option --vault= requires a non-empty path.\n");
                return false;
            }
            *out_vault_override = arg + 8;
        } else if (strcmp(arg, "--timeout") == 0) {
            int val = 0;
            if (i + 1 >= argc || !parse_nonneg_int(argv[i + 1], MAX_IDLE_TIMEOUT_SEC, &val)) {
                fprintf(stderr, "Option --timeout requires an integer between 0 and %d.\n",
                        MAX_IDLE_TIMEOUT_SEC);
                return false;
            }
            g_idle_timeout_sec = val;
            i++;
        } else if (strncmp(arg, "--timeout=", 10) == 0) {
            int val = 0;
            if (!parse_nonneg_int(arg + 10, MAX_IDLE_TIMEOUT_SEC, &val)) {
                fprintf(stderr, "Option --timeout= requires an integer between 0 and %d.\n",
                        MAX_IDLE_TIMEOUT_SEC);
                return false;
            }
            g_idle_timeout_sec = val;
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return false;
        }
    }
    return true;
}

int main(int argc, char **argv) {
    (void)setlocale(LC_CTYPE, "");

    const char *vault_override = NULL;
    bool show_help = false;
    if (!parse_cli_args(argc, argv, &vault_override, &show_help)) {
        print_usage(argc > 0 ? argv[0] : "cpass");
        return 1;
    }
    if (show_help) {
        print_usage(argc > 0 ? argv[0] : "cpass");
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

    char default_vault_path[4096];
    const char *vault_path = vault_override;
    if (!vault_path) {
        if (!resolve_default_vault_path(default_vault_path, sizeof(default_vault_path))) {
            cleanup_signal_pipe();
            return 1;
        }
        vault_path = default_vault_path;
    }

    sqlite3 *db = NULL;
    if (!db_open(vault_path, &db)) {
        fprintf(stderr, "Fatal: failed to open %s.\n", vault_path);
        cleanup_signal_pipe();
        return 1;
    }

    bool initialized = false;
    if (!db_is_initialized(db, &initialized)) {
        fprintf(stderr, "Fatal: failed to inspect vault metadata.\n");
        db_close(db);
        cleanup_signal_pipe();
        return 1;
    }

    uint8_t *master_key = sodium_malloc(VAULT_KEY_LEN);
    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!master_key || !pass1 || !pass2) {
        fprintf(stderr, "Fatal: failed to allocate locked memory.\n");
        free_secret(pass2);
        free_secret(pass1);
        free_secret(master_key);
        db_close(db);
        cleanup_signal_pipe();
        return 1;
    }

    memset(master_key, 0, VAULT_KEY_LEN);
    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);

    int exit_code = 0;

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
        bool ok = db_init_vault(db, pass1, master_key);
        free_secret(pass1);
        pass1 = NULL;

        if (!ok || g_term_signal != 0) {
            if (!ok) {
                fprintf(stderr, "Failed to initialize vault.\n");
            }
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }
        printf("Vault initialized and unlocked.\n");
    } else {
        free_secret(pass2);
        pass2 = NULL;

        bool unlocked = false;
        for (int attempt = 0; attempt < MAX_UNLOCK_ATTEMPTS; attempt++) {
            InputStatus st = read_password("Enter master password: ", pass1, MAX_PASS_LEN);
            if (st != INPUT_OK) {
                if (!report_bad_input(st, "Master password", MAX_PASS_LEN - 1U)) {
                    if (g_term_signal != 0) {
                        exit_code = 128 + (int)g_term_signal;
                    } else if (g_timed_out) {
                        exit_code = 0;
                    } else {
                        exit_code = 1;
                    }
                    goto shutdown;
                }
                crypto_wipe(pass1, MAX_PASS_LEN);
                continue;
            }

            printf("Unlocking vault...\n");
            unlocked = db_unlock_vault(db, pass1, master_key);
            crypto_wipe(pass1, MAX_PASS_LEN);

            if (g_term_signal != 0) {
                exit_code = 128 + (int)g_term_signal;
                goto shutdown;
            }
            if (unlocked) {
                break;
            }

            int remaining = MAX_UNLOCK_ATTEMPTS - attempt - 1;
            if (remaining > 0) {
                printf("Access denied: wrong master password (%d attempt%s remaining).\n",
                       remaining, remaining == 1 ? "" : "s");
            }
        }

        free_secret(pass1);
        pass1 = NULL;

        if (!unlocked) {
            printf("Access denied: maximum unlock attempts exceeded.\n");
            exit_code = 1;
            goto shutdown;
        }
        printf("Vault unlocked.\n");
    }

    if (sodium_mprotect_readonly(master_key) != 0) {
        fprintf(stderr, "Fatal: failed to protect master key memory read-only.\n");
        exit_code = 1;
        goto shutdown;
    }

    for (;;) {
        if (g_term_signal != 0 || g_timed_out) {
            break;
        }

        printf("\n[1] Add  [2] List  [3] Search  [4] View  [5] Edit  [6] Delete  [7] Gen password  [8] Change master password  [0] Lock & Exit\n> ");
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
            if (!handle_add(db, master_key)) {
                break;
            }
        } else if (strcmp(cmd, "2") == 0) {
            if (!handle_list(db, master_key, NULL)) {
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
            if (!handle_list(db, master_key, query)) {
                break;
            }
        } else if (strcmp(cmd, "4") == 0) {
            if (!handle_view(db, master_key)) {
                break;
            }
        } else if (strcmp(cmd, "5") == 0) {
            if (!handle_edit(db, master_key)) {
                break;
            }
        } else if (strcmp(cmd, "6") == 0) {
            if (!handle_delete(db, master_key)) {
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
            if (!handle_change_master_password(db, master_key)) {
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
    free_secret(master_key);
    db_close(db);
    cleanup_signal_pipe();
    reap_clip_cleaner(false);

    if (sig != 0) {
        printf("\nInterrupted; vault locked and memory wiped.\n");
        return 128 + sig;
    }

    if (g_timed_out) {
        printf("\nIdle timeout reached; vault locked and memory wiped.\n");
        return 0;
    }

    if (exit_code == 0) {
        printf("Vault locked and memory wiped.\n");
    }
    return exit_code;
}
