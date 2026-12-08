#define _POSIX_C_SOURCE 200809L

#include "clipboard.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CLIP_PATH_BUF 4096U

typedef enum {
    CLIP_NONE = 0,
    CLIP_WL_COPY,
    CLIP_XCLIP
} ClipBackend;

static pid_t g_clip_cleaner_pid = -1;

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
        if (dir_len > 0 && dir_len + 1U + cmd_len + 1U <= CLIP_PATH_BUF) {
            char full[CLIP_PATH_BUF];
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

static void reset_child_signals(void) {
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
    struct sigaction sa_ign, sa_old;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    bool sigpipe_saved = (sigaction(SIGPIPE, &sa_ign, &sa_old) == 0);

    size_t written = 0;
    bool ok = true;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        written += (size_t)n;
    }

    if (sigpipe_saved) {
        (void)sigaction(SIGPIPE, &sa_old, NULL);
    }
    return ok;
}

bool clipboard_available(void) {
    return detect_clipboard_backend() != CLIP_NONE;
}

void clipboard_reap_cleaner(bool kill_existing) {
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

bool clipboard_copy_secret(const char *secret) {
    if (!secret) {
        return false;
    }

    ClipBackend backend = detect_clipboard_backend();
    if (backend == CLIP_NONE) {
        return false;
    }

    clipboard_reap_cleaner(true);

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
        reset_child_signals();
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
        reset_child_signals();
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
#else
bool clipboard_available(void) {
    return false;
}

bool clipboard_copy_secret(const char *secret) {
    (void)secret;
    return false;
}

void clipboard_reap_cleaner(bool kill_existing) {
    (void)kill_existing;
}
#endif
