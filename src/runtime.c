#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE

#include "runtime.h"
#include <errno.h>
#include <signal.h>
#include <sodium.h>
#include <stdint.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

static volatile sig_atomic_t g_term_signal = 0;
static volatile sig_atomic_t g_winch_pending = 0;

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

#ifdef SIGWINCH
static void handle_winch_signal(int sig) {
    (void)sig;
    int saved_errno = errno;
    g_winch_pending = 1;
    if (g_sig_pipe[1] >= 0) {
        uint8_t byte = 2;
        ssize_t wr = write(g_sig_pipe[1], &byte, 1);
        (void)wr;
    }
    errno = saved_errno;
}
#endif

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

bool cpass_signals_install(bool handle_winch) {
    cpass_signals_cleanup();
    g_term_signal = 0;
    g_winch_pending = 0;

    if (pipe(g_sig_pipe) != 0) {
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
        return false;
    }
    if (!set_fd_cloexec_nonblock(g_sig_pipe[0]) ||
        !set_fd_cloexec_nonblock(g_sig_pipe[1])) {
        cpass_signals_cleanup();
    return false;
        }

        struct sigaction sa_pipe;
        memset(&sa_pipe, 0, sizeof(sa_pipe));
        sa_pipe.sa_handler = SIG_IGN;
        if (sigaction(SIGPIPE, &sa_pipe, NULL) != 0) {
            cpass_signals_cleanup();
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
            cpass_signals_cleanup();
        return false;
            }

            #ifdef SIGWINCH
            if (handle_winch) {
                struct sigaction sa_w;
                memset(&sa_w, 0, sizeof(sa_w));
                sa_w.sa_handler = handle_winch_signal;
                sigfillset(&sa_w.sa_mask);
                sa_w.sa_flags = 0;
                if (sigaction(SIGWINCH, &sa_w, NULL) != 0) {
                    cpass_signals_cleanup();
                    return false;
                }
            }
            #else
            (void)handle_winch;
            #endif

            return true;
}

bool cpass_harden_process(bool handle_winch) {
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

    return cpass_signals_install(handle_winch);
}

void cpass_signals_cleanup(void) {
    if (g_sig_pipe[0] >= 0) {
        close(g_sig_pipe[0]);
        g_sig_pipe[0] = -1;
    }
    if (g_sig_pipe[1] >= 0) {
        close(g_sig_pipe[1]);
        g_sig_pipe[1] = -1;
    }
}

int cpass_signals_fd(void) {
    return g_sig_pipe[0];
}

void cpass_signals_drain(void) {
    if (g_sig_pipe[0] < 0) {
        return;
    }
    uint8_t drain[32];
    while (read(g_sig_pipe[0], drain, sizeof(drain)) > 0) {
    }
}
#else
bool cpass_signals_install(bool handle_winch) {
    (void)handle_winch;
    g_term_signal = 0;
    g_winch_pending = 0;
    return true;
}

bool cpass_harden_process(bool handle_winch) {
    return cpass_signals_install(handle_winch);
}

void cpass_signals_cleanup(void) {
}

int cpass_signals_fd(void) {
    return -1;
}

void cpass_signals_drain(void) {
}
#endif

int cpass_signals_term_sig(void) {
    return (int)g_term_signal;
}

bool cpass_signals_consume_winch(void) {
    if (g_winch_pending != 0) {
        g_winch_pending = 0;
        return true;
    }
    return false;
}

void cpass_secret_free(void *ptr) {
    if (ptr) {
        (void)sodium_mprotect_readwrite(ptr);
        sodium_free(ptr);
    }
}
