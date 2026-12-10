#ifndef RUNTIME_H
#define RUNTIME_H

#include <stdbool.h>
#include <stddef.h>

/* Applies umask(0077), RLIMIT_CORE=0, PR_SET_DUMPABLE=0 (Linux), and signal handlers */
bool lockfast_harden_process(bool handle_winch);

/* Self-pipe signal management for poll()-based event loops */
bool lockfast_signals_install(bool handle_winch);
void lockfast_signals_cleanup(void);
int  lockfast_signals_fd(void);
void lockfast_signals_drain(void);
int  lockfast_signals_term_sig(void);
bool lockfast_signals_consume_winch(void);

/* Safely unprotects and frees sodium_malloc() buffers */
void lockfast_secret_free(void *ptr);

/* Zero-dependency systemd sd_notify(3) datagram notification over NOTIFY_SOCKET */
bool lockfast_sd_notify(const char *state);

#endif /* RUNTIME_H */
