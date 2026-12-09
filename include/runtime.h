#ifndef RUNTIME_H
#define RUNTIME_H

#include <stdbool.h>
#include <stddef.h>

/* Applies umask(0077), RLIMIT_CORE=0, PR_SET_DUMPABLE=0 (Linux), and signal handlers */
bool cpass_harden_process(bool handle_winch);

/* Self-pipe signal management for poll()-based event loops */
bool cpass_signals_install(bool handle_winch);
void cpass_signals_cleanup(void);
int  cpass_signals_fd(void);
void cpass_signals_drain(void);
int  cpass_signals_term_sig(void);
bool cpass_signals_consume_winch(void);

/* Safely unprotects and frees sodium_malloc() buffers */
void cpass_secret_free(void *ptr);

/* Zero-dependency systemd sd_notify(3) datagram notification over NOTIFY_SOCKET */
bool cpass_sd_notify(const char *state);

#endif /* RUNTIME_H */
