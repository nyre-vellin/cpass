#ifndef SANDBOX_H
#define SANDBOX_H

#include <stdbool.h>
#include <stddef.h>

typedef enum {
    SANDBOX_OK = 0,
    SANDBOX_UNSUPPORTED,
    SANDBOX_DISABLED,
    SANDBOX_ERROR
} SandboxResult;

bool          lockfast_sandbox_disabled_by_env(void);
bool          lockfast_sandbox_parent_dir(const char *path, char *out_dir, size_t cap);
SandboxResult lockfast_sandbox_apply_agent(const char *sock_dir);
SandboxResult lockfast_sandbox_apply_client(const char *vault_dir,
                                         const char *agent_sock_dir,
                                         const char *extra_ro_dir,
                                         const char *extra_rw_dir);

#endif /* SANDBOX_H */
