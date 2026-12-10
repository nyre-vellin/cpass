#define _GNU_SOURCE

#include "sandbox.h"
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/landlock.h>)
#define LOCKFAST_HAVE_LANDLOCK 1
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/landlock.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#endif

bool lockfast_sandbox_disabled_by_env(void) {
    const char *v = getenv("LOCKFAST_NO_SANDBOX");
    return (v != NULL && strcmp(v, "1") == 0);
}

bool lockfast_sandbox_parent_dir(const char *path, char *out_dir, size_t cap) {
    if (!out_dir || cap == 0U) {
        return false;
    }
    out_dir[0] = '\0';
    if (!path || path[0] == '\0' || strcmp(path, ":memory:") == 0) {
        return false;
    }

    const char *slash = strrchr(path, '/');
    if (!slash) {
        if (cap < 2U) {
            return false;
        }
        out_dir[0] = '.';
        out_dir[1] = '\0';
        return true;
    }

    size_t len = (size_t)(slash - path);
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }
    if (len == 0U) {
        if (cap < 2U) {
            return false;
        }
        out_dir[0] = '/';
        out_dir[1] = '\0';
        return true;
    }
    if (len >= cap) {
        return false;
    }
    memcpy(out_dir, path, len);
    out_dir[len] = '\0';
    return true;
}

#ifdef LOCKFAST_HAVE_LANDLOCK

#if defined(__SANITIZE_ADDRESS__)
#define LOCKFAST_ASAN_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define LOCKFAST_ASAN_ACTIVE 1
#endif
#endif

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

static uint64_t negotiate_handled_fs(int abi) {
    uint64_t handled =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        handled |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif
    return handled;
}

static uint64_t rw_dir_rights(void) {
    uint64_t rights =
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_SOCK;
#ifdef LANDLOCK_ACCESS_FS_REFER
    rights |= LANDLOCK_ACCESS_FS_REFER;
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
    return rights;
}

static bool add_path_rule(int ruleset_fd,
                          const char *path,
                          uint64_t allowed_access,
                          uint64_t handled_access_fs,
                          bool ignore_missing) {
    if (!path || path[0] == '\0') {
        return true;
    }

    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (ignore_missing && (errno == ENOENT || errno == ENOTDIR)) {
            return true;
        }
        return false;
    }

    struct landlock_path_beneath_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.parent_fd = fd;
    attr.allowed_access = allowed_access & handled_access_fs;

    bool ok = true;
    if (attr.allowed_access != 0U) {
        ok = (syscall(__NR_landlock_add_rule,
                      ruleset_fd,
                      LANDLOCK_RULE_PATH_BENEATH,
                      &attr,
                      0) == 0);
    }
    close(fd);
    return ok;
}

static SandboxResult create_landlock_ruleset(int *out_fd, uint64_t *out_handled) {
    long abi_raw = syscall(__NR_landlock_create_ruleset,
                           NULL,
                           (size_t)0,
                           LANDLOCK_CREATE_RULESET_VERSION);
    if (abi_raw < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            return SANDBOX_UNSUPPORTED;
        }
        return SANDBOX_ERROR;
    }
    if (abi_raw == 0) {
        return SANDBOX_UNSUPPORTED;
    }

    int abi = (abi_raw > (long)INT_MAX) ? INT_MAX : (int)abi_raw;
    uint64_t handled = negotiate_handled_fs(abi);

    struct landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = handled;

    long rs_raw = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (rs_raw < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            return SANDBOX_UNSUPPORTED;
        }
        return SANDBOX_ERROR;
    }

    *out_fd = (int)rs_raw;
    *out_handled = handled;
    return SANDBOX_OK;
}

static SandboxResult enforce_ruleset(int ruleset_fd) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        close(ruleset_fd);
        return SANDBOX_ERROR;
    }
    if (syscall(__NR_landlock_restrict_self, ruleset_fd, 0) != 0) {
        close(ruleset_fd);
        return SANDBOX_ERROR;
    }
    close(ruleset_fd);
    return SANDBOX_OK;
}

SandboxResult lockfast_sandbox_apply_agent(const char *sock_dir) {
    if (lockfast_sandbox_disabled_by_env()) {
        return SANDBOX_DISABLED;
    }
    if (!sock_dir || sock_dir[0] == '\0') {
        return SANDBOX_ERROR;
    }

    int ruleset_fd = -1;
    uint64_t handled = 0U;
    SandboxResult res = create_landlock_ruleset(&ruleset_fd, &handled);
    if (res != SANDBOX_OK) {
        return res;
    }

    if (!add_path_rule(ruleset_fd, sock_dir, rw_dir_rights(), handled, false)) {
        close(ruleset_fd);
        return SANDBOX_ERROR;
    }

#ifdef LOCKFAST_ASAN_ACTIVE
    /*
     * ASan's LeakSanitizer spawns a stop-the-world helper at exit that reads
     * /proc/<pid>/task. Allowing the permanent /proc root inode read-only in
     * sanitizer builds avoids procfs dentry/inode eviction flakiness under
     * Landlock while keeping production lockfast-agent strictly confined to sock_dir.
     */
    if (!add_path_rule(ruleset_fd,
                       "/proc",
                       LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
                       handled,
                       true)) {
        close(ruleset_fd);
        return SANDBOX_ERROR;
    }
#endif

    return enforce_ruleset(ruleset_fd);
}

SandboxResult lockfast_sandbox_apply_client(const char *vault_dir,
                                         const char *agent_sock_dir,
                                         const char *extra_ro_dir,
                                         const char *extra_rw_dir) {
    if (lockfast_sandbox_disabled_by_env()) {
        return SANDBOX_DISABLED;
    }

    int ruleset_fd = -1;
    uint64_t handled = 0U;
    SandboxResult res = create_landlock_ruleset(&ruleset_fd, &handled);
    if (res != SANDBOX_OK) {
        return res;
    }

    uint64_t rw_rights = rw_dir_rights();
    uint64_t ro_rights = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    uint64_t ro_exec_rights = ro_rights | LANDLOCK_ACCESS_FS_EXECUTE;
    uint64_t rw_sock_rights =
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR;

    bool ok = true;
    if (vault_dir && vault_dir[0] != '\0') {
        ok = ok && add_path_rule(ruleset_fd, vault_dir, rw_rights, handled, false);
    }
    if (agent_sock_dir && agent_sock_dir[0] != '\0') {
        ok = ok && add_path_rule(ruleset_fd, agent_sock_dir, rw_sock_rights, handled, true);
    }
    if (extra_ro_dir && extra_ro_dir[0] != '\0') {
        ok = ok && add_path_rule(ruleset_fd, extra_ro_dir, ro_rights, handled, true);
    }
    if (extra_rw_dir && extra_rw_dir[0] != '\0') {
        ok = ok && add_path_rule(ruleset_fd, extra_rw_dir, rw_rights, handled, true);
    }

    const char *xdg_rt = getenv("XDG_RUNTIME_DIR");
    if (xdg_rt && xdg_rt[0] != '\0') {
        ok = ok && add_path_rule(ruleset_fd, xdg_rt, rw_sock_rights, handled, true);
    }

    const char *display = getenv("DISPLAY");
    if (display && display[0] != '\0') {
        ok = ok && add_path_rule(ruleset_fd, "/tmp/.X11-unix", rw_sock_rights, handled, true);
    }

    static const char *const sys_ro_paths[] = {
        "/usr", "/lib", "/lib64", "/bin", "/etc", "/dev", "/proc/self"
    };
    for (size_t i = 0; i < sizeof(sys_ro_paths) / sizeof(sys_ro_paths[0]); i++) {
        ok = ok && add_path_rule(ruleset_fd, sys_ro_paths[i], ro_exec_rights, handled, true);
    }
    ok = ok && add_path_rule(ruleset_fd,
                             "/dev/null",
                             LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
                             handled,
                             true);
#ifdef LOCKFAST_ASAN_ACTIVE
    ok = ok && add_path_rule(ruleset_fd,
                             "/proc",
                             LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
                             handled,
                             true);
#endif

    if (!ok) {
        close(ruleset_fd);
        return SANDBOX_ERROR;
    }

    return enforce_ruleset(ruleset_fd);
}

#else

SandboxResult lockfast_sandbox_apply_agent(const char *sock_dir) {
    (void)sock_dir;
    if (lockfast_sandbox_disabled_by_env()) {
        return SANDBOX_DISABLED;
    }
    return SANDBOX_UNSUPPORTED;
}

SandboxResult lockfast_sandbox_apply_client(const char *vault_dir,
                                         const char *agent_sock_dir,
                                         const char *extra_ro_dir,
                                         const char *extra_rw_dir) {
    (void)vault_dir;
    (void)agent_sock_dir;
    (void)extra_ro_dir;
    (void)extra_rw_dir;
    if (lockfast_sandbox_disabled_by_env()) {
        return SANDBOX_DISABLED;
    }
    return SANDBOX_UNSUPPORTED;
}

#endif
