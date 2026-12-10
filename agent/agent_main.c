#define _GNU_SOURCE

#include "agent.h"
#include "crypto.h"
#include "runtime.h"
#include "sandbox.h"
#include "vault.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define AGENT_IO_TIMEOUT_MS 2000

typedef enum {
    CMD_SERVE = 0,
    CMD_STATUS,
    CMD_LOCK,
    CMD_STOP
} AgentCmd;

typedef struct {
    AgentCmd    cmd;
    const char *socket_override;
    int         idle_timeout_sec;
    int         max_ttl_sec;
    bool        daemonize;
    bool        no_sandbox;
    bool        show_help;
    bool        show_version;
} AgentOptions;

typedef struct {
    bool    active;
    uint8_t vault_id[AGENT_VAULT_ID_LEN];
    uint8_t dek[VAULT_KEY_LEN];
    int64_t created_ms;
    int64_t last_used_ms;
} AgentSlot;

typedef struct {
    AgentSlot slots[AGENT_MAX_SLOTS];
} AgentVaultTable;

typedef struct {
    AgentVaultTable *table;
    uint8_t         *io_buf;
    bool             slot_active[AGENT_MAX_SLOTS];
    int64_t          slot_expires_ms[AGENT_MAX_SLOTS];
    int              idle_timeout_sec;
    int              max_ttl_sec;
    bool             running;
} AgentServer;

static int64_t monotonic_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * INT64_C(1000) + (int64_t)(ts.tv_nsec / 1000000L);
}

static void print_usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s [OPTIONS]                       Start key-caching daemon\n", prog);
    printf("  %s --status [--socket <path>]      Query running daemon status\n", prog);
    printf("  %s --lock [--socket <path>]        Wipe all cached DEKs in running daemon\n", prog);
    printf("  %s --stop [--socket <path>]        Shut down running daemon\n\n", prog);
    printf("Options:\n");
    printf("  --socket <path>        Override Unix domain socket path\n");
    printf("  --idle-timeout <sec>   Per-vault idle expiry (1..%d, default %d)\n",
           AGENT_MAX_TIMEOUT_SEC, AGENT_DEFAULT_IDLE_SEC);
    printf("  --max-ttl <sec>        Hard max vault lifetime (1..%d, default %d)\n",
           AGENT_MAX_TIMEOUT_SEC, AGENT_DEFAULT_MAX_TTL_SEC);
    printf("  -f, --foreground       Run in foreground (default)\n");
    printf("  -d, --daemon           Fork into background after socket is listening\n");
    printf("  --no-sandbox           Disable Linux Landlock sandbox (or set LOCKFAST_NO_SANDBOX=1)\n");
    printf("  -V, --version          Show version information and exit\n");
    printf("  -h, --help             Show this help message and exit\n");
}

static bool parse_pos_timeout(const char *s, int *out_val) {
    int v = 0;
    if (!vault_parse_nonneg_int(s, AGENT_MAX_TIMEOUT_SEC, &v) || v < 1) {
        return false;
    }
    *out_val = v;
    return true;
}

static bool parse_args(int argc, char **argv, AgentOptions *out) {
    memset(out, 0, sizeof(*out));
    out->cmd = CMD_SERVE;
    out->idle_timeout_sec = AGENT_DEFAULT_IDLE_SEC;
    out->max_ttl_sec = AGENT_DEFAULT_MAX_TTL_SEC;
    out->no_sandbox = lockfast_sandbox_disabled_by_env();

    bool seen_fg = false;
    bool seen_daemon = false;
    bool seen_ctrl = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            out->show_help = true;
            return true;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            out->show_version = true;
            return true;
        }
        if (strcmp(arg, "--socket") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Option --socket requires a non-empty path.\n");
                return false;
            }
            out->socket_override = argv[++i];
        } else if (strncmp(arg, "--socket=", 9) == 0) {
            if (arg[9] == '\0') {
                fprintf(stderr, "Option --socket= requires a non-empty path.\n");
                return false;
            }
            out->socket_override = arg + 9;
        } else if (strcmp(arg, "--idle-timeout") == 0) {
            int val = 0;
            if (i + 1 >= argc || !parse_pos_timeout(argv[i + 1], &val)) {
                fprintf(stderr, "Option --idle-timeout requires an integer between 1 and %d.\n",
                        AGENT_MAX_TIMEOUT_SEC);
                return false;
            }
            out->idle_timeout_sec = val;
            i++;
        } else if (strncmp(arg, "--idle-timeout=", 15) == 0) {
            int val = 0;
            if (!parse_pos_timeout(arg + 15, &val)) {
                fprintf(stderr, "Option --idle-timeout= requires an integer between 1 and %d.\n",
                        AGENT_MAX_TIMEOUT_SEC);
                return false;
            }
            out->idle_timeout_sec = val;
        } else if (strcmp(arg, "--max-ttl") == 0) {
            int val = 0;
            if (i + 1 >= argc || !parse_pos_timeout(argv[i + 1], &val)) {
                fprintf(stderr, "Option --max-ttl requires an integer between 1 and %d.\n",
                        AGENT_MAX_TIMEOUT_SEC);
                return false;
            }
            out->max_ttl_sec = val;
            i++;
        } else if (strncmp(arg, "--max-ttl=", 10) == 0) {
            int val = 0;
            if (!parse_pos_timeout(arg + 10, &val)) {
                fprintf(stderr, "Option --max-ttl= requires an integer between 1 and %d.\n",
                        AGENT_MAX_TIMEOUT_SEC);
                return false;
            }
            out->max_ttl_sec = val;
        } else if (strcmp(arg, "-f") == 0 || strcmp(arg, "--foreground") == 0) {
            seen_fg = true;
            out->daemonize = false;
        } else if (strcmp(arg, "-d") == 0 || strcmp(arg, "--daemon") == 0) {
            seen_daemon = true;
            out->daemonize = true;
        } else if (strcmp(arg, "--no-sandbox") == 0) {
            out->no_sandbox = true;
        } else if (strcmp(arg, "--status") == 0) {
            if (seen_ctrl) {
                fprintf(stderr, "Only one control command (--status/--lock/--stop) may be used.\n");
                return false;
            }
            seen_ctrl = true;
            out->cmd = CMD_STATUS;
        } else if (strcmp(arg, "--lock") == 0) {
            if (seen_ctrl) {
                fprintf(stderr, "Only one control command (--status/--lock/--stop) may be used.\n");
                return false;
            }
            seen_ctrl = true;
            out->cmd = CMD_LOCK;
        } else if (strcmp(arg, "--stop") == 0) {
            if (seen_ctrl) {
                fprintf(stderr, "Only one control command (--status/--lock/--stop) may be used.\n");
                return false;
            }
            seen_ctrl = true;
            out->cmd = CMD_STOP;
        } else {
            fprintf(stderr, "Unknown option or argument: %s\n", arg);
            return false;
        }
    }

    if (seen_fg && seen_daemon) {
        fprintf(stderr, "Options --foreground and --daemon are mutually exclusive.\n");
        return false;
    }
    if (seen_ctrl && (seen_fg || seen_daemon)) {
        fprintf(stderr, "Control commands cannot be combined with --foreground/--daemon.\n");
        return false;
    }
    return true;
}

static int64_t slot_compute_expiry(const AgentServer *srv, const AgentSlot *slot) {
    int64_t idle_dl = slot->last_used_ms + (int64_t)srv->idle_timeout_sec * INT64_C(1000);
    int64_t max_dl = slot->created_ms + (int64_t)srv->max_ttl_sec * INT64_C(1000);
    return (idle_dl < max_dl) ? idle_dl : max_dl;
}

static void agent_sweep_expired(AgentServer *srv, int64_t now_ms) {
    bool any_expired = false;
    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        if (srv->slot_active[i] && now_ms >= srv->slot_expires_ms[i]) {
            any_expired = true;
            break;
        }
    }
    if (!any_expired) {
        return;
    }

    if (sodium_mprotect_readwrite(srv->table) != 0) {
        return;
    }
    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        AgentSlot *slot = &srv->table->slots[i];
        if (!slot->active) {
            srv->slot_active[i] = false;
            srv->slot_expires_ms[i] = 0;
            continue;
        }
        int64_t exp = slot_compute_expiry(srv, slot);
        if (now_ms >= exp) {
            crypto_wipe(slot, sizeof(*slot));
            srv->slot_active[i] = false;
            srv->slot_expires_ms[i] = 0;
        } else {
            srv->slot_active[i] = true;
            srv->slot_expires_ms[i] = exp;
        }
    }
    (void)sodium_mprotect_noaccess(srv->table);
}

static uint32_t count_active_slots(const AgentServer *srv) {
    uint32_t count = 0U;
    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        if (srv->slot_active[i]) {
            count++;
        }
    }
    return count;
}

static int compute_poll_timeout_ms(const AgentServer *srv, int64_t now_ms) {
    int64_t min_rem = -1;
    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        if (!srv->slot_active[i]) {
            continue;
        }
        int64_t rem = srv->slot_expires_ms[i] - now_ms;
        if (rem <= 0) {
            return 0;
        }
        if (min_rem < 0 || rem < min_rem) {
            min_rem = rem;
        }
    }
    if (min_rem < 0) {
        return -1;
    }
    if (min_rem > (int64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)min_rem;
}

static void agent_wipe_all_slots(AgentServer *srv) {
    if (sodium_mprotect_readwrite(srv->table) == 0) {
        crypto_wipe(srv->table, sizeof(*srv->table));
        (void)sodium_mprotect_noaccess(srv->table);
    }
    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        srv->slot_active[i] = false;
        srv->slot_expires_ms[i] = 0;
    }
}

static void handle_get_dek(AgentServer *srv, int cfd, const uint8_t *req, uint32_t req_len) {
    if (req_len != (uint32_t)AGENT_VAULT_ID_LEN) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        return;
    }

    int64_t now_ms = monotonic_now_ms();
    agent_sweep_expired(srv, now_ms);

    if (sodium_mprotect_readwrite(srv->table) != 0) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_ERR, NULL, 0U);
        return;
    }

    bool found = false;
    uint32_t rem_sec = 0U;
    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        AgentSlot *slot = &srv->table->slots[i];
        if (!slot->active) {
            continue;
        }
        if (sodium_memcmp(slot->vault_id, req, AGENT_VAULT_ID_LEN) == 0) {
            int64_t exp = slot_compute_expiry(srv, slot);
            if (now_ms >= exp) {
                crypto_wipe(slot, sizeof(*slot));
                srv->slot_active[i] = false;
                srv->slot_expires_ms[i] = 0;
                break;
            }
            slot->last_used_ms = now_ms;
            exp = slot_compute_expiry(srv, slot);
            srv->slot_active[i] = true;
            srv->slot_expires_ms[i] = exp;

            int64_t rem_ms = exp - now_ms;
            int64_t rem_s = (rem_ms + INT64_C(999)) / INT64_C(1000);
            if (rem_s < 1) {
                rem_s = 1;
            } else if (rem_s > (int64_t)UINT32_MAX) {
                rem_s = (int64_t)UINT32_MAX;
            }
            rem_sec = (uint32_t)rem_s;

            memcpy(srv->io_buf, slot->dek, VAULT_KEY_LEN);
            agent_u32_to_le(srv->io_buf + VAULT_KEY_LEN, rem_sec);
            found = true;
            break;
        }
    }

    (void)sodium_mprotect_noaccess(srv->table);

    if (found) {
        (void)agent_send_frame(cfd,
                               (uint8_t)AGENT_STATUS_OK,
                               srv->io_buf,
                               (uint32_t)(VAULT_KEY_LEN + 4U));
        crypto_wipe(srv->io_buf, AGENT_MAX_PAYLOAD_LEN);
    } else {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_MISS, NULL, 0U);
    }
}

static void handle_put_dek(AgentServer *srv, int cfd, const uint8_t *req, uint32_t req_len) {
    if (req_len != (uint32_t)(AGENT_VAULT_ID_LEN + VAULT_KEY_LEN)) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        return;
    }

    int64_t now_ms = monotonic_now_ms();
    agent_sweep_expired(srv, now_ms);

    if (sodium_mprotect_readwrite(srv->table) != 0) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_ERR, NULL, 0U);
        return;
    }

    size_t target = AGENT_MAX_SLOTS;
    size_t free_idx = AGENT_MAX_SLOTS;
    size_t lru_idx = 0U;
    int64_t lru_ms = INT64_MAX;

    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        const AgentSlot *slot = &srv->table->slots[i];
        if (!slot->active) {
            if (free_idx == AGENT_MAX_SLOTS) {
                free_idx = i;
            }
            continue;
        }
        if (sodium_memcmp(slot->vault_id, req, AGENT_VAULT_ID_LEN) == 0) {
            target = i;
            break;
        }
        if (slot->last_used_ms < lru_ms) {
            lru_ms = slot->last_used_ms;
            lru_idx = i;
        }
    }

    if (target == AGENT_MAX_SLOTS) {
        target = (free_idx < AGENT_MAX_SLOTS) ? free_idx : lru_idx;
    }

    AgentSlot *dst = &srv->table->slots[target];
    crypto_wipe(dst, sizeof(*dst));
    dst->active = true;
    memcpy(dst->vault_id, req, AGENT_VAULT_ID_LEN);
    memcpy(dst->dek, req + AGENT_VAULT_ID_LEN, VAULT_KEY_LEN);
    dst->created_ms = now_ms;
    dst->last_used_ms = now_ms;

    srv->slot_active[target] = true;
    srv->slot_expires_ms[target] = slot_compute_expiry(srv, dst);

    (void)sodium_mprotect_noaccess(srv->table);
    (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_OK, NULL, 0U);
}

static void handle_lock_vault(AgentServer *srv, int cfd, const uint8_t *req, uint32_t req_len) {
    if (req_len != (uint32_t)AGENT_VAULT_ID_LEN) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        return;
    }

    if (sodium_mprotect_readwrite(srv->table) != 0) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_ERR, NULL, 0U);
        return;
    }

    for (size_t i = 0U; i < AGENT_MAX_SLOTS; i++) {
        AgentSlot *slot = &srv->table->slots[i];
        if (slot->active && sodium_memcmp(slot->vault_id, req, AGENT_VAULT_ID_LEN) == 0) {
            crypto_wipe(slot, sizeof(*slot));
            srv->slot_active[i] = false;
            srv->slot_expires_ms[i] = 0;
        }
    }

    (void)sodium_mprotect_noaccess(srv->table);
    (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_OK, NULL, 0U);
}

static void handle_client(AgentServer *srv, int cfd) {
    if (!agent_set_socket_timeouts(cfd, AGENT_IO_TIMEOUT_MS)) {
        return;
    }
    if (!agent_verify_peer_uid(cfd)) {
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_DENIED, NULL, 0U);
        return;
    }

    uint8_t op = 0U;
    uint32_t req_len = 0U;
    bool bad_frame = false;
    if (!agent_recv_frame(cfd, &op, srv->io_buf, AGENT_MAX_PAYLOAD_LEN, &req_len, &bad_frame)) {
        if (bad_frame) {
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        }
        crypto_wipe(srv->io_buf, AGENT_MAX_PAYLOAD_LEN);
        return;
    }

    switch ((AgentOp)op) {
    case AGENT_OP_PING:
        if (req_len != 0U) {
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        } else {
            agent_sweep_expired(srv, monotonic_now_ms());
            uint8_t info[16];
            agent_u32_to_le(info, count_active_slots(srv));
            agent_u32_to_le(info + 4U, (uint32_t)srv->idle_timeout_sec);
            agent_u32_to_le(info + 8U, (uint32_t)srv->max_ttl_sec);
            agent_u32_to_le(info + 12U, (uint32_t)getpid());
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_OK, info, 16U);
        }
        break;
    case AGENT_OP_GET_DEK:
        handle_get_dek(srv, cfd, srv->io_buf, req_len);
        break;
    case AGENT_OP_PUT_DEK:
        handle_put_dek(srv, cfd, srv->io_buf, req_len);
        break;
    case AGENT_OP_LOCK_VAULT:
        handle_lock_vault(srv, cfd, srv->io_buf, req_len);
        break;
    case AGENT_OP_LOCK_ALL:
        if (req_len != 0U) {
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        } else {
            agent_wipe_all_slots(srv);
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_OK, NULL, 0U);
        }
        break;
    case AGENT_OP_SHUTDOWN:
        if (req_len != 0U) {
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        } else {
            agent_wipe_all_slots(srv);
            (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_OK, NULL, 0U);
            srv->running = false;
        }
        break;
    default:
        (void)agent_send_frame(cfd, (uint8_t)AGENT_STATUS_BAD_REQ, NULL, 0U);
        break;
    }

    crypto_wipe(srv->io_buf, AGENT_MAX_PAYLOAD_LEN);
}

static bool build_lock_path(const char *sock_path, char *out_lock, size_t cap) {
    const char *slash = strrchr(sock_path, '/');
    if (!slash) {
        return false;
    }
    size_t dir_len = (size_t)(slash - sock_path);
    int n;
    if (dir_len == 0U) {
        n = snprintf(out_lock, cap, "/agent.lock");
    } else {
        n = snprintf(out_lock, cap, "%.*s/agent.lock", (int)dir_len, sock_path);
    }
    return (n > 0 && (size_t)n < cap);
}

static int acquire_agent_lock(const char *sock_path) {
    char lock_path[PATH_MAX];
    if (!build_lock_path(sock_path, lock_path, sizeof(lock_path))) {
        fprintf(stderr, "Fatal: invalid socket directory path.\n");
        return -1;
    }

    int fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        fprintf(stderr, "Fatal: failed to open agent lock '%s': %s\n", lock_path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        fprintf(stderr, "Fatal: invalid lock file '%s'.\n", lock_path);
        close(fd);
        return -1;
    }
    if ((st.st_mode & 0777) != 0600 && fchmod(fd, 0600) != 0) {
        fprintf(stderr, "Fatal: failed to enforce 0600 permissions on '%s'.\n", lock_path);
        close(fd);
        return -1;
    }

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            fprintf(stderr, "lockfast-agent is already running.\n");
        } else {
            fprintf(stderr, "Fatal: flock failed on '%s': %s\n", lock_path, strerror(errno));
        }
        close(fd);
        return -1;
    }
    return fd;
}

static int bind_agent_socket(const char *sock_path) {
    if (unlink(sock_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "Fatal: failed to remove stale socket '%s': %s\n",
                sock_path, strerror(errno));
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "Fatal: socket() failed: %s\n", strerror(errno));
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (n < 0 || (size_t)n >= sizeof(addr.sun_path)) {
        fprintf(stderr, "Fatal: socket path too long for AF_UNIX.\n");
        close(fd);
        return -1;
    }

    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        fprintf(stderr, "Fatal: bind('%s') failed: %s\n", sock_path, strerror(errno));
        close(fd);
        return -1;
    }
    if (chmod(sock_path, 0600) != 0) {
        fprintf(stderr, "Fatal: chmod('%s', 0600) failed: %s\n", sock_path, strerror(errno));
        close(fd);
        (void)unlink(sock_path);
        return -1;
    }
    if (listen(fd, 16) != 0) {
        fprintf(stderr, "Fatal: listen() failed: %s\n", strerror(errno));
        close(fd);
        (void)unlink(sock_path);
        return -1;
    }
    return fd;
}

static int run_control_cmd(AgentCmd cmd, const char *sock_path) {
    if (cmd == CMD_STATUS) {
        AgentStatusInfo info;
        if (!agent_ping(sock_path, &info)) {
            fprintf(stderr, "lockfast-agent is not running on '%s'.\n", sock_path);
            return 1;
        }
        printf("lockfast-agent running (PID %u): cached_vaults=%u idle_timeout=%us max_ttl=%us\n",
               info.daemon_pid, info.cached_count, info.idle_timeout_sec, info.max_ttl_sec);
        return 0;
    }
    if (cmd == CMD_LOCK) {
        if (!agent_lock_all(sock_path)) {
            fprintf(stderr, "Failed to lock lockfast-agent on '%s'.\n", sock_path);
            return 1;
        }
        printf("All cached vault keys wiped.\n");
        return 0;
    }
    if (!agent_shutdown(sock_path)) {
        fprintf(stderr, "Failed to stop lockfast-agent on '%s'.\n", sock_path);
        return 1;
    }
    printf("lockfast-agent stopped.\n");
    return 0;
}

static void redirect_stdio_devnull(void) {
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) {
            close(devnull);
        }
    }
}

int main(int argc, char **argv) {
    AgentOptions opts;
    if (!parse_args(argc, argv, &opts)) {
        print_usage(argc > 0 ? argv[0] : "lockfast-agent");
        return 1;
    }
    if (opts.show_help) {
        print_usage(argc > 0 ? argv[0] : "lockfast-agent");
        return 0;
    }
    if (opts.show_version) {
        printf("lockfast-agent %s\n", LOCKFAST_VERSION);
        return 0;
    }

    if (!lockfast_harden_process(false)) {
        fprintf(stderr, "Fatal: failed to apply process security hardening.\n");
        return 1;
    }
    if (!crypto_init()) {
        fprintf(stderr, "Fatal: failed to initialize libsodium.\n");
        lockfast_signals_cleanup();
        return 1;
    }

    char default_sock[sizeof(((struct sockaddr_un *)0)->sun_path)];
    const char *sock_path = opts.socket_override;
    if (!sock_path) {
        if (!agent_default_socket_path(default_sock, sizeof(default_sock))) {
            fprintf(stderr,
                    "Fatal: cannot determine socket path (ensure XDG_RUNTIME_DIR is set or pass --socket).\n");
            lockfast_signals_cleanup();
            return 1;
        }
        sock_path = default_sock;
    }

    if (opts.cmd != CMD_SERVE) {
        int rc = run_control_cmd(opts.cmd, sock_path);
        lockfast_signals_cleanup();
        return rc;
    }

    if (!agent_validate_socket_dir(sock_path, true)) {
        fprintf(stderr, "Fatal: invalid or insecure socket directory for '%s'.\n", sock_path);
        lockfast_signals_cleanup();
        return 1;
    }

    int lock_fd = acquire_agent_lock(sock_path);
    if (lock_fd < 0) {
        lockfast_signals_cleanup();
        return 1;
    }

    int listen_fd = bind_agent_socket(sock_path);
    if (listen_fd < 0) {
        close(lock_fd);
        lockfast_signals_cleanup();
        return 1;
    }

    if (opts.daemonize) {
        pid_t pid = fork();
        if (pid < 0) {
            fprintf(stderr, "Fatal: fork() failed: %s\n", strerror(errno));
            close(listen_fd);
            (void)unlink(sock_path);
            close(lock_fd);
            lockfast_signals_cleanup();
            return 1;
        }
        if (pid > 0) {
            close(listen_fd);
            close(lock_fd);
            lockfast_signals_cleanup();
            _exit(0);
        }
        (void)setsid();
        redirect_stdio_devnull();
    }

    AgentServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.idle_timeout_sec = opts.idle_timeout_sec;
    srv.max_ttl_sec = opts.max_ttl_sec;
    srv.running = true;

    srv.table = sodium_malloc(sizeof(*srv.table));
    srv.io_buf = sodium_malloc(AGENT_MAX_PAYLOAD_LEN);
    if (!srv.table || !srv.io_buf) {
        fprintf(stderr, "Fatal: failed to allocate locked memory.\n");
        lockfast_secret_free(srv.io_buf);
        lockfast_secret_free(srv.table);
        close(listen_fd);
        (void)unlink(sock_path);
        close(lock_fd);
        lockfast_signals_cleanup();
        return 1;
    }
    memset(srv.table, 0, sizeof(*srv.table));
    memset(srv.io_buf, 0, AGENT_MAX_PAYLOAD_LEN);
    if (sodium_mprotect_noaccess(srv.table) != 0) {
        fprintf(stderr, "Fatal: failed to protect key table memory.\n");
        lockfast_secret_free(srv.io_buf);
        lockfast_secret_free(srv.table);
        close(listen_fd);
        (void)unlink(sock_path);
        close(lock_fd);
        lockfast_signals_cleanup();
        return 1;
    }

    if (!opts.daemonize) {
        (void)lockfast_sd_notify("READY=1");
    }

    if (!opts.no_sandbox) {
        char sock_dir[PATH_MAX];
        if (!lockfast_sandbox_parent_dir(sock_path, sock_dir, sizeof(sock_dir)) ||
            lockfast_sandbox_apply_agent(sock_dir) == SANDBOX_ERROR) {
            fprintf(stderr, "Fatal: failed to apply Landlock sandbox.\n");
            if (sodium_mprotect_readwrite(srv.table) == 0) {
                crypto_wipe(srv.table, sizeof(*srv.table));
            }
            lockfast_secret_free(srv.io_buf);
            lockfast_secret_free(srv.table);
            close(listen_fd);
            (void)unlink(sock_path);
            close(lock_fd);
            lockfast_signals_cleanup();
            return 1;
        }
    }

    while (srv.running && lockfast_signals_term_sig() == 0) {
        int64_t now_ms = monotonic_now_ms();
        agent_sweep_expired(&srv, now_ms);
        int timeout_ms = compute_poll_timeout_ms(&srv, now_ms);

        struct pollfd fds[2];
        nfds_t nfds = 1U;
        fds[0].fd = listen_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;

        int sig_fd = lockfast_signals_fd();
        if (sig_fd >= 0) {
            fds[1].fd = sig_fd;
            fds[1].events = POLLIN;
            fds[1].revents = 0;
            nfds = 2U;
        }

        int prc = poll(fds, nfds, timeout_ms);
        if (sig_fd >= 0 && (fds[1].revents & POLLIN)) {
            lockfast_signals_drain();
        }
        if (lockfast_signals_term_sig() != 0) {
            break;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        agent_sweep_expired(&srv, monotonic_now_ms());

        if (prc > 0 && (fds[0].revents & POLLIN)) {
            int cfd = accept(listen_fd, NULL, NULL);
            if (cfd >= 0) {
                int fl = fcntl(cfd, F_GETFD);
                if (fl >= 0) {
                    (void)fcntl(cfd, F_SETFD, fl | FD_CLOEXEC);
                }
                handle_client(&srv, cfd);
                close(cfd);
            }
        }
    }

    if (sodium_mprotect_readwrite(srv.table) == 0) {
        crypto_wipe(srv.table, sizeof(*srv.table));
    }
    lockfast_secret_free(srv.table);
    lockfast_secret_free(srv.io_buf);
    close(listen_fd);
    (void)unlink(sock_path);
    close(lock_fd);
    lockfast_signals_cleanup();
    return 0;
}
