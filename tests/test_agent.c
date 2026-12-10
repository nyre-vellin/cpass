#define _GNU_SOURCE

#include "agent.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "session.h"
#include "vault.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ASSERT_TRUE(expr)                                                                   \
do {                                                                                    \
    if (!(expr)) {                                                                      \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);                 \
        abort();                                                                        \
    }                                                                                   \
} while (0)

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static int raw_connect_unix(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_TRUE(fd >= 0);
    ASSERT_TRUE(agent_set_socket_timeouts(fd, 2000));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    ASSERT_TRUE(n > 0 && (size_t)n < sizeof(addr.sun_path));
    ASSERT_TRUE(connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);
    return fd;
}

static pid_t spawn_agent_fg(const char *sock_path,
                            const char *idle_s,
                            const char *max_s,
                            const char *notify_sock) {
    pid_t pid = fork();
    ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        if (notify_sock) {
            (void)setenv("NOTIFY_SOCKET", notify_sock, 1);
        } else {
            (void)unsetenv("NOTIFY_SOCKET");
        }
        execl("./lockfast-agent-debug",
              "lockfast-agent-debug",
              "--socket",
              sock_path,
              "--idle-timeout",
              idle_s,
              "--max-ttl",
              max_s,
              "--foreground",
              (char *)NULL);
        _exit(127);
    }
    return pid;
}

static int run_agent_cmd_quiet(const char *const argv[]) {
    pid_t pid = fork();
    ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execv("./lockfast-agent-debug", (char *const *)(uintptr_t)argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    ASSERT_TRUE(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void test_db_salt_and_vault_id(void) {
    char tmpdir[] = "/tmp/lockfast_agent_vid_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmpdir) != NULL);
    ASSERT_TRUE(chmod(tmpdir, 0700) == 0);

    char db1_path[512];
    char db2_path[512];
    char link_path[512];
    snprintf(db1_path, sizeof(db1_path), "%s/v1.db", tmpdir);
    snprintf(db2_path, sizeof(db2_path), "%s/v2.db", tmpdir);
    snprintf(link_path, sizeof(link_path), "%s/v1_link.db", tmpdir);

    sqlite3 *db1 = NULL;
    ASSERT_TRUE(db_open(db1_path, &db1));
    uint8_t salt1[VAULT_SALT_LEN];
    ASSERT_TRUE(!db_get_vault_salt(db1, salt1)); /* Uninitialized */

    uint8_t dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(db1, "masterpass99", dek));
    crypto_wipe(dek, sizeof(dek));
    ASSERT_TRUE(db_get_vault_salt(db1, salt1));
    db_close(db1);

    /* Second vault file */
    sqlite3 *db2 = NULL;
    ASSERT_TRUE(db_open(db2_path, &db2));
    ASSERT_TRUE(db_init_vault(db2, "masterpass99", dek));
    crypto_wipe(dek, sizeof(dek));
    uint8_t salt2[VAULT_SALT_LEN];
    ASSERT_TRUE(db_get_vault_salt(db2, salt2));
    db_close(db2);

    /* Symlink to db1 resolves to identical vault_id */
    ASSERT_TRUE(symlink(db1_path, link_path) == 0);

    uint8_t vid1a[AGENT_VAULT_ID_LEN];
    uint8_t vid1b[AGENT_VAULT_ID_LEN];
    uint8_t vid1_link[AGENT_VAULT_ID_LEN];
    uint8_t vid1_salt2[AGENT_VAULT_ID_LEN];
    uint8_t vid2_salt1[AGENT_VAULT_ID_LEN];

    ASSERT_TRUE(agent_compute_vault_id(db1_path, salt1, vid1a));
    ASSERT_TRUE(agent_compute_vault_id(db1_path, salt1, vid1b));
    ASSERT_TRUE(memcmp(vid1a, vid1b, AGENT_VAULT_ID_LEN) == 0);

    ASSERT_TRUE(agent_compute_vault_id(link_path, salt1, vid1_link));
    ASSERT_TRUE(memcmp(vid1a, vid1_link, AGENT_VAULT_ID_LEN) == 0);

    /* Sensitivity to salt */
    uint8_t flipped_salt[VAULT_SALT_LEN];
    memcpy(flipped_salt, salt1, VAULT_SALT_LEN);
    flipped_salt[0] ^= 0x01U;
    ASSERT_TRUE(agent_compute_vault_id(db1_path, flipped_salt, vid1_salt2));
    ASSERT_TRUE(memcmp(vid1a, vid1_salt2, AGENT_VAULT_ID_LEN) != 0);

    /* Sensitivity to canonical path even with same salt */
    ASSERT_TRUE(agent_compute_vault_id(db2_path, salt1, vid2_salt1));
    ASSERT_TRUE(memcmp(vid1a, vid2_salt1, AGENT_VAULT_ID_LEN) != 0);

    /* :memory: fallback works */
    uint8_t vid_mem[AGENT_VAULT_ID_LEN];
    ASSERT_TRUE(agent_compute_vault_id(":memory:", salt1, vid_mem));

    /* Socket dir permission check rejects world-writable dir */
    char bad_dir[512];
    char bad_sock[1024];
    snprintf(bad_dir, sizeof(bad_dir), "%s/world", tmpdir);
    ASSERT_TRUE(mkdir(bad_dir, 0777) == 0);
    ASSERT_TRUE(chmod(bad_dir, 0777) == 0);
    int nb = snprintf(bad_sock, sizeof(bad_sock), "%s/agent.sock", bad_dir);
    ASSERT_TRUE(nb > 0 && (size_t)nb < sizeof(bad_sock));
    ASSERT_TRUE(!agent_validate_socket_dir(bad_sock, false));

    /* LOCKFAST_AGENT_SOCK validation (absolute vs relative/oversized) */
    const char *prev_env = getenv("LOCKFAST_AGENT_SOCK");
    char *saved_env = prev_env ? strdup(prev_env) : NULL;
    char sock_buf[128];
    ASSERT_TRUE(setenv("LOCKFAST_AGENT_SOCK", "relative.sock", 1) == 0);
    ASSERT_TRUE(!agent_default_socket_path(sock_buf, sizeof(sock_buf)));
    ASSERT_TRUE(setenv("LOCKFAST_AGENT_SOCK", "/tmp/valid_lockfast_sock_path/agent.sock", 1) == 0);
    ASSERT_TRUE(agent_default_socket_path(sock_buf, sizeof(sock_buf)));
    ASSERT_TRUE(strcmp(sock_buf, "/tmp/valid_lockfast_sock_path/agent.sock") == 0);
    if (saved_env) {
        ASSERT_TRUE(setenv("LOCKFAST_AGENT_SOCK", saved_env, 1) == 0);
        free(saved_env);
    } else {
        ASSERT_TRUE(unsetenv("LOCKFAST_AGENT_SOCK") == 0);
    }

    (void)rmdir(bad_dir);
    (void)unlink(link_path);
    (void)unlink(db1_path);
    (void)unlink(db2_path);
    (void)rmdir(tmpdir);
    printf("PASS: test_db_salt_and_vault_id\n");
}

static void test_agent_daemon_lifecycle(void) {
    char tmpdir[] = "/tmp/lockfast_agent_test_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmpdir) != NULL);
    ASSERT_TRUE(chmod(tmpdir, 0700) == 0);

    char sock_path[108];
    int n = snprintf(sock_path, sizeof(sock_path), "%s/agent.sock", tmpdir);
    ASSERT_TRUE(n > 0 && (size_t)n < sizeof(sock_path));

    char lock_path[256];
    snprintf(lock_path, sizeof(lock_path), "%s/agent.lock", tmpdir);

    /* Validate NOTIFY_SOCKET helper edge cases before binding */
    const char *prev_notify = getenv("NOTIFY_SOCKET");
    char *saved_notify = prev_notify ? strdup(prev_notify) : NULL;
    ASSERT_TRUE(unsetenv("NOTIFY_SOCKET") == 0);
    ASSERT_TRUE(!lockfast_sd_notify("READY=1"));
    ASSERT_TRUE(setenv("NOTIFY_SOCKET", "", 1) == 0);
    ASSERT_TRUE(!lockfast_sd_notify("READY=1"));
    ASSERT_TRUE(setenv("NOTIFY_SOCKET", "relative.sock", 1) == 0);
    ASSERT_TRUE(!lockfast_sd_notify("READY=1"));
    if (saved_notify) {
        ASSERT_TRUE(setenv("NOTIFY_SOCKET", saved_notify, 1) == 0);
        free(saved_notify);
    } else {
        ASSERT_TRUE(unsetenv("NOTIFY_SOCKET") == 0);
    }

    char notify_path[108];
    int nn = snprintf(notify_path, sizeof(notify_path), "%s/notify.sock", tmpdir);
    ASSERT_TRUE(nn > 0 && (size_t)nn < sizeof(notify_path));

    int notify_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT_TRUE(notify_fd >= 0);
    ASSERT_TRUE(agent_set_socket_timeouts(notify_fd, 3000));
    struct sockaddr_un naddr;
    memset(&naddr, 0, sizeof(naddr));
    naddr.sun_family = AF_UNIX;
    memcpy(naddr.sun_path, notify_path, (size_t)nn + 1U);
    ASSERT_TRUE(bind(notify_fd, (const struct sockaddr *)&naddr, (socklen_t)sizeof(naddr)) == 0);

    pid_t daemon_pid = spawn_agent_fg(sock_path, "2", "4", notify_path);

    /* Assert READY=1 arrives over NOTIFY_SOCKET before running client pings */
    char ready_buf[32];
    ssize_t nrecv = recv(notify_fd, ready_buf, sizeof(ready_buf) - 1U, 0);
    ASSERT_TRUE(nrecv == 7 && memcmp(ready_buf, "READY=1", 7U) == 0);
    close(notify_fd);
    (void)unlink(notify_path);

    /* Wait up to 3s for daemon readiness */
    AgentStatusInfo info;
    bool ready = false;
    for (int i = 0; i < 60; i++) {
        if (agent_ping(sock_path, &info)) {
            ready = true;
            break;
        }
        sleep_ms(50);
    }
    ASSERT_TRUE(ready);
    ASSERT_TRUE(info.cached_count == 0U);
    ASSERT_TRUE(info.idle_timeout_sec == 2U);
    ASSERT_TRUE(info.max_ttl_sec == 4U);
    ASSERT_TRUE(info.daemon_pid == (uint32_t)daemon_pid);

    /* Verify socket permissions are 0600 */
    struct stat st;
    ASSERT_TRUE(lstat(sock_path, &st) == 0);
    ASSERT_TRUE(S_ISSOCK(st.st_mode));
    ASSERT_TRUE((st.st_mode & 0777) == 0600);

    /* Duplicate instance must fail cleanly without disturbing running daemon */
    const char *dup_argv[] = {
        "./lockfast-agent-debug", "--socket", sock_path, "--foreground", NULL
    };
    ASSERT_TRUE(run_agent_cmd_quiet(dup_argv) == 1);
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.daemon_pid == (uint32_t)daemon_pid);

    /* Generate 5 distinct vault IDs and DEKs */
    uint8_t vids[5][AGENT_VAULT_ID_LEN];
    uint8_t deks[5][VAULT_KEY_LEN];
    for (size_t i = 0U; i < 5U; i++) {
        randombytes_buf(vids[i], AGENT_VAULT_ID_LEN);
        randombytes_buf(deks[i], VAULT_KEY_LEN);
    }

    uint8_t out_dek[VAULT_KEY_LEN];
    uint32_t rem_sec = 0U;

    /* Initial miss */
    ASSERT_TRUE(!agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));

    /* Put & Get hit */
    ASSERT_TRUE(agent_put_dek(sock_path, vids[0], deks[0]));
    ASSERT_TRUE(agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    ASSERT_TRUE(memcmp(out_dek, deks[0], VAULT_KEY_LEN) == 0);
    ASSERT_TRUE(rem_sec > 0U && rem_sec <= 2U);

    /* Multi-vault slot isolation + 5th-slot LRU eviction */
    sleep_ms(5);
    ASSERT_TRUE(agent_put_dek(sock_path, vids[1], deks[1]));
    sleep_ms(5);
    ASSERT_TRUE(agent_put_dek(sock_path, vids[2], deks[2]));
    sleep_ms(5);
    ASSERT_TRUE(agent_put_dek(sock_path, vids[3], deks[3]));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 4U);

    /* Touch vid0 so vid1 becomes oldest last_used_ms */
    sleep_ms(5);
    ASSERT_TRUE(agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    sleep_ms(5);

    /* Insert 5th vault -> evicts vid1 */
    ASSERT_TRUE(agent_put_dek(sock_path, vids[4], deks[4]));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 4U);
    ASSERT_TRUE(!agent_get_dek(sock_path, vids[1], out_dek, &rem_sec));
    ASSERT_TRUE(agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    ASSERT_TRUE(memcmp(out_dek, deks[0], VAULT_KEY_LEN) == 0);
    ASSERT_TRUE(agent_get_dek(sock_path, vids[2], out_dek, &rem_sec));
    ASSERT_TRUE(memcmp(out_dek, deks[2], VAULT_KEY_LEN) == 0);
    ASSERT_TRUE(agent_get_dek(sock_path, vids[3], out_dek, &rem_sec));
    ASSERT_TRUE(memcmp(out_dek, deks[3], VAULT_KEY_LEN) == 0);
    ASSERT_TRUE(agent_get_dek(sock_path, vids[4], out_dek, &rem_sec));
    ASSERT_TRUE(memcmp(out_dek, deks[4], VAULT_KEY_LEN) == 0);

    /* LOCK_VAULT removes single slot */
    ASSERT_TRUE(agent_lock_vault(sock_path, vids[2]));
    ASSERT_TRUE(!agent_get_dek(sock_path, vids[2], out_dek, &rem_sec));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 3U);

    /* LOCK_ALL wipes all slots */
    ASSERT_TRUE(agent_lock_all(sock_path));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 0U);
    ASSERT_TRUE(!agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));

    /* Idle-timeout auto-eviction (idle_timeout = 2s) */
    ASSERT_TRUE(agent_put_dek(sock_path, vids[0], deks[0]));
    ASSERT_TRUE(agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    sleep_ms(2200);
    ASSERT_TRUE(!agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 0U);

    /* Hard max-ttl auto-eviction (max_ttl = 4s despite 1.5s touches) */
    ASSERT_TRUE(agent_put_dek(sock_path, vids[0], deks[0]));
    sleep_ms(1500);
    ASSERT_TRUE(agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    sleep_ms(1500);
    ASSERT_TRUE(agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    sleep_ms(1200);
    ASSERT_TRUE(!agent_get_dek(sock_path, vids[0], out_dek, &rem_sec));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 0U);

    /* Malformed oversized frame (>128 bytes) rejected without crashing */
    int raw_fd = raw_connect_unix(sock_path);
    uint8_t oversized_hdr[AGENT_HEADER_LEN];
    memcpy(oversized_hdr, AGENT_MAGIC, AGENT_MAGIC_LEN);
    oversized_hdr[4] = (uint8_t)AGENT_PROTO_VERSION;
    oversized_hdr[5] = (uint8_t)AGENT_OP_PING;
    agent_u16_to_le(oversized_hdr + 6U, 0U);
    agent_u32_to_le(oversized_hdr + 8U, 512U);
    ASSERT_TRUE(send(raw_fd, oversized_hdr, sizeof(oversized_hdr), MSG_NOSIGNAL) ==
                (ssize_t)sizeof(oversized_hdr));
    uint8_t st_code = 0U;
    uint32_t plen = 0U;
    ASSERT_TRUE(agent_recv_frame(raw_fd, &st_code, NULL, 0U, &plen, NULL));
    ASSERT_TRUE(st_code == (uint8_t)AGENT_STATUS_BAD_REQ);
    close(raw_fd);

    /* Bad magic rejected without crashing */
    raw_fd = raw_connect_unix(sock_path);
    uint8_t bad_magic_hdr[AGENT_HEADER_LEN];
    memcpy(bad_magic_hdr, "XXXX", 4U);
    bad_magic_hdr[4] = (uint8_t)AGENT_PROTO_VERSION;
    bad_magic_hdr[5] = (uint8_t)AGENT_OP_PING;
    agent_u16_to_le(bad_magic_hdr + 6U, 0U);
    agent_u32_to_le(bad_magic_hdr + 8U, 0U);
    ASSERT_TRUE(send(raw_fd, bad_magic_hdr, sizeof(bad_magic_hdr), MSG_NOSIGNAL) ==
                (ssize_t)sizeof(bad_magic_hdr));
    ASSERT_TRUE(agent_recv_frame(raw_fd, &st_code, NULL, 0U, &plen, NULL));
    ASSERT_TRUE(st_code == (uint8_t)AGENT_STATUS_BAD_REQ);
    close(raw_fd);

    /* Daemon still responsive */
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.daemon_pid == (uint32_t)daemon_pid);

    /* Shutdown cleans up socket and exits 0 cleanly (ASan/LSan/UBSan clean) */
    ASSERT_TRUE(agent_shutdown(sock_path));
    int status = 0;
    while (waitpid(daemon_pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr,
                "agent exit status=0x%x exited=%d code=%d sig=%d\n",
                status,
                WIFEXITED(status) ? 1 : 0,
                WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
    }
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    ASSERT_TRUE(access(sock_path, F_OK) != 0);

    /* Also test --daemon mode start + --status + --lock + --stop control flags */
    const char *daemon_argv[] = {
        "./lockfast-agent-debug", "--socket", sock_path, "--daemon", NULL
    };
    ASSERT_TRUE(run_agent_cmd_quiet(daemon_argv) == 0);
    ASSERT_TRUE(agent_ping(sock_path, &info));
    const char *status_argv[] = {
        "./lockfast-agent-debug", "--status", "--socket", sock_path, NULL
    };
    ASSERT_TRUE(run_agent_cmd_quiet(status_argv) == 0);
    const char *lock_argv[] = {
        "./lockfast-agent-debug", "--lock", "--socket", sock_path, NULL
    };
    ASSERT_TRUE(run_agent_cmd_quiet(lock_argv) == 0);
    const char *stop_argv[] = {
        "./lockfast-agent-debug", "--stop", "--socket", sock_path, NULL
    };
    ASSERT_TRUE(run_agent_cmd_quiet(stop_argv) == 0);

    for (int i = 0; i < 40 && access(sock_path, F_OK) == 0; i++) {
        sleep_ms(25);
    }
    ASSERT_TRUE(access(sock_path, F_OK) != 0);

    crypto_wipe(out_dek, sizeof(out_dek));
    crypto_wipe(deks, sizeof(deks));
    (void)unlink(lock_path);
    (void)rmdir(tmpdir);
    printf("PASS: test_agent_daemon_lifecycle\n");
}

static int run_cli_capture(const char *const argv[],
                           const char *sock_env,
                           const char *no_agent_env,
                           char *out_buf,
                           size_t out_cap) {
    int pipefd[2];
    ASSERT_TRUE(pipe(pipefd) == 0);

    pid_t pid = fork();
    ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        close(pipefd[0]);
        int devnull_in = open("/dev/null", O_RDONLY);
        int devnull_err = open("/dev/null", O_WRONLY);
        if (devnull_in >= 0) {
            (void)dup2(devnull_in, STDIN_FILENO);
            if (devnull_in > STDERR_FILENO) {
                close(devnull_in);
            }
        }
        (void)dup2(pipefd[1], STDOUT_FILENO);
        if (pipefd[1] > STDERR_FILENO) {
            close(pipefd[1]);
        }
        if (devnull_err >= 0) {
            (void)dup2(devnull_err, STDERR_FILENO);
            if (devnull_err > STDERR_FILENO) {
                close(devnull_err);
            }
        }
        if (sock_env) {
            (void)setenv("LOCKFAST_AGENT_SOCK", sock_env, 1);
        } else {
            (void)unsetenv("LOCKFAST_AGENT_SOCK");
        }
        if (no_agent_env) {
            (void)setenv("LOCKFAST_NO_AGENT", no_agent_env, 1);
        } else {
            (void)unsetenv("LOCKFAST_NO_AGENT");
        }
        execv("./lockfast_debug", (char *const *)(uintptr_t)argv);
        _exit(127);
    }

    close(pipefd[1]);
    size_t total = 0U;
    if (out_buf && out_cap > 0U) {
        while (total + 1U < out_cap) {
            ssize_t r = read(pipefd[0], out_buf + total, (out_cap - 1U) - total);
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (r == 0) {
                break;
            }
            total += (size_t)r;
        }
        out_buf[total] = '\0';
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    ASSERT_TRUE(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void test_agent_session_and_cli_integration(void) {
    char tmpdir[] = "/tmp/lockfast_agent_cli_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmpdir) != NULL);
    ASSERT_TRUE(chmod(tmpdir, 0700) == 0);

    char sock_path[512];
    char lock_path[512];
    char vault_path[512];
    char wal_path[520];
    char shm_path[520];
    snprintf(sock_path, sizeof(sock_path), "%s/agent.sock", tmpdir);
    snprintf(lock_path, sizeof(lock_path), "%s/agent.lock", tmpdir);
    snprintf(vault_path, sizeof(vault_path), "%s/vault.db", tmpdir);
    snprintf(wal_path, sizeof(wal_path), "%s/vault.db-wal", tmpdir);
    snprintf(shm_path, sizeof(shm_path), "%s/vault.db-shm", tmpdir);

    pid_t daemon_pid = spawn_agent_fg(sock_path, "30", "60", NULL);
    AgentStatusInfo info;
    bool ready = false;
    for (int i = 0; i < 60; i++) {
        if (agent_ping(sock_path, &info)) {
            ready = true;
            break;
        }
        sleep_ms(50);
    }
    ASSERT_TRUE(ready);

    /* Create vault, add entry, and cache DEK via session_cache_in_agent */
    LockfastSession s1;
    session_init(&s1, 60);
    bool initialized = true;
    ASSERT_TRUE(session_open(&s1, vault_path, &initialized));
    ASSERT_TRUE(!initialized);
    ASSERT_TRUE(session_create(&s1, "oldmaster99"));

    VaultEntry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.title, sizeof(e.title), "Github");
    snprintf(e.username, sizeof(e.username), "octocat");
    snprintf(e.url, sizeof(e.url), "https://github.com");
    snprintf(e.password, sizeof(e.password), "S3cret!Pass#42");
    snprintf(e.notes, sizeof(e.notes), "phase4b integration");
    int64_t entry_id = 0;
    ASSERT_TRUE(session_add_entry(&s1, &e, &entry_id));
    crypto_wipe(&e, sizeof(e));

    ASSERT_TRUE(session_cache_in_agent(&s1, vault_path, sock_path));
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 1U);
    session_lock(&s1);

    /* Fresh session unlocks directly via agent with zero master password */
    LockfastSession s2;
    session_init(&s2, 60);
    ASSERT_TRUE(session_open(&s2, vault_path, &initialized));
    ASSERT_TRUE(initialized);
    ASSERT_TRUE(session_unlock_via_agent(&s2, vault_path, sock_path));

    VaultEntry got;
    memset(&got, 0, sizeof(got));
    ASSERT_TRUE(session_get_entry(&s2, entry_id, &got));
    ASSERT_TRUE(strcmp(got.password, "S3cret!Pass#42") == 0);
    crypto_wipe(&got, sizeof(got));

    /* Non-interactive CLI get with stdin=/dev/null succeeds silently via agent */
    char out_buf[256];
    const char *cli_get_argv[] = {
        "./lockfast_debug", "--vault", vault_path, "get", "Github", "--reveal", NULL
    };
    ASSERT_TRUE(run_cli_capture(cli_get_argv, sock_path, NULL, out_buf, sizeof(out_buf)) == 0);
    ASSERT_TRUE(strcmp(out_buf, "S3cret!Pass#42\n") == 0);

    /* --no-agent bypasses agent even when DEK is cached (stdin EOF => non-zero) */
    const char *cli_no_agent_argv[] = {
        "./lockfast_debug", "--vault", vault_path, "--no-agent", "get", "Github", "--reveal", NULL
    };
    ASSERT_TRUE(run_cli_capture(cli_no_agent_argv, sock_path, NULL, out_buf, sizeof(out_buf)) != 0);

    /* LOCKFAST_NO_AGENT=1 bypasses agent */
    ASSERT_TRUE(run_cli_capture(cli_get_argv, sock_path, "1", out_buf, sizeof(out_buf)) != 0);

    /* lockfast agent status succeeds */
    const char *cli_status_argv[] = {
        "./lockfast_debug", "agent", "status", NULL
    };
    ASSERT_TRUE(run_cli_capture(cli_status_argv, sock_path, NULL, out_buf, sizeof(out_buf)) == 0);
    ASSERT_TRUE(strstr(out_buf, "lockfast-agent running") != NULL);

    /* Master password rotation invalidates old vault_id and caches new vault_id */
    uint8_t old_salt[VAULT_SALT_LEN];
    uint8_t old_vid[AGENT_VAULT_ID_LEN];
    ASSERT_TRUE(session_get_vault_salt(&s2, old_salt));
    ASSERT_TRUE(agent_compute_vault_id(vault_path, old_salt, old_vid));
    ASSERT_TRUE(session_change_master_password(&s2, "oldmaster99", "newmaster99"));
    ASSERT_TRUE(agent_lock_vault(sock_path, old_vid));
    ASSERT_TRUE(session_cache_in_agent(&s2, vault_path, sock_path));
    session_lock(&s2);

    uint8_t tmp_dek[VAULT_KEY_LEN];
    uint32_t rem_sec = 0U;
    ASSERT_TRUE(!agent_get_dek(sock_path, old_vid, tmp_dek, &rem_sec));
    crypto_wipe(tmp_dek, sizeof(tmp_dek));

    LockfastSession s3;
    session_init(&s3, 60);
    ASSERT_TRUE(session_open(&s3, vault_path, &initialized));
    ASSERT_TRUE(session_unlock_via_agent(&s3, vault_path, sock_path));
    ASSERT_TRUE(session_get_entry(&s3, entry_id, &got));
    ASSERT_TRUE(strcmp(got.password, "S3cret!Pass#42") == 0);
    crypto_wipe(&got, sizeof(got));
    session_lock(&s3);

    /* lockfast agent lock evicts cached keys so CLI get with /dev/null stdin fails */
    const char *cli_lock_argv[] = {
        "./lockfast_debug", "agent", "lock", NULL
    };
    ASSERT_TRUE(run_cli_capture(cli_lock_argv, sock_path, NULL, out_buf, sizeof(out_buf)) == 0);
    ASSERT_TRUE(agent_ping(sock_path, &info));
    ASSERT_TRUE(info.cached_count == 0U);
    ASSERT_TRUE(run_cli_capture(cli_get_argv, sock_path, NULL, out_buf, sizeof(out_buf)) != 0);

    /* lockfast agent stop shuts down daemon cleanly */
    const char *cli_stop_argv[] = {
        "./lockfast_debug", "agent", "stop", NULL
    };
    ASSERT_TRUE(run_cli_capture(cli_stop_argv, sock_path, NULL, out_buf, sizeof(out_buf)) == 0);
    int status = 0;
    while (waitpid(daemon_pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr,
                "agent exit status=0x%x exited=%d code=%d sig=%d\n",
                status,
                WIFEXITED(status) ? 1 : 0,
                WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
    }
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    ASSERT_TRUE(access(sock_path, F_OK) != 0);

    (void)unlink(vault_path);
    (void)unlink(wal_path);
    (void)unlink(shm_path);
    (void)unlink(lock_path);
    (void)rmdir(tmpdir);
    printf("PASS: test_agent_session_and_cli_integration\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_db_salt_and_vault_id();
    test_agent_daemon_lifecycle();
    test_agent_session_and_cli_integration();
    printf("ALL AGENT TESTS PASSED\n");
    return 0;
}
