#define _GNU_SOURCE

#include "agent.h"
#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define AGENT_IO_TIMEOUT_MS 2000
#define AGENT_VID_DOMAIN    "LOCKFAST_AGENT_VID1"
#define AGENT_VID_DOM_LEN   19U

void agent_u16_to_le(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
}

uint16_t agent_le_to_u16(const uint8_t in[2]) {
    return (uint16_t)(((unsigned int)in[0]) | (((unsigned int)in[1]) << 8U));
}

void agent_u32_to_le(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

uint32_t agent_le_to_u32(const uint8_t in[4]) {
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

bool agent_set_socket_timeouts(int fd, int timeout_ms) {
    if (fd < 0 || timeout_ms <= 0) {
        return false;
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) {
        return false;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) {
        return false;
    }
    return true;
}

bool agent_verify_peer_uid(int fd) {
    if (fd < 0) {
        return false;
    }
#ifdef SO_PEERCRED
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t len = (socklen_t)sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return false;
    }
    if (len != (socklen_t)sizeof(cred)) {
        return false;
    }
    return cred.uid == geteuid();
#else
    (void)fd;
    return false;
#endif
}

static bool send_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static bool recv_all_fd(int fd, uint8_t *buf, size_t len) {
    size_t recvd = 0U;
    while (recvd < len) {
        ssize_t n = recv(fd, buf + recvd, len - recvd, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        recvd += (size_t)n;
    }
    return true;
}

bool agent_send_frame(int fd,
                      uint8_t op_or_status,
                      const uint8_t *payload,
                      uint32_t payload_len) {
    if (fd < 0 || payload_len > AGENT_MAX_PAYLOAD_LEN) {
        return false;
    }
    if (payload_len > 0U && !payload) {
        return false;
    }

    uint8_t frame[AGENT_HEADER_LEN + AGENT_MAX_PAYLOAD_LEN];
    memcpy(frame, AGENT_MAGIC, AGENT_MAGIC_LEN);
    frame[4] = (uint8_t)AGENT_PROTO_VERSION;
    frame[5] = op_or_status;
    agent_u16_to_le(frame + 6U, 0U);
    agent_u32_to_le(frame + 8U, payload_len);
    if (payload_len > 0U) {
        memcpy(frame + AGENT_HEADER_LEN, payload, (size_t)payload_len);
    }

    bool ok = send_all_fd(fd, frame, (size_t)AGENT_HEADER_LEN + (size_t)payload_len);
    crypto_wipe(frame, sizeof(frame));
    return ok;
}

bool agent_recv_frame(int fd,
                      uint8_t *out_op_or_status,
                      uint8_t *out_payload,
                      size_t payload_cap,
                      uint32_t *out_payload_len,
                      bool *out_bad_frame) {
    if (out_bad_frame) {
        *out_bad_frame = false;
    }
    if (out_payload_len) {
        *out_payload_len = 0U;
    }
    if (fd < 0 || !out_op_or_status || !out_payload_len) {
        return false;
    }

    uint8_t hdr[AGENT_HEADER_LEN];
    if (!recv_all_fd(fd, hdr, sizeof(hdr))) {
        crypto_wipe(hdr, sizeof(hdr));
        return false;
    }

    uint32_t plen = agent_le_to_u32(hdr + 8U);
    uint8_t ver = hdr[4];
    uint8_t code = hdr[5];
    bool valid_magic = (memcmp(hdr, AGENT_MAGIC, AGENT_MAGIC_LEN) == 0);
    crypto_wipe(hdr, sizeof(hdr));

    if (!valid_magic || ver != (uint8_t)AGENT_PROTO_VERSION || plen > AGENT_MAX_PAYLOAD_LEN) {
        if (out_bad_frame) {
            *out_bad_frame = true;
        }
        return false;
    }
    if (plen > 0U && (!out_payload || (size_t)plen > payload_cap)) {
        if (out_bad_frame) {
            *out_bad_frame = true;
        }
        return false;
    }

    if (plen > 0U && !recv_all_fd(fd, out_payload, (size_t)plen)) {
        if (out_payload) {
            crypto_wipe(out_payload, payload_cap);
        }
        return false;
    }

    *out_op_or_status = code;
    *out_payload_len = plen;
    return true;
}

static bool verify_dir_fd_owner_perms(int dir_fd, bool enforce_0700) {
    struct stat st;
    if (fstat(dir_fd, &st) != 0) {
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        return false;
    }
    if (st.st_uid != geteuid()) {
        return false;
    }
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }
    if (enforce_0700 && (st.st_mode & 0777) != 0700) {
        if (fchmod(dir_fd, 0700) != 0) {
            return false;
        }
    }
    return true;
}

static bool socket_path_fits(const char *path) {
    if (!path || path[0] != '/') {
        return false;
    }
    size_t len = strlen(path);
    struct sockaddr_un dummy;
    if (len == 0U || len >= sizeof(dummy.sun_path)) {
        return false;
    }
    const char *slash = strrchr(path, '/');
    if (!slash || slash[1] == '\0') {
        return false;
    }
    return true;
}

bool agent_default_socket_path(char *out_path, size_t cap) {
    if (!out_path || cap == 0U) {
        return false;
    }
    out_path[0] = '\0';

    struct sockaddr_un dummy;
    const char *env_sock = getenv("LOCKFAST_AGENT_SOCK");
    if (env_sock && env_sock[0] != '\0') {
        if (!socket_path_fits(env_sock) || strlen(env_sock) >= cap) {
            return false;
        }
        snprintf(out_path, cap, "%s", env_sock);
        return true;
    }

    const char *xdg_rt = getenv("XDG_RUNTIME_DIR");
    if (!xdg_rt || xdg_rt[0] != '/') {
        return false;
    }

    char base_dir[PATH_MAX];
    int n_base = snprintf(base_dir, sizeof(base_dir), "%s", xdg_rt);
    if (n_base < 0 || (size_t)n_base >= sizeof(base_dir)) {
        return false;
    }
    size_t base_len = (size_t)n_base;
    while (base_len > 1U && base_dir[base_len - 1U] == '/') {
        base_dir[--base_len] = '\0';
    }

    int rt_fd = open(base_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rt_fd < 0) {
        return false;
    }
    bool rt_ok = verify_dir_fd_owner_perms(rt_fd, false);
    close(rt_fd);
    if (!rt_ok) {
        return false;
    }

    int n = snprintf(out_path, cap, "%s/lockfast/agent.sock", base_dir);
    if (n < 0 || (size_t)n >= cap || (size_t)n >= sizeof(dummy.sun_path)) {
        out_path[0] = '\0';
        return false;
    }
    return true;
}

bool agent_validate_socket_dir(const char *sock_path, bool create_dir) {
    if (!socket_path_fits(sock_path)) {
        return false;
    }

    const char *slash = strrchr(sock_path, '/');
    size_t dir_len = (size_t)(slash - sock_path);
    char dir_path[PATH_MAX];
    if (dir_len == 0U) {
        snprintf(dir_path, sizeof(dir_path), "/");
    } else {
        if (dir_len >= sizeof(dir_path)) {
            return false;
        }
        memcpy(dir_path, sock_path, dir_len);
        dir_path[dir_len] = '\0';
    }

    if (create_dir) {
        if (mkdir(dir_path, 0700) != 0 && errno != EEXIST) {
            return false;
        }
    }

    int dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        return false;
    }
    bool ok = verify_dir_fd_owner_perms(dir_fd, create_dir);
    close(dir_fd);
    return ok;
}

bool agent_compute_vault_id(const char *vault_path,
                            const uint8_t salt[VAULT_SALT_LEN],
                            uint8_t out_id[AGENT_VAULT_ID_LEN]) {
    if (!vault_path || vault_path[0] == '\0' || !salt || !out_id) {
        return false;
    }

    char resolved[PATH_MAX];
    const char *canon = NULL;
    if (strcmp(vault_path, ":memory:") == 0) {
        canon = ":memory:";
    } else {
        if (!realpath(vault_path, resolved)) {
            return false;
        }
        canon = resolved;
    }

    crypto_generichash_state st;
    bool ok = (crypto_generichash_init(&st, NULL, 0U, AGENT_VAULT_ID_LEN) == 0 &&
               crypto_generichash_update(&st, (const uint8_t *)AGENT_VID_DOMAIN, AGENT_VID_DOM_LEN) == 0 &&
               crypto_generichash_update(&st, (const uint8_t *)canon, strlen(canon)) == 0 &&
               crypto_generichash_update(&st, salt, VAULT_SALT_LEN) == 0 &&
               crypto_generichash_final(&st, out_id, AGENT_VAULT_ID_LEN) == 0);
    sodium_memzero(&st, sizeof(st));
    if (!ok) {
        crypto_wipe(out_id, AGENT_VAULT_ID_LEN);
    }
    return ok;
}

static int agent_connect(const char *sock_path) {
    char default_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    const char *path = sock_path;
    if (!path || path[0] == '\0') {
        if (!agent_default_socket_path(default_path, sizeof(default_path))) {
            return -1;
        }
        path = default_path;
    }

    if (!agent_validate_socket_dir(path, false)) {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    if (!agent_set_socket_timeouts(fd, AGENT_IO_TIMEOUT_MS)) {
        close(fd);
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }

    while (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        if (errno == EINTR) {
            continue;
        }
        close(fd);
        return -1;
    }

    if (!agent_verify_peer_uid(fd)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool agent_rpc_locked(const char *sock_path,
                             uint8_t op,
                             const uint8_t *req_payload,
                             uint32_t req_len,
                             uint8_t *out_status,
                             uint8_t *out_resp,
                             size_t resp_cap,
                             uint32_t *out_resp_len) {
    int fd = agent_connect(sock_path);
    if (fd < 0) {
        return false;
    }

    bool ok = agent_send_frame(fd, op, req_payload, req_len) &&
              agent_recv_frame(fd, out_status, out_resp, resp_cap, out_resp_len, NULL);
    close(fd);
    return ok;
}

bool agent_ping(const char *sock_path, AgentStatusInfo *out_info) {
    uint8_t status = 0U;
    uint8_t resp[16];
    uint32_t resp_len = 0U;
    if (!agent_rpc_locked(sock_path, (uint8_t)AGENT_OP_PING, NULL, 0U,
                          &status, resp, sizeof(resp), &resp_len)) {
        return false;
    }
    if (status != (uint8_t)AGENT_STATUS_OK || resp_len != 16U) {
        crypto_wipe(resp, sizeof(resp));
        return false;
    }
    if (out_info) {
        out_info->cached_count = agent_le_to_u32(resp);
        out_info->idle_timeout_sec = agent_le_to_u32(resp + 4U);
        out_info->max_ttl_sec = agent_le_to_u32(resp + 8U);
        out_info->daemon_pid = agent_le_to_u32(resp + 12U);
    }
    crypto_wipe(resp, sizeof(resp));
    return true;
}

bool agent_get_dek(const char *sock_path,
                   const uint8_t vault_id[AGENT_VAULT_ID_LEN],
                   uint8_t out_dek[VAULT_KEY_LEN],
                   uint32_t *out_remaining_sec) {
    if (!vault_id || !out_dek) {
        return false;
    }
    memset(out_dek, 0, VAULT_KEY_LEN);
    if (out_remaining_sec) {
        *out_remaining_sec = 0U;
    }

    uint8_t *resp = sodium_malloc(AGENT_MAX_PAYLOAD_LEN);
    if (!resp) {
        return false;
    }
    memset(resp, 0, AGENT_MAX_PAYLOAD_LEN);

    uint8_t status = 0U;
    uint32_t resp_len = 0U;
    bool ok = agent_rpc_locked(sock_path,
                               (uint8_t)AGENT_OP_GET_DEK,
                               vault_id,
                               (uint32_t)AGENT_VAULT_ID_LEN,
                               &status,
                               resp,
                               AGENT_MAX_PAYLOAD_LEN,
                               &resp_len);

    bool hit = (ok && status == (uint8_t)AGENT_STATUS_OK && resp_len == (uint32_t)(VAULT_KEY_LEN + 4U));
    if (hit) {
        memcpy(out_dek, resp, VAULT_KEY_LEN);
        if (out_remaining_sec) {
            *out_remaining_sec = agent_le_to_u32(resp + VAULT_KEY_LEN);
        }
    }

    crypto_wipe(resp, AGENT_MAX_PAYLOAD_LEN);
    lockfast_secret_free(resp);
    return hit;
}

bool agent_put_dek(const char *sock_path,
                   const uint8_t vault_id[AGENT_VAULT_ID_LEN],
                   const uint8_t dek[VAULT_KEY_LEN]) {
    if (!vault_id || !dek) {
        return false;
    }

    uint8_t *req = sodium_malloc(AGENT_VAULT_ID_LEN + VAULT_KEY_LEN);
    if (!req) {
        return false;
    }
    memcpy(req, vault_id, AGENT_VAULT_ID_LEN);
    memcpy(req + AGENT_VAULT_ID_LEN, dek, VAULT_KEY_LEN);

    uint8_t status = 0U;
    uint32_t resp_len = 0U;
    bool ok = agent_rpc_locked(sock_path,
                               (uint8_t)AGENT_OP_PUT_DEK,
                               req,
                               (uint32_t)(AGENT_VAULT_ID_LEN + VAULT_KEY_LEN),
                               &status,
                               NULL,
                               0U,
                               &resp_len);

    crypto_wipe(req, AGENT_VAULT_ID_LEN + VAULT_KEY_LEN);
    lockfast_secret_free(req);
    return ok && status == (uint8_t)AGENT_STATUS_OK && resp_len == 0U;
}

bool agent_lock_vault(const char *sock_path, const uint8_t vault_id[AGENT_VAULT_ID_LEN]) {
    if (!vault_id) {
        return false;
    }
    uint8_t status = 0U;
    uint32_t resp_len = 0U;
    return agent_rpc_locked(sock_path,
                            (uint8_t)AGENT_OP_LOCK_VAULT,
                            vault_id,
                            (uint32_t)AGENT_VAULT_ID_LEN,
                            &status,
                            NULL,
                            0U,
                            &resp_len) &&
           status == (uint8_t)AGENT_STATUS_OK &&
           resp_len == 0U;
}

bool agent_lock_all(const char *sock_path) {
    uint8_t status = 0U;
    uint32_t resp_len = 0U;
    return agent_rpc_locked(sock_path,
                            (uint8_t)AGENT_OP_LOCK_ALL,
                            NULL,
                            0U,
                            &status,
                            NULL,
                            0U,
                            &resp_len) &&
           status == (uint8_t)AGENT_STATUS_OK &&
           resp_len == 0U;
}

bool agent_shutdown(const char *sock_path) {
    uint8_t status = 0U;
    uint32_t resp_len = 0U;
    return agent_rpc_locked(sock_path,
                            (uint8_t)AGENT_OP_SHUTDOWN,
                            NULL,
                            0U,
                            &status,
                            NULL,
                            0U,
                            &resp_len) &&
           status == (uint8_t)AGENT_STATUS_OK &&
           resp_len == 0U;
}
