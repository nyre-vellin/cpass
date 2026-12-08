#ifndef AGENT_H
#define AGENT_H

#include "crypto.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AGENT_MAGIC               "CPAG"
#define AGENT_MAGIC_LEN           4U
#define AGENT_PROTO_VERSION       1U
#define AGENT_HEADER_LEN          12U
#define AGENT_MAX_PAYLOAD_LEN     128U
#define AGENT_VAULT_ID_LEN        32U

#define AGENT_DEFAULT_IDLE_SEC    900
#define AGENT_DEFAULT_MAX_TTL_SEC 3600
#define AGENT_MAX_TIMEOUT_SEC     86400
#define AGENT_MAX_SLOTS           4U

typedef enum {
    AGENT_OP_PING = 1,
    AGENT_OP_GET_DEK = 2,
    AGENT_OP_PUT_DEK = 3,
    AGENT_OP_LOCK_VAULT = 4,
    AGENT_OP_LOCK_ALL = 5,
    AGENT_OP_SHUTDOWN = 6
} AgentOp;

typedef enum {
    AGENT_STATUS_OK = 0,
    AGENT_STATUS_MISS = 1,
    AGENT_STATUS_DENIED = 2,
    AGENT_STATUS_BAD_REQ = 3,
    AGENT_STATUS_ERR = 4
} AgentStatus;

typedef struct {
    uint32_t cached_count;
    uint32_t idle_timeout_sec;
    uint32_t max_ttl_sec;
    uint32_t daemon_pid;
} AgentStatusInfo;

/* Path & vault identity helpers */
bool agent_default_socket_path(char *out_path, size_t cap);
bool agent_validate_socket_dir(const char *sock_path, bool create_dir);
bool agent_compute_vault_id(const char *vault_path,
                            const uint8_t salt[VAULT_SALT_LEN],
                            uint8_t out_id[AGENT_VAULT_ID_LEN]);

/* Client RPC helpers */
bool agent_ping(const char *sock_path, AgentStatusInfo *out_info);
bool agent_get_dek(const char *sock_path,
                   const uint8_t vault_id[AGENT_VAULT_ID_LEN],
                   uint8_t out_dek[VAULT_KEY_LEN],
                   uint32_t *out_remaining_sec);
bool agent_put_dek(const char *sock_path,
                   const uint8_t vault_id[AGENT_VAULT_ID_LEN],
                   const uint8_t dek[VAULT_KEY_LEN]);
bool agent_lock_vault(const char *sock_path, const uint8_t vault_id[AGENT_VAULT_ID_LEN]);
bool agent_lock_all(const char *sock_path);
bool agent_shutdown(const char *sock_path);

/* Shared wire framing & Unix socket security helpers */
void     agent_u16_to_le(uint8_t out[2], uint16_t v);
uint16_t agent_le_to_u16(const uint8_t in[2]);
void     agent_u32_to_le(uint8_t out[4], uint32_t v);
uint32_t agent_le_to_u32(const uint8_t in[4]);
bool     agent_set_socket_timeouts(int fd, int timeout_ms);
bool     agent_verify_peer_uid(int fd);
bool     agent_send_frame(int fd,
                          uint8_t op_or_status,
                          const uint8_t *payload,
                          uint32_t payload_len);
bool     agent_recv_frame(int fd,
                          uint8_t *out_op_or_status,
                          uint8_t *out_payload,
                          size_t payload_cap,
                          uint32_t *out_payload_len,
                          bool *out_bad_frame);

#endif /* AGENT_H */
