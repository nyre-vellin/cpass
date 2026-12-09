#ifndef TRANSFER_INTERNAL_H
#define TRANSFER_INTERNAL_H

#include "transfer.h"
#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void transfer_int_set_err(char *err_buf, size_t err_cap, const char *fmt, ...);
bool transfer_int_write_all_fd(int fd, const uint8_t *buf, size_t len);
bool transfer_int_open_new_exclusive(const char *out_path,
                                     char *err_buf,
                                     size_t err_cap,
                                     int *out_fd);
bool transfer_int_close_sync_fd(int fd,
                                const char *out_path,
                                char *err_buf,
                                size_t err_cap);
bool transfer_int_read_file_locked(const char *path,
                                   size_t max_file_len,
                                   uint8_t **out_buf,
                                   size_t *out_len,
                                   char *err_buf,
                                   size_t err_cap);

size_t transfer_int_utf8_safe_prefix_len(const char *s, size_t max_bytes);
void   transfer_int_sanitize_text(const char *src, char *dst, size_t dst_cap);
void   transfer_int_extract_url_hostname(const char *url, char *out_host, size_t cap);

bool transfer_int_insert_entries_atomic(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const VaultEntry *entries,
                                        size_t entry_count,
                                        const bool *skip_flags,
                                        TransferStats *out_stats,
                                        char *err_buf,
                                        size_t err_cap);

#define TRANSFER_JSON_MAX_FILE_LEN (32U * 1024U * 1024U)
#define TRANSFER_JSON_MAX_DEPTH    32U
#define TRANSFER_JSON_TEXT_SCRATCH 4096U
#define TRANSFER_JSON_TOTP_SCRATCH 1024U
#define TRANSFER_JSON_NUM_BUF_CAP  64U
#define TRANSFER_MAX_CREDS_ITEM    256U

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    char       *err_buf;
    size_t      err_cap;
    bool        has_err;
} TransferJsonParser;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     failed;
} TransferJsonWriter;

void transfer_int_jp_init(TransferJsonParser *p,
                          const uint8_t *buf,
                          size_t len,
                          char *err_buf,
                          size_t err_cap);
void transfer_int_jp_fail(TransferJsonParser *p, const char *msg);
void transfer_int_jp_skip_ws(TransferJsonParser *p);
bool transfer_int_jp_consume(TransferJsonParser *p, char expected);
bool transfer_int_jp_peek_char(TransferJsonParser *p, char *out_ch);
bool transfer_int_jp_parse_string(TransferJsonParser *p,
                                  char *dst,
                                  size_t dst_cap,
                                  bool allow_truncate,
                                  bool *out_truncated);
bool transfer_int_jp_parse_string_or_null(TransferJsonParser *p,
                                          char *dst,
                                          size_t dst_cap,
                                          bool allow_truncate,
                                          bool *out_truncated);
bool transfer_int_jp_parse_null(TransferJsonParser *p);
bool transfer_int_jp_parse_bool(TransferJsonParser *p, bool *out_val);
bool transfer_int_jp_parse_number(TransferJsonParser *p, char *out_buf, size_t out_cap);
bool transfer_int_jp_skip_value(TransferJsonParser *p, size_t depth);

bool transfer_int_jw_init_locked(TransferJsonWriter *w);
void transfer_int_jw_free_locked(TransferJsonWriter *w);
bool transfer_int_jw_bytes(TransferJsonWriter *w, const char *s, size_t n);
bool transfer_int_jw_str(TransferJsonWriter *w, const char *s);
bool transfer_int_jw_json_str(TransferJsonWriter *w, const char *s);
bool transfer_int_jw_json_str_or_null(TransferJsonWriter *w, const char *s);

bool transfer_int_append_entry_locked(VaultEntry **entries,
                                      size_t *count,
                                      size_t *cap,
                                      const VaultEntry *e);
bool transfer_int_push_passkey_locked(VaultPasskey **creds,
                                      size_t *count,
                                      size_t *cap,
                                      const VaultPasskey *pk);
bool transfer_int_emit_passkey_siblings(const VaultEntry *base_entry,
                                        const VaultPasskey *creds,
                                        size_t cred_count,
                                        VaultEntry **entries,
                                        size_t *entry_count,
                                        size_t *entry_cap);
bool transfer_int_write_new_exclusive_file(const char *out_path,
                                           const uint8_t *buf,
                                           size_t len,
                                           const char *fail_prefix,
                                           char *err_buf,
                                           size_t err_cap);
BwJsonKind transfer_int_probe_bitwarden_json_buf(const uint8_t *buf,
                                                 size_t len,
                                                 char *err_buf,
                                                 size_t err_cap);

#endif /* TRANSFER_INTERNAL_H */
