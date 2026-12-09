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

#endif /* TRANSFER_INTERNAL_H */
