#ifndef TRANSFER_H
#define TRANSFER_H

#include "crypto.h"
#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct {
    size_t imported;
    size_t skipped;
} TransferStats;

bool transfer_export_cpass(sqlite3 *db,
                           const uint8_t dek[VAULT_KEY_LEN],
                           const char *out_path,
                           const char *backup_password,
                           size_t *out_exported_count,
                           char *err_buf,
                           size_t err_cap);

bool transfer_import_cpass(sqlite3 *db,
                           const uint8_t dek[VAULT_KEY_LEN],
                           const char *in_path,
                           const char *backup_password,
                           TransferStats *out_stats,
                           char *err_buf,
                           size_t err_cap);

bool transfer_import_csv(sqlite3 *db,
                         const uint8_t dek[VAULT_KEY_LEN],
                         const char *in_path,
                         TransferStats *out_stats,
                         char *err_buf,
                         size_t err_cap);

bool transfer_import_bitwarden_json(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *in_path,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap);

bool transfer_export_bitwarden_json(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *out_path,
                                    size_t *out_exported_count,
                                    char *err_buf,
                                    size_t err_cap);

#endif /* TRANSFER_H */
