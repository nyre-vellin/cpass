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

bool transfer_export_lockfast(sqlite3 *db,
                           const uint8_t dek[VAULT_KEY_LEN],
                           const char *out_path,
                           const char *backup_password,
                           size_t *out_exported_count,
                           char *err_buf,
                           size_t err_cap);

bool transfer_parse_backup_header(const uint8_t *buf,
                                  size_t len,
                                  uint32_t *out_format_ver,
                                  int *out_alg,
                                  uint64_t *out_opslimit,
                                  size_t *out_memlimit,
                                  uint8_t out_salt[VAULT_SALT_LEN],
                                  uint32_t *out_entry_count,
                                  char *err_buf,
                                  size_t err_cap);

bool transfer_import_backup_payload(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    uint32_t format_ver,
                                    uint32_t entry_count,
                                    const uint8_t *pt,
                                    size_t pt_len,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap);

bool transfer_import_lockfast(sqlite3 *db,
                           const uint8_t dek[VAULT_KEY_LEN],
                           const char *in_path,
                           const char *backup_password,
                           TransferStats *out_stats,
                           char *err_buf,
                           size_t err_cap);

bool transfer_import_csv_buf(sqlite3 *db,
                             const uint8_t dek[VAULT_KEY_LEN],
                             const uint8_t *buf,
                             size_t len,
                             TransferStats *out_stats,
                             char *err_buf,
                             size_t err_cap);

bool transfer_import_csv(sqlite3 *db,
                         const uint8_t dek[VAULT_KEY_LEN],
                         const char *in_path,
                         TransferStats *out_stats,
                         char *err_buf,
                         size_t err_cap);

typedef enum {
    BW_JSON_INVALID = 0,
    BW_JSON_PLAINTEXT,
    BW_JSON_PASSWORD_ENCRYPTED,
    BW_JSON_ACCOUNT_RESTRICTED
} BwJsonKind;

BwJsonKind transfer_probe_bitwarden_json_file(const char *in_path,
                                              char *err_buf,
                                              size_t err_cap);

bool transfer_import_bitwarden_json_buf(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const uint8_t *buf,
                                        size_t len,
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

bool transfer_export_bitwarden_org_json(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const char *out_path,
                                        size_t *out_exported_count,
                                        char *err_buf,
                                        size_t err_cap);

bool transfer_import_bitwarden_json_encrypted_buf(sqlite3 *db,
                                                  const uint8_t dek[VAULT_KEY_LEN],
                                                  const uint8_t *buf,
                                                  size_t len,
                                                  const char *backup_password,
                                                  TransferStats *out_stats,
                                                  char *err_buf,
                                                  size_t err_cap);

bool transfer_import_bitwarden_json_encrypted(sqlite3 *db,
                                              const uint8_t dek[VAULT_KEY_LEN],
                                              const char *in_path,
                                              const char *backup_password,
                                              TransferStats *out_stats,
                                              char *err_buf,
                                              size_t err_cap);

bool transfer_export_bitwarden_json_encrypted(sqlite3 *db,
                                              const uint8_t dek[VAULT_KEY_LEN],
                                              const char *out_path,
                                              const char *backup_password,
                                              size_t *out_exported_count,
                                              char *err_buf,
                                              size_t err_cap);

bool transfer_export_bitwarden_org_json_encrypted(sqlite3 *db,
                                                  const uint8_t dek[VAULT_KEY_LEN],
                                                  const char *out_path,
                                                  const char *backup_password,
                                                  size_t *out_exported_count,
                                                  char *err_buf,
                                                  size_t err_cap);

typedef enum {
    JSON_FMT_UNKNOWN = 0,
    JSON_FMT_BITWARDEN_PLAINTEXT,
    JSON_FMT_BITWARDEN_ENCRYPTED,
    JSON_FMT_BITWARDEN_ACCOUNT_RESTRICTED,
    JSON_FMT_PROTON_PASS
} JsonExportFormat;

JsonExportFormat transfer_probe_json_file(const char *in_path,
                                          char *err_buf,
                                          size_t err_cap);

bool transfer_import_proton_json_buf(sqlite3 *db,
                                     const uint8_t dek[VAULT_KEY_LEN],
                                     const uint8_t *buf,
                                     size_t len,
                                     TransferStats *out_stats,
                                     char *err_buf,
                                     size_t err_cap);

bool transfer_import_proton_json(sqlite3 *db,
                                 const uint8_t dek[VAULT_KEY_LEN],
                                 const char *in_path,
                                 TransferStats *out_stats,
                                 char *err_buf,
                                 size_t err_cap);

bool transfer_import_proton_zip_buf(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const uint8_t *buf,
                                    size_t len,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap);

bool transfer_import_proton_zip(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *in_path,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap);

bool transfer_export_proton_json(sqlite3 *db,
                                 const uint8_t dek[VAULT_KEY_LEN],
                                 const char *out_path,
                                 size_t *out_exported_count,
                                 char *err_buf,
                                 size_t err_cap);

bool transfer_export_proton_zip(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *out_path,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap);

typedef enum {
    PROTON_ZIP_INVALID = 0,
    PROTON_ZIP_PLAINTEXT,
    PROTON_ZIP_PGP
} ProtonZipKind;

ProtonZipKind transfer_probe_proton_zip_file(const char *in_path,
                                             char *err_buf,
                                             size_t err_cap);

bool transfer_import_proton_pgp_buf(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const uint8_t *buf,
                                    size_t len,
                                    const char *pgp_password,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap);

bool transfer_import_proton_pgp(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *in_path,
                                const char *pgp_password,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap);

bool transfer_import_proton_pgp_zip_buf(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const uint8_t *buf,
                                        size_t len,
                                        const char *pgp_password,
                                        TransferStats *out_stats,
                                        char *err_buf,
                                        size_t err_cap);

bool transfer_import_proton_pgp_zip(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *in_path,
                                    const char *pgp_password,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap);

bool transfer_export_proton_pgp(sqlite3 *db,
                                const uint8_t dek[VAULT_KEY_LEN],
                                const char *out_path,
                                const char *pgp_password,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap);

bool transfer_export_proton_pgp_zip(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    const char *out_path,
                                    const char *pgp_password,
                                    size_t *out_exported_count,
                                    char *err_buf,
                                    size_t err_cap);

#endif /* TRANSFER_H */
