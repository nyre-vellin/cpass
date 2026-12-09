#ifndef SESSION_H
#define SESSION_H

#include "crypto.h"
#include "db.h"
#include "transfer.h"
#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* UI-free vault session owning DB handle, read-only locked DEK, and idle clock */
typedef struct {
    sqlite3 *db;
    uint8_t *dek;
    bool     unlocked;
    int      timeout_sec;
    int64_t  last_activity_ms;
} CpassSession;

void session_init(CpassSession *s, int timeout_sec);
bool session_open(CpassSession *s, const char *vault_path, bool *out_initialized);
bool session_create(CpassSession *s, const char *master_password);
bool session_unlock(CpassSession *s, const char *master_password);
bool session_get_vault_salt(const CpassSession *s, uint8_t out_salt[VAULT_SALT_LEN]);
bool session_unlock_with_dek(CpassSession *s, const uint8_t dek[VAULT_KEY_LEN]);
bool session_unlock_via_agent(CpassSession *s, const char *vault_path, const char *sock_path);
bool session_cache_in_agent(const CpassSession *s, const char *vault_path, const char *sock_path);
bool session_lock_in_agent(const CpassSession *s, const char *vault_path, const char *sock_path);

/* Idempotent: wipes/frees DEK and closes DB (truncating WAL) */
void session_lock(CpassSession *s);

bool session_is_unlocked(const CpassSession *s);
void session_touch(CpassSession *s);

/* Returns -1 when timeout is disabled, 0 when expired, or remaining ms for poll() */
int  session_remaining_ms(const CpassSession *s);
bool session_is_expired(const CpassSession *s);

/* Authenticated vault operations (auto-lock and fail if idle timeout elapsed) */
bool session_change_master_password(CpassSession *s,
                                    const char *old_password,
                                    const char *new_password);
bool session_add_entry(CpassSession *s, const VaultEntry *entry, int64_t *out_id);
bool session_list_entries(CpassSession *s,
                          const char *search_query,
                          VaultSummary **out_list,
                          size_t *out_count);
bool session_get_entry(CpassSession *s, int64_t id, VaultEntry *out_entry);
bool session_get_entry_summary(CpassSession *s, int64_t id, VaultSummary *out_summary);
bool session_update_entry(CpassSession *s, const VaultEntry *entry, bool *out_updated);
bool session_delete_entry(CpassSession *s, int64_t id, bool *out_deleted);

bool session_export_cpass(CpassSession *s,
                          const char *out_path,
                          const char *backup_password,
                          size_t *out_exported_count,
                          char *err_buf,
                          size_t err_cap);
bool session_import_cpass(CpassSession *s,
                          const char *in_path,
                          const char *backup_password,
                          TransferStats *out_stats,
                          char *err_buf,
                          size_t err_cap);
bool session_import_csv(CpassSession *s,
                        const char *in_path,
                        TransferStats *out_stats,
                        char *err_buf,
                        size_t err_cap);
bool session_import_bitwarden_json(CpassSession *s,
                                   const char *in_path,
                                   TransferStats *out_stats,
                                   char *err_buf,
                                   size_t err_cap);
bool session_export_bitwarden_json(CpassSession *s,
                                   const char *out_path,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap);
bool session_export_bitwarden_org_json(CpassSession *s,
                                       const char *out_path,
                                       size_t *out_exported_count,
                                       char *err_buf,
                                       size_t err_cap);
bool session_import_bitwarden_json_encrypted(CpassSession *s,
                                             const char *in_path,
                                             const char *backup_password,
                                             TransferStats *out_stats,
                                             char *err_buf,
                                             size_t err_cap);
bool session_export_bitwarden_json_encrypted(CpassSession *s,
                                             const char *out_path,
                                             const char *backup_password,
                                             size_t *out_exported_count,
                                             char *err_buf,
                                             size_t err_cap);
bool session_export_bitwarden_org_json_encrypted(CpassSession *s,
                                                 const char *out_path,
                                                 const char *backup_password,
                                                 size_t *out_exported_count,
                                                 char *err_buf,
                                                 size_t err_cap);
bool session_import_proton_json(CpassSession *s,
                                const char *in_path,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap);
bool session_import_proton_zip(CpassSession *s,
                               const char *in_path,
                               TransferStats *out_stats,
                               char *err_buf,
                               size_t err_cap);
bool session_export_proton_json(CpassSession *s,
                                const char *out_path,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap);
bool session_export_proton_zip(CpassSession *s,
                               const char *out_path,
                               size_t *out_exported_count,
                               char *err_buf,
                               size_t err_cap);
bool session_import_proton_pgp(CpassSession *s,
                               const char *in_path,
                               const char *pgp_password,
                               TransferStats *out_stats,
                               char *err_buf,
                               size_t err_cap);
bool session_import_proton_pgp_zip(CpassSession *s,
                                   const char *in_path,
                                   const char *pgp_password,
                                   TransferStats *out_stats,
                                   char *err_buf,
                                   size_t err_cap);
bool session_export_proton_pgp(CpassSession *s,
                               const char *out_path,
                               const char *pgp_password,
                               size_t *out_exported_count,
                               char *err_buf,
                               size_t err_cap);
bool session_export_proton_pgp_zip(CpassSession *s,
                                   const char *out_path,
                                   const char *pgp_password,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap);

bool session_add_keyslot(CpassSession *s,
                         const uint8_t recovery_key[VAULT_KEY_LEN],
                         uint32_t slot_type,
                         uint32_t threshold,
                         uint32_t total_shares,
                         const char *label,
                         int64_t *out_slot_id);
bool session_list_keyslots(CpassSession *s, KeyslotInfo **out_slots, size_t *out_count);
bool session_revoke_keyslot(CpassSession *s, int64_t slot_id);
bool session_rotate_dek(CpassSession *s,
                        const char *master_password,
                        const char *vault_path,
                        const char *sock_path);

#endif /* SESSION_H */
