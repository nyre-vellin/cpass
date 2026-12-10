#define _XOPEN_SOURCE 700

#include "session.h"
#include "agent.h"
#include "runtime.h"
#include <limits.h>
#include <sodium.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

static int64_t monotonic_now_ms(void) {
    #ifdef _WIN32
    return (int64_t)GetTickCount64();
    #else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * INT64_C(1000) + (int64_t)(ts.tv_nsec / 1000000L);
    #endif
}

static bool session_ready(LockfastSession *s) {
    if (!s || !s->unlocked || !s->db || !s->dek) {
        return false;
    }
    if (session_is_expired(s)) {
        session_lock(s);
        return false;
    }
    return true;
}

void session_init(LockfastSession *s, int timeout_sec) {
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
    s->timeout_sec = (timeout_sec > 0) ? timeout_sec : 0;
    s->last_activity_ms = monotonic_now_ms();
}

bool session_open(LockfastSession *s, const char *vault_path, bool *out_initialized) {
    if (!s || !vault_path || !out_initialized) {
        return false;
    }
    session_lock(s);

    if (!db_open(vault_path, &s->db)) {
        s->db = NULL;
        return false;
    }

    if (!db_is_initialized(s->db, out_initialized)) {
        db_close(s->db);
        s->db = NULL;
        return false;
    }

    session_touch(s);
    return true;
}

bool session_create(LockfastSession *s, const char *master_password) {
    if (!s || !s->db || s->unlocked || !master_password) {
        return false;
    }

    uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
    if (!dek) {
        return false;
    }
    memset(dek, 0, VAULT_KEY_LEN);

    if (!db_init_vault(s->db, master_password, dek)) {
        lockfast_secret_free(dek);
        return false;
    }

    if (sodium_mprotect_readonly(dek) != 0) {
        lockfast_secret_free(dek);
        return false;
    }

    s->dek = dek;
    s->unlocked = true;
    session_touch(s);
    return true;
}

bool session_unlock(LockfastSession *s, const char *master_password) {
    if (!s || !s->db || s->unlocked || !master_password) {
        return false;
    }

    uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
    if (!dek) {
        return false;
    }
    memset(dek, 0, VAULT_KEY_LEN);

    if (!db_unlock_vault(s->db, master_password, dek)) {
        lockfast_secret_free(dek);
        session_touch(s);
        return false;
    }

    if (sodium_mprotect_readonly(dek) != 0) {
        lockfast_secret_free(dek);
        return false;
    }

    s->dek = dek;
    s->unlocked = true;
    session_touch(s);
    return true;
}

bool session_get_vault_salt(const LockfastSession *s, uint8_t out_salt[VAULT_SALT_LEN]) {
    if (!s || !s->db || !out_salt) {
        return false;
    }
    return db_get_vault_salt(s->db, out_salt);
}

bool session_unlock_with_dek(LockfastSession *s, const uint8_t dek[VAULT_KEY_LEN]) {
    if (!s || !s->db || s->unlocked || !dek) {
        return false;
    }

    uint8_t *copy = sodium_malloc(VAULT_KEY_LEN);
    if (!copy) {
        return false;
    }
    memcpy(copy, dek, VAULT_KEY_LEN);

    if (sodium_mprotect_readonly(copy) != 0) {
        lockfast_secret_free(copy);
        return false;
    }

    s->dek = copy;
    s->unlocked = true;
    session_touch(s);
    return true;
}

bool session_unlock_via_agent(LockfastSession *s, const char *vault_path, const char *sock_path) {
    if (!s || !s->db || s->unlocked || !vault_path) {
        return false;
    }

    uint8_t salt[VAULT_SALT_LEN];
    if (!db_get_vault_salt(s->db, salt)) {
        return false;
    }

    uint8_t vault_id[AGENT_VAULT_ID_LEN];
    bool vid_ok = agent_compute_vault_id(vault_path, salt, vault_id);
    crypto_wipe(salt, sizeof(salt));
    if (!vid_ok) {
        return false;
    }

    uint8_t *tmp_dek = sodium_malloc(VAULT_KEY_LEN);
    if (!tmp_dek) {
        crypto_wipe(vault_id, sizeof(vault_id));
        return false;
    }
    memset(tmp_dek, 0, VAULT_KEY_LEN);

    bool hit = agent_get_dek(sock_path, vault_id, tmp_dek, NULL);
    crypto_wipe(vault_id, sizeof(vault_id));

    bool ok = false;
    if (hit) {
        ok = session_unlock_with_dek(s, tmp_dek);
    }

    crypto_wipe(tmp_dek, VAULT_KEY_LEN);
    lockfast_secret_free(tmp_dek);
    return ok;
}

bool session_cache_in_agent(const LockfastSession *s, const char *vault_path, const char *sock_path) {
    if (!session_is_unlocked(s) || !vault_path) {
        return false;
    }

    uint8_t salt[VAULT_SALT_LEN];
    if (!db_get_vault_salt(s->db, salt)) {
        return false;
    }

    uint8_t vault_id[AGENT_VAULT_ID_LEN];
    bool vid_ok = agent_compute_vault_id(vault_path, salt, vault_id);
    crypto_wipe(salt, sizeof(salt));
    if (!vid_ok) {
        return false;
    }

    bool ok = agent_put_dek(sock_path, vault_id, s->dek);
    crypto_wipe(vault_id, sizeof(vault_id));
    return ok;
}

bool session_lock_in_agent(const LockfastSession *s, const char *vault_path, const char *sock_path) {
    if (!s || !s->db || !vault_path) {
        return false;
    }

    uint8_t salt[VAULT_SALT_LEN];
    if (!db_get_vault_salt(s->db, salt)) {
        return false;
    }

    uint8_t vault_id[AGENT_VAULT_ID_LEN];
    bool vid_ok = agent_compute_vault_id(vault_path, salt, vault_id);
    crypto_wipe(salt, sizeof(salt));
    if (!vid_ok) {
        return false;
    }

    bool ok = agent_lock_vault(sock_path, vault_id);
    crypto_wipe(vault_id, sizeof(vault_id));
    return ok;
}

void session_lock(LockfastSession *s) {
    if (!s) {
        return;
    }
    lockfast_secret_free(s->dek);
    s->dek = NULL;
    s->unlocked = false;
    if (s->db) {
        db_close(s->db);
        s->db = NULL;
    }
}

bool session_is_unlocked(const LockfastSession *s) {
    return s != NULL && s->unlocked && s->db != NULL && s->dek != NULL;
}

void session_touch(LockfastSession *s) {
    if (!s) {
        return;
    }
    s->last_activity_ms = monotonic_now_ms();
}

int session_remaining_ms(const LockfastSession *s) {
    if (!s || s->timeout_sec <= 0) {
        return -1;
    }
    int64_t limit_ms = (int64_t)s->timeout_sec * INT64_C(1000);
    int64_t now_ms = monotonic_now_ms();
    int64_t elapsed = now_ms - s->last_activity_ms;
    if (elapsed < 0) {
        elapsed = 0;
    }
    int64_t rem = limit_ms - elapsed;
    if (rem <= 0) {
        return 0;
    }
    if (rem > (int64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)rem;
}

bool session_is_expired(const LockfastSession *s) {
    if (!s || s->timeout_sec <= 0) {
        return false;
    }
    return session_remaining_ms(s) == 0;
}

bool session_change_master_password(LockfastSession *s,
                                    const char *old_password,
                                    const char *new_password) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = db_change_master_password(s->db, old_password, new_password, s->dek);
    session_touch(s);
    return ok;
                                    }

                                    bool session_add_entry(LockfastSession *s, const VaultEntry *entry, int64_t *out_id) {
                                        if (!session_ready(s)) {
                                            return false;
                                        }
                                        bool ok = db_add_entry(s->db, s->dek, entry, out_id);
                                        session_touch(s);
                                        return ok;
                                    }

                                    bool session_list_entries(LockfastSession *s,
                                                              const char *search_query,
                                                              VaultSummary **out_list,
                                                              size_t *out_count) {
                                        if (!session_ready(s)) {
                                            return false;
                                        }
                                        bool ok = db_list_entries(s->db, s->dek, search_query, out_list, out_count);
                                        session_touch(s);
                                        return ok;
                                                              }

                                                              bool session_get_entry(LockfastSession *s, int64_t id, VaultEntry *out_entry) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_get_entry(s->db, s->dek, id, out_entry);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_get_entry_summary(LockfastSession *s, int64_t id, VaultSummary *out_summary) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_get_entry_summary(s->db, s->dek, id, out_summary);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_update_entry(LockfastSession *s, const VaultEntry *entry, bool *out_updated) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_update_entry(s->db, s->dek, entry, out_updated);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_delete_entry(LockfastSession *s, int64_t id, bool *out_deleted) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_delete_entry(s->db, id, out_deleted);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_export_lockfast(LockfastSession *s,
                                                                                        const char *out_path,
                                                                                        const char *backup_password,
                                                                                        size_t *out_exported_count,
                                                                                        char *err_buf,
                                                                                        size_t err_cap) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = transfer_export_lockfast(s->db, s->dek, out_path, backup_password,
                                                                                                  out_exported_count, err_buf, err_cap);
                                                                  session_touch(s);
                                                                  return ok;
                                                                                        }

                                                                                        bool session_import_lockfast(LockfastSession *s,
                                                                                                                  const char *in_path,
                                                                                                                  const char *backup_password,
                                                                                                                  TransferStats *out_stats,
                                                                                                                  char *err_buf,
                                                                                                                  size_t err_cap) {
                                                                                            if (!session_ready(s)) {
                                                                                                return false;
                                                                                            }
                                                                                            bool ok = transfer_import_lockfast(s->db, s->dek, in_path, backup_password,
                                                                                                                            out_stats, err_buf, err_cap);
                                                                                            session_touch(s);
                                                                                            return ok;
                                                                                                                  }

                                                                                                                  bool session_import_csv(LockfastSession *s,
                                                                                                                                          const char *in_path,
                                                                                                                                          TransferStats *out_stats,
                                                                                                                                          char *err_buf,
                                                                                                                                          size_t err_cap) {
                                                                                                                      if (!session_ready(s)) {
                                                                                                                          return false;
                                                                                                                      }
                                                                                                                      bool ok = transfer_import_csv(s->db, s->dek, in_path, out_stats, err_buf, err_cap);
                                                                                                                      session_touch(s);
                                                                                                                      return ok;
                                                                                                                                          }

bool session_import_bitwarden_json(LockfastSession *s,
                                   const char *in_path,
                                   TransferStats *out_stats,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_import_bitwarden_json(s->db, s->dek, in_path, out_stats, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_export_bitwarden_json(LockfastSession *s,
                                   const char *out_path,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_bitwarden_json(s->db, s->dek, out_path, out_exported_count, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_export_bitwarden_org_json(LockfastSession *s,
                                       const char *out_path,
                                       size_t *out_exported_count,
                                       char *err_buf,
                                       size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_bitwarden_org_json(s->db, s->dek, out_path, out_exported_count, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_import_bitwarden_json_encrypted(LockfastSession *s,
                                             const char *in_path,
                                             const char *backup_password,
                                             TransferStats *out_stats,
                                             char *err_buf,
                                             size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_import_bitwarden_json_encrypted(s->db,
                                                       s->dek,
                                                       in_path,
                                                       backup_password,
                                                       out_stats,
                                                       err_buf,
                                                       err_cap);
    session_touch(s);
    return ok;
}

bool session_export_bitwarden_json_encrypted(LockfastSession *s,
                                             const char *out_path,
                                             const char *backup_password,
                                             size_t *out_exported_count,
                                             char *err_buf,
                                             size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_bitwarden_json_encrypted(s->db,
                                                       s->dek,
                                                       out_path,
                                                       backup_password,
                                                       out_exported_count,
                                                       err_buf,
                                                       err_cap);
    session_touch(s);
    return ok;
}

bool session_export_bitwarden_org_json_encrypted(LockfastSession *s,
                                                 const char *out_path,
                                                 const char *backup_password,
                                                 size_t *out_exported_count,
                                                 char *err_buf,
                                                 size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_bitwarden_org_json_encrypted(s->db,
                                                           s->dek,
                                                           out_path,
                                                           backup_password,
                                                           out_exported_count,
                                                           err_buf,
                                                           err_cap);
    session_touch(s);
    return ok;
}

bool session_import_proton_json(LockfastSession *s,
                                const char *in_path,
                                TransferStats *out_stats,
                                char *err_buf,
                                size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_import_proton_json(s->db, s->dek, in_path, out_stats, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_import_proton_zip(LockfastSession *s,
                               const char *in_path,
                               TransferStats *out_stats,
                               char *err_buf,
                               size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_import_proton_zip(s->db, s->dek, in_path, out_stats, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_export_proton_json(LockfastSession *s,
                                const char *out_path,
                                size_t *out_exported_count,
                                char *err_buf,
                                size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_proton_json(s->db, s->dek, out_path, out_exported_count, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_export_proton_zip(LockfastSession *s,
                               const char *out_path,
                               size_t *out_exported_count,
                               char *err_buf,
                               size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_proton_zip(s->db, s->dek, out_path, out_exported_count, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_import_proton_pgp(LockfastSession *s,
                               const char *in_path,
                               const char *pgp_password,
                               TransferStats *out_stats,
                               char *err_buf,
                               size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_import_proton_pgp(s->db, s->dek, in_path, pgp_password, out_stats, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_import_proton_pgp_zip(LockfastSession *s,
                                   const char *in_path,
                                   const char *pgp_password,
                                   TransferStats *out_stats,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_import_proton_pgp_zip(s->db, s->dek, in_path, pgp_password, out_stats, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_export_proton_pgp(LockfastSession *s,
                               const char *out_path,
                               const char *pgp_password,
                               size_t *out_exported_count,
                               char *err_buf,
                               size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_proton_pgp(s->db, s->dek, out_path, pgp_password, out_exported_count, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_export_proton_pgp_zip(LockfastSession *s,
                                   const char *out_path,
                                   const char *pgp_password,
                                   size_t *out_exported_count,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = transfer_export_proton_pgp_zip(s->db, s->dek, out_path, pgp_password, out_exported_count, err_buf, err_cap);
    session_touch(s);
    return ok;
}

bool session_add_keyslot(LockfastSession *s,
                         const uint8_t recovery_key[VAULT_KEY_LEN],
                         uint32_t slot_type,
                         uint32_t threshold,
                         uint32_t total_shares,
                         const char *label,
                         int64_t *out_slot_id) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = db_add_keyslot(s->db,
                             s->dek,
                             recovery_key,
                             slot_type,
                             threshold,
                             total_shares,
                             label,
                             out_slot_id);
    session_touch(s);
    return ok;
}

bool session_list_keyslots(LockfastSession *s, KeyslotInfo **out_slots, size_t *out_count) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = db_list_keyslots(s->db, out_slots, out_count);
    session_touch(s);
    return ok;
}

bool session_revoke_keyslot(LockfastSession *s, int64_t slot_id) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = db_revoke_keyslot(s->db, slot_id);
    session_touch(s);
    return ok;
}

bool session_rotate_dek(LockfastSession *s,
                        const char *master_password,
                        const char *vault_path,
                        const char *sock_path) {
    if (!session_ready(s) || !master_password) {
        return false;
    }

    uint8_t old_salt[VAULT_SALT_LEN];
    uint8_t old_vid[AGENT_VAULT_ID_LEN];
    bool have_vid = (vault_path && vault_path[0] != '\0' &&
                     strcmp(vault_path, ":memory:") != 0 &&
                     sock_path && sock_path[0] != '\0' &&
                     db_get_vault_salt(s->db, old_salt) &&
                     agent_compute_vault_id(vault_path, old_salt, old_vid));
    crypto_wipe(old_salt, sizeof(old_salt));

    uint8_t *new_dek = sodium_malloc(VAULT_KEY_LEN);
    if (!new_dek) {
        crypto_wipe(old_vid, sizeof(old_vid));
        return false;
    }
    memset(new_dek, 0, VAULT_KEY_LEN);

    bool ok = db_rotate_dek(s->db, s->dek, master_password, new_dek);
    if (ok) {
        if (sodium_mprotect_readwrite(s->dek) == 0) {
            memcpy(s->dek, new_dek, VAULT_KEY_LEN);
            if (sodium_mprotect_readonly(s->dek) != 0) {
                session_lock(s);
                ok = false;
            }
        } else {
            ok = false;
        }
        if (ok) {
            if (have_vid) {
                (void)agent_lock_vault(sock_path, old_vid);
            } else if (sock_path && sock_path[0] != '\0') {
                (void)agent_lock_all(sock_path);
            }
        }
    }

    crypto_wipe(old_vid, sizeof(old_vid));
    crypto_wipe(new_dek, VAULT_KEY_LEN);
    lockfast_secret_free(new_dek);
    session_touch(s);
    return ok;
}
