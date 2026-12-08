#define _XOPEN_SOURCE 700

#include "session.h"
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

static bool session_ready(CpassSession *s) {
    if (!s || !s->unlocked || !s->db || !s->dek) {
        return false;
    }
    if (session_is_expired(s)) {
        session_lock(s);
        return false;
    }
    return true;
}

void session_init(CpassSession *s, int timeout_sec) {
    if (!s) {
        return;
    }
    memset(s, 0, sizeof(*s));
    s->timeout_sec = (timeout_sec > 0) ? timeout_sec : 0;
    s->last_activity_ms = monotonic_now_ms();
}

bool session_open(CpassSession *s, const char *vault_path, bool *out_initialized) {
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

bool session_create(CpassSession *s, const char *master_password) {
    if (!s || !s->db || s->unlocked || !master_password) {
        return false;
    }

    uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
    if (!dek) {
        return false;
    }
    memset(dek, 0, VAULT_KEY_LEN);

    if (!db_init_vault(s->db, master_password, dek)) {
        cpass_secret_free(dek);
        return false;
    }

    if (sodium_mprotect_readonly(dek) != 0) {
        cpass_secret_free(dek);
        return false;
    }

    s->dek = dek;
    s->unlocked = true;
    session_touch(s);
    return true;
}

bool session_unlock(CpassSession *s, const char *master_password) {
    if (!s || !s->db || s->unlocked || !master_password) {
        return false;
    }

    uint8_t *dek = sodium_malloc(VAULT_KEY_LEN);
    if (!dek) {
        return false;
    }
    memset(dek, 0, VAULT_KEY_LEN);

    if (!db_unlock_vault(s->db, master_password, dek)) {
        cpass_secret_free(dek);
        session_touch(s);
        return false;
    }

    if (sodium_mprotect_readonly(dek) != 0) {
        cpass_secret_free(dek);
        return false;
    }

    s->dek = dek;
    s->unlocked = true;
    session_touch(s);
    return true;
}

void session_lock(CpassSession *s) {
    if (!s) {
        return;
    }
    cpass_secret_free(s->dek);
    s->dek = NULL;
    s->unlocked = false;
    if (s->db) {
        db_close(s->db);
        s->db = NULL;
    }
}

bool session_is_unlocked(const CpassSession *s) {
    return s != NULL && s->unlocked && s->db != NULL && s->dek != NULL;
}

void session_touch(CpassSession *s) {
    if (!s) {
        return;
    }
    s->last_activity_ms = monotonic_now_ms();
}

int session_remaining_ms(const CpassSession *s) {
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

bool session_is_expired(const CpassSession *s) {
    if (!s || s->timeout_sec <= 0) {
        return false;
    }
    return session_remaining_ms(s) == 0;
}

bool session_change_master_password(CpassSession *s,
                                    const char *old_password,
                                    const char *new_password) {
    if (!session_ready(s)) {
        return false;
    }
    bool ok = db_change_master_password(s->db, old_password, new_password, s->dek);
    session_touch(s);
    return ok;
                                    }

                                    bool session_add_entry(CpassSession *s, const VaultEntry *entry, int64_t *out_id) {
                                        if (!session_ready(s)) {
                                            return false;
                                        }
                                        bool ok = db_add_entry(s->db, s->dek, entry, out_id);
                                        session_touch(s);
                                        return ok;
                                    }

                                    bool session_list_entries(CpassSession *s,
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

                                                              bool session_get_entry(CpassSession *s, int64_t id, VaultEntry *out_entry) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_get_entry(s->db, s->dek, id, out_entry);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_get_entry_summary(CpassSession *s, int64_t id, VaultSummary *out_summary) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_get_entry_summary(s->db, s->dek, id, out_summary);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_update_entry(CpassSession *s, const VaultEntry *entry, bool *out_updated) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_update_entry(s->db, s->dek, entry, out_updated);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_delete_entry(CpassSession *s, int64_t id, bool *out_deleted) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = db_delete_entry(s->db, id, out_deleted);
                                                                  session_touch(s);
                                                                  return ok;
                                                              }

                                                              bool session_export_cpass(CpassSession *s,
                                                                                        const char *out_path,
                                                                                        const char *backup_password,
                                                                                        size_t *out_exported_count,
                                                                                        char *err_buf,
                                                                                        size_t err_cap) {
                                                                  if (!session_ready(s)) {
                                                                      return false;
                                                                  }
                                                                  bool ok = transfer_export_cpass(s->db, s->dek, out_path, backup_password,
                                                                                                  out_exported_count, err_buf, err_cap);
                                                                  session_touch(s);
                                                                  return ok;
                                                                                        }

                                                                                        bool session_import_cpass(CpassSession *s,
                                                                                                                  const char *in_path,
                                                                                                                  const char *backup_password,
                                                                                                                  TransferStats *out_stats,
                                                                                                                  char *err_buf,
                                                                                                                  size_t err_cap) {
                                                                                            if (!session_ready(s)) {
                                                                                                return false;
                                                                                            }
                                                                                            bool ok = transfer_import_cpass(s->db, s->dek, in_path, backup_password,
                                                                                                                            out_stats, err_buf, err_cap);
                                                                                            session_touch(s);
                                                                                            return ok;
                                                                                                                  }

                                                                                                                  bool session_import_csv(CpassSession *s,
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
