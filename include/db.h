#ifndef DB_H
#define DB_H

#include "crypto.h"
#include "vault.h"
#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>

bool db_open(const char *path, sqlite3 **out_db);
void db_close(sqlite3 *db);

bool db_is_initialized(sqlite3 *db, bool *out_initialized);
bool db_init_vault(sqlite3 *db,
                   const char *master_password,
                   uint8_t out_key[VAULT_KEY_LEN]);
bool db_unlock_vault(sqlite3 *db,
                     const char *master_password,
                     uint8_t out_key[VAULT_KEY_LEN]);

bool db_add_entry(sqlite3 *db,
                  const uint8_t key[VAULT_KEY_LEN],
                  const VaultEntry *entry);

/* Allocates *out_list on the heap when *out_count > 0 (NULL otherwise); caller must free(*out_list) */
bool db_list_entries(sqlite3 *db,
                     const uint8_t key[VAULT_KEY_LEN],
                     const char *search_query,
                     VaultSummary **out_list,
                     size_t *out_count);

bool db_get_entry(sqlite3 *db,
                  const uint8_t key[VAULT_KEY_LEN],
                  int id,
                  VaultEntry *out_entry);

bool db_delete_entry(sqlite3 *db, int id, bool *out_deleted);

#endif /* DB_H */
