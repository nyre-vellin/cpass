#define _POSIX_C_SOURCE 200809L

#include "db.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define VAULT_FORMAT_VERSION 2
#define AAD_MAX_LEN          32
#define AAD_ID_VERIFIER      UINT64_C(1)
#define ENTRY_PACKED_MAX     (5U * 4U + MAX_TITLE_LEN + MAX_USER_LEN + MAX_URL_LEN + MAX_PASS_LEN + MAX_NOTES_LEN)

static const char *CANARY_TEXT         = "CPASS_VALID_VAULT_V2";
static const char *AAD_DOMAIN_VERIFIER = "CPASS_V2_VERIFIER";
static const char *AAD_DOMAIN_ENTRY    = "CPASS_V2_ENTRY";

static size_t bounded_strlen(const char *s, size_t max_len) {
    size_t len = 0;
    while (len < max_len && s[len] != '\0') {
        len++;
    }
    return len;
}

static void write_le32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static uint32_t read_le32(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void write_le64(uint8_t *dst, uint64_t val) {
    for (size_t i = 0; i < 8; i++) {
        dst[i] = (uint8_t)((val >> (i * 8U)) & 0xFFU);
    }
}

static void build_aad(const char *domain,
                      uint64_t row_id,
                      uint8_t out_aad[AAD_MAX_LEN],
                      size_t *out_len) {
    size_t dlen = strlen(domain);
    memcpy(out_aad, domain, dlen);
    write_le64(out_aad + dlen, row_id);
    *out_len = dlen + 8U;
}

static bool pack_field(uint8_t *buf,
                       size_t cap,
                       size_t *offset,
                       const char *src,
                       size_t max_src_cap) {
    size_t len = bounded_strlen(src, max_src_cap);
    if (len >= max_src_cap) {
        return false;
    }
    if (4U + len > cap - *offset) {
        return false;
    }
    write_le32(buf + *offset, (uint32_t)len);
    *offset += 4U;
    if (len > 0) {
        memcpy(buf + *offset, src, len);
        *offset += len;
    }
    return true;
}

static bool pack_entry(const VaultEntry *entry,
                       uint8_t *out_buf,
                       size_t cap,
                       size_t *out_len) {
    size_t offset = 0;
    if (!pack_field(out_buf, cap, &offset, entry->title, sizeof(entry->title)) ||
        !pack_field(out_buf, cap, &offset, entry->username, sizeof(entry->username)) ||
        !pack_field(out_buf, cap, &offset, entry->url, sizeof(entry->url)) ||
        !pack_field(out_buf, cap, &offset, entry->password, sizeof(entry->password)) ||
        !pack_field(out_buf, cap, &offset, entry->notes, sizeof(entry->notes))) {
        crypto_wipe(out_buf, cap);
        return false;
    }
    *out_len = offset;
    return true;
}

static bool unpack_field(const uint8_t *pt,
                         size_t pt_len,
                         size_t *offset,
                         char *dst,
                         size_t dst_cap) {
    if (pt_len - *offset < 4U) {
        return false;
    }
    uint32_t len = read_le32(pt + *offset);
    *offset += 4U;

    if ((size_t)len > pt_len - *offset || (size_t)len >= dst_cap) {
        return false;
    }
    if (len > 0 && memchr(pt + *offset, '\0', (size_t)len) != NULL) {
        return false;
    }
    if (len > 0) {
        memcpy(dst, pt + *offset, (size_t)len);
        *offset += (size_t)len;
    }
    dst[len] = '\0';
    return true;
}

static bool unpack_entry(const uint8_t *pt,
                         size_t pt_len,
                         int id,
                         VaultEntry *out_entry) {
    memset(out_entry, 0, sizeof(*out_entry));
    out_entry->id = id;

    size_t offset = 0;
    if (!unpack_field(pt, pt_len, &offset, out_entry->title, sizeof(out_entry->title)) ||
        !unpack_field(pt, pt_len, &offset, out_entry->username, sizeof(out_entry->username)) ||
        !unpack_field(pt, pt_len, &offset, out_entry->url, sizeof(out_entry->url)) ||
        !unpack_field(pt, pt_len, &offset, out_entry->password, sizeof(out_entry->password)) ||
        !unpack_field(pt, pt_len, &offset, out_entry->notes, sizeof(out_entry->notes)) ||
        offset != pt_len) {
        crypto_wipe(out_entry, sizeof(*out_entry));
        return false;
    }
    return true;
}

static int str_cmp_ci(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return (ca > cb) - (ca < cb);
        }
        a++;
        b++;
    }
    return ((unsigned char)*a > (unsigned char)*b) - ((unsigned char)*a < (unsigned char)*b);
}

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') {
        return true;
    }
    if (!haystack) {
        return false;
    }

    for (size_t i = 0; haystack[i] != '\0'; i++) {
        size_t j = 0;
        while (needle[j] != '\0' && haystack[i + j] != '\0') {
            if (tolower((unsigned char)haystack[i + j]) != tolower((unsigned char)needle[j])) {
                break;
            }
            j++;
        }
        if (needle[j] == '\0') {
            return true;
        }
        if (haystack[i + j] == '\0') {
            return false;
        }
    }
    return false;
}

static int cmp_summary(const void *a, const void *b) {
    const VaultSummary *sa = (const VaultSummary *)a;
    const VaultSummary *sb = (const VaultSummary *)b;
    int cmp = str_cmp_ci(sa->title, sb->title);
    if (cmp != 0) {
        return cmp;
    }
    cmp = strcmp(sa->title, sb->title);
    if (cmp != 0) {
        return cmp;
    }
    return (sa->id > sb->id) - (sa->id < sb->id);
}

static bool exec_sql(sqlite3 *db, const char *sql) {
    char *err_msg = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err_msg) != SQLITE_OK) {
        sqlite3_free(err_msg);
        return false;
    }
    return true;
}

static bool check_stmt_prepares(sqlite3 *db, const char *sql) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }
    sqlite3_finalize(stmt);
    return true;
}

static bool verify_v2_schema(sqlite3 *db) {
    if (!check_stmt_prepares(db, "SELECT version, salt, kdf_alg, opslimit, memlimit, verifier FROM meta LIMIT 0;")) {
        return false;
    }
    if (!check_stmt_prepares(db, "SELECT id, secret_blob, created_at FROM entries LIMIT 0;")) {
        return false;
    }
    if (check_stmt_prepares(db, "SELECT title FROM entries LIMIT 0;")) {
        return false;
    }
    return true;
}

bool db_open(const char *path, sqlite3 **out_db) {
    if (!path || path[0] == '\0' || !out_db) {
        return false;
    }
    *out_db = NULL;

    bool is_memory = (strcmp(path, ":memory:") == 0);
    if (!is_memory) {
#ifndef _WIN32
        int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
        if (fd < 0) {
            fprintf(stderr, "Failed to open vault file '%s': %s\n", path, strerror(errno));
            return false;
        }

        struct stat st;
        if (fstat(fd, &st) != 0) {
            fprintf(stderr, "Failed to stat vault file '%s': %s\n", path, strerror(errno));
            close(fd);
            return false;
        }
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "Vault path '%s' is not a regular file.\n", path);
            close(fd);
            return false;
        }
        if (st.st_uid != getuid()) {
            fprintf(stderr, "Vault file '%s' is not owned by the current user.\n", path);
            close(fd);
            return false;
        }
        if ((st.st_mode & 0777) != 0600 && fchmod(fd, 0600) != 0) {
            fprintf(stderr, "Failed to enforce 0600 permissions on '%s': %s\n", path, strerror(errno));
            close(fd);
            return false;
        }
        close(fd);
#endif
    }

    int flags = is_memory
        ? (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
        : SQLITE_OPEN_READWRITE;

    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, flags, NULL) != SQLITE_OK) {
        if (db) {
            sqlite3_close(db);
        }
        return false;
    }

    sqlite3_busy_timeout(db, 5000);

    const char *schema =
        "PRAGMA trusted_schema = OFF;"
        "PRAGMA secure_delete = ON;"
        "PRAGMA journal_mode = WAL;"
        "CREATE TABLE IF NOT EXISTS meta ("
        "    id INTEGER PRIMARY KEY CHECK (id = 1),"
        "    version INTEGER NOT NULL,"
        "    salt BLOB NOT NULL,"
        "    kdf_alg INTEGER NOT NULL,"
        "    opslimit INTEGER NOT NULL,"
        "    memlimit INTEGER NOT NULL,"
        "    verifier BLOB NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS entries ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    secret_blob BLOB NOT NULL,"
        "    created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
        ");";

    char *err_msg = NULL;
    if (sqlite3_exec(db, schema, NULL, NULL, &err_msg) != SQLITE_OK) {
        fprintf(stderr, "SQLite schema error: %s\n", err_msg ? err_msg : "unknown");
        sqlite3_free(err_msg);
        sqlite3_close(db);
        return false;
    }

    if (!verify_v2_schema(db)) {
        fprintf(stderr, "Incompatible vault schema in '%s' (expected v2 encrypted format).\n", path);
        sqlite3_close(db);
        return false;
    }

    *out_db = db;
    return true;
}

void db_close(sqlite3 *db) {
    if (db) {
        sqlite3_close(db);
    }
}

bool db_is_initialized(sqlite3 *db, bool *out_initialized) {
    if (!db || !out_initialized) {
        return false;
    }

    const char *sql = "SELECT COUNT(*) FROM meta WHERE id = 1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        *out_initialized = (sqlite3_column_int(stmt, 0) == 1);
        ok = true;
    }
    sqlite3_finalize(stmt);
    return ok;
}

bool db_init_vault(sqlite3 *db,
                   const char *master_password,
                   uint8_t out_key[VAULT_KEY_LEN]) {
    if (!db || !master_password || !out_key) {
        return false;
    }

    uint8_t salt[VAULT_SALT_LEN];
    crypto_random_salt(salt);

    uint64_t opslimit = (uint64_t)VAULT_KDF_OPSLIMIT;
    size_t memlimit = (size_t)VAULT_KDF_MEMLIMIT;
    int alg = VAULT_KDF_ALG;

    if (!crypto_derive_key(master_password, salt, opslimit, memlimit, alg, out_key)) {
        return false;
    }

    uint8_t aad[AAD_MAX_LEN];
    size_t aad_len = 0;
    build_aad(AAD_DOMAIN_VERIFIER, AAD_ID_VERIFIER, aad, &aad_len);

    uint8_t *verifier = NULL;
    size_t verifier_len = 0;
    if (!crypto_encrypt(out_key,
                        (const uint8_t *)CANARY_TEXT,
                        strlen(CANARY_TEXT),
                        aad,
                        aad_len,
                        &verifier,
                        &verifier_len)) {
        crypto_wipe(out_key, VAULT_KEY_LEN);
        return false;
    }

    if (verifier_len > (size_t)INT_MAX) {
        free(verifier);
        crypto_wipe(out_key, VAULT_KEY_LEN);
        return false;
    }

    const char *sql =
        "INSERT INTO meta (id, version, salt, kdf_alg, opslimit, memlimit, verifier) "
        "VALUES (1, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        free(verifier);
        crypto_wipe(out_key, VAULT_KEY_LEN);
        return false;
    }

    bool ok = (sqlite3_bind_int(stmt, 1, VAULT_FORMAT_VERSION) == SQLITE_OK &&
               sqlite3_bind_blob(stmt, 2, salt, VAULT_SALT_LEN, SQLITE_STATIC) == SQLITE_OK &&
               sqlite3_bind_int(stmt, 3, alg) == SQLITE_OK &&
               sqlite3_bind_int64(stmt, 4, (sqlite3_int64)opslimit) == SQLITE_OK &&
               sqlite3_bind_int64(stmt, 5, (sqlite3_int64)memlimit) == SQLITE_OK &&
               sqlite3_bind_blob(stmt, 6, verifier, (int)verifier_len, SQLITE_STATIC) == SQLITE_OK &&
               sqlite3_step(stmt) == SQLITE_DONE);

    sqlite3_finalize(stmt);
    free(verifier);

    if (!ok) {
        crypto_wipe(out_key, VAULT_KEY_LEN);
    }
    return ok;
}

bool db_unlock_vault(sqlite3 *db,
                     const char *master_password,
                     uint8_t out_key[VAULT_KEY_LEN]) {
    if (!db || !master_password || !out_key) {
        return false;
    }

    const char *sql =
        "SELECT version, salt, kdf_alg, opslimit, memlimit, verifier FROM meta WHERE id = 1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        int version = sqlite3_column_int(stmt, 0);
        const uint8_t *salt = sqlite3_column_blob(stmt, 1);
        int salt_len = sqlite3_column_bytes(stmt, 1);
        int alg = sqlite3_column_int(stmt, 2);
        sqlite3_int64 ops_raw = sqlite3_column_int64(stmt, 3);
        sqlite3_int64 mem_raw = sqlite3_column_int64(stmt, 4);
        const uint8_t *verifier = sqlite3_column_blob(stmt, 5);
        int verifier_len = sqlite3_column_bytes(stmt, 5);

        bool params_valid = (version == VAULT_FORMAT_VERSION &&
                             salt != NULL && salt_len == VAULT_SALT_LEN &&
                             verifier != NULL && verifier_len > 0 &&
                             alg == crypto_pwhash_ALG_ARGON2ID13 &&
                             ops_raw > 0 &&
                             mem_raw > 0 &&
                             (uint64_t)ops_raw >= (uint64_t)crypto_pwhash_OPSLIMIT_MIN &&
                             (uint64_t)ops_raw <= (uint64_t)crypto_pwhash_OPSLIMIT_MAX &&
                             (uint64_t)mem_raw >= (uint64_t)crypto_pwhash_MEMLIMIT_MIN &&
                             (uint64_t)mem_raw <= (uint64_t)crypto_pwhash_MEMLIMIT_MAX &&
                             (uint64_t)mem_raw <= (uint64_t)SIZE_MAX);

        if (params_valid) {
            if (crypto_derive_key(master_password,
                                  salt,
                                  (uint64_t)ops_raw,
                                  (size_t)mem_raw,
                                  alg,
                                  out_key)) {
                uint8_t aad[AAD_MAX_LEN];
                size_t aad_len = 0;
                build_aad(AAD_DOMAIN_VERIFIER, AAD_ID_VERIFIER, aad, &aad_len);

                uint8_t *decrypted = NULL;
                size_t dec_len = 0;
                if (crypto_decrypt(out_key,
                                   verifier,
                                   (size_t)verifier_len,
                                   aad,
                                   aad_len,
                                   &decrypted,
                                   &dec_len)) {
                    size_t expected_len = strlen(CANARY_TEXT);
                    if (dec_len == expected_len &&
                        sodium_memcmp(decrypted, CANARY_TEXT, expected_len) == 0) {
                        ok = true;
                    }
                    sodium_free(decrypted);
                }
            }
        }
    }

    sqlite3_finalize(stmt);
    if (!ok) {
        crypto_wipe(out_key, VAULT_KEY_LEN);
    }
    return ok;
}

bool db_add_entry(sqlite3 *db,
                  const uint8_t key[VAULT_KEY_LEN],
                  const VaultEntry *entry) {
    if (!db || !key || !entry) {
        return false;
    }

    uint8_t *packed = sodium_malloc(ENTRY_PACKED_MAX);
    if (!packed) {
        return false;
    }
    size_t packed_len = 0;
    if (!pack_entry(entry, packed, ENTRY_PACKED_MAX, &packed_len)) {
        sodium_free(packed);
        return false;
    }

    bool nested_tx = (sqlite3_get_autocommit(db) == 0);
    if (!exec_sql(db, nested_tx ? "SAVEPOINT cpass_add_entry;" : "BEGIN IMMEDIATE;")) {
        sodium_free(packed);
        return false;
    }

    bool ok = false;
    uint8_t *blob = NULL;
    size_t blob_len = 0;

    sqlite3_stmt *ins_stmt = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO entries (secret_blob) VALUES (X'');", -1, &ins_stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(ins_stmt) == SQLITE_DONE) {
            sqlite3_int64 row_id = sqlite3_last_insert_rowid(db);
            if (row_id > 0 && row_id <= INT_MAX) {
                uint8_t aad[AAD_MAX_LEN];
                size_t aad_len = 0;
                build_aad(AAD_DOMAIN_ENTRY, (uint64_t)row_id, aad, &aad_len);

                if (crypto_encrypt(key, packed, packed_len, aad, aad_len, &blob, &blob_len) &&
                    blob_len <= (size_t)INT_MAX) {
                    sqlite3_stmt *upd_stmt = NULL;
                    if (sqlite3_prepare_v2(db,
                                           "UPDATE entries SET secret_blob = ? WHERE id = ?;",
                                           -1,
                                           &upd_stmt,
                                           NULL) == SQLITE_OK) {
                        if (sqlite3_bind_blob(upd_stmt, 1, blob, (int)blob_len, SQLITE_STATIC) == SQLITE_OK &&
                            sqlite3_bind_int64(upd_stmt, 2, row_id) == SQLITE_OK &&
                            sqlite3_step(upd_stmt) == SQLITE_DONE &&
                            sqlite3_changes(db) == 1) {
                            ok = true;
                        }
                        sqlite3_finalize(upd_stmt);
                    }
                }
            }
        }
        sqlite3_finalize(ins_stmt);
    }

    sodium_free(packed);
    free(blob);

    if (ok) {
        if (!exec_sql(db, nested_tx ? "RELEASE SAVEPOINT cpass_add_entry;" : "COMMIT;")) {
            exec_sql(db, nested_tx ? "ROLLBACK TO SAVEPOINT cpass_add_entry; RELEASE SAVEPOINT cpass_add_entry;" : "ROLLBACK;");
            ok = false;
        }
    } else {
        exec_sql(db, nested_tx ? "ROLLBACK TO SAVEPOINT cpass_add_entry; RELEASE SAVEPOINT cpass_add_entry;" : "ROLLBACK;");
    }

    return ok;
}

bool db_list_entries(sqlite3 *db,
                     const uint8_t key[VAULT_KEY_LEN],
                     const char *search_query,
                     VaultSummary **out_list,
                     size_t *out_count) {
    if (!db || !key || !out_list || !out_count) {
        return false;
    }

    *out_list = NULL;
    *out_count = 0;

    const char *sql = "SELECT id, secret_blob FROM entries ORDER BY id ASC;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    VaultEntry *tmp = sodium_malloc(sizeof(*tmp));
    if (!tmp) {
        sqlite3_finalize(stmt);
        return false;
    }

    bool has_filter = (search_query && search_query[0] != '\0');
    size_t capacity = 0;
    size_t count = 0;
    VaultSummary *list = NULL;

    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        sqlite3_int64 row_id = sqlite3_column_int64(stmt, 0);
        const uint8_t *blob = sqlite3_column_blob(stmt, 1);
        int blob_len = sqlite3_column_bytes(stmt, 1);

        if (row_id <= 0 || row_id > INT_MAX || !blob || blob_len <= 0) {
            rc = SQLITE_CORRUPT;
            break;
        }

        uint8_t aad[AAD_MAX_LEN];
        size_t aad_len = 0;
        build_aad(AAD_DOMAIN_ENTRY, (uint64_t)row_id, aad, &aad_len);

        uint8_t *pt = NULL;
        size_t pt_len = 0;
        if (!crypto_decrypt(key, blob, (size_t)blob_len, aad, aad_len, &pt, &pt_len)) {
            rc = SQLITE_AUTH;
            break;
        }

        bool unpacked = unpack_entry(pt, pt_len, (int)row_id, tmp);
        sodium_free(pt);

        if (!unpacked) {
            rc = SQLITE_CORRUPT;
            break;
        }

        bool match = !has_filter ||
                     str_contains_ci(tmp->title, search_query) ||
                     str_contains_ci(tmp->username, search_query) ||
                     str_contains_ci(tmp->url, search_query);

        if (match) {
            if (count == capacity) {
                size_t new_cap = (capacity == 0) ? 16U : capacity * 2U;
                if (new_cap <= capacity || new_cap > SIZE_MAX / sizeof(VaultSummary)) {
                    rc = SQLITE_NOMEM;
                    break;
                }
                VaultSummary *resized = realloc(list, new_cap * sizeof(VaultSummary));
                if (!resized) {
                    rc = SQLITE_NOMEM;
                    break;
                }
                list = resized;
                capacity = new_cap;
            }

            VaultSummary *row = &list[count++];
            row->id = tmp->id;
            memcpy(row->title, tmp->title, sizeof(row->title));
            memcpy(row->username, tmp->username, sizeof(row->username));
            memcpy(row->url, tmp->url, sizeof(row->url));
        }

        crypto_wipe(tmp, sizeof(*tmp));
    }

    sodium_free(tmp);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        return false;
    }

    if (count > 1) {
        qsort(list, count, sizeof(VaultSummary), cmp_summary);
    }

    *out_list = list;
    *out_count = count;
    return true;
}

bool db_get_entry(sqlite3 *db,
                  const uint8_t key[VAULT_KEY_LEN],
                  int id,
                  VaultEntry *out_entry) {
    if (!db || !key || !out_entry || id <= 0) {
        return false;
    }

    const char *sql = "SELECT id, secret_blob FROM entries WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = false;
    if (sqlite3_bind_int(stmt, 1, id) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_int64 row_id = sqlite3_column_int64(stmt, 0);
        const uint8_t *blob = sqlite3_column_blob(stmt, 1);
        int blob_len = sqlite3_column_bytes(stmt, 1);

        if (row_id == (sqlite3_int64)id && row_id > 0 && blob && blob_len > 0) {
            uint8_t aad[AAD_MAX_LEN];
            size_t aad_len = 0;
            build_aad(AAD_DOMAIN_ENTRY, (uint64_t)row_id, aad, &aad_len);

            uint8_t *pt = NULL;
            size_t pt_len = 0;
            if (crypto_decrypt(key, blob, (size_t)blob_len, aad, aad_len, &pt, &pt_len)) {
                ok = unpack_entry(pt, pt_len, id, out_entry);
                sodium_free(pt);
            }
        }
    }

    sqlite3_finalize(stmt);
    return ok;
}

bool db_delete_entry(sqlite3 *db, int id, bool *out_deleted) {
    if (!db || !out_deleted || id <= 0) {
        return false;
    }

    const char *sql = "DELETE FROM entries WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return false;
    }

    bool ok = (sqlite3_bind_int(stmt, 1, id) == SQLITE_OK &&
               sqlite3_step(stmt) == SQLITE_DONE);
    if (ok) {
        *out_deleted = (sqlite3_changes(db) > 0);
    }
    sqlite3_finalize(stmt);
    return ok;
}
