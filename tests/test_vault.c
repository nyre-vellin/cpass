#define _POSIX_C_SOURCE 200809L

#include "crypto.h"
#include "db.h"
#include "vault.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ASSERT_TRUE(expr)                                                                   \
    do {                                                                                    \
        if (!(expr)) {                                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);                 \
            abort();                                                                        \
        }                                                                                   \
    } while (0)

typedef struct {
    uint8_t *data;
    size_t   len;
} BlobCopy;

static BlobCopy read_blob_col(sqlite3 *db, const char *sql, int64_t id) {
    BlobCopy out = {NULL, 0};
    sqlite3_stmt *stmt = NULL;
    ASSERT_TRUE(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    if (id > 0) {
        ASSERT_TRUE(sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id) == SQLITE_OK);
    }
    ASSERT_TRUE(sqlite3_step(stmt) == SQLITE_ROW);
    const void *p = sqlite3_column_blob(stmt, 0);
    int n = sqlite3_column_bytes(stmt, 0);
    ASSERT_TRUE(p != NULL && n > 0);
    out.len = (size_t)n;
    out.data = malloc(out.len);
    ASSERT_TRUE(out.data != NULL);
    memcpy(out.data, p, out.len);
    sqlite3_finalize(stmt);
    return out;
}

static void write_blob_col(sqlite3 *db, const char *sql, int64_t id, const uint8_t *data, size_t len) {
    sqlite3_stmt *stmt = NULL;
    ASSERT_TRUE(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    ASSERT_TRUE(sqlite3_bind_blob(stmt, 1, data, (int)len, SQLITE_STATIC) == SQLITE_OK);
    if (id > 0) {
        ASSERT_TRUE(sqlite3_bind_int64(stmt, 2, (sqlite3_int64)id) == SQLITE_OK);
    }
    ASSERT_TRUE(sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
}

static void exec_raw(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL failed (%s): %s\n", sql, err ? err : "unknown");
        sqlite3_free(err);
        abort();
    }
}

static void test_kdf_bounds(void) {
    uint8_t salt[VAULT_SALT_LEN];
    uint8_t key[VAULT_KEY_LEN];
    crypto_random_salt(salt);

    /* Reject below floor */
    ASSERT_TRUE(!crypto_kdf_params_valid(VAULT_KDF_ALG, 0U, VAULT_KDF_MEMLIMIT_MIN));
    ASSERT_TRUE(!crypto_kdf_params_valid(VAULT_KDF_ALG, VAULT_KDF_OPSLIMIT_MIN - 1U, VAULT_KDF_MEMLIMIT_MIN));
    ASSERT_TRUE(!crypto_kdf_params_valid(VAULT_KDF_ALG, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MIN - 1U));
    ASSERT_TRUE(!crypto_derive_key("pw", salt, VAULT_KDF_OPSLIMIT_MIN - 1U, VAULT_KDF_MEMLIMIT_MIN, VAULT_KDF_ALG, key));
    ASSERT_TRUE(!crypto_derive_key("pw", salt, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MIN - 1U, VAULT_KDF_ALG, key));

    /* Reject above ceiling */
    ASSERT_TRUE(!crypto_kdf_params_valid(VAULT_KDF_ALG, VAULT_KDF_OPSLIMIT_MAX + 1U, VAULT_KDF_MEMLIMIT_MIN));
    ASSERT_TRUE(!crypto_kdf_params_valid(VAULT_KDF_ALG, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MAX + 1U));
    ASSERT_TRUE(!crypto_derive_key("pw", salt, VAULT_KDF_OPSLIMIT_MAX + 1U, VAULT_KDF_MEMLIMIT_MIN, VAULT_KDF_ALG, key));
    ASSERT_TRUE(!crypto_derive_key("pw", salt, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MAX + 1U, VAULT_KDF_ALG, key));

    /* Reject wrong KDF algorithm */
    ASSERT_TRUE(!crypto_kdf_params_valid(crypto_pwhash_ALG_ARGON2I13, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MIN));
    ASSERT_TRUE(!crypto_derive_key("pw", salt, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MIN, crypto_pwhash_ALG_ARGON2I13, key));

    /* Accept valid floor parameters */
    ASSERT_TRUE(crypto_derive_key("valid-password", salt, VAULT_KDF_OPSLIMIT_MIN, VAULT_KDF_MEMLIMIT_MIN, VAULT_KDF_ALG, key));
    crypto_wipe(key, sizeof(key));
    printf("PASS: test_kdf_bounds\n");
}

static void test_crypto_aead(void) {
    uint8_t key[VAULT_KEY_LEN];
    uint8_t wrong_key[VAULT_KEY_LEN];
    randombytes_buf(key, sizeof(key));
    randombytes_buf(wrong_key, sizeof(wrong_key));

    /* Empty plaintext & empty AAD (NULL pointers with 0 length must be UBSan-clean) */
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    ASSERT_TRUE(crypto_encrypt(key, NULL, 0U, NULL, 0U, &blob, &blob_len));
    ASSERT_TRUE(blob != NULL);
    ASSERT_TRUE(blob_len == VAULT_NONCE_LEN + VAULT_MAC_LEN);

    uint8_t *pt = NULL;
    size_t pt_len = 99U;
    ASSERT_TRUE(crypto_decrypt(key, blob, blob_len, NULL, 0U, &pt, &pt_len));
    ASSERT_TRUE(pt != NULL && pt_len == 0U);
    sodium_free(pt);
    free(blob);

    /* Non-empty round-trip + corruption/truncation/AAD checks */
    const uint8_t msg[] = "top-secret-payload";
    const uint8_t aad[] = "context-aad";
    ASSERT_TRUE(crypto_encrypt(key, msg, sizeof(msg) - 1U, aad, sizeof(aad) - 1U, &blob, &blob_len));

    ASSERT_TRUE(crypto_decrypt(key, blob, blob_len, aad, sizeof(aad) - 1U, &pt, &pt_len));
    ASSERT_TRUE(pt_len == sizeof(msg) - 1U);
    ASSERT_TRUE(memcmp(pt, msg, pt_len) == 0);
    sodium_free(pt);

    /* Wrong key */
    ASSERT_TRUE(!crypto_decrypt(wrong_key, blob, blob_len, aad, sizeof(aad) - 1U, &pt, &pt_len));

    /* Wrong AAD */
    const uint8_t bad_aad[] = "context-bae";
    ASSERT_TRUE(!crypto_decrypt(key, blob, blob_len, bad_aad, sizeof(bad_aad) - 1U, &pt, &pt_len));

    /* Truncated ciphertexts */
    ASSERT_TRUE(!crypto_decrypt(key, blob, 0U, aad, sizeof(aad) - 1U, &pt, &pt_len));
    ASSERT_TRUE(!crypto_decrypt(key, blob, VAULT_NONCE_LEN, aad, sizeof(aad) - 1U, &pt, &pt_len));
    ASSERT_TRUE(!crypto_decrypt(key, blob, VAULT_NONCE_LEN + VAULT_MAC_LEN - 1U, aad, sizeof(aad) - 1U, &pt, &pt_len));
    ASSERT_TRUE(!crypto_decrypt(key, blob, blob_len - 1U, aad, sizeof(aad) - 1U, &pt, &pt_len));

    /* Flip byte in nonce, ciphertext, and MAC */
    for (size_t idx = 0; idx < blob_len; idx++) {
        blob[idx] ^= 0x01U;
        ASSERT_TRUE(!crypto_decrypt(key, blob, blob_len, aad, sizeof(aad) - 1U, &pt, &pt_len));
        blob[idx] ^= 0x01U;
    }

    free(blob);
    crypto_wipe(key, sizeof(key));
    crypto_wipe(wrong_key, sizeof(wrong_key));
    printf("PASS: test_crypto_aead\n");
}

static void test_vault_meta_and_kek_dek(void) {
    sqlite3 *db = NULL;
    ASSERT_TRUE(db_open(":memory:", &db));

    bool init = true;
    ASSERT_TRUE(db_is_initialized(db, &init) && !init);

    uint8_t dek1[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(db, "correct-horse-battery", dek1));
    ASSERT_TRUE(db_is_initialized(db, &init) && init);

    /* Wrong password denial */
    uint8_t dek_bad[VAULT_KEY_LEN];
    ASSERT_TRUE(!db_unlock_vault(db, "wrong-password-123", dek_bad));

    /* Correct password yields identical DEK */
    uint8_t dek2[VAULT_KEY_LEN];
    ASSERT_TRUE(db_unlock_vault(db, "correct-horse-battery", dek2));
    ASSERT_TRUE(memcmp(dek1, dek2, VAULT_KEY_LEN) == 0);

    /* Add an entry before tampering/rekeying */
    VaultEntry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.title, sizeof(e.title), "Bank");
    snprintf(e.username, sizeof(e.username), "alice");
    snprintf(e.url, sizeof(e.url), "https://bank.example");
    snprintf(e.password, sizeof(e.password), "super-secret-pw");
    snprintf(e.notes, sizeof(e.notes), "pin 1234");
    int64_t eid = 0;
    ASSERT_TRUE(db_add_entry(db, dek1, &e, &eid) && eid == 1);

    /* KDF floor/ceiling tampering in meta */
    exec_raw(db, "UPDATE meta SET opslimit = 1 WHERE id = 1;");
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    exec_raw(db, "UPDATE meta SET opslimit = 21 WHERE id = 1;");
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    /* In-range opslimit tamper must fail AAD auth */
    exec_raw(db, "UPDATE meta SET opslimit = 4 WHERE id = 1;");
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    {
        sqlite3_stmt *s = NULL;
        ASSERT_TRUE(sqlite3_prepare_v2(db, "UPDATE meta SET opslimit = ? WHERE id = 1;", -1, &s, NULL) == SQLITE_OK);
        ASSERT_TRUE(sqlite3_bind_int64(s, 1, (sqlite3_int64)VAULT_KDF_OPSLIMIT) == SQLITE_OK);
        ASSERT_TRUE(sqlite3_step(s) == SQLITE_DONE);
        sqlite3_finalize(s);
    }

    exec_raw(db, "UPDATE meta SET memlimit = 8192 WHERE id = 1;");
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    exec_raw(db, "UPDATE meta SET memlimit = 2147483648 WHERE id = 1;");
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    /* In-range memlimit tamper must fail AAD auth */
    {
        sqlite3_stmt *s = NULL;
        ASSERT_TRUE(sqlite3_prepare_v2(db, "UPDATE meta SET memlimit = ? WHERE id = 1;", -1, &s, NULL) == SQLITE_OK);
        ASSERT_TRUE(sqlite3_bind_int64(s, 1, (sqlite3_int64)VAULT_KDF_MEMLIMIT_MIN) == SQLITE_OK);
        ASSERT_TRUE(sqlite3_step(s) == SQLITE_DONE);
        sqlite3_finalize(s);
        ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    }
    {
        sqlite3_stmt *s = NULL;
        ASSERT_TRUE(sqlite3_prepare_v2(db, "UPDATE meta SET memlimit = ? WHERE id = 1;", -1, &s, NULL) == SQLITE_OK);
        ASSERT_TRUE(sqlite3_bind_int64(s, 1, (sqlite3_int64)VAULT_KDF_MEMLIMIT) == SQLITE_OK);
        ASSERT_TRUE(sqlite3_step(s) == SQLITE_DONE);
        sqlite3_finalize(s);
    }

    /* Salt tamper */
    BlobCopy orig_salt = read_blob_col(db, "SELECT salt FROM meta WHERE id = 1;", 0);
    orig_salt.data[0] ^= 0x01U;
    write_blob_col(db, "UPDATE meta SET salt = ? WHERE id = 1;", 0, orig_salt.data, orig_salt.len);
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    orig_salt.data[0] ^= 0x01U;
    write_blob_col(db, "UPDATE meta SET salt = ? WHERE id = 1;", 0, orig_salt.data, orig_salt.len);
    free(orig_salt.data);

    /* Version tamper */
    exec_raw(db, "UPDATE meta SET version = 2 WHERE id = 1;");
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    exec_raw(db, "UPDATE meta SET version = 3 WHERE id = 1;");

    /* Verifier & wrapped_dek corruption/truncation */
    BlobCopy orig_ver = read_blob_col(db, "SELECT verifier FROM meta WHERE id = 1;", 0);
    orig_ver.data[orig_ver.len - 1U] ^= 0x80U;
    write_blob_col(db, "UPDATE meta SET verifier = ? WHERE id = 1;", 0, orig_ver.data, orig_ver.len);
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    write_blob_col(db, "UPDATE meta SET verifier = ? WHERE id = 1;", 0, orig_ver.data, VAULT_NONCE_LEN + 4U);
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    orig_ver.data[orig_ver.len - 1U] ^= 0x80U;
    write_blob_col(db, "UPDATE meta SET verifier = ? WHERE id = 1;", 0, orig_ver.data, orig_ver.len);
    free(orig_ver.data);

    BlobCopy orig_wdek = read_blob_col(db, "SELECT wrapped_dek FROM meta WHERE id = 1;", 0);
    orig_wdek.data[orig_wdek.len - 1U] ^= 0x40U;
    write_blob_col(db, "UPDATE meta SET wrapped_dek = ? WHERE id = 1;", 0, orig_wdek.data, orig_wdek.len);
    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    orig_wdek.data[orig_wdek.len - 1U] ^= 0x40U;
    write_blob_col(db, "UPDATE meta SET wrapped_dek = ? WHERE id = 1;", 0, orig_wdek.data, orig_wdek.len);
    free(orig_wdek.data);

    /* Sanity check unlock restored */
    ASSERT_TRUE(db_unlock_vault(db, "correct-horse-battery", dek2));

    /* Change master password (re-wraps DEK only) */
    ASSERT_TRUE(!db_change_master_password(db, "wrong-old-pass", "new-master-pass-123", dek1));
    ASSERT_TRUE(!db_change_master_password(db, "correct-horse-battery", "new-master-pass-123", dek_bad));
    ASSERT_TRUE(db_change_master_password(db, "correct-horse-battery", "new-master-pass-123", dek1));

    ASSERT_TRUE(!db_unlock_vault(db, "correct-horse-battery", dek2));
    ASSERT_TRUE(db_unlock_vault(db, "new-master-pass-123", dek2));
    ASSERT_TRUE(memcmp(dek1, dek2, VAULT_KEY_LEN) == 0);

    VaultEntry got;
    ASSERT_TRUE(db_get_entry(db, dek2, eid, &got));
    ASSERT_TRUE(strcmp(got.title, "Bank") == 0);
    ASSERT_TRUE(strcmp(got.password, "super-secret-pw") == 0);
    crypto_wipe(&got, sizeof(got));

    crypto_wipe(dek1, sizeof(dek1));
    crypto_wipe(dek2, sizeof(dek2));
    db_close(db);
    printf("PASS: test_vault_meta_and_kek_dek\n");
}

static void test_entries_crud_and_tampering(void) {
    sqlite3 *db = NULL;
    ASSERT_TRUE(db_open(":memory:", &db));

    uint8_t dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(db, "vault-pass-9876", dek));

    VaultEntry e1, e2, e3;
    memset(&e1, 0, sizeof(e1));
    memset(&e2, 0, sizeof(e2));
    memset(&e3, 0, sizeof(e3));

    snprintf(e1.title, sizeof(e1.title), "GitHub");
    snprintf(e1.username, sizeof(e1.username), "dev@example.com");
    snprintf(e1.url, sizeof(e1.url), "https://github.com");
    snprintf(e1.password, sizeof(e1.password), "gh-pass-!@#");
    snprintf(e1.notes, sizeof(e1.notes), "2FA enabled");

    snprintf(e2.title, sizeof(e2.title), "alpha");
    snprintf(e2.username, sizeof(e2.username), "user2");
    snprintf(e2.url, sizeof(e2.url), "https://alpha.local");
    snprintf(e2.password, sizeof(e2.password), "alpha-secret-only");
    snprintf(e2.notes, sizeof(e2.notes), "note-secret");

    snprintf(e3.title, sizeof(e3.title), "Café ☕");
    snprintf(e3.username, sizeof(e3.username), "barista");
    e3.url[0] = '\0';
    snprintf(e3.password, sizeof(e3.password), "espresso");
    e3.notes[0] = '\0';

    int64_t id1 = 0, id2 = 0, id3 = 0;
    ASSERT_TRUE(db_add_entry(db, dek, &e1, &id1) && id1 == 1);
    ASSERT_TRUE(db_add_entry(db, dek, &e2, &id2) && id2 == 2);
    ASSERT_TRUE(db_add_entry(db, dek, &e3, &id3) && id3 == 3);

    /* List all: sorted case-insensitively (alpha, Café ☕, GitHub) */
    VaultSummary *list = NULL;
    size_t count = 0;
    ASSERT_TRUE(db_list_entries(db, dek, NULL, &list, &count));
    ASSERT_TRUE(count == 3U);
    ASSERT_TRUE(list[0].id == id2);
    ASSERT_TRUE(list[1].id == id3);
    ASSERT_TRUE(list[2].id == id1);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    /* Search checks metadata only (title/username/url), never password/notes */
    ASSERT_TRUE(db_list_entries(db, dek, "GITHUB", &list, &count));
    ASSERT_TRUE(count == 1U && list[0].id == id1);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    ASSERT_TRUE(db_list_entries(db, dek, "alpha-secret-only", &list, &count));
    ASSERT_TRUE(count == 0U && list == NULL);

    /* Get + Summary round-trips */
    VaultSummary sum1;
    ASSERT_TRUE(db_get_entry_summary(db, dek, id1, &sum1));
    ASSERT_TRUE(strcmp(sum1.title, e1.title) == 0);

    VaultEntry got;
    ASSERT_TRUE(db_get_entry(db, dek, id3, &got));
    ASSERT_TRUE(got.id == id3);
    ASSERT_TRUE(strcmp(got.title, e3.title) == 0);
    ASSERT_TRUE(strcmp(got.password, e3.password) == 0);
    ASSERT_TRUE(got.url[0] == '\0' && got.notes[0] == '\0');
    crypto_wipe(&got, sizeof(got));

    /* Update entry (must rotate nonces & keep same row ID) */
    BlobCopy before_meta = read_blob_col(db, "SELECT meta_blob FROM entries WHERE id = ?;", id1);
    BlobCopy before_sec = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id1);

    e1.id = id1;
    snprintf(e1.password, sizeof(e1.password), "gh-rotated-pass-2026");
    snprintf(e1.notes, sizeof(e1.notes), "rotated");
    bool updated = false;
    ASSERT_TRUE(db_update_entry(db, dek, &e1, &updated) && updated);

    BlobCopy after_meta = read_blob_col(db, "SELECT meta_blob FROM entries WHERE id = ?;", id1);
    BlobCopy after_sec = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id1);
    ASSERT_TRUE(memcmp(before_meta.data, after_meta.data, VAULT_NONCE_LEN) != 0);
    ASSERT_TRUE(memcmp(before_sec.data, after_sec.data, VAULT_NONCE_LEN) != 0);
    free(before_meta.data);
    free(before_sec.data);

    ASSERT_TRUE(db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(strcmp(got.password, "gh-rotated-pass-2026") == 0);
    ASSERT_TRUE(strcmp(got.notes, "rotated") == 0);
    crypto_wipe(&got, sizeof(got));

    /* Non-existent update returns true with *out_updated = false */
    e1.id = 999999;
    ASSERT_TRUE(db_update_entry(db, dek, &e1, &updated) && !updated);

    /* Metadata/secret separation + corrupted secret_blob */
    BlobCopy sec1 = after_sec;
    sec1.data[sec1.len - 1U] ^= 0x01U;
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, sec1.data, sec1.len);
    ASSERT_TRUE(db_list_entries(db, dek, NULL, &list, &count) && count == 3U);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    ASSERT_TRUE(!db_get_entry(db, dek, id1, &got));
    sec1.data[sec1.len - 1U] ^= 0x01U;
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, sec1.data, sec1.len);

    /* AAD row-swap tampering: swap secret_blob between id1 and id2 */
    BlobCopy sec2 = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id2);
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, sec2.data, sec2.len);
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id2, sec1.data, sec1.len);
    ASSERT_TRUE(!db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(!db_get_entry(db, dek, id2, &got));
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, sec1.data, sec1.len);
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id2, sec2.data, sec2.len);

    /* AAD row-swap tampering: swap meta_blob between id1 and id2 */
    BlobCopy meta1 = after_meta;
    BlobCopy meta2 = read_blob_col(db, "SELECT meta_blob FROM entries WHERE id = ?;", id2);
    write_blob_col(db, "UPDATE entries SET meta_blob = ? WHERE id = ?;", id1, meta2.data, meta2.len);
    write_blob_col(db, "UPDATE entries SET meta_blob = ? WHERE id = ?;", id2, meta1.data, meta1.len);
    ASSERT_TRUE(!db_list_entries(db, dek, NULL, &list, &count));
    ASSERT_TRUE(!db_get_entry(db, dek, id1, &got));
    write_blob_col(db, "UPDATE entries SET meta_blob = ? WHERE id = ?;", id1, meta1.data, meta1.len);
    write_blob_col(db, "UPDATE entries SET meta_blob = ? WHERE id = ?;", id2, meta2.data, meta2.len);

    /* Intra-row domain-swap tampering: put secret_blob into meta_blob */
    write_blob_col(db, "UPDATE entries SET meta_blob = ? WHERE id = ?;", id1, sec1.data, sec1.len);
    ASSERT_TRUE(!db_list_entries(db, dek, NULL, &list, &count));
    ASSERT_TRUE(!db_get_entry(db, dek, id1, &got));
    write_blob_col(db, "UPDATE entries SET meta_blob = ? WHERE id = ?;", id1, meta1.data, meta1.len);

    free(meta1.data);
    free(meta2.data);
    free(sec1.data);
    free(sec2.data);

    /* Delete entry */
    bool deleted = false;
    ASSERT_TRUE(db_delete_entry(db, id2, &deleted) && deleted);
    ASSERT_TRUE(db_delete_entry(db, id2, &deleted) && !deleted);
    ASSERT_TRUE(!db_get_entry(db, dek, id2, &got));

    ASSERT_TRUE(db_list_entries(db, dek, NULL, &list, &count) && count == 2U);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    crypto_wipe(dek, sizeof(dek));
    db_close(db);
    printf("PASS: test_entries_crud_and_tampering\n");
}

static void test_v1_schema_no_wal_mutation_and_wal_truncate(void) {
    char dir_tmpl[] = "/tmp/cpass_test_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char v1_path[512];
    char v1_wal[512];
    snprintf(v1_path, sizeof(v1_path), "%s/v1.db", dir);
    snprintf(v1_wal, sizeof(v1_wal), "%s/v1.db-wal", dir);

    sqlite3 *raw = NULL;
    ASSERT_TRUE(sqlite3_open(v1_path, &raw) == SQLITE_OK);
    exec_raw(raw,
             "CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), salt BLOB NOT NULL, verifier BLOB NOT NULL);"
             "CREATE TABLE entries (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, username TEXT NOT NULL, url TEXT NOT NULL, secret_blob BLOB NOT NULL);");
    sqlite3_close(raw);

    uint8_t header_before[32];
    FILE *fp = fopen(v1_path, "rb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fread(header_before, 1U, sizeof(header_before), fp) == sizeof(header_before));
    fclose(fp);

    /* db_open must reject v1 without enabling WAL or mutating header */
    sqlite3 *rejected = NULL;
    ASSERT_TRUE(!db_open(v1_path, &rejected) && rejected == NULL);
    ASSERT_TRUE(access(v1_wal, F_OK) != 0);

    uint8_t header_after[32];
    fp = fopen(v1_path, "rb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fread(header_after, 1U, sizeof(header_after), fp) == sizeof(header_after));
    fclose(fp);
    ASSERT_TRUE(memcmp(header_before, header_after, sizeof(header_before)) == 0);

    /* db_close must truncate WAL on valid v3 vault */
    char v3_path[512];
    char v3_wal[512];
    snprintf(v3_path, sizeof(v3_path), "%s/v3.db", dir);
    snprintf(v3_wal, sizeof(v3_wal), "%s/v3.db-wal", dir);

    sqlite3 *v3 = NULL;
    ASSERT_TRUE(db_open(v3_path, &v3));
    uint8_t dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(v3, "file-vault-pass", dek));
    VaultEntry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.title, sizeof(e.title), "LocalTest");
    snprintf(e.password, sizeof(e.password), "secret");
    ASSERT_TRUE(db_add_entry(v3, dek, &e, NULL));
    crypto_wipe(dek, sizeof(dek));
    db_close(v3);

    struct stat st;
    ASSERT_TRUE(stat(v3_wal, &st) != 0 || st.st_size == 0);

    unlink(v1_path);
    unlink(v3_path);
    unlink(v3_wal);
    rmdir(dir);
    printf("PASS: test_v1_schema_no_wal_mutation_and_wal_truncate\n");
}

static void test_db_open_security_rejections(void) {
    char dir_tmpl[] = "/tmp/cpass_sec_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    /* Reject direct file in world-writable /tmp */
    sqlite3 *db = NULL;
    ASSERT_TRUE(!db_open("/tmp/cpass_should_not_open.db", &db) && db == NULL);
    ASSERT_TRUE(access("/tmp/cpass_should_not_open.db", F_OK) != 0);

    /* Reject non-SQLite garbage file */
    char garbage_path[512];
    snprintf(garbage_path, sizeof(garbage_path), "%s/garbage.db", dir);
    FILE *fp = fopen(garbage_path, "wb");
    ASSERT_TRUE(fp != NULL);
    fputs("not a sqlite file at all", fp);
    fclose(fp);
    ASSERT_TRUE(!db_open(garbage_path, &db) && db == NULL);

    /* Reject symlink target */
    char real_path[512];
    char sym_path[512];
    snprintf(real_path, sizeof(real_path), "%s/real.db", dir);
    snprintf(sym_path, sizeof(sym_path), "%s/link.db", dir);
    ASSERT_TRUE(db_open(real_path, &db));
    db_close(db);
    db = NULL;
    ASSERT_TRUE(symlink(real_path, sym_path) == 0);
    ASSERT_TRUE(!db_open(sym_path, &db) && db == NULL);

    unlink(sym_path);
    unlink(real_path);
    unlink(garbage_path);
    rmdir(dir);
    printf("PASS: test_db_open_security_rejections\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_kdf_bounds();
    test_crypto_aead();
    test_vault_meta_and_kek_dek();
    test_entries_crud_and_tampering();
    test_v1_schema_no_wal_mutation_and_wal_truncate();
    test_db_open_security_rejections();
    printf("ALL TESTS PASSED\n");
    return 0;
}
