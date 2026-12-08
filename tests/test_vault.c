#define _POSIX_C_SOURCE 200809L

#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "session.h"
#include "totp.h"
#include "transfer.h"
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

static void test_core_helpers(void) {
    /* Control-char and UTF-8 validation */
    ASSERT_TRUE(vault_is_ascii_ctrl('\x1b'));
    ASSERT_TRUE(vault_is_ascii_ctrl('\x7f'));
    ASSERT_TRUE(!vault_is_ascii_ctrl('A'));
    ASSERT_TRUE(vault_str_has_ctrl("ok\x1b[31m"));
    ASSERT_TRUE(!vault_str_has_ctrl("Café ☕"));
    ASSERT_TRUE(vault_buf_has_ctrl("a\0b", 3U));

    const char utf8_sample[] = "Aé€😀\x80";
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;
    ASSERT_TRUE(vault_utf8_next_cp(utf8_sample, &off, &cp, &valid) && valid && cp == 'A');
    ASSERT_TRUE(vault_utf8_next_cp(utf8_sample, &off, &cp, &valid) && valid && cp == 0xE9U);
    ASSERT_TRUE(vault_utf8_next_cp(utf8_sample, &off, &cp, &valid) && valid && cp == 0x20ACU);
    ASSERT_TRUE(vault_utf8_next_cp(utf8_sample, &off, &cp, &valid) && valid && cp == 0x1F600U);
    ASSERT_TRUE(vault_utf8_next_cp(utf8_sample, &off, &cp, &valid) && !valid);
    ASSERT_TRUE(!vault_utf8_next_cp(utf8_sample, &off, &cp, &valid));

    ASSERT_TRUE(vault_is_disallowed_cp(0x0085U));
    ASSERT_TRUE(vault_is_disallowed_cp(0x202EU));
    ASSERT_TRUE(!vault_is_disallowed_cp(0x1F600U));

    int64_t id = 0;
    ASSERT_TRUE(vault_parse_entry_id("42", &id) && id == 42);
    ASSERT_TRUE(!vault_parse_entry_id("0", &id));
    ASSERT_TRUE(!vault_parse_entry_id("-1", &id));
    ASSERT_TRUE(!vault_parse_entry_id("12abc", &id));

    int t = -1;
    ASSERT_TRUE(vault_parse_nonneg_int("0", 86400, &t) && t == 0);
    ASSERT_TRUE(vault_parse_nonneg_int("300", 86400, &t) && t == 300);
    ASSERT_TRUE(!vault_parse_nonneg_int("86401", 86400, &t));

    /* XDG vault path resolution */
    char dir_tmpl[] = "/tmp/cpass_xdg_XXXXXX";
    char *xdg_dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(xdg_dir != NULL);

    const char *prev_xdg = getenv("XDG_DATA_HOME");
    char *saved_xdg = prev_xdg ? strdup(prev_xdg) : NULL;
    ASSERT_TRUE(setenv("XDG_DATA_HOME", xdg_dir, 1) == 0);

    char resolved[4096];
    ASSERT_TRUE(db_default_vault_path(resolved, sizeof(resolved)));
    char expected_dir[512];
    snprintf(expected_dir, sizeof(expected_dir), "%s/cpass", xdg_dir);
    char expected_file[1024];
    snprintf(expected_file, sizeof(expected_file), "%s/vault.db", expected_dir);
    ASSERT_TRUE(strcmp(resolved, expected_file) == 0);

    struct stat st;
    ASSERT_TRUE(stat(expected_dir, &st) == 0 && (st.st_mode & 0777) == 0700);

    if (saved_xdg) {
        setenv("XDG_DATA_HOME", saved_xdg, 1);
        free(saved_xdg);
    } else {
        unsetenv("XDG_DATA_HOME");
    }
    rmdir(expected_dir);
    rmdir(xdg_dir);

    /* Clipboard gracefully declines when display vars are unset */
    const char *prev_disp = getenv("DISPLAY");
    const char *prev_wl = getenv("WAYLAND_DISPLAY");
    char *saved_disp = prev_disp ? strdup(prev_disp) : NULL;
    char *saved_wl = prev_wl ? strdup(prev_wl) : NULL;
    unsetenv("DISPLAY");
    unsetenv("WAYLAND_DISPLAY");
    ASSERT_TRUE(!clipboard_available());
    ASSERT_TRUE(!clipboard_copy_secret("secret"));
    clipboard_reap_cleaner(false);
    if (saved_disp) {
        setenv("DISPLAY", saved_disp, 1);
        free(saved_disp);
    }
    if (saved_wl) {
        setenv("WAYLAND_DISPLAY", saved_wl, 1);
        free(saved_wl);
    }

    printf("PASS: test_core_helpers\n");
}

static void test_totp_rfc6238_and_parsing(void) {
    /* RFC 6238 Appendix B test vectors (8 digits, period 30) */
    static const int64_t times[] = {
        59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000LL
    };
    static const uint32_t expected_rem[] = {
        1U, 1U, 29U, 30U, 10U, 10U
    };
    static const char *sha1_expected[] = {
        "94287082", "07081804", "14050471", "89005924", "69279037", "65353130"
    };
    static const char *sha256_expected[] = {
        "46119246", "68084774", "67062674", "91819424", "90698825", "77737706"
    };
    static const char *sha512_expected[] = {
        "90693936", "25091201", "99943326", "93441116", "38618901", "47863826"
    };

    const char *spec_sha1 =
    "otpauth://totp/RFC6238:sha1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30";
        const char *spec_sha256 =
        "otpauth://totp/RFC6238:sha256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA%3D%3D%3D%3D&algorithm=sha256&digits=8&period=30";
    const char *spec_sha512 =
    "otpauth://totp/RFC6238:sha512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=&algorithm=SHA512&digits=8&period=30";

        char code[16];
        uint32_t rem = 0;
        for (size_t i = 0; i < sizeof(times) / sizeof(times[0]); i++) {
            ASSERT_TRUE(totp_generate(spec_sha1, times[i], code, sizeof(code), &rem));
            ASSERT_TRUE(strcmp(code, sha1_expected[i]) == 0);
            ASSERT_TRUE(rem == expected_rem[i]);

            ASSERT_TRUE(totp_generate(spec_sha256, times[i], code, sizeof(code), &rem));
            ASSERT_TRUE(strcmp(code, sha256_expected[i]) == 0);
            ASSERT_TRUE(rem == expected_rem[i]);

            ASSERT_TRUE(totp_generate(spec_sha512, times[i], code, sizeof(code), &rem));
            ASSERT_TRUE(strcmp(code, sha512_expected[i]) == 0);
            ASSERT_TRUE(rem == expected_rem[i]);
        }

        /* Base32 edge cases: lowercase, spaces, hyphens, optional padding */
        char c1[16], c2[16];
        ASSERT_TRUE(totp_generate("JBSWY3DPEHPK3PXP", 1700000000, c1, sizeof(c1), &rem));
        ASSERT_TRUE(totp_generate("jbsw y3dp-ehpk 3pxp", 1700000000, c2, sizeof(c2), &rem));
        ASSERT_TRUE(strcmp(c1, c2) == 0 && strlen(c1) == 6U);

        /* Unpadded vs padded Base32 */
        ASSERT_TRUE(totp_generate("MZXW6===", 1700000000, c1, sizeof(c1), NULL));
        ASSERT_TRUE(totp_generate("mzxw6", 1700000000, c2, sizeof(c2), NULL));
        ASSERT_TRUE(strcmp(c1, c2) == 0);

        /* Normalization */
        char norm[MAX_TOTP_LEN];
        ASSERT_TRUE(totp_normalize_spec("otpauth://totp/GitHub:u?secret=jbsw-y3dp%20ehpk3pxp&issuer=GitHub", norm, sizeof(norm)));
        ASSERT_TRUE(strcmp(norm, "JBSWY3DPEHPK3PXP") == 0);

        ASSERT_TRUE(totp_normalize_spec("otpauth://totp/Work:u?secret=mzxw6===&algorithm=sha256&digits=8&period=60", norm, sizeof(norm)));
        ASSERT_TRUE(strcmp(norm, "otpauth://totp/?secret=MZXW6&algorithm=SHA256&digits=8&period=60") == 0);

        /* Invalid spec rejection */
        ASSERT_TRUE(!totp_validate_spec(NULL));
        ASSERT_TRUE(!totp_validate_spec(""));
        ASSERT_TRUE(!totp_validate_spec("   ---==="));
        ASSERT_TRUE(!totp_validate_spec("0189ABCD"));
        ASSERT_TRUE(!totp_validate_spec("MZXW=6=="));
        ASSERT_TRUE(!totp_validate_spec("MZXW6=="));
        ASSERT_TRUE(!totp_validate_spec("A"));
        ASSERT_TRUE(!totp_validate_spec("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP"));
        ASSERT_TRUE(!totp_validate_spec("otpauth://totp/Test?issuer=NoSecret"));
        ASSERT_TRUE(!totp_validate_spec("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=7"));
        ASSERT_TRUE(!totp_validate_spec("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=14"));
        ASSERT_TRUE(!totp_validate_spec("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=121"));
        ASSERT_TRUE(!totp_validate_spec("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5"));
        ASSERT_TRUE(!totp_generate("JBSWY3DPEHPK3PXP", -1, c1, sizeof(c1), NULL));
        ASSERT_TRUE(!totp_generate("JBSWY3DPEHPK3PXP", 59, c1, 6U, NULL));

        printf("PASS: test_totp_rfc6238_and_parsing\n");
}

static void test_totp_vault_backward_compat(void) {
    sqlite3 *db = NULL;
    ASSERT_TRUE(db_open(":memory:", &db));

    uint8_t dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(db, "totp-vault-pass", dek));

    /* Entry 1 without TOTP -> packs 2-field secret_blob */
    VaultEntry e1;
    memset(&e1, 0, sizeof(e1));
    snprintf(e1.title, sizeof(e1.title), "LegacyStyle");
    snprintf(e1.username, sizeof(e1.username), "user1");
    snprintf(e1.password, sizeof(e1.password), "pw1");
    snprintf(e1.notes, sizeof(e1.notes), "n1");
    int64_t id1 = 0;
    ASSERT_TRUE(db_add_entry(db, dek, &e1, &id1));

    /* Verify raw secret_blob plaintext is strictly 2 fields: 4+3 + 4+2 = 13 bytes */
    BlobCopy raw_sec1 = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id1);
    ASSERT_TRUE(raw_sec1.len == VAULT_NONCE_LEN + VAULT_MAC_LEN + 13U);

    VaultEntry got;
    ASSERT_TRUE(db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(strcmp(got.password, "pw1") == 0);
    ASSERT_TRUE(strcmp(got.notes, "n1") == 0);
    ASSERT_TRUE(got.totp[0] == '\0');
    crypto_wipe(&got, sizeof(got));

    /* Corrupt/trailing garbage on 2-field secret_blob (append 1 extra byte inside plaintext) */
    BlobCopy uuid1 = read_blob_col(db, "SELECT entry_uuid FROM entries WHERE id = ?;", id1);
    uint8_t aad1[32];
    memcpy(aad1, "CPASS_V3_SECRET", 15U);
    memcpy(aad1 + 15U, uuid1.data, 16U);
    uint8_t *old_pt = NULL;
    size_t old_pt_len = 0;
    ASSERT_TRUE(crypto_decrypt(dek, raw_sec1.data, raw_sec1.len, aad1, 31U, &old_pt, &old_pt_len));
    ASSERT_TRUE(old_pt_len == 13U);

    uint8_t bad_pt[14];
    memcpy(bad_pt, old_pt, 13U);
    bad_pt[13] = 0x42U;
    sodium_free(old_pt);

    uint8_t *bad_blob = NULL;
    size_t bad_blob_len = 0;
    ASSERT_TRUE(crypto_encrypt(dek, bad_pt, sizeof(bad_pt), aad1, 31U, &bad_blob, &bad_blob_len));
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, bad_blob, bad_blob_len);
    ASSERT_TRUE(!db_get_entry(db, dek, id1, &got));
    free(bad_blob);

    /* Restore valid 2-field blob */
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, raw_sec1.data, raw_sec1.len);
    free(raw_sec1.data);
    free(uuid1.data);

    /* Entry 2 with TOTP -> 3-field secret_blob; kept strictly out of meta_blob */
    VaultEntry e2;
    memset(&e2, 0, sizeof(e2));
    snprintf(e2.title, sizeof(e2.title), "GitHub2FA");
    snprintf(e2.username, sizeof(e2.username), "dev");
    snprintf(e2.password, sizeof(e2.password), "pw2");
    snprintf(e2.notes, sizeof(e2.notes), "recovery");
    snprintf(e2.totp, sizeof(e2.totp), "JBSWY3DPEHPK3PXP");
    int64_t id2 = 0;
    ASSERT_TRUE(db_add_entry(db, dek, &e2, &id2));

    VaultSummary *list = NULL;
    size_t count = 0;
    ASSERT_TRUE(db_list_entries(db, dek, "JBSWY3DPEHPK3PXP", &list, &count));
    ASSERT_TRUE(count == 0U && list == NULL);

    ASSERT_TRUE(db_get_entry(db, dek, id2, &got));
    ASSERT_TRUE(strcmp(got.totp, "JBSWY3DPEHPK3PXP") == 0);
    crypto_wipe(&got, sizeof(got));

    /* Edit entry 1 to add TOTP, then clear it */
    e1.id = id1;
    snprintf(e1.totp, sizeof(e1.totp), "otpauth://totp/?secret=MZXW6&algorithm=SHA256&digits=8&period=60");
    bool updated = false;
    ASSERT_TRUE(db_update_entry(db, dek, &e1, &updated) && updated);
    ASSERT_TRUE(db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(strcmp(got.totp, e1.totp) == 0);
    crypto_wipe(&got, sizeof(got));

    e1.totp[0] = '\0';
    ASSERT_TRUE(db_update_entry(db, dek, &e1, &updated) && updated);
    ASSERT_TRUE(db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(got.totp[0] == '\0');
    crypto_wipe(&got, sizeof(got));

    crypto_wipe(dek, sizeof(dek));
    db_close(db);
    printf("PASS: test_totp_vault_backward_compat\n");
}

static void write_raw_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    ASSERT_TRUE(fp != NULL);
    if (len > 0) {
        ASSERT_TRUE(fwrite(data, 1U, len, fp) == len);
    }
    fclose(fp);
}

static void test_transfer_cpass_and_csv(void) {
    char dir_tmpl[] = "/tmp/cpass_xfer_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    /* Source vault with 2 entries (including TOTP) */
    sqlite3 *src_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &src_db));
    uint8_t src_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(src_db, "src-master-pass", src_dek));

    VaultEntry e1, e2;
    memset(&e1, 0, sizeof(e1));
    memset(&e2, 0, sizeof(e2));
    snprintf(e1.title, sizeof(e1.title), "GitHub");
    snprintf(e1.username, sizeof(e1.username), "alice");
    snprintf(e1.url, sizeof(e1.url), "https://github.com");
    snprintf(e1.password, sizeof(e1.password), "gh-pass-1");
    snprintf(e1.notes, sizeof(e1.notes), "work account");
    snprintf(e1.totp, sizeof(e1.totp), "JBSWY3DPEHPK3PXP");

    snprintf(e2.title, sizeof(e2.title), "Email");
    snprintf(e2.username, sizeof(e2.username), "bob@example.com");
    snprintf(e2.url, sizeof(e2.url), "https://mail.example.com");
    snprintf(e2.password, sizeof(e2.password), "mail-pass-2");

    ASSERT_TRUE(db_add_entry(src_db, src_dek, &e1, NULL));
    ASSERT_TRUE(db_add_entry(src_db, src_dek, &e2, NULL));

    char bk_path[512];
    char sym_path[512];
    char bad_path[512];
    snprintf(bk_path, sizeof(bk_path), "%s/backup.cpass", dir);
    snprintf(sym_path, sizeof(sym_path), "%s/sym.cpass", dir);
    snprintf(bad_path, sizeof(bad_path), "%s/tampered.cpass", dir);

    size_t exported = 0;
    char err[256];
    ASSERT_TRUE(transfer_export_cpass(src_db, src_dek, bk_path, "backup-secret-pw", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 2U);

    struct stat st;
    ASSERT_TRUE(stat(bk_path, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* O_EXCL must refuse overwriting existing file, and O_NOFOLLOW must refuse symlinks */
    ASSERT_TRUE(!transfer_export_cpass(src_db, src_dek, bk_path, "backup-secret-pw", &exported, err, sizeof(err)));
    ASSERT_TRUE(symlink(bk_path, sym_path) == 0);
    ASSERT_TRUE(!transfer_export_cpass(src_db, src_dek, sym_path, "backup-secret-pw", &exported, err, sizeof(err)));

    /* Destination vault for import */
    sqlite3 *dst_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &dst_db));
    uint8_t dst_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(dst_db, "dst-master-pass", dst_dek));

    /* Symlink import must be rejected via O_NOFOLLOW */
    TransferStats stats = {0, 0};
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, sym_path, "backup-secret-pw", &stats, err, sizeof(err)));

    /* Wrong backup password must be rejected */
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, bk_path, "wrong-backup-pw", &stats, err, sizeof(err)));

    /* Tampering checks on copied backup bytes */
    FILE *fp = fopen(bk_path, "rb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fseek(fp, 0, SEEK_END) == 0);
    long fsz = ftell(fp);
    ASSERT_TRUE(fsz > 52L);
    rewind(fp);
    uint8_t *bk_bytes = malloc((size_t)fsz);
    ASSERT_TRUE(bk_bytes != NULL);
    ASSERT_TRUE(fread(bk_bytes, 1U, (size_t)fsz, fp) == (size_t)fsz);
    fclose(fp);

    /* Magic tamper */
    bk_bytes[0] ^= 0x01U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[0] ^= 0x01U;

    /* Header AAD tamper (entry_count byte) */
    bk_bytes[48] ^= 0x01U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[48] ^= 0x01U;

    /* KDF opslimit below floor */
    uint8_t saved_ops = bk_bytes[16];
    bk_bytes[16] = 1U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[16] = saved_ops;

    /* Ciphertext/MAC bit-flip and truncation */
    bk_bytes[(size_t)fsz - 1U] ^= 0x80U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[(size_t)fsz - 1U] ^= 0x80U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz - 1U);
    ASSERT_TRUE(!transfer_import_cpass(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    free(bk_bytes);

    /* Valid import round-trip */
    ASSERT_TRUE(transfer_import_cpass(dst_db, dst_dek, bk_path, "backup-secret-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 2U && stats.skipped == 0U);

    /* Re-importing same backup skips exact duplicates */
    ASSERT_TRUE(transfer_import_cpass(dst_db, dst_dek, bk_path, "backup-secret-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 2U);

    VaultSummary *list = NULL;
    size_t count = 0;
    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, NULL, &list, &count) && count == 2U);
    int64_t gh_id = 0;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(list[i].title, "GitHub") == 0) {
            gh_id = list[i].id;
        }
    }
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    ASSERT_TRUE(gh_id > 0);

    VaultEntry got;
    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, gh_id, &got));
    ASSERT_TRUE(strcmp(got.password, "gh-pass-1") == 0);
    ASSERT_TRUE(strcmp(got.totp, "JBSWY3DPEHPK3PXP") == 0);
    crypto_wipe(&got, sizeof(got));

    /* CSV Import: Bitwarden (UTF-8 BOM, CRLF, quoted commas, escaped quotes, multiline notes, TOTP) */
    char csv_path[512];
    snprintf(csv_path, sizeof(csv_path), "%s/import.csv", dir);
    const char bw_csv[] =
    "\xEF\xBB\xBF"
    "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n"
    "Work,0,login,\"ACME, Inc\",\"Line1\r\nHe said \"\"hi\"\"\",,0,https://acme.example,bwuser,bwpass,otpauth://totp/ACME?secret=mzxw6===\r\n"
    "Work,0,login,\"\",skipped-no-url,,0,,nouser,nopass,\r\n";
    write_raw_file(csv_path, bw_csv, sizeof(bw_csv) - 1U);
    ASSERT_TRUE(transfer_import_csv(dst_db, dst_dek, csv_path, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 1U);

    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, "ACME, Inc", &list, &count) && count == 1U);
    int64_t acme_id = list[0].id;
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, acme_id, &got));
    ASSERT_TRUE(strcmp(got.notes, "Line1 He said \"hi\"") == 0);
    ASSERT_TRUE(strcmp(got.totp, "MZXW6") == 0);
    crypto_wipe(&got, sizeof(got));

    /* CSV Import: Firefox (empty title falls back to URL hostname) */
    const char ff_csv[] =
    "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n"
    "\"https://user@portal.example.org:8443/login\",\"ffuser\",\"ffpass\",\"\",\"\",\"1\"\n"
    "\"http://[::1]:8080/\",\"v6user\",\"v6pass\",\"\",\"\",\"2\"\n";
    write_raw_file(csv_path, ff_csv, sizeof(ff_csv) - 1U);
    ASSERT_TRUE(transfer_import_csv(dst_db, dst_dek, csv_path, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 2U && stats.skipped == 0U);

    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, "portal.example.org", &list, &count) && count == 1U);
    ASSERT_TRUE(strcmp(list[0].title, "portal.example.org") == 0);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    /* CSV Import: KeePassXC (control-char sanitization + dedup against existing GitHub) */
    const char kp_csv[] =
    "Group,Title,Username,Password,URL,Notes,TOTP\n"
    "Root,GitHub,alice,gh-pass-1,https://github.com,dup,JBSWY3DPEHPK3PXP\n"
    "Root,Esc\x1b[31mTest,kpuser,kppass,https://kp.example,bad\x1b[0mnote,\n";
    write_raw_file(csv_path, kp_csv, sizeof(kp_csv) - 1U);
    ASSERT_TRUE(transfer_import_csv(dst_db, dst_dek, csv_path, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 1U);

    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, "Esc[31mTest", &list, &count) && count == 1U);
    int64_t kp_id = list[0].id;
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, kp_id, &got));
    ASSERT_TRUE(!vault_str_has_ctrl(got.title) && !vault_str_has_ctrl(got.notes));
    crypto_wipe(&got, sizeof(got));

    /* Malformed CSV rejections */
    const char bad_csv1[] = "title,username,password\n\"unclosed,a,b\n";
    write_raw_file(csv_path, bad_csv1, sizeof(bad_csv1) - 1U);
    ASSERT_TRUE(!transfer_import_csv(dst_db, dst_dek, csv_path, &stats, err, sizeof(err)));

    const char bad_csv2[] = "foo,bar,baz\n1,2,3\n";
    write_raw_file(csv_path, bad_csv2, sizeof(bad_csv2) - 1U);
    ASSERT_TRUE(!transfer_import_csv(dst_db, dst_dek, csv_path, &stats, err, sizeof(err)));

    unlink(csv_path);
    unlink(bad_path);
    unlink(sym_path);
    unlink(bk_path);
    rmdir(dir);

    crypto_wipe(src_dek, sizeof(src_dek));
    crypto_wipe(dst_dek, sizeof(dst_dek));
    db_close(src_db);
    db_close(dst_db);
    printf("PASS: test_transfer_cpass_and_csv\n");
}

static void test_session_and_runtime(void) {
    /* Signal self-pipe and read-only secret free */
    ASSERT_TRUE(cpass_signals_install(true));
    ASSERT_TRUE(cpass_signals_fd() >= 0);
    ASSERT_TRUE(cpass_signals_term_sig() == 0);
    ASSERT_TRUE(!cpass_signals_consume_winch());
    cpass_signals_drain();
    cpass_signals_cleanup();
    ASSERT_TRUE(cpass_signals_fd() == -1);

    cpass_secret_free(NULL);
    uint8_t *ro_buf = sodium_malloc(32U);
    ASSERT_TRUE(ro_buf != NULL);
    ASSERT_TRUE(sodium_mprotect_readonly(ro_buf) == 0);
    cpass_secret_free(ro_buf);

    /* File-backed CpassSession lifecycle */
    char dir_tmpl[] = "/tmp/cpass_sess_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char vault_path[512];
    char wal_path[512];
    snprintf(vault_path, sizeof(vault_path), "%s/sess.db", dir);
    snprintf(wal_path, sizeof(wal_path), "%s/sess.db-wal", dir);

    CpassSession s;
    session_init(&s, 300);
    ASSERT_TRUE(!session_is_unlocked(&s));

    bool initialized = true;
    ASSERT_TRUE(session_open(&s, vault_path, &initialized) && !initialized);

    /* Locked session must reject all authenticated operations */
    VaultSummary *list = NULL;
    size_t count = 0;
    VaultEntry e;
    memset(&e, 0, sizeof(e));
    snprintf(e.title, sizeof(e.title), "Linux");
    snprintf(e.username, sizeof(e.username), "root");
    snprintf(e.password, sizeof(e.password), "pw-initial");
    int64_t eid = 0;
    bool flag = false;

    ASSERT_TRUE(!session_list_entries(&s, NULL, &list, &count));
    ASSERT_TRUE(!session_add_entry(&s, &e, &eid));
    ASSERT_TRUE(!session_get_entry(&s, 1, &e));
    ASSERT_TRUE(!session_delete_entry(&s, 1, &flag));
    ASSERT_TRUE(!session_change_master_password(&s, "a", "b"));

    /* Create, CRUD, and rekey */
    ASSERT_TRUE(session_create(&s, "master-pass-one"));
    ASSERT_TRUE(session_is_unlocked(&s));

    ASSERT_TRUE(session_add_entry(&s, &e, &eid) && eid == 1);
    ASSERT_TRUE(session_list_entries(&s, NULL, &list, &count) && count == 1U);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    VaultEntry got;
    ASSERT_TRUE(session_get_entry(&s, eid, &got));
    ASSERT_TRUE(strcmp(got.password, "pw-initial") == 0);
    crypto_wipe(&got, sizeof(got));

    VaultSummary sum;
    ASSERT_TRUE(session_get_entry_summary(&s, eid, &sum));
    ASSERT_TRUE(strcmp(sum.title, "Linux") == 0);

    e.id = eid;
    snprintf(e.password, sizeof(e.password), "pw-updated");
    ASSERT_TRUE(session_update_entry(&s, &e, &flag) && flag);

    ASSERT_TRUE(!session_change_master_password(&s, "wrong-pass", "master-pass-two"));
    ASSERT_TRUE(session_change_master_password(&s, "master-pass-one", "master-pass-two"));

    /* Idempotent lock */
    session_lock(&s);
    session_lock(&s);
    ASSERT_TRUE(!session_is_unlocked(&s));
    ASSERT_TRUE(!session_list_entries(&s, NULL, &list, &count));

    /* Re-open and unlock with rotated password */
    ASSERT_TRUE(session_open(&s, vault_path, &initialized) && initialized);
    ASSERT_TRUE(!session_unlock(&s, "master-pass-one"));
    ASSERT_TRUE(!session_is_unlocked(&s));
    ASSERT_TRUE(session_unlock(&s, "master-pass-two"));
    ASSERT_TRUE(session_is_unlocked(&s));

    ASSERT_TRUE(session_get_entry(&s, eid, &got));
    ASSERT_TRUE(strcmp(got.password, "pw-updated") == 0);
    crypto_wipe(&got, sizeof(got));

    ASSERT_TRUE(session_delete_entry(&s, eid, &flag) && flag);
    session_lock(&s);

    /* Idle timeout auto-lock check (deterministic clock shift, no sleep) */
    session_init(&s, 1);
    ASSERT_TRUE(session_open(&s, ":memory:", &initialized) && !initialized);
    ASSERT_TRUE(session_create(&s, "timeout-pass-123"));
    ASSERT_TRUE(session_remaining_ms(&s) > 0 && !session_is_expired(&s));

    s.last_activity_ms -= INT64_C(5000);
    ASSERT_TRUE(session_remaining_ms(&s) == 0 && session_is_expired(&s));
    ASSERT_TRUE(!session_list_entries(&s, NULL, &list, &count));
    ASSERT_TRUE(!session_is_unlocked(&s));
    session_lock(&s);

    /* Disabled timeout */
    session_init(&s, 0);
    ASSERT_TRUE(session_remaining_ms(&s) == -1 && !session_is_expired(&s));

    unlink(vault_path);
    unlink(wal_path);
    rmdir(dir);
    printf("PASS: test_session_and_runtime\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_kdf_bounds();
    test_crypto_aead();
    test_vault_meta_and_kek_dek();
    test_entries_crud_and_tampering();
    test_v1_schema_no_wal_mutation_and_wal_truncate();
    test_db_open_security_rejections();
    test_core_helpers();
    test_totp_rfc6238_and_parsing();
    test_totp_vault_backward_compat();
    test_transfer_cpass_and_csv();
    test_session_and_runtime();
    printf("ALL TESTS PASSED\n");
    return 0;
}
