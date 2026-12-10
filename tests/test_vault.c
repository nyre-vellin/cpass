#define _POSIX_C_SOURCE 200809L

#include "bw_crypto.h"
#include "clipboard.h"
#include "crypto.h"
#include "db.h"
#include "pgp_sym.h"
#include "proton_crypto.h"
#include "runtime.h"
#include "sandbox.h"
#include "session.h"
#include "totp.h"
#include "transfer.h"
#include "vault.h"
#include "zip_mini.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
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
    char dir_tmpl[] = "/tmp/lockfast_test_XXXXXX";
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
    char dir_tmpl[] = "/tmp/lockfast_sec_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    /* Reject direct file in world-writable /tmp */
    sqlite3 *db = NULL;
    ASSERT_TRUE(!db_open("/tmp/lockfast_should_not_open.db", &db) && db == NULL);
    ASSERT_TRUE(access("/tmp/lockfast_should_not_open.db", F_OK) != 0);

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
    char dir_tmpl[] = "/tmp/lockfast_xdg_XXXXXX";
    char *xdg_dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(xdg_dir != NULL);

    const char *prev_xdg = getenv("XDG_DATA_HOME");
    char *saved_xdg = prev_xdg ? strdup(prev_xdg) : NULL;
    ASSERT_TRUE(setenv("XDG_DATA_HOME", xdg_dir, 1) == 0);

    char resolved[4096];
    ASSERT_TRUE(db_default_vault_path(resolved, sizeof(resolved)));
    char expected_dir[512];
    snprintf(expected_dir, sizeof(expected_dir), "%s/lockfast", xdg_dir);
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
    uint8_t aad1[34];
    memcpy(aad1, "LOCKFAST_V3_SECRET", 18U);
    memcpy(aad1 + 18U, uuid1.data, 16U);
    uint8_t *old_pt = NULL;
    size_t old_pt_len = 0;
    ASSERT_TRUE(crypto_decrypt(dek, raw_sec1.data, raw_sec1.len, aad1, 34U, &old_pt, &old_pt_len));
    ASSERT_TRUE(old_pt_len == 13U);

    uint8_t bad_pt[14];
    memcpy(bad_pt, old_pt, 13U);
    bad_pt[13] = 0x42U;
    sodium_free(old_pt);

    uint8_t *bad_blob = NULL;
    size_t bad_blob_len = 0;
    ASSERT_TRUE(crypto_encrypt(dek, bad_pt, sizeof(bad_pt), aad1, 34U, &bad_blob, &bad_blob_len));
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

static void test_transfer_lockfast_and_csv(void) {
    char dir_tmpl[] = "/tmp/lockfast_xfer_XXXXXX";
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
    snprintf(bk_path, sizeof(bk_path), "%s/backup.lockfast", dir);
    snprintf(sym_path, sizeof(sym_path), "%s/sym.lockfast", dir);
    snprintf(bad_path, sizeof(bad_path), "%s/tampered.lockfast", dir);

    size_t exported = 0;
    char err[256];
    ASSERT_TRUE(transfer_export_lockfast(src_db, src_dek, bk_path, "backup-secret-pw", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 2U);

    struct stat st;
    ASSERT_TRUE(stat(bk_path, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* O_EXCL must refuse overwriting existing file, and O_NOFOLLOW must refuse symlinks */
    ASSERT_TRUE(!transfer_export_lockfast(src_db, src_dek, bk_path, "backup-secret-pw", &exported, err, sizeof(err)));
    ASSERT_TRUE(symlink(bk_path, sym_path) == 0);
    ASSERT_TRUE(!transfer_export_lockfast(src_db, src_dek, sym_path, "backup-secret-pw", &exported, err, sizeof(err)));

    /* Destination vault for import */
    sqlite3 *dst_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &dst_db));
    uint8_t dst_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(dst_db, "dst-master-pass", dst_dek));

    /* Symlink import must be rejected via O_NOFOLLOW */
    TransferStats stats = {0, 0};
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, sym_path, "backup-secret-pw", &stats, err, sizeof(err)));

    /* Wrong backup password must be rejected */
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, bk_path, "wrong-backup-pw", &stats, err, sizeof(err)));

    /* Tampering checks on copied backup bytes */
    FILE *fp = fopen(bk_path, "rb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fseek(fp, 0, SEEK_END) == 0);
    long fsz = ftell(fp);
    ASSERT_TRUE(fsz > 55L);
    rewind(fp);
    uint8_t *bk_bytes = malloc((size_t)fsz);
    ASSERT_TRUE(bk_bytes != NULL);
    ASSERT_TRUE(fread(bk_bytes, 1U, (size_t)fsz, fp) == (size_t)fsz);
    fclose(fp);

    /* Magic tamper */
    bk_bytes[0] ^= 0x01U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[0] ^= 0x01U;

    /* Header AAD tamper (entry_count byte) */
    bk_bytes[51] ^= 0x01U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[51] ^= 0x01U;

    /* KDF opslimit below floor */
    uint8_t saved_ops = bk_bytes[19];
    bk_bytes[19] = 1U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[19] = saved_ops;

    /* Ciphertext/MAC bit-flip and truncation */
    bk_bytes[(size_t)fsz - 1U] ^= 0x80U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz);
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    bk_bytes[(size_t)fsz - 1U] ^= 0x80U;
    write_raw_file(bad_path, bk_bytes, (size_t)fsz - 1U);
    ASSERT_TRUE(!transfer_import_lockfast(dst_db, dst_dek, bad_path, "backup-secret-pw", &stats, err, sizeof(err)));
    free(bk_bytes);

    /* Valid import round-trip */
    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk_path, "backup-secret-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 2U && stats.skipped == 0U);

    /* Re-importing same backup skips exact duplicates */
    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk_path, "backup-secret-pw", &stats, err, sizeof(err)));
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
    printf("PASS: test_transfer_lockfast_and_csv\n");
}

static void test_session_and_runtime(void) {
    /* Signal self-pipe and read-only secret free */
    ASSERT_TRUE(lockfast_signals_install(true));
    ASSERT_TRUE(lockfast_signals_fd() >= 0);
    ASSERT_TRUE(lockfast_signals_term_sig() == 0);
    ASSERT_TRUE(!lockfast_signals_consume_winch());
    lockfast_signals_drain();
    lockfast_signals_cleanup();
    ASSERT_TRUE(lockfast_signals_fd() == -1);

    lockfast_secret_free(NULL);
    uint8_t *ro_buf = sodium_malloc(32U);
    ASSERT_TRUE(ro_buf != NULL);
    ASSERT_TRUE(sodium_mprotect_readonly(ro_buf) == 0);
    lockfast_secret_free(ro_buf);

    /* File-backed LockfastSession lifecycle */
    char dir_tmpl[] = "/tmp/lockfast_sess_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char vault_path[512];
    char wal_path[512];
    snprintf(vault_path, sizeof(vault_path), "%s/sess.db", dir);
    snprintf(wal_path, sizeof(wal_path), "%s/sess.db-wal", dir);

    LockfastSession s;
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

static void write_le32_test(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t read_le32_test(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void write_le64_test(uint8_t *dst, uint64_t v) {
    for (size_t i = 0; i < 8U; i++) {
        dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static size_t append_lp_str_test(uint8_t *dst, size_t cap, size_t off, const char *s) {
    size_t len = strlen(s);
    ASSERT_TRUE(4U + len <= cap - off);
    write_le32_test(dst + off, (uint32_t)len);
    off += 4U;
    if (len > 0) {
        memcpy(dst + off, s, len);
        off += len;
    }
    return off;
}

static void assert_passkey_equal(const VaultPasskey *a, const VaultPasskey *b) {
    ASSERT_TRUE(a->present == b->present);
    ASSERT_TRUE(strcmp(a->credential_id, b->credential_id) == 0);
    ASSERT_TRUE(strcmp(a->key_type, b->key_type) == 0);
    ASSERT_TRUE(strcmp(a->key_algorithm, b->key_algorithm) == 0);
    ASSERT_TRUE(strcmp(a->key_curve, b->key_curve) == 0);
    ASSERT_TRUE(strcmp(a->key_value, b->key_value) == 0);
    ASSERT_TRUE(strcmp(a->rp_id, b->rp_id) == 0);
    ASSERT_TRUE(strcmp(a->user_handle, b->user_handle) == 0);
    ASSERT_TRUE(strcmp(a->user_name, b->user_name) == 0);
    ASSERT_TRUE(strcmp(a->counter, b->counter) == 0);
    ASSERT_TRUE(strcmp(a->rp_name, b->rp_name) == 0);
    ASSERT_TRUE(strcmp(a->user_display_name, b->user_display_name) == 0);
    ASSERT_TRUE(strcmp(a->discoverable, b->discoverable) == 0);
    ASSERT_TRUE(strcmp(a->creation_date, b->creation_date) == 0);
}

static void assert_entry_get_fails_and_wipes(sqlite3 *db, const uint8_t dek[VAULT_KEY_LEN], int64_t id) {
    VaultEntry got;
    memset(&got, 0xAA, sizeof(got));
    ASSERT_TRUE(!db_get_entry(db, dek, id, &got));
    const uint8_t *raw = (const uint8_t *)&got;
    for (size_t i = 0; i < sizeof(got); i++) {
        ASSERT_TRUE(raw[i] == 0U);
    }
}

static void fill_sample_passkey(VaultPasskey *pk, const char *cred, const char *rp_id, const char *key_val) {
    memset(pk, 0, sizeof(*pk));
    pk->present = true;
    snprintf(pk->credential_id, sizeof(pk->credential_id), "%s", cred);
    snprintf(pk->key_type, sizeof(pk->key_type), "EC");
    snprintf(pk->key_algorithm, sizeof(pk->key_algorithm), "-7");
    snprintf(pk->key_curve, sizeof(pk->key_curve), "P-256");
    snprintf(pk->key_value, sizeof(pk->key_value), "%s", key_val);
    snprintf(pk->rp_id, sizeof(pk->rp_id), "%s", rp_id);
    snprintf(pk->user_handle, sizeof(pk->user_handle), "dXNlci1oYW5kbGUtMQ");
    snprintf(pk->user_name, sizeof(pk->user_name), "alice@example.com");
    snprintf(pk->counter, sizeof(pk->counter), "17");
    snprintf(pk->rp_name, sizeof(pk->rp_name), "Example Service");
    snprintf(pk->user_display_name, sizeof(pk->user_display_name), "Alice Example");
    snprintf(pk->discoverable, sizeof(pk->discoverable), "true");
    snprintf(pk->creation_date, sizeof(pk->creation_date), "2026-06-01T09:30:00Z");
}

static void test_passkey_storage_and_backup(void) {
    /* Direct validation checks */
    ASSERT_TRUE(!vault_passkey_is_valid(NULL));

    VaultPasskey pk;
    memset(&pk, 0, sizeof(pk));
    ASSERT_TRUE(vault_passkey_is_valid(&pk)); /* !present => valid */

    fill_sample_passkey(&pk, "cred-valid-1", "auth.secret-rp.internal", "MIGH-PRIVATE-KEY-MATERIAL-1");
    ASSERT_TRUE(vault_passkey_is_valid(&pk));

    pk.credential_id[0] = '\0';
    ASSERT_TRUE(!vault_passkey_is_valid(&pk));
    fill_sample_passkey(&pk, "cred-valid-1", "auth.secret-rp.internal", "MIGH-PRIVATE-KEY-MATERIAL-1");
    pk.key_value[0] = '\0';
    ASSERT_TRUE(!vault_passkey_is_valid(&pk));
    fill_sample_passkey(&pk, "cred-valid-1", "auth.secret-rp.internal", "MIGH-PRIVATE-KEY-MATERIAL-1");
    pk.rp_id[0] = '\0';
    ASSERT_TRUE(!vault_passkey_is_valid(&pk));

    fill_sample_passkey(&pk, "cred-valid-1", "auth.secret-rp.internal", "MIGH-PRIVATE-KEY-MATERIAL-1");
    pk.user_name[2] = '\x1b';
    ASSERT_TRUE(!vault_passkey_is_valid(&pk));

    fill_sample_passkey(&pk, "cred-valid-1", "auth.secret-rp.internal", "MIGH-PRIVATE-KEY-MATERIAL-1");
    memset(pk.rp_name, 'A', sizeof(pk.rp_name)); /* missing NUL */
    ASSERT_TRUE(!vault_passkey_is_valid(&pk));

    sqlite3 *db = NULL;
    ASSERT_TRUE(db_open(":memory:", &db));
    uint8_t dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(db, "passkey-vault-pass", dek));

    /* Reject invalid passkey on db_add_entry */
    VaultEntry invalid_entry;
    memset(&invalid_entry, 0, sizeof(invalid_entry));
    snprintf(invalid_entry.title, sizeof(invalid_entry.title), "BrokenPK");
    invalid_entry.passkey.present = true;
    snprintf(invalid_entry.passkey.credential_id, sizeof(invalid_entry.passkey.credential_id), "only-cred");
    ASSERT_TRUE(!db_add_entry(db, dek, &invalid_entry, NULL));

    /* (a) Passkey + password + TOTP */
    VaultEntry e1;
    memset(&e1, 0, sizeof(e1));
    snprintf(e1.title, sizeof(e1.title), "PortalFull");
    snprintf(e1.username, sizeof(e1.username), "alice");
    snprintf(e1.url, sizeof(e1.url), "https://portal.example");
    snprintf(e1.password, sizeof(e1.password), "portal-pw-123");
    snprintf(e1.notes, sizeof(e1.notes), "with passkey and totp");
    snprintf(e1.totp, sizeof(e1.totp), "JBSWY3DPEHPK3PXP");
    fill_sample_passkey(&e1.passkey,
                        "Y3JlZC1mdWxsLTE",
                        "auth.secret-rp.internal",
                        "PRIVATE-KEY-ECDSA-P256-FULL-ENTRY");

    int64_t id1 = 0;
    ASSERT_TRUE(db_add_entry(db, dek, &e1, &id1) && id1 > 0);

    /* (b) Passkey-only entry with empty password and empty TOTP */
    VaultEntry e2;
    memset(&e2, 0, sizeof(e2));
    snprintf(e2.title, sizeof(e2.title), "PasskeyOnly");
    snprintf(e2.username, sizeof(e2.username), "pkuser");
    snprintf(e2.url, sizeof(e2.url), "https://pkonly.example");
    fill_sample_passkey(&e2.passkey,
                        "Y3JlZC1vbmx5LTI",
                        "only.rp-internal.example",
                        "PRIVATE-KEY-ED25519-ONLY-ENTRY");
    snprintf(e2.passkey.key_algorithm, sizeof(e2.passkey.key_algorithm), "-8");
    snprintf(e2.passkey.key_curve, sizeof(e2.passkey.key_curve), "Ed25519");
    snprintf(e2.passkey.counter, sizeof(e2.passkey.counter), "0");

    int64_t id2 = 0;
    ASSERT_TRUE(db_add_entry(db, dek, &e2, &id2) && id2 > 0);

    VaultEntry got;
    ASSERT_TRUE(db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(strcmp(got.password, e1.password) == 0);
    ASSERT_TRUE(strcmp(got.notes, e1.notes) == 0);
    ASSERT_TRUE(strcmp(got.totp, e1.totp) == 0);
    assert_passkey_equal(&got.passkey, &e1.passkey);
    crypto_wipe(&got, sizeof(got));

    ASSERT_TRUE(db_get_entry(db, dek, id2, &got));
    ASSERT_TRUE(got.password[0] == '\0');
    ASSERT_TRUE(got.notes[0] == '\0');
    ASSERT_TRUE(got.totp[0] == '\0');
    assert_passkey_equal(&got.passkey, &e2.passkey);
    crypto_wipe(&got, sizeof(got));

    /* Metadata separation: db_list_entries must never match key_value or rp_id */
    VaultSummary *list = NULL;
    size_t count = 0;
    ASSERT_TRUE(db_list_entries(db, dek, "PRIVATE-KEY-ECDSA-P256-FULL-ENTRY", &list, &count));
    ASSERT_TRUE(count == 0U && list == NULL);
    ASSERT_TRUE(db_list_entries(db, dek, "auth.secret-rp.internal", &list, &count));
    ASSERT_TRUE(count == 0U && list == NULL);
    ASSERT_TRUE(db_list_entries(db, dek, "only.rp-internal.example", &list, &count));
    ASSERT_TRUE(count == 0U && list == NULL);
    ASSERT_TRUE(db_list_entries(db, dek, "PortalFull", &list, &count));
    ASSERT_TRUE(count == 1U && list[0].id == id1);
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);

    /* Corrupting / truncating 4-field secret_blob fails cleanly and wipes output */
    BlobCopy raw_sec1 = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id1);
    BlobCopy uuid1 = read_blob_col(db, "SELECT entry_uuid FROM entries WHERE id = ?;", id1);
    uint8_t aad1[34];
    memcpy(aad1, "LOCKFAST_V3_SECRET", 18U);
    memcpy(aad1 + 18U, uuid1.data, 16U);

    uint8_t *pt1 = NULL;
    size_t pt1_len = 0;
    ASSERT_TRUE(crypto_decrypt(dek, raw_sec1.data, raw_sec1.len, aad1, 34U, &pt1, &pt1_len));
    ASSERT_TRUE(pt1_len > 20U);

    /* Case 1: trailing byte after 4th field */
    uint8_t *bad_pt = malloc(pt1_len + 1U);
    ASSERT_TRUE(bad_pt != NULL);
    memcpy(bad_pt, pt1, pt1_len);
    bad_pt[pt1_len] = 0x55U;
    uint8_t *bad_blob = NULL;
    size_t bad_blob_len = 0;
    ASSERT_TRUE(crypto_encrypt(dek, bad_pt, pt1_len + 1U, aad1, 34U, &bad_blob, &bad_blob_len));
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, bad_blob, bad_blob_len);
    assert_entry_get_fails_and_wipes(db, dek, id1);
    free(bad_blob);

    /* Case 2: truncated plaintext inside 4th field sub-blob */
    ASSERT_TRUE(crypto_encrypt(dek, pt1, pt1_len - 5U, aad1, 34U, &bad_blob, &bad_blob_len));
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, bad_blob, bad_blob_len);
    assert_entry_get_fails_and_wipes(db, dek, id1);
    free(bad_blob);

    /* Case 3: trailing byte inside passkey sub-blob (sub_len bumped by 1) */
    size_t sub_len_off = 0;
    for (size_t fld = 0; fld < 3U; fld++) {
        uint32_t flen = read_le32_test(pt1 + sub_len_off);
        sub_len_off += 4U + (size_t)flen;
    }
    uint32_t orig_sub_len = read_le32_test(pt1 + sub_len_off);
    memcpy(bad_pt, pt1, pt1_len);
    write_le32_test(bad_pt + sub_len_off, orig_sub_len + 1U);
    bad_pt[pt1_len] = 0x77U;
    ASSERT_TRUE(crypto_encrypt(dek, bad_pt, pt1_len + 1U, aad1, 34U, &bad_blob, &bad_blob_len));
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, bad_blob, bad_blob_len);
    assert_entry_get_fails_and_wipes(db, dek, id1);
    free(bad_blob);

    /* Case 4: embedded NUL inside passkey sub-blob */
    memcpy(bad_pt, pt1, pt1_len);
    bad_pt[sub_len_off + 4U + 4U] = '\0'; /* corrupt first byte of credential_id */
    ASSERT_TRUE(crypto_encrypt(dek, bad_pt, pt1_len, aad1, 34U, &bad_blob, &bad_blob_len));
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, bad_blob, bad_blob_len);
    assert_entry_get_fails_and_wipes(db, dek, id1);
    free(bad_blob);
    free(bad_pt);
    sodium_free(pt1);

    /* Case 5: truncated AEAD blob */
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, raw_sec1.data, raw_sec1.len - 2U);
    assert_entry_get_fails_and_wipes(db, dek, id1);

    /* Restore valid secret_blob */
    write_blob_col(db, "UPDATE entries SET secret_blob = ? WHERE id = ?;", id1, raw_sec1.data, raw_sec1.len);
    free(raw_sec1.data);
    free(uuid1.data);

    /* db_update_entry preserves passkeys and rotates nonces */
    BlobCopy before_meta = read_blob_col(db, "SELECT meta_blob FROM entries WHERE id = ?;", id1);
    BlobCopy before_sec = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id1);

    e1.id = id1;
    snprintf(e1.password, sizeof(e1.password), "portal-pw-rotated");
    snprintf(e1.notes, sizeof(e1.notes), "updated login");
    bool updated = false;
    ASSERT_TRUE(db_update_entry(db, dek, &e1, &updated) && updated);

    BlobCopy after_meta = read_blob_col(db, "SELECT meta_blob FROM entries WHERE id = ?;", id1);
    BlobCopy after_sec = read_blob_col(db, "SELECT secret_blob FROM entries WHERE id = ?;", id1);
    ASSERT_TRUE(memcmp(before_meta.data, after_meta.data, VAULT_NONCE_LEN) != 0);
    ASSERT_TRUE(memcmp(before_sec.data, after_sec.data, VAULT_NONCE_LEN) != 0);
    free(before_meta.data);
    free(before_sec.data);
    free(after_meta.data);
    free(after_sec.data);

    ASSERT_TRUE(db_get_entry(db, dek, id1, &got));
    ASSERT_TRUE(strcmp(got.password, "portal-pw-rotated") == 0);
    ASSERT_TRUE(strcmp(got.notes, "updated login") == 0);
    assert_passkey_equal(&got.passkey, &e1.passkey);
    crypto_wipe(&got, sizeof(got));

    /* LOCKFASTBK2 export + import + dedup + LOCKFASTBK1 backward compatibility */
    char dir_tmpl[] = "/tmp/lockfast_pkbk_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char bk2_path[512];
    char bk2_upg_path[512];
    char bk1_path[512];
    snprintf(bk2_path, sizeof(bk2_path), "%s/pk_v2.lockfast", dir);
    snprintf(bk2_upg_path, sizeof(bk2_upg_path), "%s/pk_upgrade.lockfast", dir);
    snprintf(bk1_path, sizeof(bk1_path), "%s/legacy_v1.lockfast", dir);

    size_t exported = 0;
    char err[256];
    ASSERT_TRUE(transfer_export_lockfast(db, dek, bk2_path, "pk-backup-pw", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 2U);

    /* Verify LOCKFASTBK3 magic header */
    uint8_t magic_hdr[11];
    FILE *fp = fopen(bk2_path, "rb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fread(magic_hdr, 1U, sizeof(magic_hdr), fp) == sizeof(magic_hdr));
    fclose(fp);
    ASSERT_TRUE(memcmp(magic_hdr, "LOCKFASTBK3", 11U) == 0);

    sqlite3 *dst_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &dst_db));
    uint8_t dst_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(dst_db, "dst-pk-master", dst_dek));

    TransferStats stats = {0, 0};
    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk2_path, "pk-backup-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 2U && stats.skipped == 0U);

    /* Re-importing skips exact passkey duplicates */
    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk2_path, "pk-backup-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 2U);

    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, NULL, &list, &count) && count == 2U);
    int64_t dst_id1 = 0, dst_id2 = 0;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(list[i].title, "PortalFull") == 0) {
            dst_id1 = list[i].id;
        } else if (strcmp(list[i].title, "PasskeyOnly") == 0) {
            dst_id2 = list[i].id;
        }
    }
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    ASSERT_TRUE(dst_id1 > 0 && dst_id2 > 0);

    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, dst_id1, &got));
    ASSERT_TRUE(strcmp(got.password, e1.password) == 0);
    ASSERT_TRUE(strcmp(got.totp, e1.totp) == 0);
    assert_passkey_equal(&got.passkey, &e1.passkey);
    crypto_wipe(&got, sizeof(got));

    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, dst_id2, &got));
    ASSERT_TRUE(got.password[0] == '\0' && got.totp[0] == '\0');
    assert_passkey_equal(&got.passkey, &e2.passkey);
    crypto_wipe(&got, sizeof(got));

    /* Importing a backup that adds a passkey to an existing login does NOT skip as duplicate */
    VaultEntry existing_login;
    memset(&existing_login, 0, sizeof(existing_login));
    snprintf(existing_login.title, sizeof(existing_login.title), "UpgradeMe");
    snprintf(existing_login.username, sizeof(existing_login.username), "bob");
    snprintf(existing_login.url, sizeof(existing_login.url), "https://upgrade.example");
    snprintf(existing_login.password, sizeof(existing_login.password), "bob-pw");
    ASSERT_TRUE(db_add_entry(dst_db, dst_dek, &existing_login, NULL));

    sqlite3 *upg_src_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &upg_src_db));
    uint8_t upg_src_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(upg_src_db, "upg-src-pw", upg_src_dek));
    fill_sample_passkey(&existing_login.passkey,
                        "Y3JlZC11cGdyYWRl",
                        "upgrade.example",
                        "PRIVATE-KEY-UPGRADE");
    ASSERT_TRUE(db_add_entry(upg_src_db, upg_src_dek, &existing_login, NULL));
    ASSERT_TRUE(transfer_export_lockfast(upg_src_db, upg_src_dek, bk2_upg_path, "upg-bk-pw", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);

    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk2_upg_path, "upg-bk-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk2_upg_path, "upg-bk-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 1U);

    crypto_wipe(upg_src_dek, sizeof(upg_src_dek));
    db_close(upg_src_db);

    /* Synthetic legacy LOCKFASTBK1 payload imports cleanly */
    uint8_t bk1_hdr[55];
    uint8_t bk1_salt[VAULT_SALT_LEN];
    crypto_random_salt(bk1_salt);
    size_t h_off = 0;
    memcpy(bk1_hdr + h_off, "LOCKFASTBK1", 11U);
    h_off += 11U;
    write_le32_test(bk1_hdr + h_off, 1U);
    h_off += 4U;
    write_le32_test(bk1_hdr + h_off, (uint32_t)VAULT_KDF_ALG);
    h_off += 4U;
    write_le64_test(bk1_hdr + h_off, VAULT_KDF_OPSLIMIT_MIN);
    h_off += 8U;
    write_le64_test(bk1_hdr + h_off, (uint64_t)VAULT_KDF_MEMLIMIT_MIN);
    h_off += 8U;
    memcpy(bk1_hdr + h_off, bk1_salt, VAULT_SALT_LEN);
    h_off += VAULT_SALT_LEN;
    write_le32_test(bk1_hdr + h_off, 1U);

    uint8_t bk1_pt[512];
    size_t bk1_pt_len = 0;
    bk1_pt_len = append_lp_str_test(bk1_pt, sizeof(bk1_pt), bk1_pt_len, "LegacyAccount");
    bk1_pt_len = append_lp_str_test(bk1_pt, sizeof(bk1_pt), bk1_pt_len, "legacy_user");
    bk1_pt_len = append_lp_str_test(bk1_pt, sizeof(bk1_pt), bk1_pt_len, "https://legacy.example");
    bk1_pt_len = append_lp_str_test(bk1_pt, sizeof(bk1_pt), bk1_pt_len, "legacy-secret");
    bk1_pt_len = append_lp_str_test(bk1_pt, sizeof(bk1_pt), bk1_pt_len, "from v1 backup");
    bk1_pt_len = append_lp_str_test(bk1_pt, sizeof(bk1_pt), bk1_pt_len, "JBSWY3DPEHPK3PXP");

    uint8_t bk1_key[VAULT_KEY_LEN];
    ASSERT_TRUE(crypto_derive_key("legacy-bk-pw",
                                  bk1_salt,
                                  VAULT_KDF_OPSLIMIT_MIN,
                                  VAULT_KDF_MEMLIMIT_MIN,
                                  VAULT_KDF_ALG,
                                  bk1_key));
    uint8_t *bk1_blob = NULL;
    size_t bk1_blob_len = 0;
    ASSERT_TRUE(crypto_encrypt(bk1_key, bk1_pt, bk1_pt_len, bk1_hdr, sizeof(bk1_hdr), &bk1_blob, &bk1_blob_len));
    crypto_wipe(bk1_key, sizeof(bk1_key));

    fp = fopen(bk1_path, "wb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fwrite(bk1_hdr, 1U, sizeof(bk1_hdr), fp) == sizeof(bk1_hdr));
    ASSERT_TRUE(fwrite(bk1_blob, 1U, bk1_blob_len, fp) == bk1_blob_len);
    fclose(fp);
    free(bk1_blob);

    ASSERT_TRUE(transfer_import_lockfast(dst_db, dst_dek, bk1_path, "legacy-bk-pw", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, "LegacyAccount", &list, &count) && count == 1U);
    int64_t leg_id = list[0].id;
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, leg_id, &got));
    ASSERT_TRUE(strcmp(got.username, "legacy_user") == 0);
    ASSERT_TRUE(strcmp(got.password, "legacy-secret") == 0);
    ASSERT_TRUE(strcmp(got.notes, "from v1 backup") == 0);
    ASSERT_TRUE(strcmp(got.totp, "JBSWY3DPEHPK3PXP") == 0);
    ASSERT_TRUE(!got.passkey.present);
    crypto_wipe(&got, sizeof(got));

    unlink(bk1_path);
    unlink(bk2_upg_path);
    unlink(bk2_path);
    rmdir(dir);

    crypto_wipe(dek, sizeof(dek));
    crypto_wipe(dst_dek, sizeof(dst_dek));
    db_close(db);
    db_close(dst_db);
    printf("PASS: test_passkey_storage_and_backup\n");
}

static void assert_entries_byte_equal(const VaultEntry *a, const VaultEntry *b) {
    ASSERT_TRUE(strcmp(a->title, b->title) == 0);
    ASSERT_TRUE(strcmp(a->username, b->username) == 0);
    ASSERT_TRUE(strcmp(a->url, b->url) == 0);
    ASSERT_TRUE(strcmp(a->password, b->password) == 0);
    ASSERT_TRUE(strcmp(a->notes, b->notes) == 0);
    ASSERT_TRUE(strcmp(a->totp, b->totp) == 0);
    assert_passkey_equal(&a->passkey, &b->passkey);
}

static void test_bitwarden_json_passkey_roundtrip(void) {
    char dir_tmpl[] = "/tmp/lockfast_bwjson_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char in_json[512];
    char out_json[512];
    char sym_json[512];
    char bad_json[512];
    snprintf(in_json, sizeof(in_json), "%s/bw_in.json", dir);
    snprintf(out_json, sizeof(out_json), "%s/bw_out.json", dir);
    snprintf(sym_json, sizeof(sym_json), "%s/bw_sym.json", dir);
    snprintf(bad_json, sizeof(bad_json), "%s/bw_bad.json", dir);

    /* Realistic Vaultwarden/Bitwarden unencrypted JSON with UTF-8 BOM */
    const char bw_fixture[] =
        "\xEF\xBB\xBF"
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"folders\": [{\"id\": \"f1\", \"name\": \"Personal\"}],\n"
        "  \"items\": [\n"
        "    {\n"
        "      \"id\": \"11111111-1111-4111-8111-111111111111\",\n"
        "      \"type\": 1,\n"
        "      \"name\": \"GitHub Main\",\n"
        "      \"notes\": \"Line1\\nLine2\\t\\\"quoted\\\"\\\\slash\",\n"
        "      \"login\": {\n"
        "        \"username\": \"octocat\",\n"
        "        \"password\": \"gh-pw-\\\"quote\\\"\\\\1\",\n"
        "        \"totp\": \"otpauth://totp/GitHub:octocat?secret=jbsw-y3dp-ehpk-3pxp&issuer=GitHub\",\n"
        "        \"uris\": [{\"match\": null, \"uri\": \"https://github.com/login\"}],\n"
        "        \"fido2Credentials\": [\n"
        "          {\n"
        "            \"credentialId\": \"Y3JlZC1naC1wMjU2\",\n"
        "            \"keyType\": \"public-key\",\n"
        "            \"keyAlgorithm\": \"ECDSA\",\n"
        "            \"keyCurve\": \"P-256\",\n"
        "            \"keyValue\": \"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTestPrivateKeyP256==\",\n"
        "            \"rpId\": \"github.com\",\n"
        "            \"userHandle\": \"dXNlci1vY3RvY2F0\",\n"
        "            \"userName\": \"octocat\",\n"
        "            \"counter\": \"0\",\n"
        "            \"rpName\": \"GitHub\",\n"
        "            \"userDisplayName\": \"The Octocat\",\n"
        "            \"discoverable\": \"true\",\n"
        "            \"creationDate\": \"2026-02-10T14:22:05Z\"\n"
        "          }\n"
        "        ]\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"22222222-2222-4222-8222-222222222222\",\n"
        "      \"type\": 1,\n"
        "      \"name\": \"Passkey \\uD83D\\uDD11 Vault\",\n"
        "      \"notes\": null,\n"
        "      \"login\": {\n"
        "        \"username\": null,\n"
        "        \"password\": null,\n"
        "        \"totp\": null,\n"
        "        \"uris\": [],\n"
        "        \"fido2Credentials\": [\n"
        "          {\n"
        "            \"credentialId\": \"Y3JlZC1wa29ubHktNQ\",\n"
        "            \"keyAlgorithm\": \"EdDSA\",\n"
        "            \"keyCurve\": \"Ed25519\",\n"
        "            \"keyValue\": \"MC4CAQAwBQYDK2VwBCIEINotARealKeyJustFixtureBytes123456==\",\n"
        "            \"rpId\": \"passkeys.example\",\n"
        "            \"userHandle\": \"dXNlci1way0y\",\n"
        "            \"userName\": \"pk-only-user\",\n"
        "            \"counter\": 5,\n"
        "            \"rpName\": \"Passkey Demo\",\n"
        "            \"userDisplayName\": \"PK Only\",\n"
        "            \"discoverable\": false,\n"
        "            \"creationDate\": \"2026-03-01T08:00:00Z\"\n"
        "          }\n"
        "        ]\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"33333333-3333-4333-8333-333333333333\",\n"
        "      \"type\": 1,\n"
        "      \"name\": \"MultiKey\",\n"
        "      \"login\": {\n"
        "        \"username\": \"bob\",\n"
        "        \"password\": \"bob-multi-pw\",\n"
        "        \"uris\": [{\"match\": 0, \"uri\": \"\"}, {\"match\": 0, \"uri\": \"https://multi.example\"}],\n"
        "        \"fido2Credentials\": [\n"
        "          {\n"
        "            \"credentialId\": \"Y3JlZC1tdWx0aS0x\",\n"
        "            \"keyType\": \"public-key\",\n"
        "            \"keyAlgorithm\": \"-7\",\n"
        "            \"keyCurve\": \"P-256\",\n"
        "            \"keyValue\": \"KEYVAL-MULTI-1\",\n"
        "            \"rpId\": \"multi.example\",\n"
        "            \"userHandle\": \"dXNlci1ib2I\",\n"
        "            \"userName\": \"bob\",\n"
        "            \"counter\": \"1\",\n"
        "            \"rpName\": \"MultiKey RP\",\n"
        "            \"userDisplayName\": \"Bob M\",\n"
        "            \"discoverable\": \"true\",\n"
        "            \"creationDate\": \"2026-04-01T10:00:00Z\"\n"
        "          },\n"
        "          {\n"
        "            \"credentialId\": \"Y3JlZC1tdWx0aS0y\",\n"
        "            \"keyType\": \"public-key\",\n"
        "            \"keyAlgorithm\": \"-8\",\n"
        "            \"keyCurve\": \"Ed25519\",\n"
        "            \"keyValue\": \"KEYVAL-MULTI-2\",\n"
        "            \"rpId\": \"multi.example\",\n"
        "            \"userHandle\": \"dXNlci1ib2I\",\n"
        "            \"userName\": \"bob\",\n"
        "            \"counter\": \"2\",\n"
        "            \"rpName\": \"MultiKey RP\",\n"
        "            \"userDisplayName\": \"Bob M\",\n"
        "            \"discoverable\": \"true\",\n"
        "            \"creationDate\": \"2026-04-02T11:00:00Z\"\n"
        "          }\n"
        "        ]\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"id\": \"44444444-4444-4444-8444-444444444444\",\n"
        "      \"type\": 2,\n"
        "      \"name\": \"Recovery Note\",\n"
        "      \"notes\": \"should be skipped\",\n"
        "      \"secureNote\": {\"type\": 0}\n"
        "    }\n"
        "  ]\n"
        "}\n";
    write_raw_file(in_json, bw_fixture, sizeof(bw_fixture) - 1U);

    sqlite3 *src_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &src_db));
    uint8_t src_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(src_db, "bw-src-master", src_dek));

    TransferStats stats = {0, 0};
    char err[256];
    ASSERT_TRUE(transfer_import_bitwarden_json(src_db, src_dek, in_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 4U && stats.skipped == 1U);

    /* Inspect imported entries in src_db */
    VaultSummary *list = NULL;
    size_t count = 0;
    ASSERT_TRUE(db_list_entries(src_db, src_dek, NULL, &list, &count) && count == 4U);

    VaultEntry got;
    int64_t gh_id = 0, pk_id = 0, mk1_id = 0, mk2_id = 0;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(list[i].title, "GitHub Main") == 0) {
            gh_id = list[i].id;
        } else if (strcmp(list[i].title, "Passkey \xF0\x9F\x94\x91 Vault") == 0) {
            pk_id = list[i].id;
        } else if (strcmp(list[i].title, "MultiKey") == 0) {
            mk1_id = list[i].id;
        } else if (strcmp(list[i].title, "MultiKey (Passkey 2)") == 0) {
            mk2_id = list[i].id;
        }
    }
    ASSERT_TRUE(gh_id > 0 && pk_id > 0 && mk1_id > 0 && mk2_id > 0);

    ASSERT_TRUE(db_get_entry(src_db, src_dek, gh_id, &got));
    ASSERT_TRUE(strcmp(got.password, "gh-pw-\"quote\"\\1") == 0);
    ASSERT_TRUE(strcmp(got.notes, "Line1 Line2 \"quoted\"\\slash") == 0);
    ASSERT_TRUE(strcmp(got.totp, "JBSWY3DPEHPK3PXP") == 0);
    ASSERT_TRUE(strcmp(got.url, "https://github.com/login") == 0);
    ASSERT_TRUE(got.passkey.present);
    ASSERT_TRUE(strcmp(got.passkey.key_value, "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgTestPrivateKeyP256==") == 0);
    ASSERT_TRUE(strcmp(got.passkey.counter, "0") == 0);
    ASSERT_TRUE(strcmp(got.passkey.discoverable, "true") == 0);
    crypto_wipe(&got, sizeof(got));

    ASSERT_TRUE(db_get_entry(src_db, src_dek, pk_id, &got));
    ASSERT_TRUE(got.username[0] == '\0' && got.password[0] == '\0' && got.totp[0] == '\0');
    ASSERT_TRUE(got.passkey.present);
    ASSERT_TRUE(strcmp(got.passkey.key_type, "public-key") == 0);
    ASSERT_TRUE(strcmp(got.passkey.counter, "5") == 0);
    ASSERT_TRUE(strcmp(got.passkey.discoverable, "false") == 0);
    crypto_wipe(&got, sizeof(got));

    ASSERT_TRUE(db_get_entry(src_db, src_dek, mk1_id, &got));
    ASSERT_TRUE(strcmp(got.url, "https://multi.example") == 0);
    ASSERT_TRUE(got.passkey.present && strcmp(got.passkey.credential_id, "Y3JlZC1tdWx0aS0x") == 0);
    crypto_wipe(&got, sizeof(got));

    ASSERT_TRUE(db_get_entry(src_db, src_dek, mk2_id, &got));
    ASSERT_TRUE(got.passkey.present && strcmp(got.passkey.credential_id, "Y3JlZC1tdWx0aS0y") == 0);
    crypto_wipe(&got, sizeof(got));

    /* Export to Bitwarden JSON: verify 0600 mode and O_EXCL/O_NOFOLLOW rejections */
    size_t exported = 0;
    ASSERT_TRUE(transfer_export_bitwarden_json(src_db, src_dek, out_json, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 4U);

    struct stat st;
    ASSERT_TRUE(stat(out_json, &st) == 0 && (st.st_mode & 0777) == 0600);
    ASSERT_TRUE(!transfer_export_bitwarden_json(src_db, src_dek, out_json, &exported, err, sizeof(err)));
    ASSERT_TRUE(symlink(out_json, sym_json) == 0);
    ASSERT_TRUE(!transfer_export_bitwarden_json(src_db, src_dek, sym_json, &exported, err, sizeof(err)));

    /* Re-import exported JSON into a brand-new empty vault */
    sqlite3 *dst_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &dst_db));
    uint8_t dst_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(dst_db, "bw-dst-master", dst_dek));

    ASSERT_TRUE(!transfer_import_bitwarden_json(dst_db, dst_dek, sym_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(transfer_import_bitwarden_json(dst_db, dst_dek, out_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 4U && stats.skipped == 0U);

    /* Assert byte-for-byte equality across every entry and all 13 passkey fields */
    VaultSummary *dst_list = NULL;
    size_t dst_count = 0;
    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, NULL, &dst_list, &dst_count) && dst_count == count);
    for (size_t i = 0; i < count; i++) {
        VaultEntry src_e, dst_e;
        ASSERT_TRUE(db_get_entry(src_db, src_dek, list[i].id, &src_e));
        ASSERT_TRUE(db_get_entry(dst_db, dst_dek, dst_list[i].id, &dst_e));
        assert_entries_byte_equal(&src_e, &dst_e);
        crypto_wipe(&src_e, sizeof(src_e));
        crypto_wipe(&dst_e, sizeof(dst_e));
    }
    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    crypto_wipe(dst_list, dst_count * sizeof(VaultSummary));
    free(dst_list);

    /* Re-importing same JSON skips all 4 exact duplicates */
    ASSERT_TRUE(transfer_import_bitwarden_json(dst_db, dst_dek, out_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 4U);

    /* Fallback title from rpName + bad TOTP tolerance */
    const char fallback_json[] =
        "{\"encrypted\": false, \"items\": [{\"type\": 1, \"name\": \"\", \"login\": {"
        "\"totp\": \"BAD-TOTP!\", \"fido2Credentials\": [{\"credentialId\": \"Y3JlZC1mYg\", "
        "\"keyValue\": \"KEYVAL-FB\", \"rpId\": \"fb.example\", \"rpName\": \"Fallback RP\"}]}}]}";
    write_raw_file(bad_json, fallback_json, sizeof(fallback_json) - 1U);
    ASSERT_TRUE(transfer_import_bitwarden_json(dst_db, dst_dek, bad_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, "Fallback RP", &dst_list, &dst_count) && dst_count == 1U);
    ASSERT_TRUE(db_get_entry(dst_db, dst_dek, dst_list[0].id, &got));
    ASSERT_TRUE(got.totp[0] == '\0' && got.passkey.present);
    crypto_wipe(&got, sizeof(got));
    crypto_wipe(dst_list, dst_count * sizeof(VaultSummary));
    free(dst_list);

    /* Negative tests: encrypted JSON, unterminated string, excessive nesting, bad surrogate */
    const char enc_json[] = "{\"encrypted\": true, \"items\": []}";
    write_raw_file(bad_json, enc_json, sizeof(enc_json) - 1U);
    ASSERT_TRUE(!transfer_import_bitwarden_json(dst_db, dst_dek, bad_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(strstr(err, "Encrypted Bitwarden JSON is not supported") != NULL);

    const char unterm_json[] = "{\"encrypted\": false, \"items\": [{\"type\": 1, \"name\": \"unclosed";
    write_raw_file(bad_json, unterm_json, sizeof(unterm_json) - 1U);
    ASSERT_TRUE(!transfer_import_bitwarden_json(dst_db, dst_dek, bad_json, &stats, err, sizeof(err)));

    char deep_json[256];
    size_t dpos = 0;
    const char deep_pfx[] = "{\"encrypted\": false, \"extra\": ";
    memcpy(deep_json, deep_pfx, sizeof(deep_pfx) - 1U);
    dpos = sizeof(deep_pfx) - 1U;
    for (size_t i = 0; i < 40U; i++) {
        deep_json[dpos++] = '[';
    }
    for (size_t i = 0; i < 40U; i++) {
        deep_json[dpos++] = ']';
    }
    const char deep_sfx[] = ", \"items\": []}";
    memcpy(deep_json + dpos, deep_sfx, sizeof(deep_sfx) - 1U);
    dpos += sizeof(deep_sfx) - 1U;
    write_raw_file(bad_json, deep_json, dpos);
    ASSERT_TRUE(!transfer_import_bitwarden_json(dst_db, dst_dek, bad_json, &stats, err, sizeof(err)));

    const char bad_surr1[] = "{\"encrypted\": false, \"items\": [{\"type\": 1, \"name\": \"\\uD83Dbad\"}]}";
    write_raw_file(bad_json, bad_surr1, sizeof(bad_surr1) - 1U);
    ASSERT_TRUE(!transfer_import_bitwarden_json(dst_db, dst_dek, bad_json, &stats, err, sizeof(err)));

    const char bad_surr2[] = "{\"encrypted\": false, \"items\": [{\"type\": 1, \"name\": \"\\uDD11\"}]}";
    write_raw_file(bad_json, bad_surr2, sizeof(bad_surr2) - 1U);
    ASSERT_TRUE(!transfer_import_bitwarden_json(dst_db, dst_dek, bad_json, &stats, err, sizeof(err)));

    unlink(bad_json);
    unlink(sym_json);
    unlink(out_json);
    unlink(in_json);
    rmdir(dir);

    crypto_wipe(src_dek, sizeof(src_dek));
    crypto_wipe(dst_dek, sizeof(dst_dek));
    db_close(src_db);
    db_close(dst_db);
    printf("PASS: test_bitwarden_json_passkey_roundtrip\n");
}

static void test_bitwarden_encrypted_json_roundtrip(void) {
    char dir_tmpl[] = "/tmp/lockfast_bwenc_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char enc_path[512];
    char sym_path[512];
    char tamper_path[512];
    char acct_path[512];
    char plain_path[512];
    char pbkdf_path[512];
    snprintf(enc_path, sizeof(enc_path), "%s/bw_enc.json", dir);
    snprintf(sym_path, sizeof(sym_path), "%s/bw_sym.json", dir);
    snprintf(tamper_path, sizeof(tamper_path), "%s/bw_tamper.json", dir);
    snprintf(acct_path, sizeof(acct_path), "%s/bw_acct.json", dir);
    snprintf(plain_path, sizeof(plain_path), "%s/bw_plain.json", dir);
    snprintf(pbkdf_path, sizeof(pbkdf_path), "%s/bw_pbkdf2.json", dir);

    sqlite3 *src_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &src_db));
    uint8_t src_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(src_db, "bwenc-src-master", src_dek));

    VaultEntry e1;
    memset(&e1, 0, sizeof(e1));
    snprintf(e1.title, sizeof(e1.title), "GitHub Encrypted");
    snprintf(e1.username, sizeof(e1.username), "octocat");
    snprintf(e1.url, sizeof(e1.url), "https://github.com");
    snprintf(e1.password, sizeof(e1.password), "gh-enc-secret-pw");
    snprintf(e1.notes, sizeof(e1.notes), "Recovery code ABC-123");
    snprintf(e1.totp, sizeof(e1.totp), "JBSWY3DPEHPK3PXP");
    e1.passkey.present = true;
    snprintf(e1.passkey.credential_id, sizeof(e1.passkey.credential_id), "cred-enc-1");
    snprintf(e1.passkey.key_type, sizeof(e1.passkey.key_type), "public-key");
    snprintf(e1.passkey.key_algorithm, sizeof(e1.passkey.key_algorithm), "ECDSA");
    snprintf(e1.passkey.key_curve, sizeof(e1.passkey.key_curve), "P-256");
    snprintf(e1.passkey.key_value, sizeof(e1.passkey.key_value), "KEYVAL-ENC-P256-XYZ");
    snprintf(e1.passkey.rp_id, sizeof(e1.passkey.rp_id), "github.com");
    snprintf(e1.passkey.user_handle, sizeof(e1.passkey.user_handle), "dXNlci0x");
    snprintf(e1.passkey.user_name, sizeof(e1.passkey.user_name), "octocat");
    snprintf(e1.passkey.counter, sizeof(e1.passkey.counter), "7");
    snprintf(e1.passkey.rp_name, sizeof(e1.passkey.rp_name), "GitHub");
    snprintf(e1.passkey.user_display_name, sizeof(e1.passkey.user_display_name), "Octo Cat");
    snprintf(e1.passkey.discoverable, sizeof(e1.passkey.discoverable), "true");
    snprintf(e1.passkey.creation_date, sizeof(e1.passkey.creation_date), "2026-06-01T12:00:00Z");

    VaultEntry e2;
    memset(&e2, 0, sizeof(e2));
    snprintf(e2.title, sizeof(e2.title), "Passkey Only Site");
    e2.passkey.present = true;
    snprintf(e2.passkey.credential_id, sizeof(e2.passkey.credential_id), "cred-enc-only");
    snprintf(e2.passkey.key_type, sizeof(e2.passkey.key_type), "public-key");
    snprintf(e2.passkey.key_algorithm, sizeof(e2.passkey.key_algorithm), "EdDSA");
    snprintf(e2.passkey.key_curve, sizeof(e2.passkey.key_curve), "Ed25519");
    snprintf(e2.passkey.key_value, sizeof(e2.passkey.key_value), "KEYVAL-ENC-ED25519-ONLY");
    snprintf(e2.passkey.rp_id, sizeof(e2.passkey.rp_id), "passkey.example");
    snprintf(e2.passkey.user_name, sizeof(e2.passkey.user_name), "alice@passkey.example");
    snprintf(e2.passkey.counter, sizeof(e2.passkey.counter), "0");
    snprintf(e2.passkey.discoverable, sizeof(e2.passkey.discoverable), "true");

    ASSERT_TRUE(db_add_entry(src_db, src_dek, &e1, NULL));
    ASSERT_TRUE(db_add_entry(src_db, src_dek, &e2, NULL));

    /* Export password-protected encrypted Bitwarden JSON (Argon2id p=4, 64 MiB, t=3) */
    size_t exported = 0U;
    char err[256];
    ASSERT_TRUE(transfer_export_bitwarden_json_encrypted(src_db,
                                                         src_dek,
                                                         enc_path,
                                                         "BackupPass!2026",
                                                         &exported,
                                                         err,
                                                         sizeof(err)));
    ASSERT_TRUE(exported == 2U);

    /* Verify 0600 permissions, O_EXCL / O_NOFOLLOW rejections, and zero plaintext exposure */
    struct stat st;
    ASSERT_TRUE(stat(enc_path, &st) == 0 && (st.st_mode & 0777) == 0600);
    ASSERT_TRUE(!transfer_export_bitwarden_json_encrypted(src_db, src_dek, enc_path, "BackupPass!2026", &exported, err, sizeof(err)));
    ASSERT_TRUE(symlink(enc_path, sym_path) == 0);
    ASSERT_TRUE(!transfer_export_bitwarden_json_encrypted(src_db, src_dek, sym_path, "BackupPass!2026", &exported, err, sizeof(err)));

    FILE *rf = fopen(enc_path, "rb");
    ASSERT_TRUE(rf != NULL);
    ASSERT_TRUE(fseek(rf, 0, SEEK_END) == 0);
    long rsz = ftell(rf);
    ASSERT_TRUE(rsz > 100 && rsz < 65536);
    ASSERT_TRUE(fseek(rf, 0, SEEK_SET) == 0);
    char *raw = malloc((size_t)rsz + 1U);
    ASSERT_TRUE(raw != NULL);
    ASSERT_TRUE(fread(raw, 1U, (size_t)rsz, rf) == (size_t)rsz);
    fclose(rf);
    raw[(size_t)rsz] = '\0';

    ASSERT_TRUE(strstr(raw, "\"encrypted\": true") != NULL);
    ASSERT_TRUE(strstr(raw, "\"passwordProtected\": true") != NULL);
    ASSERT_TRUE(strstr(raw, "gh-enc-secret-pw") == NULL);
    ASSERT_TRUE(strstr(raw, "KEYVAL-ENC-P256-XYZ") == NULL);
    ASSERT_TRUE(strstr(raw, "KEYVAL-ENC-ED25519-ONLY") == NULL);
    ASSERT_TRUE(strstr(raw, "JBSWY3DPEHPK3PXP") == NULL);

    /* Probe classification checks */
    ASSERT_TRUE(transfer_probe_bitwarden_json_file(enc_path, err, sizeof(err)) == BW_JSON_PASSWORD_ENCRYPTED);

    const char plain_fixture[] = "{\"encrypted\": false, \"items\": []}";
    write_raw_file(plain_path, plain_fixture, sizeof(plain_fixture) - 1U);
    ASSERT_TRUE(transfer_probe_bitwarden_json_file(plain_path, err, sizeof(err)) == BW_JSON_PLAINTEXT);

    const char acct_fixture[] = "{\"encrypted\": true, \"items\": []}";
    write_raw_file(acct_path, acct_fixture, sizeof(acct_fixture) - 1U);
    ASSERT_TRUE(transfer_probe_bitwarden_json_file(acct_path, err, sizeof(err)) == BW_JSON_ACCOUNT_RESTRICTED);

    sqlite3 *dst_db = NULL;
    ASSERT_TRUE(db_open(":memory:", &dst_db));
    uint8_t dst_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(dst_db, "bwenc-dst-master", dst_dek));
    TransferStats stats = {0U, 0U};

    /* Account-restricted must fail with clear message */
    ASSERT_TRUE(!transfer_import_bitwarden_json_encrypted(dst_db, dst_dek, acct_path, "BackupPass!2026", &stats, err, sizeof(err)));
    ASSERT_TRUE(strstr(err, "Account-restricted Bitwarden encrypted JSON") != NULL);

    /* Wrong password must fail cleanly on key validation */
    ASSERT_TRUE(!transfer_import_bitwarden_json_encrypted(dst_db, dst_dek, enc_path, "WrongBackupPass!", &stats, err, sizeof(err)));
    ASSERT_TRUE(strstr(err, "Wrong Bitwarden backup password") != NULL);

    /* Tampering with data ciphertext/MAC must fail cleanly */
    char *data_pos = strstr(raw, "\"data\": \"2.");
    ASSERT_TRUE(data_pos != NULL);
    char *tchar = data_pos + 11;
    *tchar = (*tchar == 'A') ? 'B' : 'A';
    write_raw_file(tamper_path, raw, (size_t)rsz);
    free(raw);
    ASSERT_TRUE(!transfer_import_bitwarden_json_encrypted(dst_db, dst_dek, tamper_path, "BackupPass!2026", &stats, err, sizeof(err)));

    /* Round-trip decrypt/import into dst_db and assert byte-for-byte equality */
    ASSERT_TRUE(transfer_import_bitwarden_json_encrypted(dst_db, dst_dek, enc_path, "BackupPass!2026", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 2U && stats.skipped == 0U);

    VaultSummary *src_list = NULL;
    VaultSummary *dst_list = NULL;
    size_t src_cnt = 0U, dst_cnt = 0U;
    ASSERT_TRUE(db_list_entries(src_db, src_dek, NULL, &src_list, &src_cnt) && src_cnt == 2U);
    ASSERT_TRUE(db_list_entries(dst_db, dst_dek, NULL, &dst_list, &dst_cnt) && dst_cnt == 2U);
    for (size_t i = 0U; i < src_cnt; i++) {
        VaultEntry se, de;
        ASSERT_TRUE(db_get_entry(src_db, src_dek, src_list[i].id, &se));
        ASSERT_TRUE(db_get_entry(dst_db, dst_dek, dst_list[i].id, &de));
        assert_entries_byte_equal(&se, &de);
        crypto_wipe(&se, sizeof(se));
        crypto_wipe(&de, sizeof(de));
    }
    crypto_wipe(src_list, src_cnt * sizeof(VaultSummary));
    free(src_list);
    crypto_wipe(dst_list, dst_cnt * sizeof(VaultSummary));
    free(dst_list);

    /* Re-import skips exact duplicates */
    ASSERT_TRUE(transfer_import_bitwarden_json_encrypted(dst_db, dst_dek, enc_path, "BackupPass!2026", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 2U);

    /* PBKDF2 (kdfType=0, kdfMemory=null, kdfParallelism=null) synthetic import + session wrappers */
    const char pbkdf_inner[] =
        "{\"encrypted\":false,\"items\":[{\"type\":1,\"name\":\"PBKDF2 Entry\","
        "\"login\":{\"username\":\"u0\",\"password\":\"pw0\",\"totp\":\"JBSWY3DPEHPK3PXP\","
        "\"uris\":[{\"uri\":\"https://pbkdf2.example\"}],"
        "\"fido2Credentials\":[{\"credentialId\":\"cid-0\",\"keyValue\":\"kv-0\",\"rpId\":\"pbkdf2.example\"}]}}]}";
    BwKdfParams pb_params = {BW_KDF_PBKDF2_SHA256, 5000U, 0U, 0U};
    const char *pb_salt = "user@pbkdf2.example";
    const char *pb_pass = "Pbkdf2Master!99";
    uint8_t pb_enc[BW_KEY_LEN], pb_mac[BW_KEY_LEN];
    ASSERT_TRUE(bw_derive_keys(pb_pass, strlen(pb_pass), pb_salt, strlen(pb_salt), &pb_params, pb_enc, pb_mac));
    char *pb_val = NULL, *pb_data = NULL;
    ASSERT_TRUE(bw_encstring_encrypt(pb_enc, pb_mac, (const uint8_t *)"val-ok", 6U, &pb_val, NULL));
    ASSERT_TRUE(bw_encstring_encrypt(pb_enc, pb_mac, (const uint8_t *)pbkdf_inner, sizeof(pbkdf_inner) - 1U, &pb_data, NULL));

    char *pb_json = malloc(strlen(pb_val) + strlen(pb_data) + 512U);
    ASSERT_TRUE(pb_json != NULL);
    snprintf(pb_json,
             strlen(pb_val) + strlen(pb_data) + 512U,
             "{\"encrypted\":true,\"passwordProtected\":true,\"salt\":\"%s\","
             "\"kdfType\":0,\"kdfIterations\":5000,\"kdfMemory\":null,\"kdfParallelism\":null,"
             "\"encKeyValidation_DO_NOT_EDIT\":\"%s\",\"data\":\"%s\"}",
             pb_salt,
             pb_val,
             pb_data);
    write_raw_file(pbkdf_path, pb_json, strlen(pb_json));
    free(pb_json);
    free(pb_val);
    free(pb_data);
    crypto_wipe(pb_enc, sizeof(pb_enc));
    crypto_wipe(pb_mac, sizeof(pb_mac));

    LockfastSession s;
    session_init(&s, 60);
    bool s_init = false;
    ASSERT_TRUE(session_open(&s, ":memory:", &s_init) && !s_init);
    ASSERT_TRUE(session_unlock_with_dek(&s, dst_dek));
    ASSERT_TRUE(session_import_bitwarden_json_encrypted(&s, pbkdf_path, pb_pass, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    char sess_out[512];
    snprintf(sess_out, sizeof(sess_out), "%s/bw_sess_enc.json", dir);
    ASSERT_TRUE(session_export_bitwarden_json_encrypted(&s, sess_out, "SessExport!2026", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    session_lock(&s);

    crypto_wipe(&e1, sizeof(e1));
    crypto_wipe(&e2, sizeof(e2));
    unlink(sess_out);
    unlink(pbkdf_path);
    unlink(plain_path);
    unlink(acct_path);
    unlink(tamper_path);
    unlink(sym_path);
    unlink(enc_path);
    rmdir(dir);

    crypto_wipe(src_dek, sizeof(src_dek));
    crypto_wipe(dst_dek, sizeof(dst_dek));
    db_close(src_db);
    db_close(dst_db);
    printf("PASS: test_bitwarden_encrypted_json_roundtrip\n");
}

static void test_landlock_sandbox(void) {
    /* Parent-dir helper and LOCKFAST_NO_SANDBOX=1 checks */
    char pbuf[256];
    ASSERT_TRUE(lockfast_sandbox_parent_dir("/tmp/a/vault.db", pbuf, sizeof(pbuf)) && strcmp(pbuf, "/tmp/a") == 0);
    ASSERT_TRUE(lockfast_sandbox_parent_dir("/vault.db", pbuf, sizeof(pbuf)) && strcmp(pbuf, "/") == 0);
    ASSERT_TRUE(lockfast_sandbox_parent_dir("vault.db", pbuf, sizeof(pbuf)) && strcmp(pbuf, ".") == 0);
    ASSERT_TRUE(!lockfast_sandbox_parent_dir(":memory:", pbuf, sizeof(pbuf)));
    ASSERT_TRUE(!lockfast_sandbox_parent_dir("", pbuf, sizeof(pbuf)));

    const char *prev_ns = getenv("LOCKFAST_NO_SANDBOX");
    char *saved_ns = prev_ns ? strdup(prev_ns) : NULL;
    ASSERT_TRUE(setenv("LOCKFAST_NO_SANDBOX", "1", 1) == 0);
    ASSERT_TRUE(lockfast_sandbox_disabled_by_env());
    ASSERT_TRUE(lockfast_sandbox_apply_agent("/tmp") == SANDBOX_DISABLED);
    ASSERT_TRUE(lockfast_sandbox_apply_client(NULL, NULL, NULL, NULL) == SANDBOX_DISABLED);
    if (saved_ns) {
        ASSERT_TRUE(setenv("LOCKFAST_NO_SANDBOX", saved_ns, 1) == 0);
        free(saved_ns);
    } else {
        ASSERT_TRUE(unsetenv("LOCKFAST_NO_SANDBOX") == 0);
    }

    char allowed_tmpl[] = "/tmp/lockfast_ll_allow_XXXXXX";
    char denied_tmpl[] = "/tmp/lockfast_ll_deny_XXXXXX";
    char *allowed_dir = mkdtemp(allowed_tmpl);
    char *denied_dir = mkdtemp(denied_tmpl);
    ASSERT_TRUE(allowed_dir != NULL && denied_dir != NULL);

    char denied_file[512];
    char allowed_file[512];
    snprintf(denied_file, sizeof(denied_file), "%s/secret.txt", denied_dir);
    snprintf(allowed_file, sizeof(allowed_file), "%s/work.txt", allowed_dir);
    write_raw_file(denied_file, "denied-payload", 14U);

    pid_t pid = fork();
    ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        (void)unsetenv("LOCKFAST_NO_SANDBOX");
        SandboxResult res = lockfast_sandbox_apply_agent(allowed_dir);
        if (res == SANDBOX_UNSUPPORTED) {
            _exit(0);
        }
        if (res != SANDBOX_OK) {
            fprintf(stderr, "Child lockfast_sandbox_apply_agent failed: %d\n", (int)res);
            _exit(2);
        }

        /* Creating, writing, reading, and unlinking in allowed_dir must succeed */
        int fd = open(allowed_file, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd < 0) {
            fprintf(stderr, "Child open(allowed_file) failed: %s\n", strerror(errno));
            _exit(3);
        }
        if (write(fd, "ok", 2U) != 2) {
            close(fd);
            _exit(4);
        }
        close(fd);

        fd = open(allowed_file, O_RDONLY);
        if (fd < 0) {
            fprintf(stderr, "Child read open(allowed_file) failed: %s\n", strerror(errno));
            _exit(5);
        }
        char buf[8];
        if (read(fd, buf, 2U) != 2 || memcmp(buf, "ok", 2U) != 0) {
            close(fd);
            _exit(6);
        }
        close(fd);

        if (unlink(allowed_file) != 0) {
            fprintf(stderr, "Child unlink(allowed_file) failed: %s\n", strerror(errno));
            _exit(7);
        }

        /* Opening file in denied_dir must fail with EACCES */
        errno = 0;
        int dfd = open(denied_file, O_RDONLY);
        if (dfd >= 0) {
            close(dfd);
            fprintf(stderr, "Child unexpectedly opened denied_file!\n");
            _exit(8);
        }
        if (errno != EACCES) {
            fprintf(stderr, "Child denied_file errno=%d (expected EACCES=%d)\n", errno, EACCES);
            _exit(9);
        }
        _exit(0);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    (void)unlink(allowed_file);
    (void)unlink(denied_file);
    (void)rmdir(allowed_dir);
    (void)rmdir(denied_dir);
    printf("PASS: test_landlock_sandbox\n");
}

static void test_proton_pass_and_cross_platform_bridge(void) {
    char dir_tmpl[] = "/tmp/lockfast_proton_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char bw_in[512];
    char bw_enc_probe[512];
    char proton_zip[512];
    char proton_sym[512];
    char bw_out[512];
    char proton_in_json[512];
    char proton_out_json[512];
    char sess_zip[512];
    char sess_json[512];

    snprintf(bw_in, sizeof(bw_in), "%s/bw_in.json", dir);
    snprintf(bw_enc_probe, sizeof(bw_enc_probe), "%s/bw_enc_probe.json", dir);
    snprintf(proton_zip, sizeof(proton_zip), "%s/proton_export.zip", dir);
    snprintf(proton_sym, sizeof(proton_sym), "%s/proton_sym.zip", dir);
    snprintf(bw_out, sizeof(bw_out), "%s/bw_out.json", dir);
    snprintf(proton_in_json, sizeof(proton_in_json), "%s/proton_live.json", dir);
    snprintf(proton_out_json, sizeof(proton_out_json), "%s/proton_out.json", dir);
    snprintf(sess_zip, sizeof(sess_zip), "%s/sess_proton.zip", dir);
    snprintf(sess_json, sizeof(sess_json), "%s/sess_proton.json", dir);

    /* 1. Bitwarden -> lockfast -> Proton Pass ZIP -> lockfast -> Bitwarden round-trip */
    static const char BW_P256_FIXTURE[] =
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"items\": [\n"
        "    {\n"
        "      \"type\": 1,\n"
        "      \"name\": \"GitHub Cross\",\n"
        "      \"notes\": \"Cross-platform note\",\n"
        "      \"login\": {\n"
        "        \"username\": \"octocat@github.com\",\n"
        "        \"password\": \"gh-cross-secret-pw\",\n"
        "        \"totp\": \"JBSWY3DPEHPK3PXP\",\n"
        "        \"uris\": [{\"uri\": \"https://github.com\"}],\n"
        "        \"fido2Credentials\": [\n"
        "          {\n"
        "            \"credentialId\": \"f47ac10b-58cc-4372-a567-0e02b2c3d479\",\n"
        "            \"keyType\": \"public-key\",\n"
        "            \"keyAlgorithm\": \"ECDSA\",\n"
        "            \"keyCurve\": \"P-256\",\n"
        "            \"keyValue\": \"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\",\n"
        "            \"rpId\": \"github.com\",\n"
        "            \"userHandle\": \"dXNlcl8xMjM\",\n"
        "            \"userName\": \"octocat\",\n"
        "            \"counter\": \"7\",\n"
        "            \"rpName\": \"GitHub\",\n"
        "            \"userDisplayName\": \"Octo Cat\",\n"
        "            \"discoverable\": \"true\",\n"
        "            \"creationDate\": \"2026-06-01T12:00:00Z\"\n"
        "          }\n"
        "        ]\n"
        "      }\n"
        "    }\n"
        "  ]\n"
        "}\n";
    write_raw_file(bw_in, BW_P256_FIXTURE, sizeof(BW_P256_FIXTURE) - 1U);

    char err[256];
    ASSERT_TRUE(transfer_probe_json_file(bw_in, err, sizeof(err)) == JSON_FMT_BITWARDEN_PLAINTEXT);

    static const char BW_ENC_PROBE[] =
        "{\"encrypted\": true, \"passwordProtected\": true, \"items\": []}";
    write_raw_file(bw_enc_probe, BW_ENC_PROBE, sizeof(BW_ENC_PROBE) - 1U);
    ASSERT_TRUE(transfer_probe_json_file(bw_enc_probe, err, sizeof(err)) == JSON_FMT_BITWARDEN_ENCRYPTED);

    sqlite3 *db1 = NULL, *db2 = NULL, *db3 = NULL;
    uint8_t dek1[VAULT_KEY_LEN], dek2[VAULT_KEY_LEN], dek3[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db1) && db_init_vault(db1, "pw1-master", dek1));
    ASSERT_TRUE(db_open(":memory:", &db2) && db_init_vault(db2, "pw2-master", dek2));
    ASSERT_TRUE(db_open(":memory:", &db3) && db_init_vault(db3, "pw3-master", dek3));

    TransferStats stats = {0U, 0U};
    ASSERT_TRUE(transfer_import_bitwarden_json(db1, dek1, bw_in, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    size_t exported = 0U;
    ASSERT_TRUE(transfer_export_proton_zip(db1, dek1, proton_zip, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);

    struct stat st;
    ASSERT_TRUE(stat(proton_zip, &st) == 0 && (st.st_mode & 0777) == 0600);
    ASSERT_TRUE(!transfer_export_proton_zip(db1, dek1, proton_zip, &exported, err, sizeof(err)));
    ASSERT_TRUE(symlink(proton_zip, proton_sym) == 0);
    ASSERT_TRUE(!transfer_export_proton_zip(db1, dek1, proton_sym, &exported, err, sizeof(err)));

    /* Inspect ZIP contents directly */
    FILE *zf = fopen(proton_zip, "rb");
    ASSERT_TRUE(zf != NULL);
    ASSERT_TRUE(fseek(zf, 0, SEEK_END) == 0);
    long zsz = ftell(zf);
    ASSERT_TRUE(zsz > 100 && zsz < 65536);
    ASSERT_TRUE(fseek(zf, 0, SEEK_SET) == 0);
    uint8_t *zbuf = malloc((size_t)zsz);
    ASSERT_TRUE(zbuf != NULL);
    ASSERT_TRUE(fread(zbuf, 1U, (size_t)zsz, zf) == (size_t)zsz);
    fclose(zf);

    uint8_t *extracted = NULL;
    size_t extracted_len = 0U;
    ASSERT_TRUE(zip_extract_file_locked(zbuf,
                                        (size_t)zsz,
                                        "Proton Pass/data.json",
                                        &extracted,
                                        &extracted_len,
                                        err,
                                        sizeof(err)));
    free(zbuf);
    ASSERT_TRUE(strstr((const char *)extracted, "\"version\": \"1.45.0\"") != NULL);
    ASSERT_TRUE(strstr((const char *)extracted, "\"contentFormatVersion\": 8") != NULL);
    lockfast_secret_free(extracted);

    ASSERT_TRUE(transfer_import_proton_zip(db2, dek2, proton_zip, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    ASSERT_TRUE(transfer_export_bitwarden_json(db2, dek2, bw_out, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);

    ASSERT_TRUE(transfer_import_bitwarden_json(db3, dek3, bw_out, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    VaultSummary *l1 = NULL, *l2 = NULL, *l3 = NULL;
    size_t c1 = 0U, c2 = 0U, c3 = 0U;
    ASSERT_TRUE(db_list_entries(db1, dek1, NULL, &l1, &c1) && c1 == 1U);
    ASSERT_TRUE(db_list_entries(db2, dek2, NULL, &l2, &c2) && c2 == 1U);
    ASSERT_TRUE(db_list_entries(db3, dek3, NULL, &l3, &c3) && c3 == 1U);

    VaultEntry e1, e2, e3;
    ASSERT_TRUE(db_get_entry(db1, dek1, l1[0].id, &e1));
    ASSERT_TRUE(db_get_entry(db2, dek2, l2[0].id, &e2));
    ASSERT_TRUE(db_get_entry(db3, dek3, l3[0].id, &e3));

    ASSERT_TRUE(strcmp(e1.title, e2.title) == 0 && strcmp(e2.title, e3.title) == 0);
    ASSERT_TRUE(strcmp(e1.username, e2.username) == 0 && strcmp(e2.username, e3.username) == 0);
    ASSERT_TRUE(strcmp(e1.url, e2.url) == 0 && strcmp(e2.url, e3.url) == 0);
    ASSERT_TRUE(strcmp(e1.password, e2.password) == 0 && strcmp(e2.password, e3.password) == 0);
    ASSERT_TRUE(strcmp(e1.notes, e2.notes) == 0 && strcmp(e2.notes, e3.notes) == 0);
    ASSERT_TRUE(strcmp(e1.totp, e2.totp) == 0 && strcmp(e2.totp, e3.totp) == 0);
    ASSERT_TRUE(e1.passkey.present && e2.passkey.present && e3.passkey.present);
    ASSERT_TRUE(strcmp(e1.passkey.rp_id, e3.passkey.rp_id) == 0);
    ASSERT_TRUE(strcmp(e1.passkey.user_name, e3.passkey.user_name) == 0);
    ASSERT_TRUE(strcmp(e1.passkey.credential_id, e3.passkey.credential_id) == 0);
    ASSERT_TRUE(strcmp(e1.passkey.user_handle, e3.passkey.user_handle) == 0);
    ASSERT_TRUE(strcmp(e1.passkey.counter, e3.passkey.counter) == 0);

    ProtonRawKey rk1, rk2, rk3;
    ASSERT_TRUE(proton_pkcs8_decode(e1.passkey.key_value, &rk1));
    ASSERT_TRUE(proton_pkcs8_decode(e2.passkey.key_value, &rk2));
    ASSERT_TRUE(proton_pkcs8_decode(e3.passkey.key_value, &rk3));
    ASSERT_TRUE(rk1.alg == PROTON_KEY_P256 && rk2.alg == PROTON_KEY_P256 && rk3.alg == PROTON_KEY_P256);
    ASSERT_TRUE(memcmp(rk1.d, rk2.d, 32U) == 0 && memcmp(rk2.d, rk3.d, 32U) == 0);
    ASSERT_TRUE(memcmp(rk1.x, rk2.x, 32U) == 0 && memcmp(rk2.x, rk3.x, 32U) == 0);
    ASSERT_TRUE(memcmp(rk1.y, rk2.y, 32U) == 0 && memcmp(rk2.y, rk3.y, 32U) == 0);

    crypto_wipe(&rk1, sizeof(rk1));
    crypto_wipe(&rk2, sizeof(rk2));
    crypto_wipe(&rk3, sizeof(rk3));
    crypto_wipe(&e1, sizeof(e1));
    crypto_wipe(&e2, sizeof(e2));
    crypto_wipe(&e3, sizeof(e3));
    crypto_wipe(l1, c1 * sizeof(VaultSummary));
    free(l1);
    crypto_wipe(l2, c2 * sizeof(VaultSummary));
    free(l2);
    crypto_wipe(l3, c3 * sizeof(VaultSummary));
    free(l3);

    /* 2. Real Proton Pass v1.45.0 JSON -> lockfast -> Proton Pass ZIP -> lockfast round-trip */
    static const char PROTON_LIVE_FIXTURE[] =
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"userId\": \"dGVzdC11c2Vy\",\n"
        "  \"version\": \"1.45.0\",\n"
        "  \"vaults\": {\n"
        "    \"c2hhcmUx\": {\n"
        "      \"name\": \"Personal\",\n"
        "      \"items\": [\n"
        "        {\n"
        "          \"itemId\": \"aXRlbTE=\",\n"
        "          \"state\": 1,\n"
        "          \"contentFormatVersion\": 8,\n"
        "          \"data\": {\n"
        "            \"type\": \"login\",\n"
        "            \"metadata\": {\"name\": \"WebAuthn Demo\", \"note\": \"Live v1.45.0 sample\"},\n"
        "            \"content\": {\n"
        "              \"itemEmail\": \"\",\n"
        "              \"itemUsername\": \"lockfast_test\",\n"
        "              \"password\": \"\",\n"
        "              \"urls\": [\"https://webauthn.io\"],\n"
        "              \"totpUri\": \"otpauth://totp/webauthn.io:lockfast_test?secret=JBSWY3DPEHPK3PXP&issuer=webauthn.io\",\n"
        "              \"passkeys\": [\n"
        "                {\n"
        "                  \"keyId\": \"jvy05hjQKKmYNmGCDpIyXQ\",\n"
        "                  \"content\": \"gqFj3AGRzIjMo2tlecyGzKNrdHnMgsyhdMymYXNzaWduzKFjzKNPS1DMo2tpZMyQzKNhbGfMgsyhdMymYXNzaWduzKFjzKVFZERTQcyka29wc8yQzKNiaXbMkMyjcGFyzJPMksyCzKF0zKNpbnTMoWPM/8yCzKF0zKNpbnTMoWPMgcylaW5uZXLM3AAQBgAAAAAAAAAAAAAAAAAAAMySzILMoXTMo2ludMyhY8z+zILMoXTMpWJ5dGVzzKFjzNwAIHnMzMz1zMzM/1wdaszMzIDMzMzUzMzMz2LMzMzQzMzMrhYyNDHMzMzhzMzM3THMzMyyzMzM0czMzJDMzMzgzMzMkXtLVzhZzMzM4GfMzMyszJLMgsyhdMyjaW50zKFjzPzMgsyhdMylYnl0ZXPMoWPM3AAgzMzMs8zMzOfMzMzHHMzMzNFvG8zMzNTMzMyCG1TMzMzBzMzM8MzMzKYyzMzMxszMzIYtzMzMt8zMzILMzMzkXDc/GMzMzKU/zMzMlczMzLzMzMz6zMzMohrMo2NpZMzcABDMzMyOzMzM/MzMzLTMzMzmGMzMzNAozMzMqczMzJg2YczMzIIOzMzMkjJdzKNyaWTMq3dlYmF1dGhuLmlvzKN1aGTM3AAYd2ViYXV0aG5pby1sb2NrZmFzdF90ZXN0zKNjbnTMwMyjZXh0zIHMq2htYWNfc2VjcmV0zMDMo3VkbsytbG9ja2Zhc3RfdGVzdMyidW7MrWxvY2tmYXN0X3Rlc3ShdgE=\",\n"
        "                  \"domain\": \"webauthn.io\",\n"
        "                  \"rpId\": \"webauthn.io\",\n"
        "                  \"rpName\": \"WebAuthn.io\",\n"
        "                  \"userName\": \"lockfast_test\",\n"
        "                  \"userDisplayName\": \"lockfast_test\",\n"
        "                  \"createTime\": 1733745000,\n"
        "                  \"credentialId\": \"jvy05hjQKKmYNmGCDpIyXQ==\",\n"
        "                  \"userHandle\": \"d2ViYXV0aG5pby1sb2NrZmFzdF90ZXN0\"\n"
        "                }\n"
        "              ]\n"
        "            }\n"
        "          }\n"
        "        },\n"
        "        {\n"
        "          \"itemId\": \"dHJhc2gx\",\n"
        "          \"state\": 2,\n"
        "          \"data\": {\n"
        "            \"type\": \"login\",\n"
        "            \"metadata\": {\"name\": \"Trashed Login\", \"note\": \"\"},\n"
        "            \"content\": {\"itemEmail\": \"old@example.com\", \"itemUsername\": \"\", \"password\": \"ignored\", \"urls\": [], \"totpUri\": \"\", \"passkeys\": []}\n"
        "          }\n"
        "        },\n"
        "        {\n"
        "          \"itemId\": \"bm90ZTE=\",\n"
        "          \"state\": 1,\n"
        "          \"data\": {\n"
        "            \"type\": \"note\",\n"
        "            \"metadata\": {\"name\": \"Secure Note\", \"note\": \"skipped\"},\n"
        "            \"content\": {}\n"
        "          }\n"
        "        }\n"
        "      ]\n"
        "    }\n"
        "  }\n"
        "}\n";
    write_raw_file(proton_in_json, PROTON_LIVE_FIXTURE, sizeof(PROTON_LIVE_FIXTURE) - 1U);
    ASSERT_TRUE(transfer_probe_json_file(proton_in_json, err, sizeof(err)) == JSON_FMT_PROTON_PASS);

    sqlite3 *pdb1 = NULL, *pdb2 = NULL;
    uint8_t pdek1[VAULT_KEY_LEN], pdek2[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &pdb1) && db_init_vault(pdb1, "pp1-master", pdek1));
    ASSERT_TRUE(db_open(":memory:", &pdb2) && db_init_vault(pdb2, "pp2-master", pdek2));

    ASSERT_TRUE(transfer_import_proton_json(pdb1, pdek1, proton_in_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 2U);

    /* Re-importing skips exact duplicate + 2 non-active/non-login items */
    ASSERT_TRUE(transfer_import_proton_json(pdb1, pdek1, proton_in_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 3U);

    ASSERT_TRUE(transfer_export_proton_json(pdb1, pdek1, proton_out_json, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    ASSERT_TRUE(transfer_probe_json_file(proton_out_json, err, sizeof(err)) == JSON_FMT_PROTON_PASS);

    char proton_out_zip[512];
    snprintf(proton_out_zip, sizeof(proton_out_zip), "%s/proton_out.zip", dir);
    ASSERT_TRUE(transfer_export_proton_zip(pdb1, pdek1, proton_out_zip, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    ASSERT_TRUE(transfer_import_proton_zip(pdb2, pdek2, proton_out_zip, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    (void)unlink(proton_out_zip);

    /* Session wrapper round-trip (import JSON -> export ZIP -> import ZIP -> export JSON) */
    LockfastSession ps1, ps2;
    session_init(&ps1, 60);
    session_init(&ps2, 60);
    bool ps_init = false;
    ASSERT_TRUE(session_open(&ps1, ":memory:", &ps_init) && !ps_init);
    ASSERT_TRUE(session_create(&ps1, "sess1-master"));
    ASSERT_TRUE(session_import_proton_json(&ps1, proton_in_json, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 2U);
    ASSERT_TRUE(session_export_proton_zip(&ps1, sess_zip, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    session_lock(&ps1);

    ASSERT_TRUE(session_open(&ps2, ":memory:", &ps_init) && !ps_init);
    ASSERT_TRUE(session_create(&ps2, "sess2-master"));
    ASSERT_TRUE(session_import_proton_zip(&ps2, sess_zip, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    ASSERT_TRUE(session_export_proton_json(&ps2, sess_json, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    session_lock(&ps2);

    VaultSummary *pl1 = NULL, *pl2 = NULL;
    size_t pc1 = 0U, pc2 = 0U;
    ASSERT_TRUE(db_list_entries(pdb1, pdek1, NULL, &pl1, &pc1) && pc1 == 1U);
    ASSERT_TRUE(db_list_entries(pdb2, pdek2, NULL, &pl2, &pc2) && pc2 == 1U);

    VaultEntry pe1, pe2;
    ASSERT_TRUE(db_get_entry(pdb1, pdek1, pl1[0].id, &pe1));
    ASSERT_TRUE(db_get_entry(pdb2, pdek2, pl2[0].id, &pe2));
    ASSERT_TRUE(strcmp(pe1.title, "WebAuthn Demo") == 0);
    ASSERT_TRUE(strcmp(pe1.username, "lockfast_test") == 0);
    ASSERT_TRUE(strcmp(pe1.url, "https://webauthn.io") == 0);
    ASSERT_TRUE(strcmp(pe1.totp, "JBSWY3DPEHPK3PXP") == 0);
    ASSERT_TRUE(pe1.passkey.present && pe2.passkey.present);
    ASSERT_TRUE(strcmp(pe1.passkey.key_algorithm, "EdDSA") == 0);
    ASSERT_TRUE(strcmp(pe1.passkey.key_curve, "Ed25519") == 0);
    ASSERT_TRUE(strcmp(pe1.passkey.key_value, pe2.passkey.key_value) == 0);
    ASSERT_TRUE(strcmp(pe1.passkey.credential_id, pe2.passkey.credential_id) == 0);
    ASSERT_TRUE(strcmp(pe1.passkey.user_handle, pe2.passkey.user_handle) == 0);
    ASSERT_TRUE(strcmp(pe1.passkey.rp_id, pe2.passkey.rp_id) == 0);
    ASSERT_TRUE(strcmp(pe1.passkey.user_name, pe2.passkey.user_name) == 0);
    ASSERT_TRUE(strcmp(pe1.totp, pe2.totp) == 0);
    ASSERT_TRUE(strcmp(pe1.password, pe2.password) == 0);
    ASSERT_TRUE(strcmp(pe1.url, pe2.url) == 0);

    crypto_wipe(&pe1, sizeof(pe1));
    crypto_wipe(&pe2, sizeof(pe2));
    crypto_wipe(pl1, pc1 * sizeof(VaultSummary));
    free(pl1);
    crypto_wipe(pl2, pc2 * sizeof(VaultSummary));
    free(pl2);

    crypto_wipe(dek1, sizeof(dek1));
    crypto_wipe(dek2, sizeof(dek2));
    crypto_wipe(dek3, sizeof(dek3));
    crypto_wipe(pdek1, sizeof(pdek1));
    crypto_wipe(pdek2, sizeof(pdek2));
    db_close(db1);
    db_close(db2);
    db_close(db3);
    db_close(pdb1);
    db_close(pdb2);

    (void)unlink(sess_json);
    (void)unlink(sess_zip);
    (void)unlink(proton_out_json);
    (void)unlink(proton_in_json);
    (void)unlink(bw_out);
    (void)unlink(proton_sym);
    (void)unlink(proton_zip);
    (void)unlink(bw_enc_probe);
    (void)unlink(bw_in);
    (void)rmdir(dir);

    printf("PASS: test_proton_pass_and_cross_platform_bridge\n");
}

static bool buf_contains_bytes(const uint8_t *haystack,
                               size_t hay_len,
                               const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || hay_len < nlen) {
        return false;
    }
    for (size_t i = 0U; i <= hay_len - nlen; i++) {
        if (memcmp(haystack + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static void test_proton_pgp_and_zero_plaintext_cross_bridge(void) {
    char dir_tmpl[] = "/tmp/lockfast_proton_pgp_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char bw_enc_in[512];
    char pgp_zip[512];
    char pgp_zip_sym[512];
    char pgp_only[512];
    char pgp_only_sym[512];
    char sess_pgp_zip[512];
    char plain_zip[512];
    char bad_zip[512];
    char bw_enc_out[512];

    snprintf(bw_enc_in, sizeof(bw_enc_in), "%s/bw_enc_in.json", dir);
    snprintf(pgp_zip, sizeof(pgp_zip), "%s/proton_enc.zip", dir);
    snprintf(pgp_zip_sym, sizeof(pgp_zip_sym), "%s/proton_enc_sym.zip", dir);
    snprintf(pgp_only, sizeof(pgp_only), "%s/proton_only.pgp", dir);
    snprintf(pgp_only_sym, sizeof(pgp_only_sym), "%s/proton_only_sym.pgp", dir);
    snprintf(sess_pgp_zip, sizeof(sess_pgp_zip), "%s/sess_proton_enc.zip", dir);
    snprintf(plain_zip, sizeof(plain_zip), "%s/proton_plain.zip", dir);
    snprintf(bad_zip, sizeof(bad_zip), "%s/not_proton.zip", dir);
    snprintf(bw_enc_out, sizeof(bw_enc_out), "%s/bw_enc_out.json", dir);

    /* 1. Build a realistic Bitwarden encrypted JSON fixture (P-256 passkey + TOTP + password) */
    static const char BW_INNER_P256[] =
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"items\": [\n"
        "    {\n"
        "      \"type\": 1,\n"
        "      \"name\": \"GitHub Zero-Plaintext\",\n"
        "      \"notes\": \"PGP zero-plaintext note\",\n"
        "      \"login\": {\n"
        "        \"username\": \"octocat@github.com\",\n"
        "        \"password\": \"gh-zero-plaintext-secret-99!\",\n"
        "        \"totp\": \"JBSWY3DPEHPK3PXP\",\n"
        "        \"uris\": [{\"uri\": \"https://github.com\"}],\n"
        "        \"fido2Credentials\": [\n"
        "          {\n"
        "            \"credentialId\": \"f47ac10b-58cc-4372-a567-0e02b2c3d479\",\n"
        "            \"keyType\": \"public-key\",\n"
        "            \"keyAlgorithm\": \"ECDSA\",\n"
        "            \"keyCurve\": \"P-256\",\n"
        "            \"keyValue\": \"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\",\n"
        "            \"rpId\": \"github.com\",\n"
        "            \"userHandle\": \"dXNlcl8xMjM\",\n"
        "            \"userName\": \"octocat\",\n"
        "            \"counter\": \"11\",\n"
        "            \"rpName\": \"GitHub\",\n"
        "            \"userDisplayName\": \"Octo Cat\",\n"
        "            \"discoverable\": \"true\",\n"
        "            \"creationDate\": \"2026-06-01T12:00:00Z\"\n"
        "          }\n"
        "        ]\n"
        "      }\n"
        "    }\n"
        "  ]\n"
        "}\n";

    BwKdfParams pb_params = {BW_KDF_PBKDF2_SHA256, 5000U, 0U, 0U};
    const char *bw_salt = "octocat@github.com";
    const char *bw_in_pass = "BwInPass!2026";
    uint8_t bw_enc_key[BW_KEY_LEN], bw_mac_key[BW_KEY_LEN];
    ASSERT_TRUE(bw_derive_keys(bw_in_pass,
                               strlen(bw_in_pass),
                               bw_salt,
                               strlen(bw_salt),
                               &pb_params,
                               bw_enc_key,
                               bw_mac_key));
    char *enc_val = NULL, *enc_data = NULL;
    ASSERT_TRUE(bw_encstring_encrypt(bw_enc_key,
                                     bw_mac_key,
                                     (const uint8_t *)"val-ok",
                                     6U,
                                     &enc_val,
                                     NULL));
    ASSERT_TRUE(bw_encstring_encrypt(bw_enc_key,
                                     bw_mac_key,
                                     (const uint8_t *)BW_INNER_P256,
                                     sizeof(BW_INNER_P256) - 1U,
                                     &enc_data,
                                     NULL));
    size_t env_cap = strlen(enc_val) + strlen(enc_data) + 512U;
    char *bw_env = malloc(env_cap);
    ASSERT_TRUE(bw_env != NULL);
    snprintf(bw_env,
             env_cap,
             "{\"encrypted\":true,\"passwordProtected\":true,\"salt\":\"%s\","
             "\"kdfType\":0,\"kdfIterations\":5000,\"kdfMemory\":null,\"kdfParallelism\":null,"
             "\"encKeyValidation_DO_NOT_EDIT\":\"%s\",\"data\":\"%s\"}",
             bw_salt,
             enc_val,
             enc_data);
    write_raw_file(bw_enc_in, bw_env, strlen(bw_env));
    free(bw_env);
    free(enc_val);
    free(enc_data);
    crypto_wipe(bw_enc_key, sizeof(bw_enc_key));
    crypto_wipe(bw_mac_key, sizeof(bw_mac_key));

    sqlite3 *db1 = NULL, *db2 = NULL, *db3 = NULL;
    uint8_t dek1[VAULT_KEY_LEN], dek2[VAULT_KEY_LEN], dek3[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db1) && db_init_vault(db1, "pgp-db1-master", dek1));
    ASSERT_TRUE(db_open(":memory:", &db2) && db_init_vault(db2, "pgp-db2-master", dek2));
    ASSERT_TRUE(db_open(":memory:", &db3) && db_init_vault(db3, "pgp-db3-master", dek3));

    char err[256];
    TransferStats stats = {0U, 0U};
    ASSERT_TRUE(transfer_import_bitwarden_json_encrypted(db1, dek1, bw_enc_in, bw_in_pass, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    /* 2. Export zero-plaintext Proton Pass PGP ZIP */
    const char *pgp_pass = "ProtonPgpPass!2026";
    size_t exported = 0U;
    ASSERT_TRUE(transfer_export_proton_pgp_zip(db1, dek1, pgp_zip, pgp_pass, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);

    struct stat st;
    ASSERT_TRUE(stat(pgp_zip, &st) == 0 && (st.st_mode & 0777) == 0600);
    ASSERT_TRUE(!transfer_export_proton_pgp_zip(db1, dek1, pgp_zip, pgp_pass, &exported, err, sizeof(err)));
    ASSERT_TRUE(symlink(pgp_zip, pgp_zip_sym) == 0);
    ASSERT_TRUE(!transfer_export_proton_pgp_zip(db1, dek1, pgp_zip_sym, pgp_pass, &exported, err, sizeof(err)));
    ASSERT_TRUE(!transfer_import_proton_pgp_zip(db2, dek2, pgp_zip_sym, pgp_pass, &stats, err, sizeof(err)));

    /* Inspect raw ZIP bytes: valid PROTON_ZIP_PGP, zero plaintext secret leakage */
    ASSERT_TRUE(transfer_probe_proton_zip_file(pgp_zip, err, sizeof(err)) == PROTON_ZIP_PGP);

    FILE *zf = fopen(pgp_zip, "rb");
    ASSERT_TRUE(zf != NULL);
    ASSERT_TRUE(fseek(zf, 0, SEEK_END) == 0);
    long zsz = ftell(zf);
    ASSERT_TRUE(zsz > 200 && zsz < 65536);
    ASSERT_TRUE(fseek(zf, 0, SEEK_SET) == 0);
    uint8_t *zbuf = malloc((size_t)zsz);
    ASSERT_TRUE(zbuf != NULL);
    ASSERT_TRUE(fread(zbuf, 1U, (size_t)zsz, zf) == (size_t)zsz);
    fclose(zf);

    ASSERT_TRUE(zip_has_entry(zbuf, (size_t)zsz, "Proton Pass/data.pgp", "/data.pgp"));
    ASSERT_TRUE(!zip_has_entry(zbuf, (size_t)zsz, "Proton Pass/data.json", "/data.json"));
    ASSERT_TRUE(buf_contains_bytes(zbuf, (size_t)zsz, "-----BEGIN PGP MESSAGE-----"));
    ASSERT_TRUE(!buf_contains_bytes(zbuf, (size_t)zsz, "gh-zero-plaintext-secret-99!"));
    ASSERT_TRUE(!buf_contains_bytes(zbuf, (size_t)zsz, "JBSWY3DPEHPK3PXP"));
    ASSERT_TRUE(!buf_contains_bytes(zbuf, (size_t)zsz, "octocat@github.com"));
    ASSERT_TRUE(!buf_contains_bytes(zbuf, (size_t)zsz, "github.com"));
    ASSERT_TRUE(!buf_contains_bytes(zbuf, (size_t)zsz, "keyValue"));
    ASSERT_TRUE(!buf_contains_bytes(zbuf, (size_t)zsz, "MIGHAgEA"));
    free(zbuf);

    /* Wrong PGP passphrase must fail cleanly */
    ASSERT_TRUE(!transfer_import_proton_pgp_zip(db2, dek2, pgp_zip, "WrongPgpPassword!", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U);

    /* Import PGP ZIP -> db2 -> export Bitwarden encrypted JSON -> import into db3 */
    ASSERT_TRUE(transfer_import_proton_pgp_zip(db2, dek2, pgp_zip, pgp_pass, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    const char *bw_out_pass = "BwOutPass!2026";
    ASSERT_TRUE(transfer_export_bitwarden_json_encrypted(db2, dek2, bw_enc_out, bw_out_pass, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    ASSERT_TRUE(transfer_import_bitwarden_json_encrypted(db3, dek3, bw_enc_out, bw_out_pass, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    VaultSummary *l1 = NULL, *l2 = NULL, *l3 = NULL;
    size_t c1 = 0U, c2 = 0U, c3 = 0U;
    ASSERT_TRUE(db_list_entries(db1, dek1, NULL, &l1, &c1) && c1 == 1U);
    ASSERT_TRUE(db_list_entries(db2, dek2, NULL, &l2, &c2) && c2 == 1U);
    ASSERT_TRUE(db_list_entries(db3, dek3, NULL, &l3, &c3) && c3 == 1U);

    VaultEntry e1, e2, e3;
    ASSERT_TRUE(db_get_entry(db1, dek1, l1[0].id, &e1));
    ASSERT_TRUE(db_get_entry(db2, dek2, l2[0].id, &e2));
    ASSERT_TRUE(db_get_entry(db3, dek3, l3[0].id, &e3));

    ASSERT_TRUE(strcmp(e1.password, e2.password) == 0 && strcmp(e2.password, e3.password) == 0);
    ASSERT_TRUE(strcmp(e1.totp, e2.totp) == 0 && strcmp(e2.totp, e3.totp) == 0);
    ASSERT_TRUE(e1.passkey.present && e2.passkey.present && e3.passkey.present);
    ASSERT_TRUE(strcmp(e1.passkey.credential_id, e3.passkey.credential_id) == 0);
    ASSERT_TRUE(strcmp(e1.passkey.user_handle, e3.passkey.user_handle) == 0);

    ProtonRawKey rk1, rk2, rk3;
    ASSERT_TRUE(proton_pkcs8_decode(e1.passkey.key_value, &rk1));
    ASSERT_TRUE(proton_pkcs8_decode(e2.passkey.key_value, &rk2));
    ASSERT_TRUE(proton_pkcs8_decode(e3.passkey.key_value, &rk3));
    ASSERT_TRUE(rk1.alg == PROTON_KEY_P256 && rk2.alg == PROTON_KEY_P256 && rk3.alg == PROTON_KEY_P256);
    ASSERT_TRUE(memcmp(rk1.d, rk2.d, 32U) == 0 && memcmp(rk2.d, rk3.d, 32U) == 0);
    ASSERT_TRUE(memcmp(rk1.x, rk2.x, 32U) == 0 && memcmp(rk2.x, rk3.x, 32U) == 0);
    ASSERT_TRUE(memcmp(rk1.y, rk2.y, 32U) == 0 && memcmp(rk2.y, rk3.y, 32U) == 0);

    crypto_wipe(&rk1, sizeof(rk1));
    crypto_wipe(&rk2, sizeof(rk2));
    crypto_wipe(&rk3, sizeof(rk3));
    crypto_wipe(&e2, sizeof(e2));
    crypto_wipe(&e3, sizeof(e3));

    /* 3. All 4 session wrappers (import/export .pgp and PGP .zip) + plaintext ZIP probe checks */
    LockfastSession s1, s2;
    session_init(&s1, 60);
    session_init(&s2, 60);
    bool s_init = false;
    ASSERT_TRUE(session_open(&s1, ":memory:", &s_init) && !s_init);
    ASSERT_TRUE(session_create(&s1, "sess-pgp-s1-master"));
    ASSERT_TRUE(session_import_proton_pgp_zip(&s1, pgp_zip, pgp_pass, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    ASSERT_TRUE(session_export_proton_pgp(&s1, pgp_only, "StandalonePgp!2026", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    ASSERT_TRUE(stat(pgp_only, &st) == 0 && (st.st_mode & 0777) == 0600);
    ASSERT_TRUE(symlink(pgp_only, pgp_only_sym) == 0);
    ASSERT_TRUE(!session_export_proton_pgp(&s1, pgp_only_sym, "StandalonePgp!2026", &exported, err, sizeof(err)));

    ASSERT_TRUE(session_open(&s2, ":memory:", &s_init) && !s_init);
    ASSERT_TRUE(session_create(&s2, "sess-pgp-s2-master"));
    ASSERT_TRUE(!session_import_proton_pgp(&s2, pgp_only, "WrongStandalone!", &stats, err, sizeof(err)));
    ASSERT_TRUE(session_import_proton_pgp(&s2, pgp_only, "StandalonePgp!2026", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    ASSERT_TRUE(session_export_proton_pgp_zip(&s2, sess_pgp_zip, "SessPgpZip!2026", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    ASSERT_TRUE(transfer_probe_proton_zip_file(sess_pgp_zip, err, sizeof(err)) == PROTON_ZIP_PGP);

    VaultSummary *sl2 = NULL;
    size_t sc2 = 0U;
    ASSERT_TRUE(session_list_entries(&s2, NULL, &sl2, &sc2) && sc2 == 1U);
    VaultEntry se2;
    ASSERT_TRUE(session_get_entry(&s2, sl2[0].id, &se2));
    ASSERT_TRUE(strcmp(se2.password, e1.password) == 0);
    ASSERT_TRUE(strcmp(se2.totp, e1.totp) == 0);
    ASSERT_TRUE(se2.passkey.present && strcmp(se2.passkey.credential_id, e1.passkey.credential_id) == 0);
    crypto_wipe(&se2, sizeof(se2));
    crypto_wipe(sl2, sc2 * sizeof(VaultSummary));
    free(sl2);
    session_lock(&s1);
    session_lock(&s2);

    /* Probe plaintext ZIP vs PGP ZIP vs non-Proton ZIP */
    ASSERT_TRUE(transfer_export_proton_zip(db1, dek1, plain_zip, &exported, err, sizeof(err)));
    ASSERT_TRUE(transfer_probe_proton_zip_file(plain_zip, err, sizeof(err)) == PROTON_ZIP_PLAINTEXT);
    ASSERT_TRUE(zip_write_single_store_file(bad_zip, "other/readme.txt", (const uint8_t *)"hi", 2U, err, sizeof(err)));
    ASSERT_TRUE(transfer_probe_proton_zip_file(bad_zip, err, sizeof(err)) == PROTON_ZIP_INVALID);

    crypto_wipe(&e1, sizeof(e1));
    crypto_wipe(l1, c1 * sizeof(VaultSummary));
    free(l1);
    crypto_wipe(l2, c2 * sizeof(VaultSummary));
    free(l2);
    crypto_wipe(l3, c3 * sizeof(VaultSummary));
    free(l3);

    crypto_wipe(dek1, sizeof(dek1));
    crypto_wipe(dek2, sizeof(dek2));
    crypto_wipe(dek3, sizeof(dek3));
    db_close(db1);
    db_close(db2);
    db_close(db3);

    (void)unlink(bw_enc_out);
    (void)unlink(bad_zip);
    (void)unlink(plain_zip);
    (void)unlink(sess_pgp_zip);
    (void)unlink(pgp_only_sym);
    (void)unlink(pgp_only);
    (void)unlink(pgp_zip_sym);
    (void)unlink(pgp_zip);
    (void)unlink(bw_enc_in);
    (void)rmdir(dir);

    printf("PASS: test_proton_pgp_and_zero_plaintext_cross_bridge\n");
}

static void test_folders_and_bw_org_collections_roundtrip(void) {
    char dir_tmpl[] = "/tmp/lockfast_org_folders_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char bk3_path[512];
    char bw_pers_plain[512];
    char bw_pers_enc[512];
    char bw_org_plain[512];
    char bw_org_enc[512];
    char sess_org_plain[512];
    char sess_org_enc[512];
    snprintf(bk3_path, sizeof(bk3_path), "%s/vault_v3.lockfast", dir);
    snprintf(bw_pers_plain, sizeof(bw_pers_plain), "%s/bw_pers_plain.json", dir);
    snprintf(bw_pers_enc, sizeof(bw_pers_enc), "%s/bw_pers_enc.json", dir);
    snprintf(bw_org_plain, sizeof(bw_org_plain), "%s/bw_org_plain.json", dir);
    snprintf(bw_org_enc, sizeof(bw_org_enc), "%s/bw_org_enc.json", dir);
    snprintf(sess_org_plain, sizeof(sess_org_plain), "%s/sess_org_plain.json", dir);
    snprintf(sess_org_enc, sizeof(sess_org_enc), "%s/sess_org_enc.json", dir);

    sqlite3 *db1 = NULL;
    uint8_t dek1[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db1) && db_init_vault(db1, "master-org-1", dek1));

    /* 1. Validation & backward-compatible 3-field meta_blob packing */
    VaultEntry e_empty;
    memset(&e_empty, 0, sizeof(e_empty));
    snprintf(e_empty.title, sizeof(e_empty.title), "LegacyEmpty");
    snprintf(e_empty.username, sizeof(e_empty.username), "user@legacy");
    snprintf(e_empty.url, sizeof(e_empty.url), "https://legacy.example");
    snprintf(e_empty.password, sizeof(e_empty.password), "leg-pw");
    ASSERT_TRUE(vault_entry_is_valid(&e_empty));

    int64_t empty_id = 0;
    ASSERT_TRUE(db_add_entry(db1, dek1, &e_empty, &empty_id) && empty_id > 0);

    sqlite3_stmt *st_blob = NULL;
    ASSERT_TRUE(sqlite3_prepare_v2(db1,
                                   "SELECT LENGTH(meta_blob) FROM entries WHERE id = ?;",
                                   -1,
                                   &st_blob,
                                   NULL) == SQLITE_OK);
    ASSERT_TRUE(sqlite3_bind_int64(st_blob, 1, (sqlite3_int64)empty_id) == SQLITE_OK);
    ASSERT_TRUE(sqlite3_step(st_blob) == SQLITE_ROW);
    int raw_meta_len = sqlite3_column_int(st_blob, 0);
    sqlite3_finalize(st_blob);
    int expected_3field_blob_len = (int)(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES +
                                         crypto_aead_xchacha20poly1305_ietf_ABYTES +
                                         12U +
                                         strlen(e_empty.title) +
                                         strlen(e_empty.username) +
                                         strlen(e_empty.url));
    ASSERT_TRUE(raw_meta_len == expected_3field_blob_len);

    /* Reject ASCII control chars in folder / collection */
    VaultEntry bad_e = e_empty;
    snprintf(bad_e.folder, sizeof(bad_e.folder), "Bad\nFolder");
    ASSERT_TRUE(!vault_entry_is_valid(&bad_e));
    ASSERT_TRUE(!db_add_entry(db1, dek1, &bad_e, NULL));

    bad_e = e_empty;
    snprintf(bad_e.collection, sizeof(bad_e.collection), "Bad\x1b" "Coll");
    ASSERT_TRUE(!vault_entry_is_valid(&bad_e));
    ASSERT_TRUE(!db_add_entry(db1, dek1, &bad_e, NULL));

    VaultSummary bad_sum;
    memset(&bad_sum, 0, sizeof(bad_sum));
    snprintf(bad_sum.title, sizeof(bad_sum.title), "Ok");
    snprintf(bad_sum.folder, sizeof(bad_sum.folder), "Bad\x7f");
    ASSERT_TRUE(!vault_summary_is_valid(&bad_sum));

    /* 2. Add entries with folder, collection, both + passkey; verify search matches folder/collection */
    static const char P256_PKCS8[] =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ";

    VaultEntry e_folder;
    memset(&e_folder, 0, sizeof(e_folder));
    snprintf(e_folder.title, sizeof(e_folder.title), "GitHub Enterprise");
    snprintf(e_folder.username, sizeof(e_folder.username), "octocat");
    snprintf(e_folder.url, sizeof(e_folder.url), "https://github.com");
    snprintf(e_folder.folder, sizeof(e_folder.folder), "Engineering");
    snprintf(e_folder.password, sizeof(e_folder.password), "eng-gh-pw");
    snprintf(e_folder.totp, sizeof(e_folder.totp), "JBSWY3DPEHPK3PXP");
    e_folder.passkey.present = true;
    snprintf(e_folder.passkey.credential_id, sizeof(e_folder.passkey.credential_id),
             "f47ac10b-58cc-4372-a567-0e02b2c3d479");
    snprintf(e_folder.passkey.key_type, sizeof(e_folder.passkey.key_type), "public-key");
    snprintf(e_folder.passkey.key_algorithm, sizeof(e_folder.passkey.key_algorithm), "ECDSA");
    snprintf(e_folder.passkey.key_curve, sizeof(e_folder.passkey.key_curve), "P-256");
    snprintf(e_folder.passkey.key_value, sizeof(e_folder.passkey.key_value), "%s", P256_PKCS8);
    snprintf(e_folder.passkey.rp_id, sizeof(e_folder.passkey.rp_id), "github.com");
    snprintf(e_folder.passkey.user_handle, sizeof(e_folder.passkey.user_handle), "dXNlcl8xMjM");
    snprintf(e_folder.passkey.user_name, sizeof(e_folder.passkey.user_name), "octocat");
    snprintf(e_folder.passkey.counter, sizeof(e_folder.passkey.counter), "7");
    snprintf(e_folder.passkey.rp_name, sizeof(e_folder.passkey.rp_name), "GitHub");
    snprintf(e_folder.passkey.user_display_name, sizeof(e_folder.passkey.user_display_name), "Octo Cat");
    snprintf(e_folder.passkey.discoverable, sizeof(e_folder.passkey.discoverable), "true");
    snprintf(e_folder.passkey.creation_date, sizeof(e_folder.passkey.creation_date), "2026-06-01T12:00:00Z");

    VaultEntry e_coll;
    memset(&e_coll, 0, sizeof(e_coll));
    snprintf(e_coll.title, sizeof(e_coll.title), "AWS Root");
    snprintf(e_coll.username, sizeof(e_coll.username), "infra@corp.io");
    snprintf(e_coll.url, sizeof(e_coll.url), "https://aws.amazon.com");
    snprintf(e_coll.folder, sizeof(e_coll.folder), "CloudOps");
    snprintf(e_coll.collection, sizeof(e_coll.collection), "ProdCore, SecOps");
    snprintf(e_coll.password, sizeof(e_coll.password), "aws-root-pw");

    ASSERT_TRUE(vault_entry_is_valid(&e_folder));
    ASSERT_TRUE(vault_entry_is_valid(&e_coll));
    ASSERT_TRUE(db_add_entry(db1, dek1, &e_folder, NULL));
    ASSERT_TRUE(db_add_entry(db1, dek1, &e_coll, NULL));

    VaultSummary *slist = NULL;
    size_t scount = 0U;
    ASSERT_TRUE(db_list_entries(db1, dek1, "engineering", &slist, &scount) && scount == 1U);
    ASSERT_TRUE(strcmp(slist[0].title, "GitHub Enterprise") == 0);
    ASSERT_TRUE(strcmp(slist[0].folder, "Engineering") == 0);
    ASSERT_TRUE(slist[0].collection[0] == '\0');
    free(slist);

    ASSERT_TRUE(db_list_entries(db1, dek1, "secops", &slist, &scount) && scount == 1U);
    ASSERT_TRUE(strcmp(slist[0].title, "AWS Root") == 0);
    ASSERT_TRUE(strcmp(slist[0].folder, "CloudOps") == 0);
    ASSERT_TRUE(strcmp(slist[0].collection, "ProdCore, SecOps") == 0);
    free(slist);

    /* 3. LOCKFASTBK3 export/import + legacy LOCKFASTBK1/LOCKFASTBK2 payload compatibility */
    char err[256];
    size_t exported = 0U;
    ASSERT_TRUE(transfer_export_lockfast(db1, dek1, bk3_path, "Bk3-Secret!99", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 3U);

    FILE *bf = fopen(bk3_path, "rb");
    ASSERT_TRUE(bf != NULL);
    char magic[12] = "";
    ASSERT_TRUE(fread(magic, 1U, 11U, bf) == 11U);
    fclose(bf);
    ASSERT_TRUE(memcmp(magic, "LOCKFASTBK3", 11U) == 0);

    sqlite3 *db_bk = NULL;
    uint8_t dek_bk[VAULT_KEY_LEN];
    TransferStats stats = {0U, 0U};
    ASSERT_TRUE(db_open(":memory:", &db_bk) && db_init_vault(db_bk, "master-bk", dek_bk));
    ASSERT_TRUE(transfer_import_lockfast(db_bk, dek_bk, bk3_path, "Bk3-Secret!99", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 3U && stats.skipped == 0U);

    ASSERT_TRUE(db_list_entries(db_bk, dek_bk, "ProdCore", &slist, &scount) && scount == 1U);
    VaultEntry got_bk;
    ASSERT_TRUE(db_get_entry(db_bk, dek_bk, slist[0].id, &got_bk));
    ASSERT_TRUE(strcmp(got_bk.folder, "CloudOps") == 0);
    ASSERT_TRUE(strcmp(got_bk.collection, "ProdCore, SecOps") == 0);
    free(slist);
    ASSERT_TRUE(db_list_entries(db_bk, dek_bk, "Engineering", &slist, &scount) && scount == 1U);
    ASSERT_TRUE(db_get_entry(db_bk, dek_bk, slist[0].id, &got_bk));
    ASSERT_TRUE(got_bk.passkey.present && strcmp(got_bk.passkey.credential_id, e_folder.passkey.credential_id) == 0);
    crypto_wipe(&got_bk, sizeof(got_bk));
    free(slist);

    /* Legacy V2 & V1 payload decode directly */
    uint8_t v2_buf[256];
    size_t v2_off = 0U;
    v2_off = append_lp_str_test(v2_buf, sizeof(v2_buf), v2_off, "V2Legacy");
    v2_off = append_lp_str_test(v2_buf, sizeof(v2_buf), v2_off, "u2");
    v2_off = append_lp_str_test(v2_buf, sizeof(v2_buf), v2_off, "https://v2.test");
    v2_off = append_lp_str_test(v2_buf, sizeof(v2_buf), v2_off, "pw2");
    v2_off = append_lp_str_test(v2_buf, sizeof(v2_buf), v2_off, "");
    v2_off = append_lp_str_test(v2_buf, sizeof(v2_buf), v2_off, "");
    size_t v1_off = v2_off;
    v2_buf[v2_off++] = 0U;
    ASSERT_TRUE(transfer_import_backup_payload(db_bk, dek_bk, 2U, 1U, v2_buf, v2_off, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U);
    /* Re-import as V1 matches duplicate since title/user/url/folder/collection/secrets match */
    ASSERT_TRUE(transfer_import_backup_payload(db_bk, dek_bk, 1U, 1U, v2_buf, v1_off, &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 0U && stats.skipped == 1U);
    db_close(db_bk);
    crypto_wipe(dek_bk, sizeof(dek_bk));

    /* 4. Bitwarden Personal folders[]/folderId round-trip (plaintext & encrypted, items before folders) */
    static const char BW_PERS_AFTER_JSON[] =
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"items\": [\n"
        "    {\"type\": 1, \"folderId\": \"fld-w\", \"name\": \"WorkApp\", \"login\": {\"username\": \"w@co\", \"password\": \"w-pw\"}}\n"
        "  ],\n"
        "  \"folders\": [{\"id\": \"fld-w\", \"name\": \"Work\"}]\n"
        "}\n";
    sqlite3 *db_pers = NULL;
    uint8_t dek_pers[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db_pers) && db_init_vault(db_pers, "pers-pw", dek_pers));
    ASSERT_TRUE(transfer_import_bitwarden_json_buf(db_pers,
                                                   dek_pers,
                                                   (const uint8_t *)BW_PERS_AFTER_JSON,
                                                   sizeof(BW_PERS_AFTER_JSON) - 1U,
                                                   &stats,
                                                   err,
                                                   sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U);
    ASSERT_TRUE(db_list_entries(db_pers, dek_pers, NULL, &slist, &scount) && scount == 1U);
    ASSERT_TRUE(strcmp(slist[0].folder, "Work") == 0);
    free(slist);
    db_close(db_pers);
    crypto_wipe(dek_pers, sizeof(dek_pers));

    ASSERT_TRUE(transfer_export_bitwarden_json(db1, dek1, bw_pers_plain, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 3U);
    ASSERT_TRUE(transfer_export_bitwarden_json_encrypted(db1, dek1, bw_pers_enc, "BwPers!2026", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 3U);

    sqlite3 *db_pers_rt = NULL;
    uint8_t dek_pers_rt[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db_pers_rt) && db_init_vault(db_pers_rt, "pers-rt", dek_pers_rt));
    ASSERT_TRUE(transfer_import_bitwarden_json_encrypted(db_pers_rt, dek_pers_rt, bw_pers_enc, "BwPers!2026", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 3U && stats.skipped == 0U);
    ASSERT_TRUE(db_list_entries(db_pers_rt, dek_pers_rt, "Engineering", &slist, &scount) && scount == 1U);
    ASSERT_TRUE(strcmp(slist[0].folder, "Engineering") == 0);
    free(slist);
    ASSERT_TRUE(db_list_entries(db_pers_rt, dek_pers_rt, "CloudOps", &slist, &scount) && scount == 1U);
    ASSERT_TRUE(strcmp(slist[0].folder, "CloudOps") == 0);
    free(slist);
    db_close(db_pers_rt);
    crypto_wipe(dek_pers_rt, sizeof(dek_pers_rt));

    /* 5. Bitwarden Organization collections[]/collectionIds round-trip (plaintext & encrypted) */
    static const char BW_ORG_FIXTURE[] =
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"collections\": [\n"
        "    {\"id\": \"col-1\", \"organizationId\": \"org-1\", \"name\": \"Backend\", \"externalId\": null},\n"
        "    {\"id\": \"col-2\", \"organizationId\": \"org-1\", \"name\": \"Security\", \"externalId\": null}\n"
        "  ],\n"
        "  \"items\": [\n"
        "    {\n"
        "      \"id\": \"itm-1\",\n"
        "      \"organizationId\": \"org-1\",\n"
        "      \"folderId\": null,\n"
        "      \"collectionIds\": [\"col-1\", \"col-2\"],\n"
        "      \"type\": 1,\n"
        "      \"name\": \"Prod Vault Auth\",\n"
        "      \"notes\": \"Org passkey item\",\n"
        "      \"login\": {\n"
        "        \"username\": \"admin@org.io\",\n"
        "        \"password\": \"org-pass-999\",\n"
        "        \"totp\": \"JBSWY3DPEHPK3PXP\",\n"
        "        \"uris\": [{\"match\": null, \"uri\": \"https://auth.org.io\"}],\n"
        "        \"fido2Credentials\": [\n"
        "          {\n"
        "            \"credentialId\": \"f47ac10b-58cc-4372-a567-0e02b2c3d479\",\n"
        "            \"keyType\": \"public-key\",\n"
        "            \"keyAlgorithm\": \"ECDSA\",\n"
        "            \"keyCurve\": \"P-256\",\n"
        "            \"keyValue\": \"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\",\n"
        "            \"rpId\": \"auth.org.io\",\n"
        "            \"userHandle\": \"b3JnX2FkbWlu\",\n"
        "            \"userName\": \"admin\",\n"
        "            \"counter\": \"12\",\n"
        "            \"rpName\": \"OrgAuth\",\n"
        "            \"userDisplayName\": \"Org Admin\",\n"
        "            \"discoverable\": \"true\",\n"
        "            \"creationDate\": \"2026-06-01T12:00:00Z\"\n"
        "          }\n"
        "        ]\n"
        "      }\n"
        "    }\n"
        "  ]\n"
        "}\n";

    sqlite3 *db_org1 = NULL, *db_org2 = NULL;
    uint8_t dek_org1[VAULT_KEY_LEN], dek_org2[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db_org1) && db_init_vault(db_org1, "org1-master", dek_org1));
    ASSERT_TRUE(db_open(":memory:", &db_org2) && db_init_vault(db_org2, "org2-master", dek_org2));

    ASSERT_TRUE(transfer_import_bitwarden_json_buf(db_org1,
                                                   dek_org1,
                                                   (const uint8_t *)BW_ORG_FIXTURE,
                                                   sizeof(BW_ORG_FIXTURE) - 1U,
                                                   &stats,
                                                   err,
                                                   sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);
    ASSERT_TRUE(transfer_export_bitwarden_org_json(db_org1, dek_org1, bw_org_plain, &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);
    ASSERT_TRUE(transfer_export_bitwarden_org_json_encrypted(db_org1, dek_org1, bw_org_enc, "OrgEnc!2026", &exported, err, sizeof(err)));
    ASSERT_TRUE(exported == 1U);

    /* Session wrapper checks for org exports */
    LockfastSession sorg;
    session_init(&sorg, 60);
    bool sinit = false;
    ASSERT_TRUE(session_open(&sorg, ":memory:", &sinit) && !sinit);
    ASSERT_TRUE(session_create(&sorg, "sess-org-pw"));
    ASSERT_TRUE(session_add_entry(&sorg, &e_coll, NULL));
    ASSERT_TRUE(session_export_bitwarden_org_json(&sorg, sess_org_plain, &exported, err, sizeof(err)) && exported == 1U);
    ASSERT_TRUE(session_export_bitwarden_org_json_encrypted(&sorg, sess_org_enc, "SessOrg!99", &exported, err, sizeof(err)) && exported == 1U);
    session_lock(&sorg);

    /* Re-import encrypted org export into db_org2 and assert exact fidelity */
    ASSERT_TRUE(transfer_import_bitwarden_json_encrypted(db_org2, dek_org2, bw_org_enc, "OrgEnc!2026", &stats, err, sizeof(err)));
    ASSERT_TRUE(stats.imported == 1U && stats.skipped == 0U);

    ASSERT_TRUE(db_list_entries(db_org2, dek_org2, NULL, &slist, &scount) && scount == 1U);
    VaultEntry got_org1, got_org2;
    VaultSummary *sorg1 = NULL;
    size_t corg1 = 0U;
    ASSERT_TRUE(db_list_entries(db_org1, dek_org1, NULL, &sorg1, &corg1) && corg1 == 1U);
    ASSERT_TRUE(db_get_entry(db_org1, dek_org1, sorg1[0].id, &got_org1));
    ASSERT_TRUE(db_get_entry(db_org2, dek_org2, slist[0].id, &got_org2));
    ASSERT_TRUE(strcmp(got_org2.collection, "Backend, Security") == 0);
    ASSERT_TRUE(strcmp(got_org2.password, "org-pass-999") == 0);
    ASSERT_TRUE(strcmp(got_org2.totp, "JBSWY3DPEHPK3PXP") == 0);
    ASSERT_TRUE(got_org2.passkey.present);
    ASSERT_TRUE(strcmp(got_org2.passkey.credential_id, got_org1.passkey.credential_id) == 0);
    ASSERT_TRUE(strcmp(got_org2.passkey.user_handle, got_org1.passkey.user_handle) == 0);
    ProtonRawKey rko1, rko2;
    ASSERT_TRUE(proton_pkcs8_decode(got_org1.passkey.key_value, &rko1));
    ASSERT_TRUE(proton_pkcs8_decode(got_org2.passkey.key_value, &rko2));
    ASSERT_TRUE(rko1.alg == PROTON_KEY_P256 && rko2.alg == PROTON_KEY_P256);
    ASSERT_TRUE(memcmp(rko1.d, rko2.d, 32U) == 0);
    ASSERT_TRUE(memcmp(rko1.x, rko2.x, 32U) == 0);
    ASSERT_TRUE(memcmp(rko1.y, rko2.y, 32U) == 0);
    crypto_wipe(&rko1, sizeof(rko1));
    crypto_wipe(&rko2, sizeof(rko2));
    crypto_wipe(&got_org1, sizeof(got_org1));
    crypto_wipe(&got_org2, sizeof(got_org2));
    free(sorg1);
    free(slist);
    db_close(db_org1);
    db_close(db_org2);
    crypto_wipe(dek_org1, sizeof(dek_org1));
    crypto_wipe(dek_org2, sizeof(dek_org2));

    /* 6. Proton Pass multi-vault folder mapping + contentFormatVersion > 8 best-effort warning */
    static const char PROTON_V9_JSON[] =
        "{\n"
        "  \"encrypted\": false,\n"
        "  \"vaults\": {\n"
        "    \"v1\": {\n"
        "      \"name\": \"Work Vault\",\n"
        "      \"items\": [\n"
        "        {\n"
        "          \"state\": 1,\n"
        "          \"data\": {\n"
        "            \"type\": \"login\",\n"
        "            \"metadata\": {\"name\": \"FutureApp\", \"note\": \"v9 note\"},\n"
        "            \"content\": {\n"
        "              \"itemEmail\": \"future@co\",\n"
        "              \"password\": \"future-pw\",\n"
        "              \"urls\": [\"https://future.co\"],\n"
        "              \"totpUri\": \"JBSWY3DPEHPK3PXP\",\n"
        "              \"passkeys\": [{\"content\": \"AAAA\"}]\n"
        "            }\n"
        "          },\n"
        "          \"contentFormatVersion\": 9\n"
        "        }\n"
        "      ]\n"
        "    },\n"
        "    \"v2\": {\n"
        "      \"name\": \"Family\",\n"
        "      \"items\": [\n"
        "        {\n"
        "          \"state\": 1,\n"
        "          \"contentFormatVersion\": 8,\n"
        "          \"data\": {\n"
        "            \"type\": \"login\",\n"
        "            \"metadata\": {\"name\": \"StreamBox\", \"note\": \"\"},\n"
        "            \"content\": {\"itemEmail\": \"fam@co\", \"password\": \"fam-pw\", \"urls\": [], \"passkeys\": []}\n"
        "          }\n"
        "        }\n"
        "      ]\n"
        "    }\n"
        "  }\n"
        "}\n";

    static const char PROTON_V8_BAD_PK[] =
        "{\"vaults\":{\"v1\":{\"items\":[{\"state\":1,\"contentFormatVersion\":8,"
        "\"data\":{\"type\":\"login\",\"metadata\":{\"name\":\"BadPK\"},"
        "\"content\":{\"itemUsername\":\"u\",\"passkeys\":[{\"content\":\"AAAA\"}]}}}]}}}";

    sqlite3 *db_pv = NULL;
    uint8_t dek_pv[VAULT_KEY_LEN];
    ASSERT_TRUE(db_open(":memory:", &db_pv) && db_init_vault(db_pv, "pv-master", dek_pv));
    err[0] = '\0';
    ASSERT_TRUE(transfer_import_proton_json_buf(db_pv,
                                                dek_pv,
                                                (const uint8_t *)PROTON_V9_JSON,
                                                sizeof(PROTON_V9_JSON) - 1U,
                                                &stats,
                                                err,
                                                sizeof(err)));
    ASSERT_TRUE(stats.imported == 2U && stats.skipped == 0U);
    ASSERT_TRUE(strstr(err, "contentFormatVersion") != NULL);

    ASSERT_TRUE(db_list_entries(db_pv, dek_pv, "Work Vault", &slist, &scount) && scount == 1U);
    VaultEntry got_pv;
    ASSERT_TRUE(db_get_entry(db_pv, dek_pv, slist[0].id, &got_pv));
    ASSERT_TRUE(strcmp(got_pv.folder, "Work Vault") == 0);
    ASSERT_TRUE(strcmp(got_pv.password, "future-pw") == 0);
    ASSERT_TRUE(strcmp(got_pv.totp, "JBSWY3DPEHPK3PXP") == 0);
    ASSERT_TRUE(!got_pv.passkey.present);
    crypto_wipe(&got_pv, sizeof(got_pv));
    free(slist);

    ASSERT_TRUE(db_list_entries(db_pv, dek_pv, "Family", &slist, &scount) && scount == 1U);
    ASSERT_TRUE(strcmp(slist[0].folder, "Family") == 0);
    free(slist);

    ASSERT_TRUE(!transfer_import_proton_json_buf(db_pv,
                                                 dek_pv,
                                                 (const uint8_t *)PROTON_V8_BAD_PK,
                                                 sizeof(PROTON_V8_BAD_PK) - 1U,
                                                 &stats,
                                                 err,
                                                 sizeof(err)));
    db_close(db_pv);
    crypto_wipe(dek_pv, sizeof(dek_pv));

    crypto_wipe(&e_empty, sizeof(e_empty));
    crypto_wipe(&e_folder, sizeof(e_folder));
    crypto_wipe(&e_coll, sizeof(e_coll));
    crypto_wipe(&bad_e, sizeof(bad_e));
    crypto_wipe(dek1, sizeof(dek1));
    db_close(db1);

    (void)unlink(sess_org_enc);
    (void)unlink(sess_org_plain);
    (void)unlink(bw_org_enc);
    (void)unlink(bw_org_plain);
    (void)unlink(bw_pers_enc);
    (void)unlink(bw_pers_plain);
    (void)unlink(bk3_path);
    (void)rmdir(dir);

    printf("PASS: test_folders_and_bw_org_collections_roundtrip\n");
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
    test_transfer_lockfast_and_csv();
    test_session_and_runtime();
    test_passkey_storage_and_backup();
    test_bitwarden_json_passkey_roundtrip();
    test_bitwarden_encrypted_json_roundtrip();
    test_landlock_sandbox();
    test_proton_pass_and_cross_platform_bridge();
    test_proton_pgp_and_zero_plaintext_cross_bridge();
    test_folders_and_bw_org_collections_roundtrip();
    printf("ALL TESTS PASSED\n");
    return 0;
}
