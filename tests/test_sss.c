#define _POSIX_C_SOURCE 200809L

#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "session.h"
#include "sss.h"
#include "vault.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ASSERT_TRUE(expr)                                                   \
    do {                                                                    \
        if (!(expr)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            abort();                                                        \
        }                                                                   \
    } while (0)

static bool all_zero(const void *p, size_t len) {
    const uint8_t *b = (const uint8_t *)p;
    for (size_t i = 0U; i < len; i++) {
        if (b[i] != 0U) {
            return false;
        }
    }
    return true;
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

static void test_gf256_field_axioms(void) {
    ASSERT_TRUE(sss_gf256_inv(0U) == 0U);
    for (unsigned int a = 1U; a < 256U; a++) {
        uint8_t ua = (uint8_t)a;
        uint8_t inv = sss_gf256_inv(ua);
        ASSERT_TRUE(inv != 0U);
        ASSERT_TRUE(sss_gf256_mul(ua, inv) == 1U);
        ASSERT_TRUE(sss_gf256_mul(inv, ua) == 1U);
        ASSERT_TRUE(sss_gf256_mul(ua, 0U) == 0U);
        ASSERT_TRUE(sss_gf256_mul(0U, ua) == 0U);
        ASSERT_TRUE(sss_gf256_mul(ua, 1U) == ua);
    }

    for (unsigned int a = 0U; a < 256U; a += 7U) {
        for (unsigned int b = 0U; b < 256U; b += 5U) {
            uint8_t ua = (uint8_t)a;
            uint8_t ub = (uint8_t)b;
            ASSERT_TRUE(sss_gf256_mul(ua, ub) == sss_gf256_mul(ub, ua));
            for (unsigned int c = 0U; c < 256U; c += 29U) {
                uint8_t uc = (uint8_t)c;
                uint8_t lhs_assoc = sss_gf256_mul(sss_gf256_mul(ua, ub), uc);
                uint8_t rhs_assoc = sss_gf256_mul(ua, sss_gf256_mul(ub, uc));
                ASSERT_TRUE(lhs_assoc == rhs_assoc);

                uint8_t lhs_dist = sss_gf256_mul(ua, (uint8_t)(ub ^ uc));
                uint8_t rhs_dist = (uint8_t)(sss_gf256_mul(ua, ub) ^ sss_gf256_mul(ua, uc));
                ASSERT_TRUE(lhs_dist == rhs_dist);
            }
        }
    }
    printf("PASS: test_gf256_field_axioms\n");
}

static void test_shamir_subsets_and_codec(void) {
    uint8_t secret[SSS_SECRET_LEN];
    uint8_t recovered[SSS_SECRET_LEN];
    for (size_t i = 0U; i < SSS_SECRET_LEN; i++) {
        secret[i] = (uint8_t)(0xA5U ^ (uint8_t)(i * 13U));
    }

    SssShare shares[SSS_MAX_SHARES];
    ASSERT_TRUE(!sss_split(NULL, 2U, 3U, shares));
    ASSERT_TRUE(!sss_split(secret, 1U, 3U, shares));
    ASSERT_TRUE(!sss_split(secret, 4U, 3U, shares));
    ASSERT_TRUE(!sss_split(secret, 2U, 17U, shares));
    ASSERT_TRUE(!sss_split(secret, 2U, 3U, NULL));

    /* 2-of-3: every pair succeeds, duplicates / 1-share fail */
    ASSERT_TRUE(sss_split(secret, 2U, 3U, shares));
    static const size_t pairs23[3][2] = {{0U, 1U}, {0U, 2U}, {1U, 2U}};
    for (size_t p = 0U; p < 3U; p++) {
        SssShare sub[2] = {shares[pairs23[p][0]], shares[pairs23[p][1]]};
        ASSERT_TRUE(sss_combine(sub, 2U, recovered));
        ASSERT_TRUE(memcmp(recovered, secret, SSS_SECRET_LEN) == 0);
    }
    /* Duplicate share index rejected */
    SssShare dup[2] = {shares[1], shares[1]};
    ASSERT_TRUE(!sss_combine(dup, 2U, recovered));
    ASSERT_TRUE(all_zero(recovered, SSS_SECRET_LEN));
    /* M-1 shares rejected */
    ASSERT_TRUE(!sss_combine(shares, 1U, recovered));
    ASSERT_TRUE(all_zero(recovered, SSS_SECRET_LEN));

    /* 3-of-5: all 10 triples + 4-share + 5-share succeed, 2-share fails */
    ASSERT_TRUE(sss_split(secret, 3U, 5U, shares));
    size_t triple_count = 0U;
    for (size_t i = 0U; i < 5U; i++) {
        for (size_t j = i + 1U; j < 5U; j++) {
            for (size_t k = j + 1U; k < 5U; k++) {
                SssShare sub[3] = {shares[k], shares[i], shares[j]}; /* shuffled order */
                ASSERT_TRUE(sss_combine(sub, 3U, recovered));
                ASSERT_TRUE(memcmp(recovered, secret, SSS_SECRET_LEN) == 0);
                triple_count++;
            }
        }
    }
    ASSERT_TRUE(triple_count == 10U);
    ASSERT_TRUE(sss_combine(shares, 4U, recovered) && memcmp(recovered, secret, SSS_SECRET_LEN) == 0);
    ASSERT_TRUE(sss_combine(shares, 5U, recovered) && memcmp(recovered, secret, SSS_SECRET_LEN) == 0);
    ASSERT_TRUE(!sss_combine(shares, 2U, recovered));

    /* Mismatched (threshold, total) or out-of-range index fails */
    SssShare mismatch[3] = {shares[0], shares[1], shares[2]};
    mismatch[2].total = 6U;
    ASSERT_TRUE(!sss_combine(mismatch, 3U, recovered));
    mismatch[2] = shares[2];
    mismatch[2].index = 6U;
    ASSERT_TRUE(!sss_combine(mismatch, 3U, recovered));

    /* Printable codec round-trip for 3-of-5 shares */
    char encoded[5][SSS_SHARE_STR_MAX];
    SssShare decoded[5];
    for (size_t i = 0U; i < 5U; i++) {
        ASSERT_TRUE(sss_share_encode(&shares[i], encoded[i], sizeof(encoded[i])));
        ASSERT_TRUE(strncmp(encoded[i], "LOCKFAST-S1-", 12U) == 0);
        ASSERT_TRUE(sss_share_decode(encoded[i], &decoded[i]));
        ASSERT_TRUE(memcmp(&decoded[i], &shares[i], sizeof(SssShare)) == 0);
    }
    ASSERT_TRUE(sss_combine(&decoded[2], 3U, recovered));
    ASSERT_TRUE(memcmp(recovered, secret, SSS_SECRET_LEN) == 0);

    /* Case-insensitive, whitespace & hyphen stripping */
    char messy[SSS_SHARE_STR_MAX * 2U];
    size_t mp = 0U;
    messy[mp++] = ' ';
    for (size_t i = 0U; encoded[0][i] != '\0'; i++) {
        char c = encoded[0][i];
        if (c == '-') {
            if ((i & 1U) == 0U) {
                messy[mp++] = ' ';
            }
            continue;
        }
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c + ('a' - 'A'));
        }
        messy[mp++] = c;
    }
    messy[mp++] = '\n';
    messy[mp] = '\0';
    SssShare dec_messy;
    ASSERT_TRUE(sss_share_decode(messy, &dec_messy));
    ASSERT_TRUE(memcmp(&dec_messy, &shares[0], sizeof(SssShare)) == 0);

    /* Corrupting any Base32 payload/checksum char rejects strictly and wipes out_share */
    for (size_t pos = 12U; encoded[0][pos] != '\0'; pos++) {
        if (encoded[0][pos] == '-') {
            continue;
        }
        char bad[SSS_SHARE_STR_MAX];
        memcpy(bad, encoded[0], sizeof(bad));
        bad[pos] = (bad[pos] == 'A') ? 'B' : 'A';
        SssShare tmp;
        ASSERT_TRUE(!sss_share_decode(bad, &tmp));
        ASSERT_TRUE(all_zero(&tmp, sizeof(tmp)));
    }
    ASSERT_TRUE(!sss_share_decode("LOCKFAST-X1-AAAA", &dec_messy));
    ASSERT_TRUE(!sss_share_decode("", &dec_messy));

    /* 2-of-2 and 5-of-5 */
    ASSERT_TRUE(sss_split(secret, 2U, 2U, shares));
    ASSERT_TRUE(sss_combine(shares, 2U, recovered) && memcmp(recovered, secret, SSS_SECRET_LEN) == 0);
    ASSERT_TRUE(sss_split(secret, 5U, 5U, shares));
    ASSERT_TRUE(sss_combine(shares, 5U, recovered) && memcmp(recovered, secret, SSS_SECRET_LEN) == 0);
    ASSERT_TRUE(!sss_combine(shares, 4U, recovered));

    /* 1-of-1 Recovery Key codec */
    char rkey_str[SSS_SHARE_STR_MAX];
    uint8_t rkey_dec[SSS_SECRET_LEN];
    ASSERT_TRUE(sss_recovery_key_encode(secret, rkey_str, sizeof(rkey_str)));
    ASSERT_TRUE(strncmp(rkey_str, "LOCKFAST-R1-", 12U) == 0);
    ASSERT_TRUE(sss_recovery_key_decode(rkey_str, rkey_dec));
    ASSERT_TRUE(memcmp(rkey_dec, secret, SSS_SECRET_LEN) == 0);
    rkey_str[13] = (rkey_str[13] == 'A') ? 'B' : 'A';
    ASSERT_TRUE(!sss_recovery_key_decode(rkey_str, rkey_dec));
    ASSERT_TRUE(all_zero(rkey_dec, sizeof(rkey_dec)));

    printf("PASS: test_shamir_subsets_and_codec\n");
}

static void test_keyslots_recovery_and_dek_rotation(void) {
    char dir_tmpl[] = "/tmp/lockfast_sss_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(dir != NULL);

    char vpath[512];
    snprintf(vpath, sizeof(vpath), "%s/vault.db", dir);

    sqlite3 *db = NULL;
    ASSERT_TRUE(db_open(vpath, &db));
    uint8_t dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_init_vault(db, "OrigMaster!2026", dek));

    VaultEntry e1;
    memset(&e1, 0, sizeof(e1));
    snprintf(e1.title, sizeof(e1.title), "Bank Vault");
    snprintf(e1.username, sizeof(e1.username), "alice@bank.example");
    snprintf(e1.url, sizeof(e1.url), "https://bank.example");
    snprintf(e1.password, sizeof(e1.password), "SuperSecretBank!1");
    snprintf(e1.notes, sizeof(e1.notes), "PIN 9876");
    snprintf(e1.totp, sizeof(e1.totp), "JBSWY3DPEHPK3PXP");
    e1.passkey.present = true;
    snprintf(e1.passkey.credential_id, sizeof(e1.passkey.credential_id), "f47ac10b-58cc-4372-a567-0e02b2c3d479");
    snprintf(e1.passkey.key_type, sizeof(e1.passkey.key_type), "public-key");
    snprintf(e1.passkey.key_algorithm, sizeof(e1.passkey.key_algorithm), "ECDSA");
    snprintf(e1.passkey.key_curve, sizeof(e1.passkey.key_curve), "P-256");
    snprintf(e1.passkey.key_value, sizeof(e1.passkey.key_value), "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg");
    snprintf(e1.passkey.rp_id, sizeof(e1.passkey.rp_id), "bank.example");
    snprintf(e1.passkey.user_handle, sizeof(e1.passkey.user_handle), "dXNlci1hbGljZQ");
    snprintf(e1.passkey.user_name, sizeof(e1.passkey.user_name), "alice");
    snprintf(e1.passkey.counter, sizeof(e1.passkey.counter), "3");
    snprintf(e1.passkey.rp_name, sizeof(e1.passkey.rp_name), "Bank");
    snprintf(e1.passkey.user_display_name, sizeof(e1.passkey.user_display_name), "Alice");
    snprintf(e1.passkey.discoverable, sizeof(e1.passkey.discoverable), "true");
    snprintf(e1.passkey.creation_date, sizeof(e1.passkey.creation_date), "2026-07-01T10:00:00Z");

    int64_t eid = 0;
    ASSERT_TRUE(db_add_entry(db, dek, &e1, &eid) && eid > 0);

    /* Label / parameter validation rejections */
    uint8_t dummy_rk[VAULT_KEY_LEN];
    randombytes_buf(dummy_rk, sizeof(dummy_rk));
    ASSERT_TRUE(!db_add_keyslot(db, dek, dummy_rk, KEYSLOT_TYPE_SHAMIR, 2U, 3U, "", NULL));
    ASSERT_TRUE(!db_add_keyslot(db, dek, dummy_rk, KEYSLOT_TYPE_SHAMIR, 2U, 3U, "bad\x07label", NULL));
    ASSERT_TRUE(!db_add_keyslot(db, dek, dummy_rk, KEYSLOT_TYPE_RECOVERY, 2U, 3U, "bad-params", NULL));
    ASSERT_TRUE(!db_add_keyslot(db, dek, dummy_rk, KEYSLOT_TYPE_SHAMIR, 1U, 3U, "bad-thresh", NULL));

    /* Add 2-of-3 Shamir keyslot */
    uint8_t rk_shamir[SSS_SECRET_LEN];
    randombytes_buf(rk_shamir, sizeof(rk_shamir));
    SssShare shares[3];
    ASSERT_TRUE(sss_split(rk_shamir, 2U, 3U, shares));
    int64_t shamir_slot_id = 0;
    ASSERT_TRUE(db_add_keyslot(db,
                               dek,
                               rk_shamir,
                               KEYSLOT_TYPE_SHAMIR,
                               2U,
                               3U,
                               "Shamir 2-of-3",
                               &shamir_slot_id));

    /* Also add 1-of-1 recovery keyslot */
    uint8_t rk_single[SSS_SECRET_LEN];
    randombytes_buf(rk_single, sizeof(rk_single));
    int64_t single_slot_id = 0;
    ASSERT_TRUE(db_add_keyslot(db,
                               dek,
                               rk_single,
                               KEYSLOT_TYPE_RECOVERY,
                               1U,
                               1U,
                               "Safe Deposit 1-of-1",
                               &single_slot_id));

    KeyslotInfo *slots = NULL;
    size_t slot_count = 0U;
    ASSERT_TRUE(db_list_keyslots(db, &slots, &slot_count) && slot_count == 2U);
    ASSERT_TRUE(slots[0].slot_id == shamir_slot_id && slots[0].slot_type == KEYSLOT_TYPE_SHAMIR);
    ASSERT_TRUE(slots[0].threshold == 2U && slots[0].total_shares == 3U);
    ASSERT_TRUE(strcmp(slots[0].label, "Shamir 2-of-3") == 0);
    ASSERT_TRUE(slots[1].slot_id == single_slot_id && slots[1].slot_type == KEYSLOT_TYPE_RECOVERY);
    free(slots);

    /* Reconstruct from shares 2 & 3 -> unlock -> reset master password */
    uint8_t combined_rk[SSS_SECRET_LEN];
    SssShare subset[2] = {shares[1], shares[2]};
    ASSERT_TRUE(sss_combine(subset, 2U, combined_rk));
    ASSERT_TRUE(memcmp(combined_rk, rk_shamir, SSS_SECRET_LEN) == 0);

    uint8_t wrong_rk[VAULT_KEY_LEN];
    memset(wrong_rk, 0x42, sizeof(wrong_rk));
    uint8_t rec_dek[VAULT_KEY_LEN];
    KeyslotInfo matched;
    ASSERT_TRUE(!db_unlock_with_keyslot(db, wrong_rk, rec_dek, &matched));
    ASSERT_TRUE(all_zero(rec_dek, sizeof(rec_dek)));

    ASSERT_TRUE(db_unlock_with_keyslot(db, combined_rk, rec_dek, &matched));
    ASSERT_TRUE(matched.slot_id == shamir_slot_id);
    ASSERT_TRUE(memcmp(rec_dek, dek, VAULT_KEY_LEN) == 0);

    ASSERT_TRUE(db_reset_master_password_with_dek(db, rec_dek, "NewMaster!2027"));
    crypto_wipe(rec_dek, sizeof(rec_dek));
    ASSERT_TRUE(!db_unlock_vault(db, "OrigMaster!2026", rec_dek));
    ASSERT_TRUE(db_unlock_vault(db, "NewMaster!2027", rec_dek));
    ASSERT_TRUE(memcmp(rec_dek, dek, VAULT_KEY_LEN) == 0);

    VaultEntry got;
    ASSERT_TRUE(db_get_entry(db, rec_dek, eid, &got));
    ASSERT_TRUE(strcmp(got.password, e1.password) == 0);
    ASSERT_TRUE(strcmp(got.notes, e1.notes) == 0);
    ASSERT_TRUE(strcmp(got.totp, e1.totp) == 0);
    assert_passkey_equal(&got.passkey, &e1.passkey);
    crypto_wipe(&got, sizeof(got));

    /* Revoke Shamir keyslot -> shares can no longer unlock */
    ASSERT_TRUE(db_revoke_keyslot(db, shamir_slot_id));
    ASSERT_TRUE(!db_revoke_keyslot(db, shamir_slot_id));
    ASSERT_TRUE(!db_unlock_with_keyslot(db, combined_rk, rec_dek, NULL));

    /* Verify backward compatibility reopening DB from disk */
    db_close(db);
    db = NULL;

    LockfastSession sess;
    session_init(&sess, 60);
    bool initialized = false;
    ASSERT_TRUE(session_open(&sess, vpath, &initialized) && initialized);
    ASSERT_TRUE(session_unlock(&sess, "NewMaster!2027"));

    /* Wrong master password fails DEK rotation without touching entries or keyslots */
    ASSERT_TRUE(!session_rotate_dek(&sess, "WrongPassword!", NULL, NULL));
    ASSERT_TRUE(session_list_keyslots(&sess, &slots, &slot_count) && slot_count == 1U);
    free(slots);

    /* Rotate DEK -> updates s->dek, preserves entry data, purges ALL remaining keyslots */
    ASSERT_TRUE(session_rotate_dek(&sess, "NewMaster!2027", NULL, NULL));
    ASSERT_TRUE(memcmp(sess.dek, dek, VAULT_KEY_LEN) != 0);

    ASSERT_TRUE(session_list_keyslots(&sess, &slots, &slot_count) && slot_count == 0U);
    ASSERT_TRUE(!db_unlock_with_keyslot(sess.db, rk_single, rec_dek, NULL));

    ASSERT_TRUE(session_get_entry(&sess, eid, &got));
    ASSERT_TRUE(strcmp(got.title, e1.title) == 0);
    ASSERT_TRUE(strcmp(got.password, e1.password) == 0);
    ASSERT_TRUE(strcmp(got.notes, e1.notes) == 0);
    ASSERT_TRUE(strcmp(got.totp, e1.totp) == 0);
    assert_passkey_equal(&got.passkey, &e1.passkey);
    crypto_wipe(&got, sizeof(got));

    /* Verify 16-slot limit */
    int64_t added_ids[DB_MAX_KEYSLOTS];
    for (size_t i = 0U; i < DB_MAX_KEYSLOTS; i++) {
        uint8_t k[VAULT_KEY_LEN];
        randombytes_buf(k, sizeof(k));
        char lbl[32];
        snprintf(lbl, sizeof(lbl), "Slot-%zu", i + 1U);
        ASSERT_TRUE(session_add_keyslot(&sess, k, KEYSLOT_TYPE_RECOVERY, 1U, 1U, lbl, &added_ids[i]));
        crypto_wipe(k, sizeof(k));
    }
    ASSERT_TRUE(!session_add_keyslot(&sess, dummy_rk, KEYSLOT_TYPE_RECOVERY, 1U, 1U, "Overflow-17", NULL));
    ASSERT_TRUE(session_revoke_keyslot(&sess, added_ids[0]));
    ASSERT_TRUE(session_add_keyslot(&sess, dummy_rk, KEYSLOT_TYPE_RECOVERY, 1U, 1U, "Slot-16-Refill", NULL));

    session_lock(&sess);

    /* Verify persisted rotated master metadata unlocks new DEK */
    ASSERT_TRUE(db_open(vpath, &db));
    uint8_t reopened_dek[VAULT_KEY_LEN];
    ASSERT_TRUE(db_unlock_vault(db, "NewMaster!2027", reopened_dek));
    ASSERT_TRUE(memcmp(reopened_dek, dek, VAULT_KEY_LEN) != 0);
    ASSERT_TRUE(db_get_entry(db, reopened_dek, eid, &got));
    ASSERT_TRUE(strcmp(got.password, e1.password) == 0);
    assert_passkey_equal(&got.passkey, &e1.passkey);

    crypto_wipe(&got, sizeof(got));
    crypto_wipe(&e1, sizeof(e1));
    crypto_wipe(dek, sizeof(dek));
    crypto_wipe(rec_dek, sizeof(rec_dek));
    crypto_wipe(reopened_dek, sizeof(reopened_dek));
    crypto_wipe(rk_shamir, sizeof(rk_shamir));
    crypto_wipe(rk_single, sizeof(rk_single));
    crypto_wipe(combined_rk, sizeof(combined_rk));
    crypto_wipe(dummy_rk, sizeof(dummy_rk));
    db_close(db);

    (void)unlink(vpath);
    (void)rmdir(dir);
    printf("PASS: test_keyslots_recovery_and_dek_rotation\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_gf256_field_axioms();
    test_shamir_subsets_and_codec();
    test_keyslots_recovery_and_dek_rotation();
    printf("ALL SSS & KEYSLOT TESTS PASSED\n");
    return 0;
}
