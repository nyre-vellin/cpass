#define _POSIX_C_SOURCE 200809L

#include "bw_crypto.h"
#include "crypto.h"
#include "proton_crypto.h"
#include "runtime.h"
#include "vault.h"
#include "zip_mini.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ASSERT_TRUE(cond)                                                          \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            abort();                                                               \
        }                                                                          \
    } while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap) {
    size_t slen = strlen(hex);
    ASSERT_TRUE((slen % 2U) == 0U);
    size_t n = slen / 2U;
    ASSERT_TRUE(n <= out_cap);
    for (size_t i = 0U; i < n; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        ASSERT_TRUE(hi >= 0 && lo >= 0);
        out[i] = (uint8_t)(((unsigned int)hi << 4) | (unsigned int)lo);
    }
    return n;
}

static void test_b64url_and_uuid_helpers(void) {
    static const uint8_t raw[] = {0xFBU, 0xFFU, 0xBFU, 0x00U, 0x11U};
    char b64u[32];
    size_t blen = 0U;
    ASSERT_TRUE(proton_b64url_encode(raw, sizeof(raw), b64u, sizeof(b64u), &blen));
    ASSERT_TRUE(strcmp(b64u, "-_-_ABE") == 0);
    ASSERT_TRUE(blen == 7U);

    uint8_t dec[32];
    size_t dlen = 0U;
    ASSERT_TRUE(proton_b64_any_decode(b64u, blen, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(dlen == sizeof(raw));
    ASSERT_TRUE(memcmp(dec, raw, sizeof(raw)) == 0);

    /* Standard Base64 with padding, without padding, and Base64url with padding */
    ASSERT_TRUE(proton_b64_any_decode("+/+/ABE=", 8U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(dlen == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0);
    ASSERT_TRUE(proton_b64_any_decode("Zg==", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(dlen == 1U && dec[0] == 'f');
    ASSERT_TRUE(proton_b64_any_decode("Zg", 2U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(dlen == 1U && dec[0] == 'f');
    ASSERT_TRUE(proton_b64_any_decode("Zm8", 3U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(dlen == 2U && memcmp(dec, "fo", 2U) == 0);

    /* Rejections: length % 4 == 1, mixed alphabets, bad padding, non-zero tail bits */
    ASSERT_TRUE(!proton_b64_any_decode("A", 1U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!proton_b64_any_decode("Zg=", 3U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!proton_b64_any_decode("+-==", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!proton_b64_any_decode("Zh", 2U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!proton_b64_any_decode("Zm9", 3U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!proton_b64_any_decode("Zg!=", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!proton_b64url_encode(raw, sizeof(raw), b64u, 7U, &blen)); /* missing NUL */

    /* UUID parse and format */
    uint8_t uuid_bytes[16];
    char uuid_str[37];
    ASSERT_TRUE(proton_uuid_parse("8EFCB4E6-18D0-28A9-9836-61820E92325D", uuid_bytes));
    ASSERT_TRUE(proton_uuid_format(uuid_bytes, uuid_str));
    ASSERT_TRUE(strcmp(uuid_str, "8efcb4e6-18d0-28a9-9836-61820e92325d") == 0);

    ASSERT_TRUE(!proton_uuid_parse("8efcb4e6-18d0-28a9-9836-61820e92325", uuid_bytes));
    ASSERT_TRUE(!proton_uuid_parse("8efcb4e6_18d0-28a9-9836-61820e92325d", uuid_bytes));
    ASSERT_TRUE(!proton_uuid_parse("8efcb4e6-18d0-28a9-9836-61820e92325g", uuid_bytes));

    printf("PASS: test_b64url_and_uuid_helpers\n");
}

static void test_p256_scalar_mul_kats(void) {
    static const struct {
        const char *d_hex;
        const char *x_hex;
        const char *y_hex;
    } kats[] = {
        /* d = 1 (base point G) */
        {
            "0000000000000000000000000000000000000000000000000000000000000001",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        },
        /* d = 2 (2G) */
        {
            "0000000000000000000000000000000000000000000000000000000000000002",
            "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
            "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
        },
        /* d = n - 1 (-G) */
        {
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a"
        },
        /* Full 256-bit RFC 6979 P-256 vector */
        {
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
            "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
        }
    };

    for (size_t i = 0U; i < sizeof(kats) / sizeof(kats[0]); i++) {
        uint8_t d[32], exp_x[32], exp_y[32], got_x[32], got_y[32];
        ASSERT_TRUE(hex_to_bytes(kats[i].d_hex, d, sizeof(d)) == 32U);
        ASSERT_TRUE(hex_to_bytes(kats[i].x_hex, exp_x, sizeof(exp_x)) == 32U);
        ASSERT_TRUE(hex_to_bytes(kats[i].y_hex, exp_y, sizeof(exp_y)) == 32U);
        ASSERT_TRUE(proton_p256_public_from_private(d, got_x, got_y));
        ASSERT_TRUE(memcmp(got_x, exp_x, 32U) == 0);
        ASSERT_TRUE(memcmp(got_y, exp_y, 32U) == 0);
    }

    /* Invalid scalars: 0, n, n + 1, 0xFF..FF */
    uint8_t bad[32], x[32], y[32];
    memset(bad, 0, sizeof(bad));
    ASSERT_TRUE(!proton_p256_public_from_private(bad, x, y));

    ASSERT_TRUE(hex_to_bytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
                             bad,
                             sizeof(bad)) == 32U);
    ASSERT_TRUE(!proton_p256_public_from_private(bad, x, y));

    ASSERT_TRUE(hex_to_bytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552",
                             bad,
                             sizeof(bad)) == 32U);
    ASSERT_TRUE(!proton_p256_public_from_private(bad, x, y));

    memset(bad, 0xFF, sizeof(bad));
    ASSERT_TRUE(!proton_p256_public_from_private(bad, x, y));

    printf("PASS: test_p256_scalar_mul_kats\n");
}

static void test_proton_live_v145_sample_roundtrip(void) {
    static const char LIVE_SAMPLE_B64[] =
        "gqFj3AGRzIjMo2tlecyGzKNrdHnMgsyhdMymYXNzaWduzKFjzKNPS1DMo2tpZMyQzKNhbGfMgsyh"
        "dMymYXNzaWduzKFjzKVFZERTQcyka29wc8yQzKNiaXbMkMyjcGFyzJPMksyCzKF0zKNpbnTMoWPM"
        "/8yCzKF0zKNpbnTMoWPMgcylaW5uZXLM3AAQBgAAAAAAAAAAAAAAAAAAAMySzILMoXTMo2ludMyh"
        "Y8z+zILMoXTMpWJ5dGVzzKFjzNwAIHnMzMz1zMzM/1wdaszMzIDMzMzUzMzMz2LMzMzQzMzMrhYy"
        "NDHMzMzhzMzM3THMzMyyzMzM0czMzJDMzMzgzMzMkXtLVzhZzMzM4GfMzMyszJLMgsyhdMyjaW50"
        "zKFjzPzMgsyhdMylYnl0ZXPMoWPM3AAgzMzMs8zMzOfMzMzHHMzMzNFvG8zMzNTMzMyCG1TMzMzB"
        "zMzM8MzMzKYyzMzMxszMzIYtzMzMt8zMzILMzMzkXDc/GMzMzKU/zMzMlczMzLzMzMz6zMzMohrM"
        "o2NpZMzcABDMzMyOzMzM/MzMzLTMzMzmGMzMzNAozMzMqczMzJg2YczMzIIOzMzMkjJdzKNyaWTM"
        "q3dlYmF1dGhuLmlvzKN1aGTM3AAYd2ViYXV0aG5pby1sb2NrZmFzdF90ZXN0zKNjbnTMwMyjZXh0"
        "zIHMq2htYWNfc2VjcmV0zMDMo3VkbsytbG9ja2Zhc3RfdGVzdMyidW7MrWxvY2tmYXN0X3Rlc3Sh"
        "dgE=";

    VaultPasskey pk;
    char err[256];
    memset(&pk, 0, sizeof(pk));
    ASSERT_TRUE(proton_passkey_decode_content(LIVE_SAMPLE_B64, &pk, err, sizeof(err)));
    ASSERT_TRUE(pk.present);
    ASSERT_TRUE(strcmp(pk.key_type, "public-key") == 0);
    ASSERT_TRUE(strcmp(pk.key_algorithm, "EdDSA") == 0);
    ASSERT_TRUE(strcmp(pk.key_curve, "Ed25519") == 0);
    ASSERT_TRUE(strcmp(pk.discoverable, "true") == 0);
    ASSERT_TRUE(strcmp(pk.rp_id, "webauthn.io") == 0);
    ASSERT_TRUE(strcmp(pk.user_name, "lockfast_test") == 0);
    ASSERT_TRUE(strcmp(pk.user_display_name, "lockfast_test") == 0);
    ASSERT_TRUE(strcmp(pk.counter, "0") == 0);

    /* Verify credential_id decodes to exact 16 bytes of "jvy05hjQKKmYNmGCDpIyXQ==" */
    uint8_t expected_cid[16];
    uint8_t got_cid[16];
    size_t expected_cid_len = 0U;
    ASSERT_TRUE(proton_b64_any_decode("jvy05hjQKKmYNmGCDpIyXQ==",
                                      24U,
                                      expected_cid,
                                      sizeof(expected_cid),
                                      &expected_cid_len));
    ASSERT_TRUE(expected_cid_len == 16U);
    ASSERT_TRUE(proton_uuid_parse(pk.credential_id, got_cid));
    ASSERT_TRUE(memcmp(got_cid, expected_cid, 16U) == 0);

    /* Verify user_handle decodes to exact wire bytes "webauthnio-lockfast_test" */
    uint8_t got_uh[64];
    size_t got_uh_len = 0U;
    ASSERT_TRUE(proton_b64_any_decode(pk.user_handle,
                                      strlen(pk.user_handle),
                                      got_uh,
                                      sizeof(got_uh),
                                      &got_uh_len));
    ASSERT_TRUE(got_uh_len == strlen("webauthnio-lockfast_test"));
    ASSERT_TRUE(memcmp(got_uh, "webauthnio-lockfast_test", got_uh_len) == 0);

    /* Re-encode and verify byte-for-byte identity with Proton Pass v1.45.0 wire format */
    char *re_content_b64 = NULL;
    char key_id[128];
    char cred_b64[128];
    char uh_b64[128];
    ASSERT_TRUE(proton_passkey_encode_content(&pk,
                                              &re_content_b64,
                                              key_id,
                                              sizeof(key_id),
                                              cred_b64,
                                              sizeof(cred_b64),
                                              uh_b64,
                                              sizeof(uh_b64),
                                              err,
                                              sizeof(err)));
    ASSERT_TRUE(re_content_b64 != NULL);
    ASSERT_TRUE(strcmp(cred_b64, "jvy05hjQKKmYNmGCDpIyXQ==") == 0);
    ASSERT_TRUE(strcmp(uh_b64, "d2ViYXV0aG5pby1sb2NrZmFzdF90ZXN0") == 0);
    ASSERT_TRUE(strcmp(re_content_b64, LIVE_SAMPLE_B64) == 0);

    /* Re-decode and assert full field-by-field identity */
    VaultPasskey pk2;
    ASSERT_TRUE(proton_passkey_decode_content(re_content_b64, &pk2, err, sizeof(err)));
    ASSERT_TRUE(strcmp(pk2.key_value, pk.key_value) == 0);
    ASSERT_TRUE(strcmp(pk2.credential_id, pk.credential_id) == 0);
    ASSERT_TRUE(strcmp(pk2.user_handle, pk.user_handle) == 0);
    ASSERT_TRUE(strcmp(pk2.rp_id, pk.rp_id) == 0);
    ASSERT_TRUE(strcmp(pk2.user_name, pk.user_name) == 0);
    ASSERT_TRUE(strcmp(pk2.user_display_name, pk.user_display_name) == 0);
    ASSERT_TRUE(strcmp(pk2.key_algorithm, pk.key_algorithm) == 0);
    ASSERT_TRUE(strcmp(pk2.key_curve, pk.key_curve) == 0);
    ASSERT_TRUE(strcmp(pk2.counter, pk.counter) == 0);

    lockfast_secret_free(re_content_b64);
    crypto_wipe(&pk, sizeof(pk));
    crypto_wipe(&pk2, sizeof(pk2));
    printf("PASS: test_proton_live_v145_sample_roundtrip\n");
}

static void test_p256_pkcs8_and_bridge_roundtrip(void) {
    /* (a) Full P-256 PKCS#8 with [1] public key (RFC 6979 d) */
    static const char P256_FULL_B64[] =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFXZ7HWk05Q"
        "w9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth+mzmaWIuYPKftnkD"
        "/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ";
    /* (b) Minimal P-256 PKCS#8 WITHOUT [1] public key */
    static const char P256_MIN_B64URL[] =
        "MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCDJr6nYRbp1FmtcIVdnsdaTTlDD"
        "2zbomxJ7imIrEg9nIQ";

    ProtonRawKey k_full, k_min;
    ASSERT_TRUE(proton_pkcs8_decode(P256_FULL_B64, &k_full));
    ASSERT_TRUE(proton_pkcs8_decode(P256_MIN_B64URL, &k_min));
    ASSERT_TRUE(k_full.alg == PROTON_KEY_P256);
    ASSERT_TRUE(k_min.alg == PROTON_KEY_P256);
    ASSERT_TRUE(memcmp(k_full.d, k_min.d, 32U) == 0);
    ASSERT_TRUE(memcmp(k_full.x, k_min.x, 32U) == 0);
    ASSERT_TRUE(memcmp(k_full.y, k_min.y, 32U) == 0);

    /* Minimal PKCS#8 re-encoded must produce canonical full Base64url PKCS#8 */
    char canon_b64u[512];
    ASSERT_TRUE(proton_pkcs8_encode(&k_min, canon_b64u, sizeof(canon_b64u)));

    const char *inputs[2] = {P256_FULL_B64, P256_MIN_B64URL};
    for (size_t idx = 0U; idx < 2U; idx++) {
        VaultPasskey bw_pk;
        memset(&bw_pk, 0, sizeof(bw_pk));
        bw_pk.present = true;
        snprintf(bw_pk.credential_id, sizeof(bw_pk.credential_id), "f47ac10b-58cc-4372-a567-0e02b2c3d479");
        snprintf(bw_pk.key_type, sizeof(bw_pk.key_type), "public-key");
        snprintf(bw_pk.key_algorithm, sizeof(bw_pk.key_algorithm), "ECDSA");
        snprintf(bw_pk.key_curve, sizeof(bw_pk.key_curve), "P-256");
        snprintf(bw_pk.key_value, sizeof(bw_pk.key_value), "%s", inputs[idx]);
        snprintf(bw_pk.rp_id, sizeof(bw_pk.rp_id), "github.com");
        snprintf(bw_pk.user_handle, sizeof(bw_pk.user_handle), "dXNlcl8xMjM");
        snprintf(bw_pk.user_name, sizeof(bw_pk.user_name), "octocat");
        snprintf(bw_pk.user_display_name, sizeof(bw_pk.user_display_name), "The Octocat");
        snprintf(bw_pk.counter, sizeof(bw_pk.counter), "7");
        snprintf(bw_pk.discoverable, sizeof(bw_pk.discoverable), "true");

        char *content_b64 = NULL;
        char key_id[128], cred_b64[128], uh_b64[128], err[256];
        ASSERT_TRUE(proton_passkey_encode_content(&bw_pk,
                                                  &content_b64,
                                                  key_id,
                                                  sizeof(key_id),
                                                  cred_b64,
                                                  sizeof(cred_b64),
                                                  uh_b64,
                                                  sizeof(uh_b64),
                                                  err,
                                                  sizeof(err)));
        ASSERT_TRUE(strcmp(uh_b64, "dXNlcl8xMjM=") == 0);

        VaultPasskey rt_pk;
        ASSERT_TRUE(proton_passkey_decode_content(content_b64, &rt_pk, err, sizeof(err)));
        ASSERT_TRUE(strcmp(rt_pk.key_algorithm, "ECDSA") == 0);
        ASSERT_TRUE(strcmp(rt_pk.key_curve, "P-256") == 0);
        ASSERT_TRUE(strcmp(rt_pk.credential_id, bw_pk.credential_id) == 0);
        ASSERT_TRUE(strcmp(rt_pk.user_handle, bw_pk.user_handle) == 0);
        ASSERT_TRUE(strcmp(rt_pk.rp_id, bw_pk.rp_id) == 0);
        ASSERT_TRUE(strcmp(rt_pk.user_name, bw_pk.user_name) == 0);
        ASSERT_TRUE(strcmp(rt_pk.user_display_name, bw_pk.user_display_name) == 0);
        ASSERT_TRUE(strcmp(rt_pk.counter, "7") == 0);
        ASSERT_TRUE(strcmp(rt_pk.key_value, canon_b64u) == 0);

        ProtonRawKey k_rt;
        ASSERT_TRUE(proton_pkcs8_decode(rt_pk.key_value, &k_rt));
        ASSERT_TRUE(k_rt.alg == PROTON_KEY_P256);
        ASSERT_TRUE(memcmp(k_rt.d, k_full.d, 32U) == 0);
        ASSERT_TRUE(memcmp(k_rt.x, k_full.x, 32U) == 0);
        ASSERT_TRUE(memcmp(k_rt.y, k_full.y, 32U) == 0);

        lockfast_secret_free(content_b64);
        crypto_wipe(&bw_pk, sizeof(bw_pk));
        crypto_wipe(&rt_pk, sizeof(rt_pk));
        crypto_wipe(&k_rt, sizeof(k_rt));
    }

    /* Non-16-byte credential_id (32 bytes -> Base64url) + empty user_handle + counter 0 */
    VaultPasskey nonuuid_pk;
    memset(&nonuuid_pk, 0, sizeof(nonuuid_pk));
    nonuuid_pk.present = true;
    snprintf(nonuuid_pk.credential_id,
             sizeof(nonuuid_pk.credential_id),
             "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    snprintf(nonuuid_pk.key_type, sizeof(nonuuid_pk.key_type), "public-key");
    snprintf(nonuuid_pk.key_value, sizeof(nonuuid_pk.key_value), "%s", canon_b64u);
    snprintf(nonuuid_pk.rp_id, sizeof(nonuuid_pk.rp_id), "example.org");
    snprintf(nonuuid_pk.counter, sizeof(nonuuid_pk.counter), "0");

    char *content_nonuuid = NULL;
    char err[256];
    ASSERT_TRUE(proton_passkey_encode_content(&nonuuid_pk,
                                              &content_nonuuid,
                                              NULL, 0U, NULL, 0U, NULL, 0U,
                                              err, sizeof(err)));
    VaultPasskey dec_nonuuid;
    ASSERT_TRUE(proton_passkey_decode_content(content_nonuuid, &dec_nonuuid, err, sizeof(err)));
    ASSERT_TRUE(strcmp(dec_nonuuid.credential_id, nonuuid_pk.credential_id) == 0);
    ASSERT_TRUE(dec_nonuuid.user_handle[0] == '\0');
    ASSERT_TRUE(strcmp(dec_nonuuid.counter, "0") == 0);
    lockfast_secret_free(content_nonuuid);

    /* Negative PKCS#8 tests: mismatched [1] pubkey (flip 1 char in pubkey), invalid base64, invalid DER */
    char bad_p256[256];
    snprintf(bad_p256, sizeof(bad_p256), "%s", P256_FULL_B64);
    bad_p256[strlen(bad_p256) - 2U] = (bad_p256[strlen(bad_p256) - 2U] == 'A') ? 'B' : 'A';
    ProtonRawKey bad_k;
    ASSERT_TRUE(!proton_pkcs8_decode(bad_p256, &bad_k));
    ASSERT_TRUE(!proton_pkcs8_decode("!!!!", &bad_k));
    ASSERT_TRUE(!proton_pkcs8_decode("MA==", &bad_k));

    /* Negative MessagePack content rejections */
    VaultPasskey bad_pk;
    ASSERT_TRUE(!proton_passkey_decode_content("gKFjdgI=", &bad_pk, err, sizeof(err))); /* {"v":2} */
    ASSERT_TRUE(!proton_passkey_decode_content("!!!", &bad_pk, err, sizeof(err)));

    /* Leading-zero 31-byte and 33-byte P-256 ECPrivateKey pad/trim tests */
    static const char P256_31B[] =
        "MEACAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJjAkAgEBBB-rze8SNFZ4kKvN7xI0VniQq83vEjRWeJCrze8SNFZ4";
    static const char P256_33B[] =
        "MEICAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEKDAmAgEBBCEAAKvN7xI0VniQq83vEjRWeJCrze8SNFZ4kKvN7xI0Vng";
    ProtonRawKey k31, k33;
    uint8_t exp_x31[32], exp_y31[32];
    ASSERT_TRUE(hex_to_bytes("f430ca20fe550650b254e22c0f6179e1514e3ef10bc539a9d5ee134bf1e4a509", exp_x31, 32U) == 32U);
    ASSERT_TRUE(hex_to_bytes("5f98753bca7ad62b3027ccd336aea2646ad0cfcf72029777c7733fbb058d4459", exp_y31, 32U) == 32U);
    ASSERT_TRUE(proton_pkcs8_decode(P256_31B, &k31));
    ASSERT_TRUE(proton_pkcs8_decode(P256_33B, &k33));
    ASSERT_TRUE(k31.alg == PROTON_KEY_P256 && k33.alg == PROTON_KEY_P256);
    ASSERT_TRUE(k31.d[0] == 0x00U && k31.d[1] == 0xABU);
    ASSERT_TRUE(memcmp(k31.d, k33.d, 32U) == 0);
    ASSERT_TRUE(memcmp(k31.x, exp_x31, 32U) == 0 && memcmp(k31.y, exp_y31, 32U) == 0);
    ASSERT_TRUE(memcmp(k33.x, exp_x31, 32U) == 0 && memcmp(k33.y, exp_y31, 32U) == 0);

    crypto_wipe(&k31, sizeof(k31));
    crypto_wipe(&k33, sizeof(k33));
    crypto_wipe(&k_full, sizeof(k_full));
    crypto_wipe(&k_min, sizeof(k_min));
    crypto_wipe(&nonuuid_pk, sizeof(nonuuid_pk));
    crypto_wipe(&dec_nonuuid, sizeof(dec_nonuuid));
    printf("PASS: test_p256_pkcs8_and_bridge_roundtrip\n");
}

static void test_zip_store_and_deflate(void) {
    /* IEEE 802.3 CRC-32 KATs */
    ASSERT_TRUE(zip_crc32((const uint8_t *)"", 0U) == 0x00000000U);
    ASSERT_TRUE(zip_crc32((const uint8_t *)"123456789", 9U) == 0xCBF43926U);

    /* 1. Write STORE ZIP -> verify 0600, O_EXCL, O_NOFOLLOW, read back & fallback match */
    char tmp_dir[] = "/tmp/lockfast_zip_test_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmp_dir) != NULL);

    char zip_path[256];
    char link_path[256];
    snprintf(zip_path, sizeof(zip_path), "%s/export.zip", tmp_dir);
    snprintf(link_path, sizeof(link_path), "%s/sym.zip", tmp_dir);

    const char *sample_json = "{\"encrypted\":false,\"vaults\":{\"1\":{\"items\":[]}}}";
    size_t sample_len = strlen(sample_json);
    char err[256];
    ASSERT_TRUE(zip_write_single_store_file(zip_path,
                                            "Proton Pass/data.json",
                                            (const uint8_t *)sample_json,
                                            sample_len,
                                            err,
                                            sizeof(err)));

    struct stat st;
    ASSERT_TRUE(stat(zip_path, &st) == 0);
    ASSERT_TRUE((st.st_mode & 0777) == 0600);

    /* O_EXCL refuses overwrite */
    ASSERT_TRUE(!zip_write_single_store_file(zip_path,
                                             "data.json",
                                             (const uint8_t *)"x",
                                             1U,
                                             err,
                                             sizeof(err)));
    /* O_NOFOLLOW refuses symlink target */
    ASSERT_TRUE(symlink("nonexistent_target", link_path) == 0);
    ASSERT_TRUE(!zip_write_single_store_file(link_path,
                                             "data.json",
                                             (const uint8_t *)"x",
                                             1U,
                                             err,
                                             sizeof(err)));

    /* Read ZIP file into memory and extract */
    int fd = open(zip_path, O_RDONLY);
    ASSERT_TRUE(fd >= 0);
    uint8_t file_buf[4096];
    ssize_t nread = read(fd, file_buf, sizeof(file_buf));
    close(fd);
    ASSERT_TRUE(nread > 0);

    uint8_t *ext = NULL;
    size_t ext_len = 0U;
    ASSERT_TRUE(zip_extract_file_locked(file_buf,
                                        (size_t)nread,
                                        "Proton Pass/data.json",
                                        &ext,
                                        &ext_len,
                                        err,
                                        sizeof(err)));
    ASSERT_TRUE(ext_len == sample_len);
    ASSERT_TRUE(ext[ext_len] == '\0');
    ASSERT_TRUE(memcmp(ext, sample_json, sample_len) == 0);
    lockfast_secret_free(ext);

    /* Fallback suffix match for "data.json" -> "Proton Pass/data.json" */
    ASSERT_TRUE(zip_extract_file_locked(file_buf,
                                        (size_t)nread,
                                        "data.json",
                                        &ext,
                                        &ext_len,
                                        err,
                                        sizeof(err)));
    ASSERT_TRUE(ext_len == sample_len);
    ASSERT_TRUE(memcmp(ext, sample_json, sample_len) == 0);
    lockfast_secret_free(ext);

    /* Missing file must NOT match data.json */
    ASSERT_TRUE(!zip_extract_file_locked(file_buf,
                                         (size_t)nread,
                                         "missing.txt",
                                         &ext,
                                         &ext_len,
                                         err,
                                         sizeof(err)));

    /* Bad CRC-32 inside ZIP payload must fail cleanly */
    file_buf[30U + strlen("Proton Pass/data.json") + 2U] ^= 0x01U;
    ASSERT_TRUE(!zip_extract_file_locked(file_buf,
                                         (size_t)nread,
                                         "data.json",
                                         &ext,
                                         &ext_len,
                                         err,
                                         sizeof(err)));
    ASSERT_TRUE(ext == NULL);

    /* 2. Real DEFLATE Fixed Huffman ZIP (cross-generated by Python zipfile) */
    static const char ZIP_FIXED_B64[] =
        "UEsDBBQAAAAIAMWBiV2HcuC0CwAAAAkAAAAJAAAAb3RoZXIudHh0y0zPyy9KVchNBQBQSwME"
        "FAAAAAgAxYGJXXIuS707AAAAOQAAABUAAABQcm90b24gUGFzcy9kYXRhLmpzb27zSM3JyddR"
        "CCjKL8nPUwhILC5WcHF183EMcVVIy6xITVHwKE1Ly03MUyhJLS5RVDA0MjYxNTO3sDQAAFBL"
        "AQIUAxQAAAAIAMWBiV2HcuC0CwAAAAkAAAAJAAAAAAAAAAAAAACAAQAAAABvdGhlci50eHRQ"
        "SwECFAMUAAAACADFgYldci5LvTsAAAA5AAAAFQAAAAAAAAAAAAAAgAEyAAAAUHJvdG9uIFBh"
        "c3MvZGF0YS5qc29uUEsFBgAAAAACAAIAegAAAKAAAAAAAA==";
    uint8_t zip1[512];
    size_t zip1_len = 0U;
    ASSERT_TRUE(proton_b64_any_decode(ZIP_FIXED_B64, strlen(ZIP_FIXED_B64), zip1, sizeof(zip1), &zip1_len));

    ASSERT_TRUE(zip_extract_file_locked(zip1, zip1_len, "data.json", &ext, &ext_len, err, sizeof(err)));
    ASSERT_TRUE(strcmp((const char *)ext, "Hello, Proton Pass DEFLATE fixed Huffman test! 1234567890") == 0);
    lockfast_secret_free(ext);

    ASSERT_TRUE(zip_extract_file_locked(zip1, zip1_len, "other.txt", &ext, &ext_len, err, sizeof(err)));
    ASSERT_TRUE(strcmp((const char *)ext, "ignore me") == 0);
    lockfast_secret_free(ext);

    /* 3. Real DEFLATE Dynamic Huffman ZIP (8266-byte JSON payload from Python zipfile) */
    static const char ZIP_DYN_B64[] =
        "UEsDBBQAAAAIAMyBiV1MgbFuGwIAAEogAAAVAAAAUHJvdG9uIFBhc3MvZGF0YS5qc29uvdhP"
        "a9tAFATwrxL2Wqfkvee/OTWHHHophR5LKYuzgVBJNtYm1Bh990p2C4X2MDBmdDCStXrSnOYn"
        "nVLptofjvpandP+cm77M0mtfDh/Hw1RLX2+nozRLb/m1qX26P6U3m3673JZxyedy6HddbsYV"
        "L7W044Kvp/PeecC0c3s3buPpp1zzdGE97qcL97nvf5Tj9+ke49m21Pxnxe/Rjz9zu2/KzZdx"
        "ys00odvV6f8HYEvDLG13XS1dnSYe9ufHKZeJ77e7Nl1ifrrcKjcv2/Lu7sPfC4ZhmP0nitFR"
        "TBDFkChOR3FBFEeiBB0lBFECiTKno8wFUeZIlAUdZSGIskCiLOkoS0GUJRJlRUdZCaKskChr"
        "OspaEGWNRNnQUTaCKBsgivFtb4q6N6Tv7Qp9Lyl8pPGNb3xTVL4hnW9855ui9A1pfeNb3xS1"
        "b0jvG9/7pih+Q5rf+OY3RfUb0v3Gd78pyt+Q9je+/U1R/4b0v/H9bwoAGCIA5wXgCgE4IgDn"
        "BeAKATgiAL/CO7/kpR8RgPMCcIUAHBGA8wJwhQAcEYDzAnCFABwRgPMCcIUAHBGA8wJwhQAc"
        "EYDzAnCFABwRgPMCcIUAHBFA8AIIhQACEUDwAgiFAAIRQPACCIUAAhFAXOG7v+TDPyKA4AUQ"
        "CgEEIoDgBRAKAQQigOAFEAoBBCKA4AUQCgEEIoDgBRAKAQQigOAFEAoBxD8C+DYMwy9QSwEC"
        "FAMUAAAACADMgYldTIGxbhsCAABKIAAAFQAAAAAAAAAAAAAAgAEAAAAAUHJvdG9uIFBhc3Mv"
        "ZGF0YS5qc29uUEsFBgAAAAABAAEAQwAAAE4CAAAAAA==";
    uint8_t zip2[1024];
    size_t zip2_len = 0U;
    ASSERT_TRUE(proton_b64_any_decode(ZIP_DYN_B64, strlen(ZIP_DYN_B64), zip2, sizeof(zip2), &zip2_len));

    ASSERT_TRUE(zip_extract_file_locked(zip2, zip2_len, "Proton Pass/data.json", &ext, &ext_len, err, sizeof(err)));
    ASSERT_TRUE(ext_len == 8266U);
    ASSERT_TRUE(zip_crc32(ext, ext_len) == 0x6EB1814CU);
    ASSERT_TRUE(strstr((const char *)ext, "\"item-0039\"") != NULL);
    lockfast_secret_free(ext);

    /* 4. Raw DEFLATE stored block (BTYPE=0) + multi-block + malformed stream tests */
    static const uint8_t stored_deflate[] = {
        0x00U, 0x03U, 0x00U, 0xFCU, 0xFFU, 'A', 'B', 'C', /* non-final stored "ABC" */
        0x01U, 0x02U, 0x00U, 0xFDU, 0xFFU, 'D', 'E'       /* final stored "DE" */
    };
    ASSERT_TRUE(zip_inflate_raw(stored_deflate,
                                sizeof(stored_deflate),
                                ZIP_MINI_MAX_OUT_LEN,
                                &ext,
                                &ext_len,
                                err,
                                sizeof(err)));
    ASSERT_TRUE(ext_len == 5U && memcmp(ext, "ABCDE", 5U) == 0);
    lockfast_secret_free(ext);

    /* Zip bomb / max_out_len rejection */
    ASSERT_TRUE(!zip_inflate_raw(stored_deflate, sizeof(stored_deflate), 4U, &ext, &ext_len, err, sizeof(err)));
    ASSERT_TRUE(ext == NULL);

    /* Truncated ZIP */
    ASSERT_TRUE(!zip_extract_file_locked(zip2, zip2_len - 5U, "data.json", &ext, &ext_len, err, sizeof(err)));

    /* Malformed DEFLATE streams */
    static const uint8_t bad_btype3[] = {0x07U}; /* BFINAL=1, BTYPE=3 */
    ASSERT_TRUE(!zip_inflate_raw(bad_btype3, sizeof(bad_btype3), 1024U, &ext, &ext_len, err, sizeof(err)));

    static const uint8_t bad_stored_nlen[] = {0x01U, 0x02U, 0x00U, 0x00U, 0x00U, 'A', 'B'};
    ASSERT_TRUE(!zip_inflate_raw(bad_stored_nlen, sizeof(bad_stored_nlen), 1024U, &ext, &ext_len, err, sizeof(err)));

    static const uint8_t bad_trailing[] = {0x03U, 0x00U, 0x00U}; /* Fixed empty block + trailing zero byte */
    ASSERT_TRUE(!zip_inflate_raw(bad_trailing, sizeof(bad_trailing), 1024U, &ext, &ext_len, err, sizeof(err)));

    /* Clean up temp dir */
    (void)unlink(link_path);
    (void)unlink(zip_path);
    (void)rmdir(tmp_dir);
    printf("PASS: test_zip_store_and_deflate\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_b64url_and_uuid_helpers();
    test_p256_scalar_mul_kats();
    test_proton_live_v145_sample_roundtrip();
    test_p256_pkcs8_and_bridge_roundtrip();
    test_zip_store_and_deflate();
    printf("ALL PROTON CRYPTO & ZIP TESTS PASSED\n");
    return 0;
}
