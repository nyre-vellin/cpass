#include "bw_crypto.h"
#include "crypto.h"
#include "runtime.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_TRUE(cond)                                                          \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            abort();                                                               \
        }                                                                          \
    } while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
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
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static void test_b64_vectors_and_rejections(void) {
    static const struct {
        const char *plain;
        const char *b64;
    } vecs[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"}
    };

    char enc[32];
    uint8_t dec[32];
    size_t elen = 0U;
    size_t dlen = 0U;

    for (size_t i = 0U; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        size_t plen = strlen(vecs[i].plain);
        ASSERT_TRUE(bw_b64_encode((const uint8_t *)vecs[i].plain, plen, enc, sizeof(enc), &elen));
        ASSERT_TRUE(elen == strlen(vecs[i].b64));
        ASSERT_TRUE(strcmp(enc, vecs[i].b64) == 0);

        ASSERT_TRUE(bw_b64_decode(enc, elen, dec, sizeof(dec), &dlen));
        ASSERT_TRUE(dlen == plen);
        if (plen > 0U) {
            ASSERT_TRUE(memcmp(dec, vecs[i].plain, plen) == 0);
        }
    }

    /* Reject invalid chars, bad length, non-canonical trailing bits, and misplaced '=' */
    ASSERT_TRUE(!bw_b64_decode("Zg!=", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("Zg", 2U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("Zg=", 3U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("Zh==", 4U, dec, sizeof(dec), &dlen)); /* non-zero low 4 bits */
    ASSERT_TRUE(!bw_b64_decode("Zm9=", 4U, dec, sizeof(dec), &dlen)); /* non-zero low 2 bits */
    ASSERT_TRUE(!bw_b64_decode("=AAA", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("A=AA", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("Zg=A", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("====", 4U, dec, sizeof(dec), &dlen));
    ASSERT_TRUE(!bw_b64_decode("Zm==Zm9v", 8U, dec, sizeof(dec), &dlen));

    /* Exact buffer cap checks */
    ASSERT_TRUE(!bw_b64_encode((const uint8_t *)"foo", 3U, enc, 4U, &elen)); /* missing space for NUL */
    ASSERT_TRUE(bw_b64_encode((const uint8_t *)"foo", 3U, enc, 5U, &elen));
    ASSERT_TRUE(!bw_b64_decode("Zm9v", 4U, dec, 2U, &dlen));

    printf("PASS: test_b64_vectors_and_rejections\n");
}

static void test_aes256_cbc_kat_and_padding(void) {
    /* 1. NIST FIPS 197 Appendix C.3 (AES-256 single block via CBC with IV=0) */
    uint8_t key_c3[32];
    uint8_t pt_c3[16];
    uint8_t exp_c3[16];
    uint8_t iv_zero[16];
    memset(iv_zero, 0, sizeof(iv_zero));
    ASSERT_TRUE(hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                             key_c3,
                             sizeof(key_c3)) == 32U);
    ASSERT_TRUE(hex_to_bytes("00112233445566778899aabbccddeeff", pt_c3, sizeof(pt_c3)) == 16U);
    ASSERT_TRUE(hex_to_bytes("8ea2b7ca516745bfeafc49904b496089", exp_c3, sizeof(exp_c3)) == 16U);

    uint8_t ct_c3[32];
    size_t ct_c3_len = 0U;
    ASSERT_TRUE(bw_aes256_cbc_encrypt(key_c3, iv_zero, pt_c3, sizeof(pt_c3), ct_c3, sizeof(ct_c3), &ct_c3_len));
    ASSERT_TRUE(ct_c3_len == 32U);
    ASSERT_TRUE(memcmp(ct_c3, exp_c3, 16U) == 0);

    uint8_t dec_c3[32];
    size_t dec_c3_len = 0U;
    ASSERT_TRUE(bw_aes256_cbc_decrypt(key_c3, iv_zero, ct_c3, ct_c3_len, dec_c3, sizeof(dec_c3), &dec_c3_len));
    ASSERT_TRUE(dec_c3_len == 16U);
    ASSERT_TRUE(memcmp(dec_c3, pt_c3, 16U) == 0);

    /* 2. NIST SP 800-38A F.2.5 / F.2.6 (AES-256-CBC multi-block + PKCS#7 pad block) */
    uint8_t key_cbc[32];
    uint8_t iv_cbc[16];
    uint8_t pt_cbc[64];
    uint8_t exp_cbc_raw[64];
    uint8_t exp_cbc_pad[16];
    ASSERT_TRUE(hex_to_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                             key_cbc,
                             sizeof(key_cbc)) == 32U);
    ASSERT_TRUE(hex_to_bytes("000102030405060708090a0b0c0d0e0f", iv_cbc, sizeof(iv_cbc)) == 16U);
    ASSERT_TRUE(hex_to_bytes("6bc1bee22e409f96e93d7e117393172a"
                             "ae2d8a571e03ac9c9eb76fac45af8e51"
                             "30c81c46a35ce411e5fbc1191a0a52ef"
                             "f69f2445df4f9b17ad2b417be66c3710",
                             pt_cbc,
                             sizeof(pt_cbc)) == 64U);
    ASSERT_TRUE(hex_to_bytes("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                             "9cfc4e967edb808d679f777bc6702c7d"
                             "39f23369a9d9bacfa530e26304231461"
                             "b2eb05e2c39be9fcda6c19078c6a9d1b",
                             exp_cbc_raw,
                             sizeof(exp_cbc_raw)) == 64U);
    ASSERT_TRUE(hex_to_bytes("3f461796d6b0d6b2e0c2a72b4d80e644",
                             exp_cbc_pad,
                             sizeof(exp_cbc_pad)) == 16U);

    uint8_t ct_cbc[80];
    size_t ct_cbc_len = 0U;
    ASSERT_TRUE(bw_aes256_cbc_encrypt(key_cbc, iv_cbc, pt_cbc, sizeof(pt_cbc), ct_cbc, sizeof(ct_cbc), &ct_cbc_len));
    ASSERT_TRUE(ct_cbc_len == 80U);
    ASSERT_TRUE(memcmp(ct_cbc, exp_cbc_raw, 64U) == 0);
    ASSERT_TRUE(memcmp(ct_cbc + 64U, exp_cbc_pad, 16U) == 0);

    uint8_t out_cbc[80];
    size_t out_cbc_len = 0U;
    ASSERT_TRUE(bw_aes256_cbc_decrypt(key_cbc, iv_cbc, ct_cbc, ct_cbc_len, out_cbc, sizeof(out_cbc), &out_cbc_len));
    ASSERT_TRUE(out_cbc_len == 64U);
    ASSERT_TRUE(memcmp(out_cbc, pt_cbc, 64U) == 0);

    /* Corrupt PKCS#7 padding -> must fail cleanly and wipe out_cbc */
    uint8_t bad_ct[80];
    memcpy(bad_ct, ct_cbc, sizeof(bad_ct));
    bad_ct[64] ^= 0x01U; /* Corrupts decrypted byte 0 of padding block (pad=16) */
    memset(out_cbc, 0xAA, sizeof(out_cbc));
    ASSERT_TRUE(!bw_aes256_cbc_decrypt(key_cbc, iv_cbc, bad_ct, sizeof(bad_ct), out_cbc, sizeof(out_cbc), &out_cbc_len));
    for (size_t i = 0U; i < sizeof(out_cbc); i++) {
        ASSERT_TRUE(out_cbc[i] == 0U);
    }

    printf("PASS: test_aes256_cbc_kat_and_padding\n");
}

static void test_pbkdf2_kat(void) {
    uint8_t dk[32];
    uint8_t exp[32];

    ASSERT_TRUE(bw_pbkdf2_sha256((const uint8_t *)"password", 8U, (const uint8_t *)"salt", 4U, 1U, dk, sizeof(dk)));
    ASSERT_TRUE(hex_to_bytes("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
                             exp,
                             sizeof(exp)) == 32U);
    ASSERT_TRUE(memcmp(dk, exp, 32U) == 0);

    ASSERT_TRUE(bw_pbkdf2_sha256((const uint8_t *)"password", 8U, (const uint8_t *)"salt", 4U, 2U, dk, sizeof(dk)));
    ASSERT_TRUE(hex_to_bytes("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
                             exp,
                             sizeof(exp)) == 32U);
    ASSERT_TRUE(memcmp(dk, exp, 32U) == 0);

    ASSERT_TRUE(bw_pbkdf2_sha256((const uint8_t *)"password", 8U, (const uint8_t *)"salt", 4U, 4096U, dk, sizeof(dk)));
    ASSERT_TRUE(hex_to_bytes("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
                             exp,
                             sizeof(exp)) == 32U);
    ASSERT_TRUE(memcmp(dk, exp, 32U) == 0);

    /* Reject 0 iterations / 0 length */
    ASSERT_TRUE(!bw_pbkdf2_sha256((const uint8_t *)"p", 1U, (const uint8_t *)"s", 1U, 0U, dk, sizeof(dk)));
    ASSERT_TRUE(!bw_pbkdf2_sha256((const uint8_t *)"p", 1U, (const uint8_t *)"s", 1U, 1U, dk, 0U));

    printf("PASS: test_pbkdf2_kat\n");
}

static void test_argon2id_kat(void) {
    /* 1. Official RFC 9106 Section 5.3 Argon2id Test Vector (p=4, T=32, m=32, t=3) */
    uint8_t pwd[32];
    uint8_t salt[16];
    uint8_t secret[8];
    uint8_t ad[12];
    memset(pwd, 0x01, sizeof(pwd));
    memset(salt, 0x02, sizeof(salt));
    memset(secret, 0x03, sizeof(secret));
    memset(ad, 0x04, sizeof(ad));

    uint8_t tag[32];
    uint8_t exp[32];
    ASSERT_TRUE(bw_argon2id_raw_ext(pwd,
                                    sizeof(pwd),
                                    salt,
                                    sizeof(salt),
                                    secret,
                                    sizeof(secret),
                                    ad,
                                    sizeof(ad),
                                    3U,
                                    32U,
                                    4U,
                                    tag,
                                    sizeof(tag)));
    ASSERT_TRUE(hex_to_bytes("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
                             exp,
                             sizeof(exp)) == 32U);
    ASSERT_TRUE(memcmp(tag, exp, 32U) == 0);

    /* 2. Empty secret/ad Argon2id vector verified via argon2-cffi (p=4, m=32, t=3) */
    ASSERT_TRUE(bw_argon2id_raw(pwd, sizeof(pwd), salt, sizeof(salt), 3U, 32U, 4U, tag, sizeof(tag)));
    ASSERT_TRUE(hex_to_bytes("03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e",
                             exp,
                             sizeof(exp)) == 32U);
    ASSERT_TRUE(memcmp(tag, exp, 32U) == 0);

    /* Bounds rejections */
    ASSERT_TRUE(!bw_argon2id_raw(pwd, sizeof(pwd), salt, sizeof(salt), 0U, 32U, 4U, tag, sizeof(tag)));
    ASSERT_TRUE(!bw_argon2id_raw(pwd, sizeof(pwd), salt, sizeof(salt), 1U, 16U, 4U, tag, sizeof(tag))); /* m < 8*p */
    ASSERT_TRUE(!bw_argon2id_raw(pwd, sizeof(pwd), salt, sizeof(salt), 1U, 32U, 0U, tag, sizeof(tag)));

    printf("PASS: test_argon2id_kat\n");
}

static void test_bitwarden_kdf_and_encstring_crosscheck(void) {
    /* Bounds validation checks */
    BwKdfParams bad = {BW_KDF_PBKDF2_SHA256, 4999U, 0U, 0U};
    ASSERT_TRUE(!bw_kdf_params_valid(&bad));
    bad.iterations = 5000001U;
    ASSERT_TRUE(!bw_kdf_params_valid(&bad));

    BwKdfParams bad_a2 = {BW_KDF_ARGON2ID, 3U, 14U, 4U};
    ASSERT_TRUE(!bw_kdf_params_valid(&bad_a2));
    bad_a2.memory_mib = 1025U;
    ASSERT_TRUE(!bw_kdf_params_valid(&bad_a2));
    bad_a2.memory_mib = 64U;
    bad_a2.iterations = 11U;
    ASSERT_TRUE(!bw_kdf_params_valid(&bad_a2));
    bad_a2.iterations = 3U;
    bad_a2.parallelism = 17U;
    ASSERT_TRUE(!bw_kdf_params_valid(&bad_a2));
    bad_a2.kdf_type = 99;
    bad_a2.parallelism = 4U;
    ASSERT_TRUE(!bw_kdf_params_valid(&bad_a2));

    /* 1. Bitwarden kdfType=0 (PBKDF2-SHA256) Python cross-check */
    const char *pw0 = "correct-horse-battery-staple";
    const char *salt0 = "alice@example.com";
    BwKdfParams p0 = {BW_KDF_PBKDF2_SHA256, 5000U, 0U, 0U};
    uint8_t enc0[32], mac0[32], exp_enc0[32], exp_mac0[32];
    ASSERT_TRUE(bw_derive_keys(pw0, strlen(pw0), salt0, strlen(salt0), &p0, enc0, mac0));
    ASSERT_TRUE(hex_to_bytes("f0f0ccbbbf09b8ab41f44bfa42338d832252c20eb56ff2ea9f3e58d4e8b18b32",
                             exp_enc0,
                             sizeof(exp_enc0)) == 32U);
    ASSERT_TRUE(hex_to_bytes("59ba642eca8669b1123a8bc648fdec621c7f0158a910dc4337319a8d2a930e04",
                             exp_mac0,
                             sizeof(exp_mac0)) == 32U);
    ASSERT_TRUE(memcmp(enc0, exp_enc0, 32U) == 0);
    ASSERT_TRUE(memcmp(mac0, exp_mac0, 32U) == 0);

    const char *bw_es0 =
        "2.EBESExQVFhcYGRobHB0eHw==|xS5APP5fKWVNGY1+XC+X/xh9YnxGo7lgU5ojmAAjEFo=|/CzzTnUYJ3VKONgl60tnTTqdIcWUqj10GVARE1gdCz8=";
    uint8_t *pt0 = NULL;
    size_t pt0_len = 0U;
    ASSERT_TRUE(bw_encstring_decrypt(enc0, mac0, bw_es0, strlen(bw_es0), &pt0, &pt0_len));
    ASSERT_TRUE(pt0_len == sizeof("{\"encrypted\":false,\"items\":[]}") - 1U);
    ASSERT_TRUE(strcmp((const char *)pt0, "{\"encrypted\":false,\"items\":[]}") == 0);
    lockfast_secret_free(pt0);

    /* 2. Bitwarden kdfType=1 (Argon2id p=4, m=15 MiB, t=2) Python cross-check */
    const char *pw1 = "vaultwarden-pass-2026";
    const char *salt1 = "bob@vault.example";
    BwKdfParams p1 = {BW_KDF_ARGON2ID, 2U, 15U, 4U};
    uint8_t enc1[32], mac1[32], exp_enc1[32], exp_mac1[32];
    ASSERT_TRUE(bw_derive_keys(pw1, strlen(pw1), salt1, strlen(salt1), &p1, enc1, mac1));
    ASSERT_TRUE(hex_to_bytes("35f639d10c06a7fbeb40d9cfe321ccdbefceab114fc12c0b0c879829525198ff",
                             exp_enc1,
                             sizeof(exp_enc1)) == 32U);
    ASSERT_TRUE(hex_to_bytes("7121e0649cff2c087281d7c13e86d6413e2965894289ae0decb3cf8c6fbde870",
                             exp_mac1,
                             sizeof(exp_mac1)) == 32U);
    ASSERT_TRUE(memcmp(enc1, exp_enc1, 32U) == 0);
    ASSERT_TRUE(memcmp(mac1, exp_mac1, 32U) == 0);

    const char *bw_es1 =
        "2.oKGio6SlpqeoqaqrrK2urw==|r6qaxhPamsxDgO+Ae2DvaGkyW89P8X0B6RES0YiNo/Q=|B+/2Cnf5aTC6mkmKVE9pTyMrRXX9rJPglJMR4BpXCtY=";
    uint8_t *pt1 = NULL;
    size_t pt1_len = 0U;
    ASSERT_TRUE(bw_encstring_decrypt(enc1, mac1, bw_es1, strlen(bw_es1), &pt1, &pt1_len));
    ASSERT_TRUE(pt1_len == 30U);
    ASSERT_TRUE(strcmp((const char *)pt1, "Passkey & TOTP backup payload!") == 0);
    lockfast_secret_free(pt1);

    crypto_wipe(enc0, sizeof(enc0));
    crypto_wipe(mac0, sizeof(mac0));
    crypto_wipe(enc1, sizeof(enc1));
    crypto_wipe(mac1, sizeof(mac1));
    printf("PASS: test_bitwarden_kdf_and_encstring_crosscheck\n");
}

static void test_encstring_roundtrip_and_security(void) {
    uint8_t enc_key[32];
    uint8_t mac_key[32];
    uint8_t wrong_key[32];
    randombytes_buf(enc_key, sizeof(enc_key));
    randombytes_buf(mac_key, sizeof(mac_key));
    randombytes_buf(wrong_key, sizeof(wrong_key));

    static const size_t lens[] = {0U, 15U, 16U, 17U, 65536U};
    uint8_t *big = malloc(65536U);
    ASSERT_TRUE(big != NULL);
    for (size_t i = 0U; i < 65536U; i++) {
        big[i] = (uint8_t)(i * 131U + 17U);
    }

    for (size_t idx = 0U; idx < sizeof(lens) / sizeof(lens[0]); idx++) {
        size_t plen = lens[idx];
        char *enc = NULL;
        size_t enc_len = 0U;
        ASSERT_TRUE(bw_encstring_encrypt(enc_key, mac_key, big, plen, &enc, &enc_len));
        ASSERT_TRUE(enc != NULL && enc_len > 70U);
        ASSERT_TRUE(enc[0] == '2' && enc[1] == '.');

        uint8_t *dec = NULL;
        size_t dec_len = 0U;
        ASSERT_TRUE(bw_encstring_decrypt(enc_key, mac_key, enc, enc_len, &dec, &dec_len));
        ASSERT_TRUE(dec_len == plen);
        ASSERT_TRUE(dec[plen] == '\0');
        if (plen > 0U) {
            ASSERT_TRUE(memcmp(dec, big, plen) == 0);
        }
        lockfast_secret_free(dec);

        /* Wrong keys rejected */
        ASSERT_TRUE(!bw_encstring_decrypt(wrong_key, mac_key, enc, enc_len, &dec, &dec_len));
        ASSERT_TRUE(!bw_encstring_decrypt(enc_key, wrong_key, enc, enc_len, &dec, &dec_len));

        /* Tamper Base64 characters in IV, CT, MAC parts */
        char *p1 = strchr(enc, '|');
        char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        ASSERT_TRUE(p1 != NULL && p2 != NULL);

        char orig_iv = enc[2];
        enc[2] = (orig_iv == 'A') ? 'B' : 'A';
        ASSERT_TRUE(!bw_encstring_decrypt(enc_key, mac_key, enc, enc_len, &dec, &dec_len));
        enc[2] = orig_iv;

        char orig_ct = p1[1];
        p1[1] = (orig_ct == 'A') ? 'B' : 'A';
        ASSERT_TRUE(!bw_encstring_decrypt(enc_key, mac_key, enc, enc_len, &dec, &dec_len));
        p1[1] = orig_ct;

        char orig_mac = p2[1];
        p2[1] = (orig_mac == 'A') ? 'B' : 'A';
        ASSERT_TRUE(!bw_encstring_decrypt(enc_key, mac_key, enc, enc_len, &dec, &dec_len));
        p2[1] = orig_mac;

        free(enc);
    }

    /* Structural and padding-oracle forgery tests */
    uint8_t *out = NULL;
    size_t out_len = 0U;
    static const char *const bad_strs[] = {
        "",
        "0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==",
        "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAA",
        "2.AAAAAAAAAAAAAAAAAAAAAA==|Zm9v|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "2.Zh==AAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    };
    for (size_t i = 0U; i < sizeof(bad_strs) / sizeof(bad_strs[0]); i++) {
        ASSERT_TRUE(!bw_encstring_decrypt(enc_key, mac_key, bad_strs[i], strlen(bad_strs[i]), &out, &out_len));
        ASSERT_TRUE(out == NULL);
    }

    /* Valid HMAC over invalid PKCS#7 padding -> deterministic mismatch via IV byte 15 flip */
    uint8_t iv_raw[16];
    uint8_t forged_ct[16];
    size_t forged_ct_len = 0U;
    memset(iv_raw, 0x11, sizeof(iv_raw));
    ASSERT_TRUE(bw_aes256_cbc_encrypt(enc_key,
                                      iv_raw,
                                      (const uint8_t *)"hello",
                                      5U,
                                      forged_ct,
                                      sizeof(forged_ct),
                                      &forged_ct_len));
    ASSERT_TRUE(forged_ct_len == 16U);
    iv_raw[15] ^= 0x01U; /* Flips final decrypted pad byte from 0x0B to 0x0A while byte[14] stays 0x0B */

    crypto_auth_hmacsha256_state hst;
    uint8_t forged_mac[32];
    ASSERT_TRUE(crypto_auth_hmacsha256_init(&hst, mac_key, sizeof(mac_key)) == 0);
    ASSERT_TRUE(crypto_auth_hmacsha256_update(&hst, iv_raw, sizeof(iv_raw)) == 0);
    ASSERT_TRUE(crypto_auth_hmacsha256_update(&hst, forged_ct, sizeof(forged_ct)) == 0);
    ASSERT_TRUE(crypto_auth_hmacsha256_final(&hst, forged_mac) == 0);

    char iv_b64[32], ct_b64[32], mac_b64[64], forged_str[256];
    ASSERT_TRUE(bw_b64_encode(iv_raw, sizeof(iv_raw), iv_b64, sizeof(iv_b64), NULL));
    ASSERT_TRUE(bw_b64_encode(forged_ct, sizeof(forged_ct), ct_b64, sizeof(ct_b64), NULL));
    ASSERT_TRUE(bw_b64_encode(forged_mac, sizeof(forged_mac), mac_b64, sizeof(mac_b64), NULL));
    snprintf(forged_str, sizeof(forged_str), "2.%s|%s|%s", iv_b64, ct_b64, mac_b64);
    ASSERT_TRUE(!bw_encstring_decrypt(enc_key, mac_key, forged_str, strlen(forged_str), &out, &out_len));
    ASSERT_TRUE(out == NULL);

    free(big);
    crypto_wipe(enc_key, sizeof(enc_key));
    crypto_wipe(mac_key, sizeof(mac_key));
    crypto_wipe(wrong_key, sizeof(wrong_key));
    printf("PASS: test_encstring_roundtrip_and_security\n");
}

int main(void) {
    ASSERT_TRUE(crypto_init());
    test_b64_vectors_and_rejections();
    test_aes256_cbc_kat_and_padding();
    test_pbkdf2_kat();
    test_argon2id_kat();
    test_bitwarden_kdf_and_encstring_crosscheck();
    test_encstring_roundtrip_and_security();
    printf("ALL BW CRYPTO TESTS PASSED\n");
    return 0;
}
