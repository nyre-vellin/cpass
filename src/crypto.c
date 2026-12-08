#include "crypto.h"
#include <stdlib.h>
#include <string.h>

bool crypto_init(void) {
    return sodium_init() >= 0;
}

void crypto_random_salt(uint8_t salt[VAULT_SALT_LEN]) {
    if (salt) {
        randombytes_buf(salt, VAULT_SALT_LEN);
    }
}

_Static_assert(VAULT_KDF_OPSLIMIT_MIN >= crypto_pwhash_OPSLIMIT_MIN,
               "KDF opslimit floor below libsodium minimum");
_Static_assert(VAULT_KDF_OPSLIMIT_MAX <= crypto_pwhash_OPSLIMIT_MAX,
               "KDF opslimit ceiling above libsodium maximum");
_Static_assert(VAULT_KDF_MEMLIMIT_MIN >= crypto_pwhash_MEMLIMIT_MIN,
               "KDF memlimit floor below libsodium minimum");
_Static_assert(VAULT_KDF_MEMLIMIT_MAX <= crypto_pwhash_MEMLIMIT_MAX,
               "KDF memlimit ceiling above libsodium maximum");
_Static_assert((uint64_t)VAULT_KDF_OPSLIMIT >= VAULT_KDF_OPSLIMIT_MIN &&
               (uint64_t)VAULT_KDF_OPSLIMIT <= VAULT_KDF_OPSLIMIT_MAX,
               "Default KDF opslimit out of bounds");
_Static_assert((size_t)VAULT_KDF_MEMLIMIT >= VAULT_KDF_MEMLIMIT_MIN &&
               (size_t)VAULT_KDF_MEMLIMIT <= VAULT_KDF_MEMLIMIT_MAX,
               "Default KDF memlimit out of bounds");

bool crypto_kdf_params_valid(int alg, uint64_t opslimit, size_t memlimit) {
    if (alg != crypto_pwhash_ALG_ARGON2ID13) {
        return false;
    }
    if (opslimit < VAULT_KDF_OPSLIMIT_MIN || opslimit > VAULT_KDF_OPSLIMIT_MAX) {
        return false;
    }
    if (memlimit < VAULT_KDF_MEMLIMIT_MIN || memlimit > VAULT_KDF_MEMLIMIT_MAX) {
        return false;
    }
    return true;
}

bool crypto_derive_key(const char *password,
                       const uint8_t salt[VAULT_SALT_LEN],
                       uint64_t opslimit,
                       size_t memlimit,
                       int alg,
                       uint8_t out_key[VAULT_KEY_LEN]) {
    if (!password || !salt || !out_key) {
        return false;
    }
    if (!crypto_kdf_params_valid(alg, opslimit, memlimit)) {
        return false;
    }

    size_t pw_len = strlen(password);
    if ((unsigned long long)pw_len > crypto_pwhash_PASSWD_MAX) {
        return false;
    }

    return crypto_pwhash(
        out_key,
        VAULT_KEY_LEN,
        password,
        (unsigned long long)pw_len,
        salt,
        (unsigned long long)opslimit,
        memlimit,
        alg
    ) == 0;
}

bool crypto_encrypt(const uint8_t key[VAULT_KEY_LEN],
                    const uint8_t *plaintext,
                    size_t pt_len,
                    const uint8_t *aad,
                    size_t aad_len,
                    uint8_t **out_blob,
                    size_t *out_blob_len) {
    if (!key || !out_blob || !out_blob_len) {
        return false;
    }
    if (pt_len > 0 && !plaintext) {
        return false;
    }
    if (aad_len > 0 && !aad) {
        return false;
    }
    if (pt_len > SIZE_MAX - VAULT_NONCE_LEN - VAULT_MAC_LEN ||
        (unsigned long long)pt_len > crypto_aead_xchacha20poly1305_ietf_MESSAGEBYTES_MAX) {
        return false;
    }

    /* Binary format stored in SQLite: [ 24-byte nonce | ciphertext + 16-byte MAC ] */
    size_t total_len = VAULT_NONCE_LEN + pt_len + VAULT_MAC_LEN;
    uint8_t *buf = malloc(total_len);
    if (!buf) {
        return false;
    }

    randombytes_buf(buf, VAULT_NONCE_LEN);

    static const uint8_t empty_dummy = 0;
    const uint8_t *pt_ptr = (pt_len > 0) ? plaintext : &empty_dummy;
    const uint8_t *aad_ptr = (aad_len > 0) ? aad : &empty_dummy;

    unsigned long long clen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            buf + VAULT_NONCE_LEN,
            &clen,
            pt_ptr,
            (unsigned long long)pt_len,
            aad_ptr,
            (unsigned long long)aad_len,
            NULL,
            buf,
            key) != 0) {
        free(buf);
        return false;
    }

    *out_blob = buf;
    *out_blob_len = VAULT_NONCE_LEN + (size_t)clen;
    return true;
}

bool crypto_decrypt(const uint8_t key[VAULT_KEY_LEN],
                    const uint8_t *blob,
                    size_t blob_len,
                    const uint8_t *aad,
                    size_t aad_len,
                    uint8_t **out_plaintext,
                    size_t *out_pt_len) {
    if (!key || !blob || !out_plaintext || !out_pt_len) {
        return false;
    }
    if (aad_len > 0 && !aad) {
        return false;
    }
    if (blob_len < VAULT_NONCE_LEN + VAULT_MAC_LEN) {
        return false;
    }

    size_t ct_len = blob_len - VAULT_NONCE_LEN;
    size_t pt_len = ct_len - VAULT_MAC_LEN;

    uint8_t *pt = sodium_malloc(pt_len + 1);
    if (!pt) {
        return false;
    }

    static const uint8_t empty_dummy = 0;
    const uint8_t *aad_ptr = (aad_len > 0) ? aad : &empty_dummy;

    unsigned long long dec_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            pt,
            &dec_len,
            NULL,
            blob + VAULT_NONCE_LEN,
            (unsigned long long)ct_len,
            aad_ptr,
            (unsigned long long)aad_len,
            blob,
            key) != 0 ||
        dec_len != (unsigned long long)pt_len) {
        sodium_free(pt);
        return false;
    }

    pt[pt_len] = '\0';
    *out_plaintext = pt;
    *out_pt_len = pt_len;
    return true;
}

void crypto_generate_password(char *buf, size_t length) {
    static const char charset[] =
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789"
        "!@#$%^&*()-_=+[]{}";
    const uint32_t charset_len = (uint32_t)(sizeof(charset) - 1);

    if (!buf || length == 0) {
        return;
    }

    for (size_t i = 0; i < length; i++) {
        uint32_t idx = randombytes_uniform(charset_len);
        buf[i] = charset[idx];
    }
    buf[length] = '\0';
}

void crypto_wipe(void *ptr, size_t len) {
    if (ptr && len > 0) {
        sodium_memzero(ptr, len);
    }
}
