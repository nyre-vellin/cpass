#ifndef CRYPTO_H
#define CRYPTO_H

#include <sodium.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VAULT_KEY_LEN   crypto_aead_xchacha20poly1305_ietf_KEYBYTES
#define VAULT_SALT_LEN  crypto_pwhash_SALTBYTES
#define VAULT_NONCE_LEN crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
#define VAULT_MAC_LEN   crypto_aead_xchacha20poly1305_ietf_ABYTES

#define VAULT_KDF_ALG          crypto_pwhash_ALG_ARGON2ID13
#define VAULT_KDF_OPSLIMIT     crypto_pwhash_OPSLIMIT_MODERATE
#define VAULT_KDF_MEMLIMIT     crypto_pwhash_MEMLIMIT_MODERATE
#define VAULT_KDF_OPSLIMIT_MIN ((uint64_t)crypto_pwhash_OPSLIMIT_INTERACTIVE)
#define VAULT_KDF_OPSLIMIT_MAX UINT64_C(20)
#define VAULT_KDF_MEMLIMIT_MIN ((size_t)crypto_pwhash_MEMLIMIT_INTERACTIVE)
#define VAULT_KDF_MEMLIMIT_MAX ((size_t)1024U * 1024U * 1024U)

bool crypto_init(void);
void crypto_random_salt(uint8_t salt[VAULT_SALT_LEN]);
bool crypto_kdf_params_valid(int alg, uint64_t opslimit, size_t memlimit);
bool crypto_derive_key(const char *password,
                       const uint8_t salt[VAULT_SALT_LEN],
                       uint64_t opslimit,
                       size_t memlimit,
                       int alg,
                       uint8_t out_key[VAULT_KEY_LEN]);

/* Allocates *out_blob on the heap; caller must free(*out_blob) */
bool crypto_encrypt(const uint8_t key[VAULT_KEY_LEN],
                    const uint8_t *plaintext,
                    size_t pt_len,
                    const uint8_t *aad,
                    size_t aad_len,
                    uint8_t **out_blob,
                    size_t *out_blob_len);

/* Allocates *out_plaintext via sodium_malloc (+1 null byte); caller must sodium_free() */
bool crypto_decrypt(const uint8_t key[VAULT_KEY_LEN],
                    const uint8_t *blob,
                    size_t blob_len,
                    const uint8_t *aad,
                    size_t aad_len,
                    uint8_t **out_plaintext,
                    size_t *out_pt_len);

/* Requires buf to have space for at least length + 1 bytes */
void crypto_generate_password(char *buf, size_t length);
void crypto_wipe(void *ptr, size_t len);

#endif /* CRYPTO_H */
