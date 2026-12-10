#ifndef BW_CRYPTO_H
#define BW_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BW_KDF_PBKDF2_SHA256 0
#define BW_KDF_ARGON2ID      1

#define BW_PBKDF2_ITER_MIN   5000U
#define BW_PBKDF2_ITER_MAX   5000000U
#define BW_ARGON2_ITER_MIN   1U
#define BW_ARGON2_ITER_MAX   10U
#define BW_ARGON2_MEM_MIB_MIN 15U
#define BW_ARGON2_MEM_MIB_MAX 1024U
#define BW_ARGON2_PAR_MIN    1U
#define BW_ARGON2_PAR_MAX    16U

#define BW_EXPORT_ARGON2_ITER    3U
#define BW_EXPORT_ARGON2_MEM_MIB 64U
#define BW_EXPORT_ARGON2_PAR     4U

#define BW_KEY_LEN 32U
#define BW_IV_LEN  16U
#define BW_MAC_LEN 32U

typedef struct {
    int      kdf_type;
    uint32_t iterations;
    uint32_t memory_mib;
    uint32_t parallelism;
} BwKdfParams;

bool bw_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
bool bw_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

bool bw_aes256_cbc_encrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *pt,
                           size_t pt_len,
                           uint8_t *out_ct,
                           size_t out_cap,
                           size_t *out_ct_len);

bool bw_aes256_cbc_decrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *ct,
                           size_t ct_len,
                           uint8_t *out_pt,
                           size_t out_cap,
                           size_t *out_pt_len);

bool bw_aes256_cfb_encrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *pt,
                           size_t pt_len,
                           uint8_t *out_ct);

bool bw_aes256_cfb_decrypt(const uint8_t key[BW_KEY_LEN],
                           const uint8_t iv[BW_IV_LEN],
                           const uint8_t *ct,
                           size_t ct_len,
                           uint8_t *out_pt);

bool bw_pbkdf2_sha256(const uint8_t *password,
                      size_t password_len,
                      const uint8_t *salt,
                      size_t salt_len,
                      uint32_t iterations,
                      uint8_t *out_key,
                      size_t out_len);

bool bw_argon2id_raw_ext(const uint8_t *password,
                         size_t password_len,
                         const uint8_t *salt,
                         size_t salt_len,
                         const uint8_t *secret,
                         size_t secret_len,
                         const uint8_t *ad,
                         size_t ad_len,
                         uint32_t t_cost,
                         uint32_t m_cost_kib,
                         uint32_t parallelism,
                         uint8_t *out_tag,
                         size_t out_len);

bool bw_argon2id_raw(const uint8_t *password,
                     size_t password_len,
                     const uint8_t *salt,
                     size_t salt_len,
                     uint32_t t_cost,
                     uint32_t m_cost_kib,
                     uint32_t parallelism,
                     uint8_t *out_tag,
                     size_t out_len);

bool bw_kdf_params_valid(const BwKdfParams *params);

bool bw_derive_keys(const char *password,
                    size_t password_len,
                    const char *salt_str,
                    size_t salt_str_len,
                    const BwKdfParams *params,
                    uint8_t out_enc_key[BW_KEY_LEN],
                    uint8_t out_mac_key[BW_KEY_LEN]);

/* Caller frees *out_str with free() */
bool bw_encstring_encrypt(const uint8_t enc_key[BW_KEY_LEN],
                          const uint8_t mac_key[BW_KEY_LEN],
                          const uint8_t *pt,
                          size_t pt_len,
                          char **out_str,
                          size_t *out_len);

/* Allocates *out_pt via sodium_malloc(*out_pt_len + 1U); caller frees with lockfast_secret_free() */
bool bw_encstring_decrypt(const uint8_t enc_key[BW_KEY_LEN],
                          const uint8_t mac_key[BW_KEY_LEN],
                          const char *enc_str,
                          size_t enc_str_len,
                          uint8_t **out_pt,
                          size_t *out_pt_len);

#endif /* BW_CRYPTO_H */
