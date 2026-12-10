#ifndef PGP_SYM_H
#define PGP_SYM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PGP_S2K_COUNT_PROTON  255U
#define PGP_S2K_MAX_BYTES     65011712U
#define PGP_MAX_PLAINTEXT_LEN (32U * 1024U * 1024U)

/* RFC 4880 §3.7.1.3 encoded octet count decoder */
uint32_t pgp_s2k_decode_count(uint8_t c);

/* RFC 4880 §6.1 CRC-24 checksum */
uint32_t pgp_crc24(const uint8_t *data, size_t len);

/* FIPS 180-4 SHA-1 (used for RFC 4880 §5.14 Tag 19 MDC) */
void pgp_sha1(const uint8_t *data, size_t len, uint8_t out_digest[20]);

/* RFC 4880 §3.7.1.3 Iterated+Salted S2K with SHA-256 -> 32-byte key */
bool pgp_s2k_iterated_sha256(const uint8_t *passphrase,
                             size_t pass_len,
                             const uint8_t salt[8],
                             uint32_t count_bytes,
                             uint8_t out_key[32]);

/*
 * Encrypts pt[0..pt_len] into an ASCII-armored symmetric OpenPGP message
 * (Tag 3 SKESK v4 + Tag 18 SEIPD v1 with AES-256-CFB128 and Tag 19 SHA-1 MDC).
 * Allocates NUL-terminated *out_armored via malloc(); caller frees via free().
 */
bool pgp_sym_encrypt_armored(const uint8_t *pt,
                             size_t pt_len,
                             const char *passphrase,
                             size_t pass_len,
                             uint8_t s2k_count_byte,
                             uint32_t timestamp,
                             char **out_armored,
                             size_t *out_len,
                             char *err_buf,
                             size_t err_cap);

/*
 * Decrypts ASCII-armored or raw binary symmetric OpenPGP message (Tag 3 SKESK v4
 * + Tag 18 SEIPD v1 + optional Tag 8 compression + Tag 11 Literal Data).
 * Allocates NUL-terminated *out_pt via sodium_malloc(); caller frees via lockfast_secret_free().
 */
bool pgp_sym_decrypt_locked_ex(const uint8_t *msg,
                               size_t msg_len,
                               const char *passphrase,
                               size_t pass_len,
                               uint32_t max_s2k_bytes,
                               uint8_t **out_pt,
                               size_t *out_pt_len,
                               char *err_buf,
                               size_t err_cap);

bool pgp_sym_decrypt_locked(const uint8_t *msg,
                            size_t msg_len,
                            const char *passphrase,
                            size_t pass_len,
                            uint8_t **out_pt,
                            size_t *out_pt_len,
                            char *err_buf,
                            size_t err_cap);

#endif /* PGP_SYM_H */
