#ifndef PROTON_CRYPTO_H
#define PROTON_CRYPTO_H

#include "vault.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    PROTON_KEY_NONE = 0,
    PROTON_KEY_P256,
    PROTON_KEY_ED25519
} ProtonKeyAlg;

typedef struct {
    ProtonKeyAlg alg;
    uint8_t      d[32];
    uint8_t      x[32];
    uint8_t      y[32];
} ProtonRawKey;

/* RFC 4648 URL-safe Base64 encoding without '=' padding */
bool proton_b64url_encode(const uint8_t *in,
                          size_t in_len,
                          char *out,
                          size_t out_cap,
                          size_t *out_len);

/* Accepts standard Base64 or Base64url, with or without '=' padding */
bool proton_b64_any_decode(const char *in,
                           size_t in_len,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len);

/* 36-char "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" <-> raw 16 bytes */
bool proton_uuid_parse(const char *uuid_str, uint8_t out_bytes[16]);
bool proton_uuid_format(const uint8_t bytes[16], char out_str[37]);

/* Pure-C11 NIST P-256 base-point scalar multiplication: Q = d * G */
bool proton_p256_public_from_private(const uint8_t d[32],
                                     uint8_t out_x[32],
                                     uint8_t out_y[32]);

/* ASN.1 DER PKCS#8 PrivateKeyInfo codec for ECDSA P-256 and Ed25519 */
bool proton_pkcs8_decode(const char *b64_pkcs8, ProtonRawKey *out_key);
bool proton_pkcs8_encode(const ProtonRawKey *key, char *out_b64url, size_t out_cap);

/* Proton Pass passkey wire bridge (MessagePack content blob <-> VaultPasskey) */
bool proton_passkey_decode_content(const char *content_b64,
                                   VaultPasskey *out_pk,
                                   char *err_buf,
                                   size_t err_cap);

/*
 * Allocates *out_content_b64 in sodium_malloc() locked memory containing the
 * Base64-encoded outer MessagePack payload (which carries private key material).
 * Caller MUST free *out_content_b64 with lockfast_secret_free().
 */
bool proton_passkey_encode_content(const VaultPasskey *pk,
                                   char **out_content_b64,
                                   char *out_key_id,
                                   size_t key_id_cap,
                                   char *out_cred_b64,
                                   size_t cred_b64_cap,
                                   char *out_uh_b64,
                                   size_t uh_b64_cap,
                                   char *err_buf,
                                   size_t err_cap);

#endif /* PROTON_CRYPTO_H */
