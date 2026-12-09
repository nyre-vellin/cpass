#include "crypto.h"
#include "sss.h"
#include <sodium.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    if (!crypto_init()) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0U) {
        SssShare dummy;
        (void)sss_share_decode("", &dummy);
        return 0;
    }

    uint8_t mode = (uint8_t)(data[0] % 3U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;

    if (mode == 0U) {
        char single[256];
        size_t slen = rest_len < (sizeof(single) - 1U) ? rest_len : (sizeof(single) - 1U);
        if (slen > 0U) {
            memcpy(single, rest, slen);
        }
        single[slen] = '\0';

        SssShare sh;
        if (sss_share_decode(single, &sh)) {
            char reenc[SSS_SHARE_STR_MAX];
            if (!sss_share_encode(&sh, reenc, sizeof(reenc))) {
                abort();
            }
            crypto_wipe(reenc, sizeof(reenc));
            crypto_wipe(&sh, sizeof(sh));
        }

        uint8_t rkey[SSS_SECRET_LEN];
        if (sss_recovery_key_decode(single, rkey)) {
            char reenc_r[SSS_SHARE_STR_MAX];
            if (!sss_recovery_key_encode(rkey, reenc_r, sizeof(reenc_r))) {
                abort();
            }
            crypto_wipe(reenc_r, sizeof(reenc_r));
            crypto_wipe(rkey, sizeof(rkey));
        }
        return 0;
    }

    if (mode == 1U) {
        SssShare parsed[SSS_MAX_SHARES];
        size_t parsed_count = 0U;
        size_t pos = 0U;
        while (pos < rest_len && parsed_count < SSS_MAX_SHARES) {
            const uint8_t *nl = memchr(rest + pos, '\n', rest_len - pos);
            size_t line_len = nl ? (size_t)(nl - (rest + pos)) : (rest_len - pos);
            if (line_len > 0U && line_len < 256U) {
                char line[256];
                memcpy(line, rest + pos, line_len);
                line[line_len] = '\0';
                SssShare tmp;
                if (sss_share_decode(line, &tmp)) {
                    parsed[parsed_count++] = tmp;
                    crypto_wipe(&tmp, sizeof(tmp));
                }
                crypto_wipe(line, sizeof(line));
            }
            pos += line_len + (nl ? 1U : 0U);
        }
        if (parsed_count > 0U) {
            uint8_t secret[SSS_SECRET_LEN];
            (void)sss_combine(parsed, parsed_count, secret);
            crypto_wipe(secret, sizeof(secret));
            crypto_wipe(parsed, parsed_count * sizeof(SssShare));
        }
        return 0;
    }

    if (rest_len >= SSS_SECRET_LEN + 2U) {
        uint8_t thresh = (uint8_t)(SSS_MIN_THRESHOLD + (rest[0] % (SSS_MAX_SHARES - SSS_MIN_THRESHOLD + 1U)));
        uint8_t total = (uint8_t)(thresh + (rest[1] % (SSS_MAX_SHARES - thresh + 1U)));
        SssShare shares[SSS_MAX_SHARES];
        if (!sss_split(rest + 2U, thresh, total, shares)) {
            abort();
        }
        char encoded[SSS_SHARE_STR_MAX];
        if (!sss_share_encode(&shares[0], encoded, sizeof(encoded))) {
            abort();
        }
        SssShare decoded;
        if (!sss_share_decode(encoded, &decoded) || memcmp(&decoded, &shares[0], sizeof(decoded)) != 0) {
            abort();
        }
        uint8_t recovered[SSS_SECRET_LEN];
        if (!sss_combine(shares, (size_t)thresh, recovered) ||
            memcmp(recovered, rest + 2U, SSS_SECRET_LEN) != 0) {
            abort();
        }
        crypto_wipe(encoded, sizeof(encoded));
        crypto_wipe(&decoded, sizeof(decoded));
        crypto_wipe(recovered, sizeof(recovered));
        crypto_wipe(shares, sizeof(shares));
    }
    return 0;
}
