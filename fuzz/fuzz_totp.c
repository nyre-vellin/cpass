#include "crypto.h"
#include "totp.h"
#include "vault.h"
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
    char spec[2049];
    size_t n = (size < sizeof(spec) - 1U) ? size : (sizeof(spec) - 1U);
    if (n > 0U && data) {
        memcpy(spec, data, n);
    }
    spec[n] = '\0';

    uint64_t raw_ts = UINT64_C(1700000000);
    for (size_t i = 0U; i < 8U && i < size; i++) {
        raw_ts = (raw_ts << 8) ^ (uint64_t)data[i];
    }
    int64_t det_ts = (int64_t)(raw_ts & UINT64_C(0x7FFFFFFFFFFFFFFF));

    bool valid = totp_validate_spec(spec);

    char norm[MAX_TOTP_LEN];
    memset(norm, 0, sizeof(norm));
    bool norm_ok = totp_normalize_spec(spec, norm, sizeof(norm));
    if (norm_ok) {
        if (!valid || !totp_validate_spec(norm)) {
            abort();
        }
    }

    char code[16];
    memset(code, 0, sizeof(code));
    uint32_t rem = 0U;
    bool gen_det = totp_generate(spec, det_ts, code, sizeof(code), &rem);
    if (gen_det && !valid) {
        abort();
    }
    if (gen_det && norm_ok) {
        char norm_code[16];
        memset(norm_code, 0, sizeof(norm_code));
        uint32_t norm_rem = 0U;
        if (!totp_generate(norm, det_ts, norm_code, sizeof(norm_code), &norm_rem) ||
            strcmp(code, norm_code) != 0 ||
            rem != norm_rem) {
            abort();
        }
        crypto_wipe(norm_code, sizeof(norm_code));
    }

    (void)totp_generate(spec, 0, code, sizeof(code), &rem);
    (void)totp_generate(spec, INT64_MAX, code, sizeof(code), &rem);

    crypto_wipe(spec, sizeof(spec));
    crypto_wipe(norm, sizeof(norm));
    crypto_wipe(code, sizeof(code));
    return 0;
}
