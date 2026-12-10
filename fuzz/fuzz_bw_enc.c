#include "bw_crypto.h"
#include "crypto.h"
#include "db.h"
#include "runtime.h"
#include "transfer.h"
#include "vault.h"
#include <sqlite3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *g_db = NULL;
static uint8_t  g_dek[VAULT_KEY_LEN];
static uint8_t  g_enc_key[BW_KEY_LEN];
static uint8_t  g_mac_key[BW_KEY_LEN];

static void fuzz_cleanup(void) {
    if (g_db) {
        db_close(g_db);
        g_db = NULL;
    }
    crypto_wipe(g_dek, sizeof(g_dek));
    crypto_wipe(g_enc_key, sizeof(g_enc_key));
    crypto_wipe(g_mac_key, sizeof(g_mac_key));
}

static bool json_key_int_exceeds(const char *json, const char *key, uint64_t limit) {
    const char *p = json;
    size_t klen = strlen(key);
    while ((p = strstr(p, key)) != NULL) {
        p += klen;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ':') {
            p++;
        }
        if (*p >= '0' && *p <= '9') {
            uint64_t v = 0U;
            while (*p >= '0' && *p <= '9') {
                v = v * 10U + (uint64_t)(*p - '0');
                if (v > limit) {
                    return true;
                }
                p++;
            }
        }
    }
    return false;
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    if (!crypto_init()) {
        abort();
    }
    randombytes_buf(g_dek, sizeof(g_dek));
    memset(g_enc_key, 0x11, sizeof(g_enc_key));
    memset(g_mac_key, 0x22, sizeof(g_mac_key));
    if (!db_open(":memory:", &g_db)) {
        abort();
    }
    (void)atexit(fuzz_cleanup);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0U) {
        return 0;
    }

    uint8_t mode = (uint8_t)(data[0] % 3U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;

    if (mode == 0U) {
        if (rest_len > 16384U) {
            return 0;
        }
        uint8_t dec[16384];
        size_t dlen = 0U;
        if (bw_b64_decode((const char *)rest, rest_len, dec, sizeof(dec), &dlen)) {
            char re_enc[24576];
            size_t rlen = 0U;
            if (!bw_b64_encode(dec, dlen, re_enc, sizeof(re_enc), &rlen) ||
                rlen != rest_len ||
                (rest_len > 0U && memcmp(re_enc, rest, rest_len) != 0)) {
                abort();
            }
        }
        return 0;
    }

    if (mode == 1U) {
        uint8_t *pt = NULL;
        size_t pt_len = 0U;
        if (bw_encstring_decrypt(g_enc_key, g_mac_key, (const char *)rest, rest_len, &pt, &pt_len)) {
            lockfast_secret_free(pt);
        }
        return 0;
    }

    if (rest_len > 16384U) {
        return 0;
    }
    char copy[16385];
    if (rest_len > 0U) {
        memcpy(copy, rest, rest_len);
    }
    copy[rest_len] = '\0';
    if (memchr(copy, '\0', rest_len) == NULL) {
        if (json_key_int_exceeds(copy, "\"kdfMemory\"", 16U) ||
            json_key_int_exceeds(copy, "\"kdfIterations\"", 10000U)) {
            return 0;
        }
    }

    TransferStats stats;
    char err[256];
    err[0] = '\0';
    bool ok = transfer_import_bitwarden_json_encrypted_buf(g_db,
                                                           g_dek,
                                                           rest,
                                                           rest_len,
                                                           "fuzzpass",
                                                           &stats,
                                                           err,
                                                           sizeof(err));
    if (ok && stats.imported > 0U) {
        VaultSummary *list = NULL;
        size_t count = 0U;
        if (!db_list_entries(g_db, g_dek, NULL, &list, &count) || count != stats.imported) {
            if (list) {
                crypto_wipe(list, count * sizeof(VaultSummary));
                free(list);
            }
            abort();
        }
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (sqlite3_exec(g_db, "DELETE FROM entries;", NULL, NULL, NULL) != SQLITE_OK) {
        abort();
    }
    return 0;
}
