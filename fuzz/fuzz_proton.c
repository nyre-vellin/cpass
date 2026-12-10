#include "crypto.h"
#include "db.h"
#include "proton_crypto.h"
#include "runtime.h"
#include "transfer.h"
#include "vault.h"
#include "zip_mini.h"
#include <sqlite3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *g_db = NULL;
static uint8_t  g_dek[VAULT_KEY_LEN];

static void fuzz_cleanup(void) {
    if (g_db) {
        db_close(g_db);
        g_db = NULL;
    }
    crypto_wipe(g_dek, sizeof(g_dek));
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

    uint8_t mode = (uint8_t)(data[0] % 4U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;
    char err[256];
    err[0] = '\0';

    if (mode == 0U) {
        uint8_t *out = NULL;
        size_t out_len = 0U;
        if (zip_extract_file_locked(rest, rest_len, "Proton Pass/data.json", &out, &out_len, err, sizeof(err))) {
            lockfast_secret_free(out);
        }
        return 0;
    }

    if (mode == 1U) {
        if (rest_len > 65536U) {
            return 0;
        }
        char *b64 = malloc(rest_len + 1U);
        if (!b64) {
            return 0;
        }
        if (rest_len > 0U) {
            memcpy(b64, rest, rest_len);
        }
        b64[rest_len] = '\0';
        VaultPasskey pk;
        (void)proton_passkey_decode_content(b64, &pk, err, sizeof(err));
        crypto_wipe(&pk, sizeof(pk));
        crypto_wipe(b64, rest_len);
        free(b64);
        return 0;
    }

    if (mode == 2U) {
        if (rest_len > 8192U) {
            return 0;
        }
        char *b64 = malloc(rest_len + 1U);
        if (!b64) {
            return 0;
        }
        if (rest_len > 0U) {
            memcpy(b64, rest, rest_len);
        }
        b64[rest_len] = '\0';
        ProtonRawKey rk;
        (void)proton_pkcs8_decode(b64, &rk);
        crypto_wipe(&rk, sizeof(rk));
        crypto_wipe(b64, rest_len);
        free(b64);
        return 0;
    }

    TransferStats stats = {0U, 0U};
    bool ok = transfer_import_proton_json_buf(g_db, g_dek, rest, rest_len, &stats, err, sizeof(err));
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
        if (count > 0U) {
            VaultEntry entry;
            memset(&entry, 0, sizeof(entry));
            bool got = db_get_entry(g_db, g_dek, list[0].id, &entry);
            crypto_wipe(&entry, sizeof(entry));
            if (!got) {
                crypto_wipe(list, count * sizeof(VaultSummary));
                free(list);
                abort();
            }
        }
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    if (sqlite3_exec(g_db, "DELETE FROM entries;", NULL, NULL, NULL) != SQLITE_OK) {
        abort();
    }
    return 0;
}
