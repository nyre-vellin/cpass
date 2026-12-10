#include "crypto.h"
#include "db.h"
#include "pgp_sym.h"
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

    uint8_t mode = (uint8_t)(data[0] % 3U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;
    char err[256];
    err[0] = '\0';

    if (mode == 0U) {
        uint8_t *pt = NULL;
        size_t pt_len = 0U;
        if (pgp_sym_decrypt_locked_ex(rest,
                                      rest_len,
                                      "fuzzpass",
                                      8U,
                                      65536U,
                                      &pt,
                                      &pt_len,
                                      err,
                                      sizeof(err))) {
            lockfast_secret_free(pt);
        }
        return 0;
    }

    if (mode == 1U) {
        volatile uint32_t crc = pgp_crc24(rest, rest_len);
        (void)crc;
        return 0;
    }

    (void)zip_has_entry(rest, rest_len, "Proton Pass/data.pgp", "/data.pgp");

    uint8_t *pgp_buf = NULL;
    size_t pgp_len = 0U;
    bool run_full = false;
    if (!zip_extract_file_locked(rest, rest_len, "Proton Pass/data.pgp", &pgp_buf, &pgp_len, err, sizeof(err))) {
        run_full = true;
    } else {
        uint8_t *pt = NULL;
        size_t pt_len = 0U;
        if (pgp_sym_decrypt_locked_ex(pgp_buf,
                                      pgp_len,
                                      "fuzzpass",
                                      8U,
                                      65536U,
                                      &pt,
                                      &pt_len,
                                      err,
                                      sizeof(err))) {
            lockfast_secret_free(pt);
            run_full = true;
        }
        lockfast_secret_free(pgp_buf);
    }

    if (run_full) {
        TransferStats stats = {0U, 0U};
        bool ok = transfer_import_proton_pgp_zip_buf(g_db,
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
    }
    return 0;
}
