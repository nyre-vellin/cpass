#include "crypto.h"
#include "db.h"
#include "transfer.h"
#include "vault.h"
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
    TransferStats stats;
    char err[256];
    err[0] = '\0';

    bool ok = transfer_import_bitwarden_json_buf(g_db, g_dek, data, size, &stats, err, sizeof(err));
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
