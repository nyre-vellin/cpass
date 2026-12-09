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

static uint32_t read_le32_fuzz(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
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
    char err[256];
    err[0] = '\0';

    if (!data || size == 0U) {
        (void)transfer_parse_backup_header(data, size, NULL, NULL, NULL, NULL, NULL, NULL, err, sizeof(err));
        return 0;
    }

    uint8_t mode = (uint8_t)(data[0] % 4U);
    const uint8_t *rest = data + 1U;
    size_t rest_len = size - 1U;

    if (mode == 0U) {
        uint32_t fver = 0U;
        int alg = 0;
        uint64_t ops = 0U;
        size_t mem = 0U;
        uint8_t salt[VAULT_SALT_LEN];
        uint32_t ecount = 0U;
        (void)transfer_parse_backup_header(rest,
                                           rest_len,
                                           &fver,
                                           &alg,
                                           &ops,
                                           &mem,
                                           salt,
                                           &ecount,
                                           err,
                                           sizeof(err));
        crypto_wipe(salt, sizeof(salt));
        return 0;
    }

    uint32_t format_ver = (mode == 1U) ? 1U : ((mode == 2U) ? 2U : 3U);
    uint32_t entry_count = 1U;
    const uint8_t *pt = rest;
    size_t pt_len = rest_len;
    if (rest_len >= 4U) {
        entry_count = read_le32_fuzz(rest);
        pt = rest + 4U;
        pt_len = rest_len - 4U;
    }

    TransferStats stats;
    bool ok = transfer_import_backup_payload(g_db,
                                             g_dek,
                                             format_ver,
                                             entry_count,
                                             pt,
                                             pt_len,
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
