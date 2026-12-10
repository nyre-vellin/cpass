#define _POSIX_C_SOURCE 200809L

#include "transfer_internal.h"
#include "db.h"
#include "runtime.h"
#include "totp.h"
#include "vault.h"
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define BACKUP_MAGIC_V1       "LOCKFASTBK1"
#define BACKUP_MAGIC_V2       "LOCKFASTBK2"
#define BACKUP_MAGIC_V3       "LOCKFASTBK3"
#define BACKUP_MAGIC_LEN      11U
#define BACKUP_VERSION        1U
#define BACKUP_HEADER_LEN     55U
#define BACKUP_PASSKEY_MAX    (13U * 4U + MAX_PK_ID_LEN + (3U * MAX_PK_SHORT_LEN) + \
                               MAX_PK_KEYVAL_LEN + (5U * MAX_PK_FIELD_LEN) + \
                               MAX_PK_COUNTER_LEN + MAX_PK_BOOL_LEN + MAX_PK_DATE_LEN)
#define BACKUP_ENTRY_MAX      (8U * 4U + MAX_TITLE_LEN + MAX_USER_LEN + MAX_URL_LEN + \
                               MAX_FOLDER_LEN + MAX_COLLECTION_LEN + \
                               MAX_PASS_LEN + MAX_NOTES_LEN + MAX_TOTP_LEN + 1U + BACKUP_PASSKEY_MAX)
#define TRANSFER_MAX_FILE_LEN (64U * 1024U * 1024U)
#define CSV_MAX_COLS          64U
#define CSV_FIELD_BUF_CAP     2048U

_Static_assert(BACKUP_HEADER_LEN == BACKUP_MAGIC_LEN + 4U + 4U + 8U + 8U + VAULT_SALT_LEN + 4U,
               "BACKUP_HEADER_LEN mismatch");

void transfer_int_set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

#define set_err transfer_int_set_err

static void write_le32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static uint32_t read_le32(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void write_le64(uint8_t *dst, uint64_t val) {
    for (size_t i = 0; i < 8U; i++) {
        dst[i] = (uint8_t)((val >> (i * 8U)) & 0xFFU);
    }
}

static uint64_t read_le64(const uint8_t *src) {
    uint64_t val = 0;
    for (size_t i = 0; i < 8U; i++) {
        val |= ((uint64_t)src[i]) << (i * 8U);
    }
    return val;
}

static int ascii_tolower_ch(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return (int)(ch + ('a' - 'A'));
    }
    return (int)ch;
}

static int ascii_casecmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        int ca = ascii_tolower_ch((unsigned char)*a);
        int cb = ascii_tolower_ch((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return ascii_tolower_ch((unsigned char)*a) - ascii_tolower_ch((unsigned char)*b);
}

static bool pack_str_field(uint8_t *buf, size_t cap, size_t *offset, const char *src, size_t src_cap) {
    size_t len = 0;
    while (len < src_cap && src[len] != '\0') {
        len++;
    }
    if (len >= src_cap || 4U + len > cap - *offset) {
        return false;
    }
    write_le32(buf + *offset, (uint32_t)len);
    *offset += 4U;
    if (len > 0) {
        memcpy(buf + *offset, src, len);
        *offset += len;
    }
    return true;
}

static bool unpack_str_field(const uint8_t *pt,
                             size_t pt_len,
                             size_t *offset,
                             char *dst,
                             size_t dst_cap) {
    if (pt_len - *offset < 4U) {
        return false;
    }
    uint32_t len = read_le32(pt + *offset);
    *offset += 4U;

    if ((size_t)len > pt_len - *offset || (size_t)len >= dst_cap) {
        return false;
    }
    if (len > 0 && memchr(pt + *offset, '\0', (size_t)len) != NULL) {
        return false;
    }
    if (len > 0) {
        memcpy(dst, pt + *offset, (size_t)len);
        *offset += (size_t)len;
    }
    dst[len] = '\0';
    return !vault_str_has_ctrl(dst);
}

static bool grow_secret_buf(uint8_t **buf, size_t *cap, size_t used, size_t needed) {
    if (needed <= *cap) {
        return true;
    }
    size_t new_cap = (*cap == 0) ? 4096U : *cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            return false;
        }
        new_cap *= 2U;
    }
    uint8_t *next = sodium_malloc(new_cap);
    if (!next) {
        return false;
    }
    memset(next, 0, new_cap);
    if (*buf && used > 0) {
        memcpy(next, *buf, used);
    }
    sodium_free(*buf);
    *buf = next;
    *cap = new_cap;
    return true;
}

bool transfer_int_write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
#ifdef _WIN32
        int chunk = (len - off > (size_t)INT_MAX) ? INT_MAX : (int)(len - off);
        int n = _write(fd, buf + off, (unsigned int)chunk);
#else
        ssize_t n = write(fd, buf + off, len - off);
#endif
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

bool transfer_int_open_new_exclusive(const char *out_path,
                                     char *err_buf,
                                     size_t err_cap,
                                     int *out_fd) {
    *out_fd = -1;
#ifdef _WIN32
    int fd = _open(out_path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    int fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
#endif
    if (fd < 0) {
        set_err(err_buf, err_cap, "Refusing to open '%s': %s", out_path, strerror(errno));
        return false;
    }
    *out_fd = fd;
    return true;
}

bool transfer_int_close_sync_fd(int fd,
                                const char *out_path,
                                char *err_buf,
                                size_t err_cap) {
#ifdef _WIN32
    if (_close(fd) != 0) {
#else
    if (fsync(fd) != 0 || close(fd) != 0) {
#endif
        set_err(err_buf, err_cap, "Failed writing output file '%s': %s", out_path, strerror(errno));
        (void)remove(out_path);
        return false;
    }
    return true;
}

bool transfer_int_read_file_locked(const char *path,
                                   size_t max_file_len,
                                   uint8_t **out_buf,
                                   size_t *out_len,
                                   char *err_buf,
                                   size_t err_cap) {
    *out_buf = NULL;
    *out_len = 0;

#ifdef _WIN32
    int fd = _open(path, _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        set_err(err_buf, err_cap, "Failed to open '%s': %s", path, strerror(errno));
        return false;
    }
    struct _stat st;
    if (_fstat(fd, &st) != 0) {
        set_err(err_buf, err_cap, "Failed to stat '%s': %s", path, strerror(errno));
        _close(fd);
        return false;
    }
    if ((st.st_mode & _S_IFREG) == 0) {
        set_err(err_buf, err_cap, "Path '%s' is not a regular file.", path);
        _close(fd);
        return false;
    }
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        set_err(err_buf, err_cap, "Failed to open '%s': %s", path, strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        set_err(err_buf, err_cap, "Failed to stat '%s': %s", path, strerror(errno));
        close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        set_err(err_buf, err_cap, "Path '%s' is not a regular file.", path);
        close(fd);
        return false;
    }
#endif

    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_file_len) {
        set_err(err_buf, err_cap, "Input file '%s' is too large.", path);
#ifdef _WIN32
        _close(fd);
#else
        close(fd);
#endif
        return false;
    }

    size_t fsize = (size_t)st.st_size;
    uint8_t *buf = sodium_malloc(fsize + 1U);
    if (!buf) {
        set_err(err_buf, err_cap, "Out of locked memory.");
#ifdef _WIN32
        _close(fd);
#else
        close(fd);
#endif
        return false;
    }

    size_t total = 0;
    while (total < fsize) {
#ifdef _WIN32
        int chunk = (fsize - total > (size_t)INT_MAX) ? INT_MAX : (int)(fsize - total);
        int n = _read(fd, buf + total, (unsigned int)chunk);
#else
        ssize_t n = read(fd, buf + total, fsize - total);
#endif
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            set_err(err_buf, err_cap, "Failed to read '%s': %s", path, strerror(errno));
            lockfast_secret_free(buf);
#ifdef _WIN32
            _close(fd);
#else
            close(fd);
#endif
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif

    if (total != fsize) {
        set_err(err_buf, err_cap, "Unexpected EOF while reading '%s'.", path);
        lockfast_secret_free(buf);
        return false;
    }

    buf[fsize] = '\0';
    *out_buf = buf;
    *out_len = fsize;
    return true;
}

static bool pack_passkey_backup(uint8_t *buf, size_t cap, size_t *offset, const VaultPasskey *pk) {
    for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
        size_t f_off = 0;
        size_t f_cap = 0;
        if (!vault_passkey_field_meta(i, &f_off, &f_cap)) {
            return false;
        }
        if (!pack_str_field(buf, cap, offset, (const char *)pk + f_off, f_cap)) {
            return false;
        }
    }
    return true;
}

static bool unpack_passkey_backup(const uint8_t *pt,
                                  size_t pt_len,
                                  size_t *offset,
                                  VaultPasskey *pk) {
    for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
        size_t f_off = 0;
        size_t f_cap = 0;
        if (!vault_passkey_field_meta(i, &f_off, &f_cap)) {
            return false;
        }
        if (!unpack_str_field(pt, pt_len, offset, (char *)pk + f_off, f_cap)) {
            return false;
        }
    }
    pk->present = true;
    return vault_passkey_is_valid(pk);
}

typedef struct {
    char    title[MAX_TITLE_LEN];
    char    username[MAX_USER_LEN];
    char    url[MAX_URL_LEN];
    char    folder[MAX_FOLDER_LEN];
    char    collection[MAX_COLLECTION_LEN];
    uint8_t sec_hash[32];
} DedupKey;

static bool dedup_hash_field(crypto_generichash_state *st, const char *s, size_t cap) {
    size_t len = 0;
    while (len < cap && s[len] != '\0') {
        len++;
    }
    if (len >= cap) {
        return false;
    }
    uint8_t len_le[4];
    write_le32(len_le, (uint32_t)len);
    if (crypto_generichash_update(st, len_le, sizeof(len_le)) != 0) {
        return false;
    }
    if (len > 0 &&
        crypto_generichash_update(st, (const uint8_t *)s, (unsigned long long)len) != 0) {
        return false;
    }
    return true;
}

static bool dedup_hash_secrets(const VaultEntry *e, uint8_t out_hash[32]) {
    memset(out_hash, 0, 32U);
    if (!e) {
        return false;
    }
    crypto_generichash_state st;
    if (crypto_generichash_init(&st, NULL, 0U, 32U) != 0) {
        return false;
    }
    uint8_t has_pk = e->passkey.present ? 1U : 0U;
    bool ok = dedup_hash_field(&st, e->password, sizeof(e->password)) &&
              dedup_hash_field(&st, e->totp, sizeof(e->totp)) &&
              (crypto_generichash_update(&st, &has_pk, 1U) == 0);

    if (ok && e->passkey.present) {
        for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
            size_t f_off = 0;
            size_t f_cap = 0;
            if (!vault_passkey_field_meta(i, &f_off, &f_cap) ||
                !dedup_hash_field(&st, (const char *)&e->passkey + f_off, f_cap)) {
                ok = false;
                break;
            }
        }
    }
    if (ok && crypto_generichash_final(&st, out_hash, 32U) != 0) {
        ok = false;
    }
    crypto_wipe(&st, sizeof(st));
    if (!ok) {
        crypto_wipe(out_hash, 32U);
    }
    return ok;
}

static bool dedup_has_key(const DedupKey *keys, size_t count, const VaultEntry *e, bool *out_dup) {
    *out_dup = false;
    uint8_t sec_hash[32];
    if (!dedup_hash_secrets(e, sec_hash)) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(keys[i].title, e->title) == 0 &&
            strcmp(keys[i].username, e->username) == 0 &&
            strcmp(keys[i].url, e->url) == 0 &&
            strcmp(keys[i].folder, e->folder) == 0 &&
            strcmp(keys[i].collection, e->collection) == 0 &&
            memcmp(keys[i].sec_hash, sec_hash, sizeof(sec_hash)) == 0) {
            *out_dup = true;
            break;
        }
    }
    crypto_wipe(sec_hash, sizeof(sec_hash));
    return true;
}

static bool dedup_push_key(DedupKey **keys, size_t *count, size_t *cap, const VaultEntry *e) {
    uint8_t sec_hash[32];
    if (!dedup_hash_secrets(e, sec_hash)) {
        return false;
    }
    if (*count == *cap) {
        size_t new_cap = (*cap == 0) ? 32U : (*cap * 2U);
        if (new_cap <= *cap || new_cap > SIZE_MAX / sizeof(DedupKey)) {
            crypto_wipe(sec_hash, sizeof(sec_hash));
            return false;
        }
        DedupKey *next = calloc(new_cap, sizeof(DedupKey));
        if (!next) {
            crypto_wipe(sec_hash, sizeof(sec_hash));
            return false;
        }
        if (*keys && *count > 0) {
            memcpy(next, *keys, (*count) * sizeof(DedupKey));
            crypto_wipe(*keys, (*count) * sizeof(DedupKey));
            free(*keys);
        }
        *keys = next;
        *cap = new_cap;
    }
    DedupKey *dst = &(*keys)[(*count)++];
    memcpy(dst->title, e->title, sizeof(dst->title));
    memcpy(dst->username, e->username, sizeof(dst->username));
    memcpy(dst->url, e->url, sizeof(dst->url));
    memcpy(dst->folder, e->folder, sizeof(dst->folder));
    memcpy(dst->collection, e->collection, sizeof(dst->collection));
    memcpy(dst->sec_hash, sec_hash, sizeof(dst->sec_hash));
    crypto_wipe(sec_hash, sizeof(sec_hash));
    return true;
}

static bool exec_sql(sqlite3 *db, const char *sql) {
    char *err_msg = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err_msg) != SQLITE_OK) {
        sqlite3_free(err_msg);
        return false;
    }
    return true;
}

bool transfer_int_insert_entries_atomic(sqlite3 *db,
                                        const uint8_t dek[VAULT_KEY_LEN],
                                        const VaultEntry *entries,
                                        size_t entry_count,
                                        const bool *skip_flags,
                                        TransferStats *out_stats,
                                        char *err_buf,
                                        size_t err_cap) {
    out_stats->imported = 0;
    out_stats->skipped = 0;

    VaultSummary *existing = NULL;
    size_t existing_count = 0;
    if (!db_list_entries(db, dek, NULL, &existing, &existing_count)) {
        set_err(err_buf, err_cap, "Failed to inspect existing vault entries.");
        return false;
    }

    DedupKey *seen = NULL;
    size_t seen_count = 0;
    size_t seen_cap = 0;
    bool prep_ok = true;
    VaultEntry *tmp = NULL;
    if (existing_count > 0) {
        tmp = sodium_malloc(sizeof(*tmp));
        if (!tmp) {
            prep_ok = false;
            set_err(err_buf, err_cap, "Out of locked memory preparing duplicate index.");
        }
    }

    for (size_t i = 0; prep_ok && i < existing_count; i++) {
        bool may_match = false;
        for (size_t j = 0; j < entry_count; j++) {
            if (skip_flags && skip_flags[j]) {
                continue;
            }
            if (strcmp(existing[i].title, entries[j].title) == 0 &&
                strcmp(existing[i].username, entries[j].username) == 0 &&
                strcmp(existing[i].url, entries[j].url) == 0 &&
                strcmp(existing[i].folder, entries[j].folder) == 0 &&
                strcmp(existing[i].collection, entries[j].collection) == 0) {
                may_match = true;
                break;
            }
        }
        if (!may_match) {
            continue;
        }
        memset(tmp, 0, sizeof(*tmp));
        if (!db_get_entry(db, dek, existing[i].id, tmp)) {
            prep_ok = false;
            set_err(err_buf, err_cap, "Failed to inspect existing vault entry.");
            break;
        }
        if (!dedup_push_key(&seen, &seen_count, &seen_cap, tmp)) {
            prep_ok = false;
            set_err(err_buf, err_cap, "Out of memory preparing duplicate index.");
            break;
        }
        crypto_wipe(tmp, sizeof(*tmp));
    }

    sodium_free(tmp);
    if (existing) {
        crypto_wipe(existing, existing_count * sizeof(VaultSummary));
        free(existing);
    }

    if (!prep_ok) {
        if (seen) {
            crypto_wipe(seen, seen_count * sizeof(DedupKey));
            free(seen);
        }
        return false;
    }

    bool nested = (sqlite3_get_autocommit(db) == 0);
    if (!exec_sql(db, nested ? "SAVEPOINT lockfast_transfer_imp;" : "BEGIN IMMEDIATE;")) {
        if (seen) {
            crypto_wipe(seen, seen_count * sizeof(DedupKey));
            free(seen);
        }
        set_err(err_buf, err_cap, "Failed to start SQLite transaction.");
        return false;
    }

    bool ok = true;
    size_t imported = 0;
    size_t skipped = 0;

    for (size_t i = 0; i < entry_count; i++) {
        if (skip_flags && skip_flags[i]) {
            skipped++;
            continue;
        }
        bool is_dup = false;
        if (!dedup_has_key(seen, seen_count, &entries[i], &is_dup)) {
            set_err(err_buf, err_cap, "Invalid passkey entry during duplicate check.");
            ok = false;
            break;
        }
        if (is_dup) {
            skipped++;
            continue;
        }
        if (!db_add_entry(db, dek, &entries[i], NULL)) {
            set_err(err_buf, err_cap, "Failed to insert imported entry into vault.");
            ok = false;
            break;
        }
        if (!dedup_push_key(&seen, &seen_count, &seen_cap, &entries[i])) {
            set_err(err_buf, err_cap, "Out of memory updating duplicate index.");
            ok = false;
            break;
        }
        imported++;
    }

    if (seen) {
        crypto_wipe(seen, seen_count * sizeof(DedupKey));
        free(seen);
    }

    if (ok) {
        if (!exec_sql(db, nested ? "RELEASE SAVEPOINT lockfast_transfer_imp;" : "COMMIT;")) {
            (void)exec_sql(db, nested ? "ROLLBACK TO SAVEPOINT lockfast_transfer_imp; RELEASE SAVEPOINT lockfast_transfer_imp;" : "ROLLBACK;");
            set_err(err_buf, err_cap, "Failed to commit SQLite transaction.");
            return false;
        }
        out_stats->imported = imported;
        out_stats->skipped = skipped;
        return true;
    }

    (void)exec_sql(db, nested ? "ROLLBACK TO SAVEPOINT lockfast_transfer_imp; RELEASE SAVEPOINT lockfast_transfer_imp;" : "ROLLBACK;");
    return false;
}

bool transfer_export_lockfast(sqlite3 *db,
                           const uint8_t dek[VAULT_KEY_LEN],
                           const char *out_path,
                           const char *backup_password,
                           size_t *out_exported_count,
                           char *err_buf,
                           size_t err_cap) {
    if (!db || !dek || !out_path || out_path[0] == '\0' || !backup_password || backup_password[0] == '\0') {
        set_err(err_buf, err_cap, "Invalid export arguments.");
        return false;
    }
    if (out_exported_count) {
        *out_exported_count = 0;
    }

    VaultSummary *list = NULL;
    size_t count = 0;
    if (!db_list_entries(db, dek, NULL, &list, &count)) {
        set_err(err_buf, err_cap, "Failed to list vault entries.");
        return false;
    }
    if (count > (size_t)UINT32_MAX) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
        set_err(err_buf, err_cap, "Too many entries to export.");
        return false;
    }

    uint8_t *pt = NULL;
    size_t pt_cap = 0;
    size_t pt_len = 0;
    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    uint8_t *backup_key = sodium_malloc(VAULT_KEY_LEN);
    if (!entry || !backup_key) {
        sodium_free(entry);
        sodium_free(backup_key);
        if (list) {
            crypto_wipe(list, count * sizeof(VaultSummary));
            free(list);
        }
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    bool ok = true;
    for (size_t i = 0; i < count; i++) {
        memset(entry, 0, sizeof(*entry));
        if (!db_get_entry(db, dek, list[i].id, entry)) {
            set_err(err_buf, err_cap, "Failed to decrypt entry during export.");
            ok = false;
            break;
        }
        if (pt_len > SIZE_MAX - BACKUP_ENTRY_MAX ||
            !grow_secret_buf(&pt, &pt_cap, pt_len, pt_len + BACKUP_ENTRY_MAX)) {
            set_err(err_buf, err_cap, "Out of locked memory packing backup.");
            ok = false;
            break;
        }
        if (!pack_str_field(pt, pt_cap, &pt_len, entry->title, sizeof(entry->title)) ||
            !pack_str_field(pt, pt_cap, &pt_len, entry->username, sizeof(entry->username)) ||
            !pack_str_field(pt, pt_cap, &pt_len, entry->url, sizeof(entry->url)) ||
            !pack_str_field(pt, pt_cap, &pt_len, entry->password, sizeof(entry->password)) ||
            !pack_str_field(pt, pt_cap, &pt_len, entry->notes, sizeof(entry->notes)) ||
            !pack_str_field(pt, pt_cap, &pt_len, entry->totp, sizeof(entry->totp))) {
            set_err(err_buf, err_cap, "Failed to pack entry for export.");
            ok = false;
            break;
        }
        if (entry->passkey.present) {
            if (!vault_passkey_is_valid(&entry->passkey) || pt_len >= pt_cap) {
                set_err(err_buf, err_cap, "Failed to pack entry passkey for export.");
                ok = false;
                break;
            }
            pt[pt_len++] = 1U;
            if (!pack_passkey_backup(pt, pt_cap, &pt_len, &entry->passkey)) {
                set_err(err_buf, err_cap, "Failed to pack entry passkey for export.");
                ok = false;
                break;
            }
        } else {
            if (pt_len >= pt_cap) {
                set_err(err_buf, err_cap, "Failed to pack entry for export.");
                ok = false;
                break;
            }
            pt[pt_len++] = 0U;
        }
        if (!pack_str_field(pt, pt_cap, &pt_len, entry->folder, sizeof(entry->folder)) ||
            !pack_str_field(pt, pt_cap, &pt_len, entry->collection, sizeof(entry->collection))) {
            set_err(err_buf, err_cap, "Failed to pack entry folder/collection for export.");
            ok = false;
            break;
        }
    }

    sodium_free(entry);
    if (list) {
        crypto_wipe(list, count * sizeof(VaultSummary));
        free(list);
    }

    uint8_t header[BACKUP_HEADER_LEN];
    uint8_t *blob = NULL;
    size_t blob_len = 0;

    if (ok) {
        uint8_t salt[VAULT_SALT_LEN];
        crypto_random_salt(salt);
        uint64_t opslimit = (uint64_t)VAULT_KDF_OPSLIMIT;
        size_t memlimit = (size_t)VAULT_KDF_MEMLIMIT;
        int alg = VAULT_KDF_ALG;

        if (!crypto_derive_key(backup_password, salt, opslimit, memlimit, alg, backup_key)) {
            set_err(err_buf, err_cap, "Failed to derive backup encryption key.");
            ok = false;
        } else {
            size_t off = 0;
            memcpy(header + off, BACKUP_MAGIC_V3, BACKUP_MAGIC_LEN);
            off += BACKUP_MAGIC_LEN;
            write_le32(header + off, BACKUP_VERSION);
            off += 4U;
            write_le32(header + off, (uint32_t)alg);
            off += 4U;
            write_le64(header + off, opslimit);
            off += 8U;
            write_le64(header + off, (uint64_t)memlimit);
            off += 8U;
            memcpy(header + off, salt, VAULT_SALT_LEN);
            off += VAULT_SALT_LEN;
            write_le32(header + off, (uint32_t)count);

            if (!crypto_encrypt(backup_key, pt, pt_len, header, BACKUP_HEADER_LEN, &blob, &blob_len)) {
                set_err(err_buf, err_cap, "Failed to encrypt backup payload.");
                ok = false;
            }
        }
    }

    sodium_free(backup_key);
    sodium_free(pt);

    if (ok) {
        int fd = -1;
        if (!transfer_int_open_new_exclusive(out_path, err_buf, err_cap, &fd)) {
            ok = false;
        } else {
            bool wr_ok = transfer_int_write_all_fd(fd, header, BACKUP_HEADER_LEN) &&
                         transfer_int_write_all_fd(fd, blob, blob_len);
            if (!wr_ok) {
                set_err(err_buf, err_cap, "Failed writing backup file '%s': %s", out_path, strerror(errno));
#ifdef _WIN32
                (void)_close(fd);
#else
                (void)close(fd);
#endif
                (void)remove(out_path);
                ok = false;
            } else if (!transfer_int_close_sync_fd(fd, out_path, err_buf, err_cap)) {
                ok = false;
            }
        }
    }

    free(blob);
    if (ok && out_exported_count) {
        *out_exported_count = count;
    }
    return ok;
}

bool transfer_parse_backup_header(const uint8_t *buf,
                                  size_t len,
                                  uint32_t *out_format_ver,
                                  int *out_alg,
                                  uint64_t *out_opslimit,
                                  size_t *out_memlimit,
                                  uint8_t out_salt[VAULT_SALT_LEN],
                                  uint32_t *out_entry_count,
                                  char *err_buf,
                                  size_t err_cap) {
    if (!buf || len < BACKUP_HEADER_LEN) {
        set_err(err_buf, err_cap, "Backup header is too small or truncated.");
        return false;
    }

    uint32_t format_ver = 0U;
    if (memcmp(buf, BACKUP_MAGIC_V1, BACKUP_MAGIC_LEN) == 0) {
        format_ver = 1U;
    } else if (memcmp(buf, BACKUP_MAGIC_V2, BACKUP_MAGIC_LEN) == 0) {
        format_ver = 2U;
    } else if (memcmp(buf, BACKUP_MAGIC_V3, BACKUP_MAGIC_LEN) == 0) {
        format_ver = 3U;
    } else {
        set_err(err_buf, err_cap, "Invalid backup file magic.");
        return false;
    }

    uint32_t version = read_le32(buf + BACKUP_MAGIC_LEN);
    uint32_t alg_raw = read_le32(buf + BACKUP_MAGIC_LEN + 4U);
    uint64_t opslimit = read_le64(buf + BACKUP_MAGIC_LEN + 8U);
    uint64_t memlimit_u64 = read_le64(buf + BACKUP_MAGIC_LEN + 16U);
    const uint8_t *salt = buf + BACKUP_MAGIC_LEN + 24U;
    uint32_t entry_count = read_le32(buf + BACKUP_MAGIC_LEN + 24U + VAULT_SALT_LEN);

    if (version != BACKUP_VERSION ||
        alg_raw > (uint32_t)INT_MAX ||
        memlimit_u64 > (uint64_t)SIZE_MAX ||
        !crypto_kdf_params_valid((int)alg_raw, opslimit, (size_t)memlimit_u64)) {
        set_err(err_buf, err_cap, "Unsupported backup version or invalid KDF parameters.");
        return false;
    }

    if (out_format_ver) {
        *out_format_ver = format_ver;
    }
    if (out_alg) {
        *out_alg = (int)alg_raw;
    }
    if (out_opslimit) {
        *out_opslimit = opslimit;
    }
    if (out_memlimit) {
        *out_memlimit = (size_t)memlimit_u64;
    }
    if (out_salt) {
        memcpy(out_salt, salt, VAULT_SALT_LEN);
    }
    if (out_entry_count) {
        *out_entry_count = entry_count;
    }
    return true;
}

bool transfer_import_backup_payload(sqlite3 *db,
                                    const uint8_t dek[VAULT_KEY_LEN],
                                    uint32_t format_ver,
                                    uint32_t entry_count,
                                    const uint8_t *pt,
                                    size_t pt_len,
                                    TransferStats *out_stats,
                                    char *err_buf,
                                    size_t err_cap) {
    if (!db || !dek || !out_stats ||
        (format_ver != 1U && format_ver != 2U && format_ver != 3U) ||
        (pt_len > 0U && !pt)) {
        set_err(err_buf, err_cap, "Invalid backup payload arguments.");
        return false;
    }
    out_stats->imported = 0;
    out_stats->skipped = 0;

    if (pt_len > TRANSFER_MAX_FILE_LEN) {
        set_err(err_buf, err_cap, "Backup payload is too large.");
        return false;
    }

    /* Minimum 6*4 = 24 bytes (V1), +1 has_passkey (V2), +2*4 folder/collection (V3) */
    bool has_passkey_section = (format_ver >= 2U);
    bool has_org_section = (format_ver >= 3U);
    size_t min_entry_bytes = has_org_section ? 33U : (has_passkey_section ? 25U : 24U);
    if ((uint64_t)entry_count > (uint64_t)(pt_len / min_entry_bytes) ||
        entry_count > 1000000U) {
        set_err(err_buf, err_cap, "Corrupted entry count in backup.");
        return false;
    }

    if (entry_count == 0U) {
        if (pt_len != 0U) {
            set_err(err_buf, err_cap, "Corrupted trailing data in empty backup.");
            return false;
        }
        return true;
    }

    size_t entries_bytes = (size_t)entry_count * sizeof(VaultEntry);
    VaultEntry *entries = sodium_malloc(entries_bytes);
    if (!entries) {
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }
    memset(entries, 0, entries_bytes);

    size_t off = 0;
    bool parse_ok = true;
    for (uint32_t i = 0; i < entry_count; i++) {
        VaultEntry *e = &entries[i];
        if (!unpack_str_field(pt, pt_len, &off, e->title, sizeof(e->title)) ||
            !unpack_str_field(pt, pt_len, &off, e->username, sizeof(e->username)) ||
            !unpack_str_field(pt, pt_len, &off, e->url, sizeof(e->url)) ||
            !unpack_str_field(pt, pt_len, &off, e->password, sizeof(e->password)) ||
            !unpack_str_field(pt, pt_len, &off, e->notes, sizeof(e->notes)) ||
            !unpack_str_field(pt, pt_len, &off, e->totp, sizeof(e->totp))) {
            parse_ok = false;
            break;
        }
        if (e->totp[0] != '\0' && !totp_validate_spec(e->totp)) {
            parse_ok = false;
            break;
        }
        if (has_passkey_section) {
            if (off >= pt_len) {
                parse_ok = false;
                break;
            }
            uint8_t has_passkey = pt[off++];
            if (has_passkey == 1U) {
                if (!unpack_passkey_backup(pt, pt_len, &off, &e->passkey)) {
                    parse_ok = false;
                    break;
                }
            } else if (has_passkey != 0U) {
                parse_ok = false;
                break;
            }
        }
        if (has_org_section) {
            if (!unpack_str_field(pt, pt_len, &off, e->folder, sizeof(e->folder)) ||
                !unpack_str_field(pt, pt_len, &off, e->collection, sizeof(e->collection))) {
                parse_ok = false;
                break;
            }
        }
    }
    if (parse_ok && off != pt_len) {
        parse_ok = false;
    }

    bool ok = false;
    if (!parse_ok) {
        set_err(err_buf, err_cap, "Corrupted or invalid entry payload in backup.");
    } else {
        ok = transfer_int_insert_entries_atomic(db, dek, entries, (size_t)entry_count, NULL, out_stats, err_buf, err_cap);
    }

    sodium_free(entries);
    return ok;
}

bool transfer_import_lockfast(sqlite3 *db,
                           const uint8_t dek[VAULT_KEY_LEN],
                           const char *in_path,
                           const char *backup_password,
                           TransferStats *out_stats,
                           char *err_buf,
                           size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !backup_password || !out_stats) {
        set_err(err_buf, err_cap, "Invalid import arguments.");
        return false;
    }
    out_stats->imported = 0;
    out_stats->skipped = 0;

    uint8_t *file_buf = NULL;
    size_t file_len = 0;
    if (!transfer_int_read_file_locked(in_path, TRANSFER_MAX_FILE_LEN, &file_buf, &file_len, err_buf, err_cap)) {
        return false;
    }

    if (file_len < BACKUP_HEADER_LEN + VAULT_NONCE_LEN + VAULT_MAC_LEN) {
        sodium_free(file_buf);
        set_err(err_buf, err_cap, "Backup file is too small or truncated.");
        return false;
    }

    uint32_t format_ver = 0U;
    int alg = 0;
    uint64_t opslimit = 0U;
    size_t memlimit = 0U;
    uint8_t salt[VAULT_SALT_LEN];
    uint32_t entry_count = 0U;
    if (!transfer_parse_backup_header(file_buf,
                                      file_len,
                                      &format_ver,
                                      &alg,
                                      &opslimit,
                                      &memlimit,
                                      salt,
                                      &entry_count,
                                      err_buf,
                                      err_cap)) {
        crypto_wipe(salt, sizeof(salt));
        sodium_free(file_buf);
        return false;
    }

    uint8_t *backup_key = sodium_malloc(VAULT_KEY_LEN);
    if (!backup_key) {
        crypto_wipe(salt, sizeof(salt));
        sodium_free(file_buf);
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    uint8_t *pt = NULL;
    size_t pt_len = 0;
    bool dec_ok = crypto_derive_key(backup_password,
                                    salt,
                                    opslimit,
                                    memlimit,
                                    alg,
                                    backup_key) &&
                  crypto_decrypt(backup_key,
                                 file_buf + BACKUP_HEADER_LEN,
                                 file_len - BACKUP_HEADER_LEN,
                                 file_buf,
                                 BACKUP_HEADER_LEN,
                                 &pt,
                                 &pt_len);

    crypto_wipe(salt, sizeof(salt));
    sodium_free(backup_key);
    sodium_free(file_buf);

    if (!dec_ok) {
        set_err(err_buf, err_cap, "Backup decryption failed (wrong password or tampered file).");
        return false;
    }

    bool ok = transfer_import_backup_payload(db,
                                             dek,
                                             format_ver,
                                             entry_count,
                                             pt,
                                             pt_len,
                                             out_stats,
                                             err_buf,
                                             err_cap);
    sodium_free(pt);
    return ok;
}

size_t transfer_int_utf8_safe_prefix_len(const char *s, size_t max_bytes) {
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;

    while (true) {
        size_t next = off;
        if (!vault_utf8_next_cp(s, &next, &cp, &valid)) {
            break;
        }
        if (next > max_bytes) {
            break;
        }
        off = next;
    }
    return off;
}

void transfer_int_sanitize_text(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }

    size_t tmp_cap = (dst_cap > CSV_FIELD_BUF_CAP) ? dst_cap : CSV_FIELD_BUF_CAP;
    char *tmp = sodium_malloc(tmp_cap);
    if (!tmp) {
        dst[0] = '\0';
        return;
    }

    size_t out_idx = 0;
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;
    bool prev_space = false;

    while (out_idx + 5U < tmp_cap) {
        size_t prev = off;
        if (!vault_utf8_next_cp(src, &off, &cp, &valid)) {
            break;
        }
        if (!valid) {
            tmp[out_idx++] = '?';
            prev_space = false;
        } else if (cp == '\r' || cp == '\n' || cp == '\t') {
            if (!prev_space) {
                tmp[out_idx++] = ' ';
                prev_space = true;
            }
        } else if (vault_is_disallowed_cp(cp)) {
            /* Strip terminal escape / C0 / C1 / bidi control code points */
            continue;
        } else {
            size_t seq = off - prev;
            if (out_idx + seq >= tmp_cap) {
                break;
            }
            memcpy(tmp + out_idx, src + prev, seq);
            out_idx += seq;
            prev_space = (cp == ' ');
        }
    }
    tmp[out_idx] = '\0';

    size_t safe_len = transfer_int_utf8_safe_prefix_len(tmp, dst_cap - 1U);
    if (safe_len > 0) {
        memcpy(dst, tmp, safe_len);
    }
    dst[safe_len] = '\0';
    lockfast_secret_free(tmp);
}

void transfer_int_extract_url_hostname(const char *url, char *out_host, size_t cap) {
    if (!out_host || cap == 0) {
        return;
    }
    out_host[0] = '\0';
    if (!url || url[0] == '\0') {
        return;
    }

    const char *p = url;
    const char *scheme = strstr(p, "://");
    if (scheme) {
        p = scheme + 3;
    }
    while (*p == '/') {
        p++;
    }

    /* Skip optional userinfo@ inside authority */
    const char *slash = strpbrk(p, "/?#");
    const char *auth_end = slash ? slash : (p + strlen(p));
    const char *at = memchr(p, '@', (size_t)(auth_end - p));
    if (at) {
        p = at + 1;
    }

    const char *host_end = auth_end;
    if (*p == '[') {
        const char *rb = memchr(p + 1, ']', (size_t)(auth_end - (p + 1)));
        if (rb) {
            p++;
            host_end = rb;
        }
    } else {
        const char *colon = memchr(p, ':', (size_t)(auth_end - p));
        if (colon) {
            host_end = colon;
        }
    }

    size_t len = (size_t)(host_end - p);
    if (len == 0) {
        return;
    }
    if (len >= cap) {
        len = cap - 1U;
    }
    char *tmp = malloc(len + 1U);
    if (!tmp) {
        return;
    }
    memcpy(tmp, p, len);
    tmp[len] = '\0';
    size_t safe_len = transfer_int_utf8_safe_prefix_len(tmp, cap - 1U);
    memcpy(out_host, tmp, safe_len);
    out_host[safe_len] = '\0';
    free(tmp);
}

static void trim_ascii_ws(char *s) {
    size_t len = strlen(s);
    size_t start = 0;
    while (start < len && (s[start] == ' ' || s[start] == '\t')) {
        start++;
    }
    size_t end = len;
    while (end > start && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) {
        end--;
    }
    if (start > 0 && end > start) {
        memmove(s, s + start, end - start);
    }
    s[end - start] = '\0';
}

typedef enum {
    CSV_ROW_OK = 0,
    CSV_ROW_EOF,
    CSV_ROW_ERROR
} CsvRowStatus;

static CsvRowStatus parse_csv_row(const char *data,
                                  size_t data_len,
                                  size_t *pos,
                                  char **fields,
                                  size_t max_cols,
                                  size_t *out_col_count) {
    *out_col_count = 0;

    while (*pos < data_len) {
        if (data[*pos] == '\n') {
            (*pos)++;
            continue;
        }
        if (data[*pos] == '\r' && *pos + 1U < data_len && data[*pos + 1U] == '\n') {
            *pos += 2U;
            continue;
        }
        break;
    }
    if (*pos >= data_len) {
        return CSV_ROW_EOF;
    }

    size_t col = 0;
    for (;;) {
        if (col >= max_cols) {
            return CSV_ROW_ERROR;
        }
        char *dst = fields[col];
        size_t flen = 0;
        bool quoted = (*pos < data_len && data[*pos] == '"');

        if (quoted) {
            (*pos)++;
            bool closed = false;
            while (*pos < data_len) {
                char c = data[(*pos)++];
                if (c == '\0') {
                    return CSV_ROW_ERROR;
                }
                if (c == '"') {
                    if (*pos < data_len && data[*pos] == '"') {
                        (*pos)++;
                        if (flen + 1U < CSV_FIELD_BUF_CAP) {
                            dst[flen++] = '"';
                        }
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    if (flen + 1U < CSV_FIELD_BUF_CAP) {
                        dst[flen++] = c;
                    }
                }
            }
            if (!closed) {
                return CSV_ROW_ERROR;
            }
            dst[flen] = '\0';
            col++;

            if (*pos >= data_len) {
                break;
            }
            if (data[*pos] == ',') {
                (*pos)++;
                continue;
            }
            if (data[*pos] == '\n') {
                (*pos)++;
                break;
            }
            if (data[*pos] == '\r' && *pos + 1U < data_len && data[*pos + 1U] == '\n') {
                *pos += 2U;
                break;
            }
            return CSV_ROW_ERROR;
        } else {
            bool hit_comma = false;
            while (*pos < data_len) {
                char c = data[*pos];
                if (c == '\0' || c == '"') {
                    return CSV_ROW_ERROR;
                }
                if (c == ',') {
                    (*pos)++;
                    hit_comma = true;
                    break;
                }
                if (c == '\n') {
                    (*pos)++;
                    break;
                }
                if (c == '\r' && *pos + 1U < data_len && data[*pos + 1U] == '\n') {
                    *pos += 2U;
                    break;
                }
                if (flen + 1U < CSV_FIELD_BUF_CAP) {
                    dst[flen++] = c;
                }
                (*pos)++;
            }
            dst[flen] = '\0';
            col++;
            if (!hit_comma) {
                break;
            }
        }
    }

    *out_col_count = col;
    return CSV_ROW_OK;
}

typedef struct {
    int title;
    int username;
    int url;
    int password;
    int notes;
    int totp;
} CsvColMap;

static bool map_csv_headers(char **fields, size_t col_count, CsvColMap *out_map) {
    out_map->title = -1;
    out_map->username = -1;
    out_map->url = -1;
    out_map->password = -1;
    out_map->notes = -1;
    out_map->totp = -1;

    for (size_t i = 0; i < col_count; i++) {
        trim_ascii_ws(fields[i]);
        if ((ascii_casecmp(fields[i], "title") == 0 ||
             ascii_casecmp(fields[i], "name") == 0) &&
            out_map->title < 0) {
            out_map->title = (int)i;
        } else if ((ascii_casecmp(fields[i], "username") == 0 ||
                    ascii_casecmp(fields[i], "login_username") == 0) &&
                   out_map->username < 0) {
            out_map->username = (int)i;
        } else if ((ascii_casecmp(fields[i], "url") == 0 ||
                    ascii_casecmp(fields[i], "login_uri") == 0) &&
                   out_map->url < 0) {
            out_map->url = (int)i;
        } else if ((ascii_casecmp(fields[i], "password") == 0 ||
                    ascii_casecmp(fields[i], "login_password") == 0) &&
                   out_map->password < 0) {
            out_map->password = (int)i;
        } else if (ascii_casecmp(fields[i], "notes") == 0 && out_map->notes < 0) {
            out_map->notes = (int)i;
        } else if ((ascii_casecmp(fields[i], "totp") == 0 ||
                    ascii_casecmp(fields[i], "login_totp") == 0) &&
                   out_map->totp < 0) {
            out_map->totp = (int)i;
        }
    }

    return out_map->password >= 0 && (out_map->title >= 0 || out_map->url >= 0);
}

bool transfer_import_csv_buf(sqlite3 *db,
                             const uint8_t dek[VAULT_KEY_LEN],
                             const uint8_t *buf,
                             size_t len,
                             TransferStats *out_stats,
                             char *err_buf,
                             size_t err_cap) {
    if (!db || !dek || !out_stats || (len > 0U && !buf)) {
        set_err(err_buf, err_cap, "Invalid CSV import arguments.");
        return false;
    }
    out_stats->imported = 0;
    out_stats->skipped = 0;

    if (len > TRANSFER_MAX_FILE_LEN) {
        set_err(err_buf, err_cap, "CSV input is too large.");
        return false;
    }

    /* Check for embedded NUL bytes anywhere in CSV */
    if (len > 0U && memchr(buf, '\0', len) != NULL) {
        set_err(err_buf, err_cap, "CSV file contains invalid NUL bytes.");
        return false;
    }

    const uint8_t *raw = buf ? buf : (const uint8_t *)"";
    size_t pos = 0;
    if (len >= 3U && raw[0] == 0xEFU && raw[1] == 0xBBU && raw[2] == 0xBFU) {
        pos = 3U; /* Strip UTF-8 BOM */
    }

    char *row_block = sodium_malloc(CSV_MAX_COLS * CSV_FIELD_BUF_CAP);
    if (!row_block) {
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }
    char *fields[CSV_MAX_COLS];
    for (size_t i = 0; i < CSV_MAX_COLS; i++) {
        fields[i] = row_block + (i * CSV_FIELD_BUF_CAP);
    }

    size_t hdr_cols = 0;
    CsvRowStatus hdr_st = parse_csv_row((const char *)raw, len, &pos, fields, CSV_MAX_COLS, &hdr_cols);
    CsvColMap cols;
    if (hdr_st != CSV_ROW_OK || !map_csv_headers(fields, hdr_cols, &cols)) {
        sodium_free(row_block);
        set_err(err_buf, err_cap, "Invalid or unrecognized CSV header.");
        return false;
    }

    VaultEntry *entries = NULL;
    bool *skip_flags = NULL;
    size_t entry_count = 0;
    size_t entry_cap = 0;
    VaultEntry *tmp = sodium_malloc(sizeof(*tmp));
    if (!tmp) {
        sodium_free(row_block);
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    bool parse_ok = true;
    for (;;) {
        size_t col_count = 0;
        CsvRowStatus st = parse_csv_row((const char *)raw, len, &pos, fields, CSV_MAX_COLS, &col_count);
        if (st == CSV_ROW_EOF) {
            break;
        }
        if (st == CSV_ROW_ERROR) {
            set_err(err_buf, err_cap, "Malformed RFC 4180 CSV row.");
            parse_ok = false;
            break;
        }

        memset(tmp, 0, sizeof(*tmp));
        if (cols.title >= 0 && (size_t)cols.title < col_count) {
            transfer_int_sanitize_text(fields[cols.title], tmp->title, sizeof(tmp->title));
        }
        if (cols.username >= 0 && (size_t)cols.username < col_count) {
            transfer_int_sanitize_text(fields[cols.username], tmp->username, sizeof(tmp->username));
        }
        if (cols.url >= 0 && (size_t)cols.url < col_count) {
            transfer_int_sanitize_text(fields[cols.url], tmp->url, sizeof(tmp->url));
        }
        if (cols.password >= 0 && (size_t)cols.password < col_count) {
            transfer_int_sanitize_text(fields[cols.password], tmp->password, sizeof(tmp->password));
        }
        if (cols.notes >= 0 && (size_t)cols.notes < col_count) {
            transfer_int_sanitize_text(fields[cols.notes], tmp->notes, sizeof(tmp->notes));
        }
        if (cols.totp >= 0 && (size_t)cols.totp < col_count && fields[cols.totp][0] != '\0') {
            char norm_totp[MAX_TOTP_LEN];
            if (totp_normalize_spec(fields[cols.totp], norm_totp, sizeof(norm_totp))) {
                memcpy(tmp->totp, norm_totp, sizeof(tmp->totp));
            }
            crypto_wipe(norm_totp, sizeof(norm_totp));
        }

        if (tmp->title[0] == '\0' && tmp->url[0] != '\0') {
            transfer_int_extract_url_hostname(tmp->url, tmp->title, sizeof(tmp->title));
        }

        if (entry_count == entry_cap) {
            size_t new_cap = (entry_cap == 0) ? 16U : (entry_cap * 2U);
            if (new_cap <= entry_cap || new_cap > SIZE_MAX / sizeof(VaultEntry)) {
                set_err(err_buf, err_cap, "Too many rows in CSV.");
                parse_ok = false;
                break;
            }
            VaultEntry *next_entries = sodium_malloc(new_cap * sizeof(VaultEntry));
            bool *next_skips = calloc(new_cap, sizeof(bool));
            if (!next_entries || !next_skips) {
                sodium_free(next_entries);
                free(next_skips);
                set_err(err_buf, err_cap, "Out of locked memory.");
                parse_ok = false;
                break;
            }
            memset(next_entries, 0, new_cap * sizeof(VaultEntry));
            if (entries && entry_count > 0) {
                memcpy(next_entries, entries, entry_count * sizeof(VaultEntry));
                memcpy(next_skips, skip_flags, entry_count * sizeof(bool));
            }
            sodium_free(entries);
            free(skip_flags);
            entries = next_entries;
            skip_flags = next_skips;
            entry_cap = new_cap;
        }

        skip_flags[entry_count] = (tmp->title[0] == '\0');
        memcpy(&entries[entry_count], tmp, sizeof(*tmp));
        entry_count++;

        crypto_wipe(tmp, sizeof(*tmp));
        crypto_wipe(row_block, CSV_MAX_COLS * CSV_FIELD_BUF_CAP);
    }

    sodium_free(tmp);
    sodium_free(row_block);

    bool ok = false;
    if (parse_ok) {
        ok = transfer_int_insert_entries_atomic(db, dek, entries, entry_count, skip_flags, out_stats, err_buf, err_cap);
    }

    sodium_free(entries);
    free(skip_flags);
    return ok;
}

bool transfer_import_csv(sqlite3 *db,
                         const uint8_t dek[VAULT_KEY_LEN],
                         const char *in_path,
                         TransferStats *out_stats,
                         char *err_buf,
                         size_t err_cap) {
    if (!db || !dek || !in_path || in_path[0] == '\0' || !out_stats) {
        set_err(err_buf, err_cap, "Invalid CSV import arguments.");
        return false;
    }
    out_stats->imported = 0;
    out_stats->skipped = 0;

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!transfer_int_read_file_locked(in_path, TRANSFER_MAX_FILE_LEN, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }

    bool ok = transfer_import_csv_buf(db, dek, raw, raw_len, out_stats, err_buf, err_cap);
    sodium_free(raw);
    return ok;
}
