#define _POSIX_C_SOURCE 200809L

#include "transfer.h"
#include "db.h"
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

#define BACKUP_MAGIC          "CPASSBK1"
#define BACKUP_MAGIC_LEN      8U
#define BACKUP_VERSION        1U
#define BACKUP_HEADER_LEN     52U
#define BACKUP_ENTRY_MAX      (6U * 4U + MAX_TITLE_LEN + MAX_USER_LEN + MAX_URL_LEN + MAX_PASS_LEN + MAX_NOTES_LEN + MAX_TOTP_LEN)
#define TRANSFER_MAX_FILE_LEN (64U * 1024U * 1024U)
#define CSV_MAX_COLS          64U
#define CSV_FIELD_BUF_CAP     2048U

_Static_assert(BACKUP_HEADER_LEN == BACKUP_MAGIC_LEN + 4U + 4U + 8U + 8U + VAULT_SALT_LEN + 4U,
               "BACKUP_HEADER_LEN mismatch");

static void set_err(char *err_buf, size_t err_cap, const char *fmt, ...) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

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

static bool write_all_fd(int fd, const uint8_t *buf, size_t len) {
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

static bool read_file_locked(const char *path,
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

    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)TRANSFER_MAX_FILE_LEN) {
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
            sodium_free(buf);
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
        sodium_free(buf);
        return false;
    }

    buf[fsize] = '\0';
    *out_buf = buf;
    *out_len = fsize;
    return true;
}

typedef struct {
    char title[MAX_TITLE_LEN];
    char username[MAX_USER_LEN];
    char url[MAX_URL_LEN];
} DedupKey;

static bool dedup_has_key(const DedupKey *keys, size_t count, const VaultEntry *e) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(keys[i].title, e->title) == 0 &&
            strcmp(keys[i].username, e->username) == 0 &&
            strcmp(keys[i].url, e->url) == 0) {
            return true;
        }
    }
    return false;
}

static bool dedup_push_key(DedupKey **keys, size_t *count, size_t *cap, const VaultEntry *e) {
    if (*count == *cap) {
        size_t new_cap = (*cap == 0) ? 32U : (*cap * 2U);
        if (new_cap <= *cap || new_cap > SIZE_MAX / sizeof(DedupKey)) {
            return false;
        }
        DedupKey *next = calloc(new_cap, sizeof(DedupKey));
        if (!next) {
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

static bool insert_entries_atomic(sqlite3 *db,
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
    for (size_t i = 0; i < existing_count; i++) {
        VaultEntry tmp;
        memset(&tmp, 0, sizeof(tmp));
        memcpy(tmp.title, existing[i].title, sizeof(tmp.title));
        memcpy(tmp.username, existing[i].username, sizeof(tmp.username));
        memcpy(tmp.url, existing[i].url, sizeof(tmp.url));
        if (!dedup_push_key(&seen, &seen_count, &seen_cap, &tmp)) {
            prep_ok = false;
            crypto_wipe(&tmp, sizeof(tmp));
            break;
        }
        crypto_wipe(&tmp, sizeof(tmp));
    }

    if (existing) {
        crypto_wipe(existing, existing_count * sizeof(VaultSummary));
        free(existing);
    }

    if (!prep_ok) {
        if (seen) {
            crypto_wipe(seen, seen_count * sizeof(DedupKey));
            free(seen);
        }
        set_err(err_buf, err_cap, "Out of memory preparing duplicate index.");
        return false;
    }

    bool nested = (sqlite3_get_autocommit(db) == 0);
    if (!exec_sql(db, nested ? "SAVEPOINT cpass_transfer_imp;" : "BEGIN IMMEDIATE;")) {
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
        if (dedup_has_key(seen, seen_count, &entries[i])) {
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
        if (!exec_sql(db, nested ? "RELEASE SAVEPOINT cpass_transfer_imp;" : "COMMIT;")) {
            (void)exec_sql(db, nested ? "ROLLBACK TO SAVEPOINT cpass_transfer_imp; RELEASE SAVEPOINT cpass_transfer_imp;" : "ROLLBACK;");
            set_err(err_buf, err_cap, "Failed to commit SQLite transaction.");
            return false;
        }
        out_stats->imported = imported;
        out_stats->skipped = skipped;
        return true;
    }

    (void)exec_sql(db, nested ? "ROLLBACK TO SAVEPOINT cpass_transfer_imp; RELEASE SAVEPOINT cpass_transfer_imp;" : "ROLLBACK;");
    return false;
}

bool transfer_export_cpass(sqlite3 *db,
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
            memcpy(header + off, BACKUP_MAGIC, BACKUP_MAGIC_LEN);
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
#ifdef _WIN32
        int fd = _open(out_path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
        int fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
#endif
        if (fd < 0) {
            set_err(err_buf, err_cap, "Refusing to open '%s': %s", out_path, strerror(errno));
            ok = false;
        } else {
            bool wr_ok = write_all_fd(fd, header, BACKUP_HEADER_LEN) &&
                         write_all_fd(fd, blob, blob_len);
#ifdef _WIN32
            if (!wr_ok || _close(fd) != 0) {
#else
            if (!wr_ok || fsync(fd) != 0 || close(fd) != 0) {
#endif
                set_err(err_buf, err_cap, "Failed writing backup file '%s': %s", out_path, strerror(errno));
                (void)remove(out_path);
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

bool transfer_import_cpass(sqlite3 *db,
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
    if (!read_file_locked(in_path, &file_buf, &file_len, err_buf, err_cap)) {
        return false;
    }

    if (file_len < BACKUP_HEADER_LEN + VAULT_NONCE_LEN + VAULT_MAC_LEN) {
        sodium_free(file_buf);
        set_err(err_buf, err_cap, "Backup file is too small or truncated.");
        return false;
    }

    const uint8_t *hdr = file_buf;
    if (memcmp(hdr, BACKUP_MAGIC, BACKUP_MAGIC_LEN) != 0) {
        sodium_free(file_buf);
        set_err(err_buf, err_cap, "Invalid backup file magic.");
        return false;
    }

    uint32_t version = read_le32(hdr + 8U);
    uint32_t alg_raw = read_le32(hdr + 12U);
    uint64_t opslimit = read_le64(hdr + 16U);
    uint64_t memlimit_u64 = read_le64(hdr + 24U);
    const uint8_t *salt = hdr + 32U;
    uint32_t entry_count = read_le32(hdr + 48U);

    if (version != BACKUP_VERSION ||
        alg_raw > (uint32_t)INT_MAX ||
        memlimit_u64 > (uint64_t)SIZE_MAX ||
        !crypto_kdf_params_valid((int)alg_raw, opslimit, (size_t)memlimit_u64)) {
        sodium_free(file_buf);
        set_err(err_buf, err_cap, "Unsupported backup version or invalid KDF parameters.");
        return false;
    }

    uint8_t *backup_key = sodium_malloc(VAULT_KEY_LEN);
    if (!backup_key) {
        sodium_free(file_buf);
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    uint8_t *pt = NULL;
    size_t pt_len = 0;
    bool dec_ok = crypto_derive_key(backup_password,
                                    salt,
                                    opslimit,
                                    (size_t)memlimit_u64,
                                    (int)alg_raw,
                                    backup_key) &&
                  crypto_decrypt(backup_key,
                                 file_buf + BACKUP_HEADER_LEN,
                                 file_len - BACKUP_HEADER_LEN,
                                 hdr,
                                 BACKUP_HEADER_LEN,
                                 &pt,
                                 &pt_len);

    sodium_free(backup_key);
    sodium_free(file_buf);

    if (!dec_ok) {
        set_err(err_buf, err_cap, "Backup decryption failed (wrong password or tampered file).");
        return false;
    }

    /* Minimum 6 * 4 = 24 bytes per packed entry; cap at 1M entries to bound memory */
    if ((uint64_t)entry_count > (uint64_t)(pt_len / 24U) ||
        entry_count > 1000000U) {
        sodium_free(pt);
        set_err(err_buf, err_cap, "Corrupted entry count in backup.");
        return false;
    }

    if (entry_count == 0) {
        bool empty_ok = (pt_len == 0);
        sodium_free(pt);
        if (!empty_ok) {
            set_err(err_buf, err_cap, "Corrupted trailing data in empty backup.");
            return false;
        }
        return true;
    }

    size_t entries_bytes = (size_t)entry_count * sizeof(VaultEntry);
    VaultEntry *entries = sodium_malloc(entries_bytes);
    if (!entries) {
        sodium_free(pt);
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
    }
    if (parse_ok && off != pt_len) {
        parse_ok = false;
    }

    sodium_free(pt);

    bool ok = false;
    if (!parse_ok) {
        set_err(err_buf, err_cap, "Corrupted or invalid entry payload in backup.");
    } else {
        ok = insert_entries_atomic(db, dek, entries, (size_t)entry_count, NULL, out_stats, err_buf, err_cap);
    }

    sodium_free(entries);
    return ok;
}

static size_t utf8_safe_prefix_len(const char *s, size_t max_bytes) {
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

static void sanitize_csv_field(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }

    char *tmp = sodium_malloc(CSV_FIELD_BUF_CAP);
    if (!tmp) {
        dst[0] = '\0';
        return;
    }

    size_t out_idx = 0;
    size_t off = 0;
    uint32_t cp = 0;
    bool valid = false;
    bool prev_space = false;

    while (out_idx + 5U < CSV_FIELD_BUF_CAP) {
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
            if (out_idx + seq >= CSV_FIELD_BUF_CAP) {
                break;
            }
            memcpy(tmp + out_idx, src + prev, seq);
            out_idx += seq;
            prev_space = (cp == ' ');
        }
    }
    tmp[out_idx] = '\0';

    size_t safe_len = utf8_safe_prefix_len(tmp, dst_cap - 1U);
    if (safe_len > 0) {
        memcpy(dst, tmp, safe_len);
    }
    dst[safe_len] = '\0';
    sodium_free(tmp);
}

static void extract_url_hostname(const char *url, char *out_host, size_t cap) {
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
    size_t safe_len = utf8_safe_prefix_len(tmp, cap - 1U);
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
    if (!read_file_locked(in_path, &raw, &raw_len, err_buf, err_cap)) {
        return false;
    }

    /* Check for embedded NUL bytes anywhere in CSV */
    if (raw_len > 0 && memchr(raw, '\0', raw_len) != NULL) {
        sodium_free(raw);
        set_err(err_buf, err_cap, "CSV file contains invalid NUL bytes.");
        return false;
    }

    size_t pos = 0;
    if (raw_len >= 3U && raw[0] == 0xEFU && raw[1] == 0xBBU && raw[2] == 0xBFU) {
        pos = 3U; /* Strip UTF-8 BOM */
    }

    char *row_block = sodium_malloc(CSV_MAX_COLS * CSV_FIELD_BUF_CAP);
    if (!row_block) {
        sodium_free(raw);
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }
    char *fields[CSV_MAX_COLS];
    for (size_t i = 0; i < CSV_MAX_COLS; i++) {
        fields[i] = row_block + (i * CSV_FIELD_BUF_CAP);
    }

    size_t hdr_cols = 0;
    CsvRowStatus hdr_st = parse_csv_row((const char *)raw, raw_len, &pos, fields, CSV_MAX_COLS, &hdr_cols);
    CsvColMap cols;
    if (hdr_st != CSV_ROW_OK || !map_csv_headers(fields, hdr_cols, &cols)) {
        sodium_free(row_block);
        sodium_free(raw);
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
        sodium_free(raw);
        set_err(err_buf, err_cap, "Out of locked memory.");
        return false;
    }

    bool parse_ok = true;
    for (;;) {
        size_t col_count = 0;
        CsvRowStatus st = parse_csv_row((const char *)raw, raw_len, &pos, fields, CSV_MAX_COLS, &col_count);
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
            sanitize_csv_field(fields[cols.title], tmp->title, sizeof(tmp->title));
        }
        if (cols.username >= 0 && (size_t)cols.username < col_count) {
            sanitize_csv_field(fields[cols.username], tmp->username, sizeof(tmp->username));
        }
        if (cols.url >= 0 && (size_t)cols.url < col_count) {
            sanitize_csv_field(fields[cols.url], tmp->url, sizeof(tmp->url));
        }
        if (cols.password >= 0 && (size_t)cols.password < col_count) {
            sanitize_csv_field(fields[cols.password], tmp->password, sizeof(tmp->password));
        }
        if (cols.notes >= 0 && (size_t)cols.notes < col_count) {
            sanitize_csv_field(fields[cols.notes], tmp->notes, sizeof(tmp->notes));
        }
        if (cols.totp >= 0 && (size_t)cols.totp < col_count && fields[cols.totp][0] != '\0') {
            char norm_totp[MAX_TOTP_LEN];
            if (totp_normalize_spec(fields[cols.totp], norm_totp, sizeof(norm_totp))) {
                memcpy(tmp->totp, norm_totp, sizeof(tmp->totp));
            }
            crypto_wipe(norm_totp, sizeof(norm_totp));
        }

        if (tmp->title[0] == '\0' && tmp->url[0] != '\0') {
            extract_url_hostname(tmp->url, tmp->title, sizeof(tmp->title));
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
    sodium_free(raw);

    bool ok = false;
    if (parse_ok) {
        ok = insert_entries_atomic(db, dek, entries, entry_count, skip_flags, out_stats, err_buf, err_cap);
    }

    sodium_free(entries);
    free(skip_flags);
    return ok;
}
