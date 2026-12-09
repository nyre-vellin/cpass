#define _POSIX_C_SOURCE 200809L

#include "db.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#else
#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#endif

#define VAULT_FORMAT_VERSION 3
#define AAD_MAX_LEN          64U
#define ENTRY_UUID_LEN       16U
#define META_PACKED_MAX      (3U * 4U + MAX_TITLE_LEN + MAX_USER_LEN + MAX_URL_LEN)
#define PASSKEY_PACKED_MAX   (13U * 4U + MAX_PK_ID_LEN + (3U * MAX_PK_SHORT_LEN) + \
                              MAX_PK_KEYVAL_LEN + (5U * MAX_PK_FIELD_LEN) + \
                              MAX_PK_COUNTER_LEN + MAX_PK_BOOL_LEN + MAX_PK_DATE_LEN)
#define SECRET_PACKED_MAX    (4U * 4U + MAX_PASS_LEN + MAX_NOTES_LEN + MAX_TOTP_LEN + PASSKEY_PACKED_MAX)
#define DB_STMT_CACHE_MAX    8U

static const char CANARY_TEXT[]           = "CPASS_VALID_VAULT_V3";
static const char AAD_DOMAIN_VERIFIER[]   = "CPASS_V3_VERIFIER";
static const char AAD_DOMAIN_DEK[]        = "CPASS_V3_DEK";
static const char AAD_DOMAIN_ENTRY_META[] = "CPASS_V3_META";
static const char AAD_DOMAIN_ENTRY_SEC[]  = "CPASS_V3_SECRET";

#define META_AAD_SUFFIX_LEN (4U + 4U + 8U + 8U + VAULT_SALT_LEN)

_Static_assert(sizeof(AAD_DOMAIN_VERIFIER) - 1U + META_AAD_SUFFIX_LEN <= AAD_MAX_LEN,
               "AAD_DOMAIN_VERIFIER exceeds AAD_MAX_LEN");
_Static_assert(sizeof(AAD_DOMAIN_DEK) - 1U + META_AAD_SUFFIX_LEN <= AAD_MAX_LEN,
               "AAD_DOMAIN_DEK exceeds AAD_MAX_LEN");
_Static_assert(sizeof(AAD_DOMAIN_ENTRY_META) - 1U + ENTRY_UUID_LEN <= AAD_MAX_LEN,
               "AAD_DOMAIN_ENTRY_META exceeds AAD_MAX_LEN");
_Static_assert(sizeof(AAD_DOMAIN_ENTRY_SEC) - 1U + ENTRY_UUID_LEN <= AAD_MAX_LEN,
               "AAD_DOMAIN_ENTRY_SEC exceeds AAD_MAX_LEN");
_Static_assert(SECRET_PACKED_MAX >= META_PACKED_MAX,
               "SECRET_PACKED_MAX must cover META_PACKED_MAX");

typedef enum {
    STMT_LIST_ENTRIES = 0,
    STMT_GET_SUMMARY,
    STMT_GET_ENTRY,
    STMT_ADD_ENTRY,
    STMT_SEL_UUID,
    STMT_UPD_ENTRY,
    STMT_DEL_ENTRY,
    STMT_COUNT
} DbStmtId;

typedef struct {
    sqlite3      *db;
    sqlite3_stmt *stmts[STMT_COUNT];
} DbStmtCacheSlot;

typedef struct {
    VaultSummary summary;
    uint8_t      pt[META_PACKED_MAX];
} ListScratch;

typedef struct {
    uint8_t packed_meta[META_PACKED_MAX];
    uint8_t packed_sec[SECRET_PACKED_MAX];
} EncryptScratch;

static DbStmtCacheSlot g_stmt_cache[DB_STMT_CACHE_MAX];

static DbStmtCacheSlot *db_stmt_cache_find(sqlite3 *db) {
    if (!db) {
        return NULL;
    }
    for (size_t i = 0; i < DB_STMT_CACHE_MAX; i++) {
        if (g_stmt_cache[i].db == db) {
            return &g_stmt_cache[i];
        }
    }
    return NULL;
}

static void db_stmt_cache_register(sqlite3 *db) {
    if (!db || db_stmt_cache_find(db) != NULL) {
        return;
    }
    for (size_t i = 0; i < DB_STMT_CACHE_MAX; i++) {
        if (g_stmt_cache[i].db == NULL) {
            memset(&g_stmt_cache[i], 0, sizeof(g_stmt_cache[i]));
            g_stmt_cache[i].db = db;
            return;
        }
    }
}

static void db_stmt_cache_clear(sqlite3 *db) {
    DbStmtCacheSlot *slot = db_stmt_cache_find(db);
    if (!slot) {
        return;
    }
    for (size_t i = 0; i < (size_t)STMT_COUNT; i++) {
        if (slot->stmts[i]) {
            sqlite3_finalize(slot->stmts[i]);
            slot->stmts[i] = NULL;
        }
    }
    slot->db = NULL;
}

static sqlite3_stmt *db_stmt_acquire(sqlite3 *db,
                                     DbStmtId id,
                                     const char *sql,
                                     bool *out_cached) {
    *out_cached = false;
    DbStmtCacheSlot *slot = db_stmt_cache_find(db);
    if (slot) {
        sqlite3_stmt *stmt = slot->stmts[id];
        if (stmt) {
            if (!sqlite3_stmt_busy(stmt)) {
                (void)sqlite3_reset(stmt);
                (void)sqlite3_clear_bindings(stmt);
                *out_cached = true;
                return stmt;
            }
        } else {
            #if SQLITE_VERSION_NUMBER >= 3020000
            if (sqlite3_prepare_v3(db,
                sql,
                -1,
                (unsigned int)SQLITE_PREPARE_PERSISTENT,
                                   &stmt,
                                   NULL) == SQLITE_OK) {
                #else
                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
                    #endif
                    slot->stmts[id] = stmt;
                    *out_cached = true;
                    return stmt;
                }
                return NULL;
                                   }
        }

        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            return NULL;
        }
        return stmt;
    }

    static void db_stmt_release(sqlite3_stmt *stmt, bool cached) {
        if (!stmt) {
            return;
        }
        if (cached) {
            (void)sqlite3_reset(stmt);
            (void)sqlite3_clear_bindings(stmt);
        } else {
            sqlite3_finalize(stmt);
        }
    }

    static size_t bounded_strlen(const char *s, size_t max_len) {
        size_t len = 0;
        while (len < max_len && s[len] != '\0') {
            len++;
        }
        return len;
    }

    static int ascii_tolower(unsigned char ch) {
        if (ch >= 'A' && ch <= 'Z') {
            return (int)(ch + ('a' - 'A'));
        }
        return (int)ch;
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
        for (size_t i = 0; i < 8; i++) {
            dst[i] = (uint8_t)((val >> (i * 8U)) & 0xFFU);
        }
    }

    static bool build_meta_aad(const char *domain,
                               int version,
                               int kdf_alg,
                               uint64_t opslimit,
                               size_t memlimit,
                               const uint8_t salt[VAULT_SALT_LEN],
                               uint8_t out_aad[AAD_MAX_LEN],
                               size_t *out_len) {
        if (!domain || !salt || !out_aad || !out_len || version < 0 || kdf_alg < 0) {
            return false;
        }
        size_t dlen = strlen(domain);
        if (dlen > AAD_MAX_LEN - META_AAD_SUFFIX_LEN) {
            return false;
        }

        size_t off = 0;
        memcpy(out_aad + off, domain, dlen);
        off += dlen;
        write_le32(out_aad + off, (uint32_t)version);
        off += 4U;
        write_le32(out_aad + off, (uint32_t)kdf_alg);
        off += 4U;
        write_le64(out_aad + off, opslimit);
        off += 8U;
        write_le64(out_aad + off, (uint64_t)memlimit);
        off += 8U;
        memcpy(out_aad + off, salt, VAULT_SALT_LEN);
        off += VAULT_SALT_LEN;

        *out_len = off;
        return true;
                               }

                               static bool build_entry_aad(const char *domain,
                                                           const uint8_t entry_uuid[ENTRY_UUID_LEN],
                                                           uint8_t out_aad[AAD_MAX_LEN],
                                                           size_t *out_len) {
                                   if (!domain || !entry_uuid || !out_aad || !out_len) {
                                       return false;
                                   }
                                   size_t dlen = strlen(domain);
                                   if (dlen > AAD_MAX_LEN - ENTRY_UUID_LEN) {
                                       return false;
                                   }

                                   memcpy(out_aad, domain, dlen);
                                   memcpy(out_aad + dlen, entry_uuid, ENTRY_UUID_LEN);
                                   *out_len = dlen + ENTRY_UUID_LEN;
                                   return true;
                                                           }

                                                           static bool pack_field(uint8_t *buf,
                                                                                  size_t cap,
                                                                                  size_t *offset,
                                                                                  const char *src,
                                                                                  size_t max_src_cap) {
                                                               size_t len = bounded_strlen(src, max_src_cap);
                                                               if (len >= max_src_cap) {
                                                                   return false;
                                                               }
                                                               if (4U + len > cap - *offset) {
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

                                                                                  static bool pack_meta(const VaultEntry *entry,
                                                                                                        uint8_t *out_buf,
                                                                                                        size_t cap,
                                                                                                        size_t *out_len) {
                                                                                      size_t offset = 0;
                                                                                      if (!pack_field(out_buf, cap, &offset, entry->title, sizeof(entry->title)) ||
                                                                                          !pack_field(out_buf, cap, &offset, entry->username, sizeof(entry->username)) ||
                                                                                          !pack_field(out_buf, cap, &offset, entry->url, sizeof(entry->url))) {
                                                                                          crypto_wipe(out_buf, cap);
                                                                                      return false;
                                                                                          }
                                                                                          *out_len = offset;
                                                                                          return true;
                                                                                                        }

static bool pack_passkey_subblob(uint8_t *buf,
                                 size_t cap,
                                 size_t *offset,
                                 const VaultPasskey *pk) {
    if (cap - *offset < 4U) {
        return false;
    }
    size_t len_off = *offset;
    *offset += 4U;
    size_t sub_start = *offset;

    for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
        size_t f_off = 0;
        size_t f_cap = 0;
        if (!vault_passkey_field_meta(i, &f_off, &f_cap)) {
            return false;
        }
        const char *field = (const char *)pk + f_off;
        if (!pack_field(buf, cap, offset, field, f_cap)) {
            return false;
        }
    }

    size_t sub_len = *offset - sub_start;
    if (sub_len > PASSKEY_PACKED_MAX || sub_len > (size_t)UINT32_MAX) {
        return false;
    }
    write_le32(buf + len_off, (uint32_t)sub_len);
    return true;
}

static bool pack_secret(const VaultEntry *entry,
                        uint8_t *out_buf,
                        size_t cap,
                        size_t *out_len) {
    size_t offset = 0;
    if (!pack_field(out_buf, cap, &offset, entry->password, sizeof(entry->password)) ||
        !pack_field(out_buf, cap, &offset, entry->notes, sizeof(entry->notes))) {
        crypto_wipe(out_buf, cap);
        return false;
    }
    if (entry->passkey.present) {
        if (!vault_passkey_is_valid(&entry->passkey) ||
            !pack_field(out_buf, cap, &offset, entry->totp, sizeof(entry->totp)) ||
            !pack_passkey_subblob(out_buf, cap, &offset, &entry->passkey)) {
            crypto_wipe(out_buf, cap);
            return false;
        }
    } else if (entry->totp[0] != '\0' &&
               !pack_field(out_buf, cap, &offset, entry->totp, sizeof(entry->totp))) {
        crypto_wipe(out_buf, cap);
        return false;
    }
    *out_len = offset;
    return true;
}

                                                                                                                                static bool unpack_field(const uint8_t *pt,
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
                                                                                                                                    return true;
                                                                                                                                                         }

                                                                                                                                                         static bool unpack_meta_fields(const uint8_t *pt,
                                                                                                                                                                                        size_t pt_len,
                                                                                                                                                                                        char *out_title,
                                                                                                                                                                                        size_t title_cap,
                                                                                                                                                                                        char *out_username,
                                                                                                                                                                                        size_t user_cap,
                                                                                                                                                                                        char *out_url,
                                                                                                                                                                                        size_t url_cap) {
                                                                                                                                                             size_t offset = 0;
                                                                                                                                                             if (!unpack_field(pt, pt_len, &offset, out_title, title_cap) ||
                                                                                                                                                                 !unpack_field(pt, pt_len, &offset, out_username, user_cap) ||
                                                                                                                                                                 !unpack_field(pt, pt_len, &offset, out_url, url_cap) ||
                                                                                                                                                                 offset != pt_len) {
                                                                                                                                                                 crypto_wipe(out_title, title_cap);
                                                                                                                                                             crypto_wipe(out_username, user_cap);
                                                                                                                                                             crypto_wipe(out_url, url_cap);
                                                                                                                                                             return false;
                                                                                                                                                                 }
                                                                                                                                                                 return true;
                                                                                                                                                                                        }

                                                                                                                                                                                        static bool unpack_meta(const uint8_t *pt,
                                                                                                                                                                                                                size_t pt_len,
                                                                                                                                                                                                                int64_t id,
                                                                                                                                                                                                                VaultSummary *out_summary) {
                                                                                                                                                                                            memset(out_summary, 0, sizeof(*out_summary));
                                                                                                                                                                                            out_summary->id = id;
                                                                                                                                                                                            if (!unpack_meta_fields(pt,
                                                                                                                                                                                                pt_len,
                                                                                                                                                                                                out_summary->title,
                                                                                                                                                                                                sizeof(out_summary->title),
                                                                                                                                                                                                                    out_summary->username,
                                                                                                                                                                                                                    sizeof(out_summary->username),
                                                                                                                                                                                                                    out_summary->url,
                                                                                                                                                                                                                    sizeof(out_summary->url))) {
                                                                                                                                                                                                crypto_wipe(out_summary, sizeof(*out_summary));
                                                                                                                                                                                            return false;
                                                                                                                                                                                                                    }
                                                                                                                                                                                                                    return true;
                                                                                                                                                                                                                }

static void wipe_secret_outputs(char *out_password,
                                size_t pass_cap,
                                char *out_notes,
                                size_t notes_cap,
                                char *out_totp,
                                size_t totp_cap,
                                VaultPasskey *out_passkey) {
    crypto_wipe(out_password, pass_cap);
    crypto_wipe(out_notes, notes_cap);
    crypto_wipe(out_totp, totp_cap);
    if (out_passkey) {
        crypto_wipe(out_passkey, sizeof(*out_passkey));
    }
}

static bool unpack_passkey_subblob(const uint8_t *pt,
                                   size_t pt_len,
                                   size_t *offset,
                                   VaultPasskey *out_passkey) {
    if (pt_len - *offset < 4U) {
        return false;
    }
    uint32_t sub_len = read_le32(pt + *offset);
    *offset += 4U;

    if ((size_t)sub_len > pt_len - *offset || (size_t)sub_len > PASSKEY_PACKED_MAX) {
        return false;
    }

    const uint8_t *sub_pt = pt + *offset;
    size_t sub_off = 0;
    for (size_t i = 0; i < VAULT_PASSKEY_FIELD_COUNT; i++) {
        size_t f_off = 0;
        size_t f_cap = 0;
        if (!vault_passkey_field_meta(i, &f_off, &f_cap)) {
            return false;
        }
        char *field = (char *)out_passkey + f_off;
        if (!unpack_field(sub_pt, (size_t)sub_len, &sub_off, field, f_cap)) {
            return false;
        }
    }

    if (sub_off != (size_t)sub_len) {
        return false;
    }

    *offset += (size_t)sub_len;
    out_passkey->present = true;
    return vault_passkey_is_valid(out_passkey);
}

static bool unpack_secret(const uint8_t *pt,
                          size_t pt_len,
                          char *out_password,
                          size_t pass_cap,
                          char *out_notes,
                          size_t notes_cap,
                          char *out_totp,
                          size_t totp_cap,
                          VaultPasskey *out_passkey) {
    if (totp_cap > 0) {
        out_totp[0] = '\0';
    }
    if (out_passkey) {
        memset(out_passkey, 0, sizeof(*out_passkey));
    }
    if (!out_passkey) {
        wipe_secret_outputs(out_password, pass_cap, out_notes, notes_cap, out_totp, totp_cap, NULL);
        return false;
    }

    size_t offset = 0;
    if (!unpack_field(pt, pt_len, &offset, out_password, pass_cap) ||
        !unpack_field(pt, pt_len, &offset, out_notes, notes_cap)) {
        wipe_secret_outputs(out_password, pass_cap, out_notes, notes_cap, out_totp, totp_cap, out_passkey);
        return false;
    }

    /* Backward compatibility: v3 secret_blobs contain [password][notes], +[totp], or +[totp][passkey_subblob] */
    if (offset < pt_len) {
        if (!unpack_field(pt, pt_len, &offset, out_totp, totp_cap)) {
            wipe_secret_outputs(out_password, pass_cap, out_notes, notes_cap, out_totp, totp_cap, out_passkey);
            return false;
        }
    }

    if (offset < pt_len) {
        if (!unpack_passkey_subblob(pt, pt_len, &offset, out_passkey) || offset != pt_len) {
            wipe_secret_outputs(out_password, pass_cap, out_notes, notes_cap, out_totp, totp_cap, out_passkey);
            return false;
        }
    }

    return true;
}

                                                                                                                                                                                                                                          static bool decrypt_aead_into(const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                const uint8_t *blob,
                                                                                                                                                                                                                                                                int blob_len_raw,
                                                                                                                                                                                                                                                                const uint8_t *aad,
                                                                                                                                                                                                                                                                size_t aad_len,
                                                                                                                                                                                                                                                                uint8_t *scratch_pt,
                                                                                                                                                                                                                                                                size_t scratch_cap,
                                                                                                                                                                                                                                                                size_t *out_pt_len) {
                                                                                                                                                                                                                                              if (!blob || blob_len_raw < (int)(VAULT_NONCE_LEN + VAULT_MAC_LEN) ||
                                                                                                                                                                                                                                                  !scratch_pt || !out_pt_len) {
                                                                                                                                                                                                                                                  return false;
                                                                                                                                                                                                                                                  }

                                                                                                                                                                                                                                                  size_t blob_len = (size_t)blob_len_raw;
                                                                                                                                                                                                                                              size_t expected_pt_len = blob_len - VAULT_NONCE_LEN - VAULT_MAC_LEN;
                                                                                                                                                                                                                                              if (expected_pt_len > scratch_cap) {
                                                                                                                                                                                                                                                  return false;
                                                                                                                                                                                                                                              }

                                                                                                                                                                                                                                              const uint8_t *nonce = blob;
                                                                                                                                                                                                                                              const uint8_t *ct = blob + VAULT_NONCE_LEN;
                                                                                                                                                                                                                                              unsigned long long ct_len = (unsigned long long)(blob_len - VAULT_NONCE_LEN);
                                                                                                                                                                                                                                              unsigned long long pt_len = 0;

                                                                                                                                                                                                                                              if (crypto_aead_xchacha20poly1305_ietf_decrypt(scratch_pt,
                                                                                                                                                                                                                                                  &pt_len,
                                                                                                                                                                                                                                                  NULL,
                                                                                                                                                                                                                                                  ct,
                                                                                                                                                                                                                                                  ct_len,
                                                                                                                                                                                                                                                  aad,
                                                                                                                                                                                                                                                  (unsigned long long)aad_len,
                                                                                                                                                                                                                                                                nonce,
                                                                                                                                                                                                                                                                key) != 0) {
                                                                                                                                                                                                                                                  crypto_wipe(scratch_pt, expected_pt_len);
                                                                                                                                                                                                                                              return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                *out_pt_len = (size_t)pt_len;
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static int str_cmp_ci(const char *a, const char *b) {
                                                                                                                                                                                                                                                                while (*a != '\0' && *b != '\0') {
                                                                                                                                                                                                                                                                int ca = ascii_tolower((unsigned char)*a);
                                                                                                                                                                                                                                                                int cb = ascii_tolower((unsigned char)*b);
                                                                                                                                                                                                                                                                if (ca != cb) {
                                                                                                                                                                                                                                                                return (ca > cb) - (ca < cb);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                a++;
                                                                                                                                                                                                                                                                b++;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ((unsigned char)*a > (unsigned char)*b) - ((unsigned char)*a < (unsigned char)*b);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool str_contains_ci(const char *haystack, const char *needle) {
                                                                                                                                                                                                                                                                if (!needle || needle[0] == '\0') {
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!haystack) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                for (size_t i = 0; haystack[i] != '\0'; i++) {
                                                                                                                                                                                                                                                                size_t j = 0;
                                                                                                                                                                                                                                                                while (needle[j] != '\0' && haystack[i + j] != '\0') {
                                                                                                                                                                                                                                                                if (ascii_tolower((unsigned char)haystack[i + j]) !=
                                                                                                                                                                                                                                                                ascii_tolower((unsigned char)needle[j])) {
                                                                                                                                                                                                                                                                break;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                j++;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (needle[j] == '\0') {
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (haystack[i + j] == '\0') {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static int cmp_summary(const void *a, const void *b) {
                                                                                                                                                                                                                                                                const VaultSummary *sa = (const VaultSummary *)a;
                                                                                                                                                                                                                                                                const VaultSummary *sb = (const VaultSummary *)b;
                                                                                                                                                                                                                                                                int cmp = str_cmp_ci(sa->title, sb->title);
                                                                                                                                                                                                                                                                if (cmp != 0) {
                                                                                                                                                                                                                                                                return cmp;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                cmp = strcmp(sa->title, sb->title);
                                                                                                                                                                                                                                                                if (cmp != 0) {
                                                                                                                                                                                                                                                                return cmp;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return (sa->id > sb->id) - (sa->id < sb->id);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool exec_sql(sqlite3 *db, const char *sql) {
                                                                                                                                                                                                                                                                char *err_msg = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_exec(db, sql, NULL, NULL, &err_msg) != SQLITE_OK) {
                                                                                                                                                                                                                                                                sqlite3_free(err_msg);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool tx_begin_immediate(sqlite3 *db, const char *sp_name, bool *out_nested) {
                                                                                                                                                                                                                                                                bool nested = (sqlite3_get_autocommit(db) == 0);
                                                                                                                                                                                                                                                                char sql[96];
                                                                                                                                                                                                                                                                if (nested) {
                                                                                                                                                                                                                                                                int n = snprintf(sql, sizeof(sql), "SAVEPOINT %s;", sp_name);
                                                                                                                                                                                                                                                                if (n < 0 || (size_t)n >= sizeof(sql)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                snprintf(sql, sizeof(sql), "BEGIN IMMEDIATE;");
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!exec_sql(db, sql)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                *out_nested = nested;
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool tx_commit(sqlite3 *db, const char *sp_name, bool nested) {
                                                                                                                                                                                                                                                                char sql[96];
                                                                                                                                                                                                                                                                if (nested) {
                                                                                                                                                                                                                                                                int n = snprintf(sql, sizeof(sql), "RELEASE SAVEPOINT %s;", sp_name);
                                                                                                                                                                                                                                                                if (n < 0 || (size_t)n >= sizeof(sql)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                snprintf(sql, sizeof(sql), "COMMIT;");
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return exec_sql(db, sql);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static void tx_rollback(sqlite3 *db, const char *sp_name, bool nested) {
                                                                                                                                                                                                                                                                char sql[160];
                                                                                                                                                                                                                                                                if (nested) {
                                                                                                                                                                                                                                                                int n = snprintf(sql,
                                                                                                                                                                                                                                                                sizeof(sql),
                                                                                                                                                                                                                                                                "ROLLBACK TO SAVEPOINT %s; RELEASE SAVEPOINT %s;",
                                                                                                                                                                                                                                                                sp_name,
                                                                                                                                                                                                                                                                sp_name);
                                                                                                                                                                                                                                                                if (n < 0 || (size_t)n >= sizeof(sql)) {
                                                                                                                                                                                                                                                                return;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                snprintf(sql, sizeof(sql), "ROLLBACK;");
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                (void)exec_sql(db, sql);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool check_stmt_prepares(sqlite3 *db, const char *sql) {
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool db_has_user_objects(sqlite3 *db, bool *out_has_objects) {
                                                                                                                                                                                                                                                                const char *sql =
                                                                                                                                                                                                                                                                "SELECT COUNT(*) FROM sqlite_master "
                                                                                                                                                                                                                                                                "WHERE type IN ('table', 'view', 'index', 'trigger') "
                                                                                                                                                                                                                                                                "AND name NOT LIKE 'sqlite_%';";
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_step(stmt) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                *out_has_objects = (sqlite3_column_int64(stmt, 0) > 0);
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool verify_v3_schema(sqlite3 *db) {
                                                                                                                                                                                                                                                                if (!check_stmt_prepares(
                                                                                                                                                                                                                                                                db,
                                                                                                                                                                                                                                                                "SELECT version, salt, kdf_alg, opslimit, memlimit, verifier, wrapped_dek "
                                                                                                                                                                                                                                                                "FROM meta LIMIT 0;")) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!check_stmt_prepares(
                                                                                                                                                                                                                                                                db,
                                                                                                                                                                                                                                                                "SELECT id, entry_uuid, meta_blob, secret_blob, created_at "
                                                                                                                                                                                                                                                                "FROM entries LIMIT 0;")) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (check_stmt_prepares(db, "SELECT title FROM entries LIMIT 0;")) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                #ifndef _WIN32
                                                                                                                                                                                                                                                                static bool ensure_dir_exists(const char *path, bool enforce_private_0700) {
                                                                                                                                                                                                                                                                struct stat st;
                                                                                                                                                                                                                                                                if (lstat(path, &st) == 0) {
                                                                                                                                                                                                                                                                if (!S_ISDIR(st.st_mode)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: '%s' exists and is not a directory.\n", path);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                if (errno != ENOENT) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: cannot access '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (mkdir(path, 0700) != 0 && errno != EEXIST) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: failed to create directory '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                if (enforce_private_0700) {
                                                                                                                                                                                                                                                                int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                                                                                                                                                                                                                                                                if (fd < 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: cannot open vault directory '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (fstat(fd, &st) != 0) {
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (st.st_uid != getuid()) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: vault directory '%s' is not owned by current user.\n", path);
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if ((st.st_mode & 0777) != 0700 && fchmod(fd, 0700) != 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: failed to enforce 0700 on '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool mkdir_p_parents(const char *dir_path) {
                                                                                                                                                                                                                                                                char tmp[PATH_MAX];
                                                                                                                                                                                                                                                                size_t len = strlen(dir_path);
                                                                                                                                                                                                                                                                if (len == 0 || len >= sizeof(tmp)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memcpy(tmp, dir_path, len + 1U);

                                                                                                                                                                                                                                                                for (size_t i = 1U; i < len; i++) {
                                                                                                                                                                                                                                                                if (tmp[i] == '/') {
                                                                                                                                                                                                                                                                tmp[i] = '\0';
                                                                                                                                                                                                                                                                if (!ensure_dir_exists(tmp, false)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                tmp[i] = '/';
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ensure_dir_exists(tmp, false);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_default_vault_path(char *out_path, size_t cap) {
                                                                                                                                                                                                                                                                if (!out_path || cap == 0) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                char base_dir[PATH_MAX];
                                                                                                                                                                                                                                                                const char *xdg = getenv("XDG_DATA_HOME");

                                                                                                                                                                                                                                                                if (xdg && xdg[0] == '/') {
                                                                                                                                                                                                                                                                int n = snprintf(base_dir, sizeof(base_dir), "%s", xdg);
                                                                                                                                                                                                                                                                if (n < 0 || (size_t)n >= sizeof(base_dir)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: XDG_DATA_HOME path too long.\n");
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                const char *home = getenv("HOME");
                                                                                                                                                                                                                                                                if (!home || home[0] == '\0') {
                                                                                                                                                                                                                                                                struct passwd *pw = getpwuid(getuid());
                                                                                                                                                                                                                                                                home = pw ? pw->pw_dir : NULL;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!home || home[0] != '/') {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: cannot resolve HOME directory for vault storage.\n");
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                int n = snprintf(base_dir, sizeof(base_dir), "%s/.local/share", home);
                                                                                                                                                                                                                                                                if (n < 0 || (size_t)n >= sizeof(base_dir)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: HOME path too long.\n");
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                size_t base_len = strlen(base_dir);
                                                                                                                                                                                                                                                                while (base_len > 1U && base_dir[base_len - 1U] == '/') {
                                                                                                                                                                                                                                                                base_dir[--base_len] = '\0';
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                if (!mkdir_p_parents(base_dir)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                char app_dir[PATH_MAX];
                                                                                                                                                                                                                                                                int n_dir = snprintf(app_dir, sizeof(app_dir), "%s/cpass", base_dir);
                                                                                                                                                                                                                                                                if (n_dir < 0 || (size_t)n_dir >= sizeof(app_dir)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: vault directory path too long.\n");
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!ensure_dir_exists(app_dir, true)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                int n_file = snprintf(out_path, cap, "%s/vault.db", app_dir);
                                                                                                                                                                                                                                                                if (n_file < 0 || (size_t)n_file >= cap) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Fatal: vault file path too long.\n");
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool open_and_verify_vault_file(const char *path) {
                                                                                                                                                                                                                                                                const char *slash = strrchr(path, '/');
                                                                                                                                                                                                                                                                const char *filename = path;
                                                                                                                                                                                                                                                                char *dir_buf = NULL;
                                                                                                                                                                                                                                                                const char *dir_path = ".";

                                                                                                                                                                                                                                                                if (slash) {
                                                                                                                                                                                                                                                                filename = slash + 1;
                                                                                                                                                                                                                                                                if (filename[0] == '\0') {
                                                                                                                                                                                                                                                                fprintf(stderr, "Invalid vault file path '%s'.\n", path);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                size_t dir_len = (size_t)(slash - path);
                                                                                                                                                                                                                                                                if (dir_len == 0) {
                                                                                                                                                                                                                                                                dir_path = "/";
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                dir_buf = malloc(dir_len + 1U);
                                                                                                                                                                                                                                                                if (!dir_buf) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memcpy(dir_buf, path, dir_len);
                                                                                                                                                                                                                                                                dir_buf[dir_len] = '\0';
                                                                                                                                                                                                                                                                dir_path = dir_buf;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                int dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                                                                                                                                                                                                                                                                if (dir_fd < 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Failed to open vault directory '%s': %s\n", dir_path, strerror(errno));
                                                                                                                                                                                                                                                                free(dir_buf);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                struct stat dir_st;
                                                                                                                                                                                                                                                                if (fstat(dir_fd, &dir_st) != 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Failed to stat vault directory '%s': %s\n", dir_path, strerror(errno));
                                                                                                                                                                                                                                                                close(dir_fd);
                                                                                                                                                                                                                                                                free(dir_buf);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!S_ISDIR(dir_st.st_mode)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Vault parent '%s' is not a directory.\n", dir_path);
                                                                                                                                                                                                                                                                close(dir_fd);
                                                                                                                                                                                                                                                                free(dir_buf);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (dir_st.st_uid != getuid()) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Vault directory '%s' is not owned by the current user.\n", dir_path);
                                                                                                                                                                                                                                                                close(dir_fd);
                                                                                                                                                                                                                                                                free(dir_buf);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if ((dir_st.st_mode & S_IWOTH) != 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Refusing world-writable vault directory '%s'.\n", dir_path);
                                                                                                                                                                                                                                                                close(dir_fd);
                                                                                                                                                                                                                                                                free(dir_buf);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                free(dir_buf);

                                                                                                                                                                                                                                                                int fd = openat(dir_fd, filename, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
                                                                                                                                                                                                                                                                close(dir_fd);
                                                                                                                                                                                                                                                                if (fd < 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Failed to open vault file '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                struct stat st;
                                                                                                                                                                                                                                                                if (fstat(fd, &st) != 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Failed to stat vault file '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (!S_ISREG(st.st_mode)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Vault path '%s' is not a regular file.\n", path);
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (st.st_uid != getuid()) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Vault file '%s' is not owned by the current user.\n", path);
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if ((st.st_mode & 0777) != 0600 && fchmod(fd, 0600) != 0) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Failed to enforce 0600 permissions on '%s': %s\n", path, strerror(errno));
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                close(fd);
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                #else
                                                                                                                                                                                                                                                                bool db_default_vault_path(char *out_path, size_t cap) {
                                                                                                                                                                                                                                                                if (!out_path || cap == 0) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                const char *local_app = getenv("LOCALAPPDATA");
                                                                                                                                                                                                                                                                if (local_app && local_app[0] != '\0') {
                                                                                                                                                                                                                                                                char app_dir[1024];
                                                                                                                                                                                                                                                                int nd = snprintf(app_dir, sizeof(app_dir), "%s\\cpass", local_app);
                                                                                                                                                                                                                                                                if (nd > 0 && (size_t)nd < sizeof(app_dir)) {
                                                                                                                                                                                                                                                                (void)_mkdir(app_dir);
                                                                                                                                                                                                                                                                int nf = snprintf(out_path, cap, "%s\\vault.db", app_dir);
                                                                                                                                                                                                                                                                return nf > 0 && (size_t)nf < cap;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                int nf = snprintf(out_path, cap, "vault.db");
                                                                                                                                                                                                                                                                return nf > 0 && (size_t)nf < cap;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                #endif

                                                                                                                                                                                                                                                                bool db_open(const char *path, sqlite3 **out_db) {
                                                                                                                                                                                                                                                                if (!path || path[0] == '\0' || !out_db) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                *out_db = NULL;

                                                                                                                                                                                                                                                                bool is_memory = (strcmp(path, ":memory:") == 0);
                                                                                                                                                                                                                                                                if (!is_memory) {
                                                                                                                                                                                                                                                                #ifndef _WIN32
                                                                                                                                                                                                                                                                if (!open_and_verify_vault_file(path)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                #endif
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                int flags = is_memory
                                                                                                                                                                                                                                                                ? (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
                                                                                                                                                                                                                                                                : SQLITE_OPEN_READWRITE;

                                                                                                                                                                                                                                                                sqlite3 *db = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_open_v2(path, &db, flags, NULL) != SQLITE_OK) {
                                                                                                                                                                                                                                                                if (db) {
                                                                                                                                                                                                                                                                sqlite3_close(db);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                sqlite3_busy_timeout(db, 5000);

                                                                                                                                                                                                                                                                if (!exec_sql(db, "PRAGMA trusted_schema = OFF; PRAGMA secure_delete = ON;")) {
                                                                                                                                                                                                                                                                sqlite3_close(db);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool has_objects = false;
                                                                                                                                                                                                                                                                if (!db_has_user_objects(db, &has_objects)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Failed to read database schema in '%s'.\n", path);
                                                                                                                                                                                                                                                                sqlite3_close(db);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                /* Check compatibility before PRAGMA journal_mode = WAL so older vaults are never mutated */
                                                                                                                                                                                                                                                                if (has_objects && !verify_v3_schema(db)) {
                                                                                                                                                                                                                                                                fprintf(stderr, "Incompatible vault schema in '%s' (expected v3 encrypted format).\n", path);
                                                                                                                                                                                                                                                                sqlite3_close(db);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                const char *schema =
                                                                                                                                                                                                                                                                "PRAGMA journal_mode = WAL;"
                                                                                                                                                                                                                                                                "PRAGMA temp_store = MEMORY;"
                                                                                                                                                                                                                                                                "CREATE TABLE IF NOT EXISTS meta ("
                                                                                                                                                                                                                                                                "    id INTEGER PRIMARY KEY CHECK (id = 1),"
                                                                                                                                                                                                                                                                "    version INTEGER NOT NULL,"
                                                                                                                                                                                                                                                                "    salt BLOB NOT NULL,"
                                                                                                                                                                                                                                                                "    kdf_alg INTEGER NOT NULL,"
                                                                                                                                                                                                                                                                "    opslimit INTEGER NOT NULL,"
                                                                                                                                                                                                                                                                "    memlimit INTEGER NOT NULL,"
                                                                                                                                                                                                                                                                "    verifier BLOB NOT NULL,"
                                                                                                                                                                                                                                                                "    wrapped_dek BLOB NOT NULL"
                                                                                                                                                                                                                                                                ");"
                                                                                                                                                                                                                                                                "CREATE TABLE IF NOT EXISTS entries ("
                                                                                                                                                                                                                                                                "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
                                                                                                                                                                                                                                                                "    entry_uuid BLOB NOT NULL UNIQUE,"
                                                                                                                                                                                                                                                                "    meta_blob BLOB NOT NULL,"
                                                                                                                                                                                                                                                                "    secret_blob BLOB NOT NULL,"
                                                                                                                                                                                                                                                                "    created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                                                                                                                                                                                                                                                                ");";

               char *err_msg = NULL;
               if (sqlite3_exec(db, schema, NULL, NULL, &err_msg) != SQLITE_OK) {
                   fprintf(stderr, "SQLite schema error: %s\n", err_msg ? err_msg : "unknown");
                   sqlite3_free(err_msg);
                   sqlite3_close(db);
                   return false;
               }

               if (!verify_v3_schema(db)) {
                   fprintf(stderr, "Incompatible vault schema in '%s' (expected v3 encrypted format).\n", path);
                   sqlite3_close(db);
                   return false;
               }

               db_stmt_cache_register(db);
               *out_db = db;
               return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                void db_close(sqlite3 *db) {
                                                                                                                                                                                                                                                                if (db) {
                                                                                                                                                                                                                                                                db_stmt_cache_clear(db);
                                                                                                                                                                                                                                                                (void)sqlite3_wal_checkpoint_v2(db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
                                                                                                                                                                                                                                                                sqlite3_close(db);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_is_initialized(sqlite3 *db, bool *out_initialized) {
                                                                                                                                                                                                                                                                if (!db || !out_initialized) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                const char *sql = "SELECT COUNT(*) FROM meta WHERE id = 1;";
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_step(stmt) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                *out_initialized = (sqlite3_column_int(stmt, 0) == 1);
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_get_vault_salt(sqlite3 *db, uint8_t out_salt[VAULT_SALT_LEN]) {
                                                                                                                                                                                                                                                                if (!db || !out_salt) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memset(out_salt, 0, VAULT_SALT_LEN);

                                                                                                                                                                                                                                                                const char *sql = "SELECT salt FROM meta WHERE id = 1;";
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_step(stmt) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                const uint8_t *salt = sqlite3_column_blob(stmt, 0);
                                                                                                                                                                                                                                                                int salt_len = sqlite3_column_bytes(stmt, 0);
                                                                                                                                                                                                                                                                if (salt != NULL && salt_len == (int)VAULT_SALT_LEN) {
                                                                                                                                                                                                                                                                memcpy(out_salt, salt, VAULT_SALT_LEN);
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool wrap_dek_for_password(const char *password,
                                                                                                                                                                                                                                                                const uint8_t dek[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                uint8_t out_salt[VAULT_SALT_LEN],
                                                                                                                                                                                                                                                                int *out_alg,
                                                                                                                                                                                                                                                                uint64_t *out_opslimit,
                                                                                                                                                                                                                                                                size_t *out_memlimit,
                                                                                                                                                                                                                                                                uint8_t **out_verifier,
                                                                                                                                                                                                                                                                size_t *out_verifier_len,
                                                                                                                                                                                                                                                                uint8_t **out_wrapped_dek,
                                                                                                                                                                                                                                                                size_t *out_wrapped_len) {
                                                                                                                                                                                                                                                                *out_verifier = NULL;
                                                                                                                                                                                                                                                                *out_verifier_len = 0;
                                                                                                                                                                                                                                                                *out_wrapped_dek = NULL;
                                                                                                                                                                                                                                                                *out_wrapped_len = 0;

                                                                                                                                                                                                                                                                uint8_t *kek = sodium_malloc(VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                if (!kek) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                crypto_random_salt(out_salt);
                                                                                                                                                                                                                                                                *out_opslimit = (uint64_t)VAULT_KDF_OPSLIMIT;
                                                                                                                                                                                                                                                                *out_memlimit = (size_t)VAULT_KDF_MEMLIMIT;
                                                                                                                                                                                                                                                                *out_alg = VAULT_KDF_ALG;

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (crypto_derive_key(password, out_salt, *out_opslimit, *out_memlimit, *out_alg, kek)) {
                                                                                                                                                                                                                                                                uint8_t verifier_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                uint8_t dek_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                size_t verifier_aad_len = 0;
                                                                                                                                                                                                                                                                size_t dek_aad_len = 0;

                                                                                                                                                                                                                                                                if (build_meta_aad(AAD_DOMAIN_VERIFIER,
                                                                                                                                                                                                                                                                VAULT_FORMAT_VERSION,
                                                                                                                                                                                                                                                                *out_alg,
                                                                                                                                                                                                                                                                *out_opslimit,
                                                                                                                                                                                                                                                                *out_memlimit,
                                                                                                                                                                                                                                                                out_salt,
                                                                                                                                                                                                                                                                verifier_aad,
                                                                                                                                                                                                                                                                &verifier_aad_len) &&
                                                                                                                                                                                                                                                                build_meta_aad(AAD_DOMAIN_DEK,
                                                                                                                                                                                                                                                                VAULT_FORMAT_VERSION,
                                                                                                                                                                                                                                                                *out_alg,
                                                                                                                                                                                                                                                                *out_opslimit,
                                                                                                                                                                                                                                                                *out_memlimit,
                                                                                                                                                                                                                                                                out_salt,
                                                                                                                                                                                                                                                                dek_aad,
                                                                                                                                                                                                                                                                &dek_aad_len)) {
                                                                                                                                                                                                                                                                if (crypto_encrypt(kek,
                                                                                                                                                                                                                                                                (const uint8_t *)CANARY_TEXT,
                                                                                                                                                                                                                                                                sizeof(CANARY_TEXT) - 1U,
                                                                                                                                                                                                                                                                verifier_aad,
                                                                                                                                                                                                                                                                verifier_aad_len,
                                                                                                                                                                                                                                                                out_verifier,
                                                                                                                                                                                                                                                                out_verifier_len) &&
                                                                                                                                                                                                                                                                crypto_encrypt(kek,
                                                                                                                                                                                                                                                                dek,
                                                                                                                                                                                                                                                                VAULT_KEY_LEN,
                                                                                                                                                                                                                                                                dek_aad,
                                                                                                                                                                                                                                                                dek_aad_len,
                                                                                                                                                                                                                                                                out_wrapped_dek,
                                                                                                                                                                                                                                                                out_wrapped_len) &&
                                                                                                                                                                                                                                                                *out_verifier_len <= (size_t)INT_MAX &&
                                                                                                                                                                                                                                                                *out_wrapped_len <= (size_t)INT_MAX) {
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                sodium_free(kek);
                                                                                                                                                                                                                                                                if (!ok) {
                                                                                                                                                                                                                                                                free(*out_verifier);
                                                                                                                                                                                                                                                                free(*out_wrapped_dek);
                                                                                                                                                                                                                                                                *out_verifier = NULL;
                                                                                                                                                                                                                                                                *out_wrapped_dek = NULL;
                                                                                                                                                                                                                                                                *out_verifier_len = 0;
                                                                                                                                                                                                                                                                *out_wrapped_len = 0;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_init_vault(sqlite3 *db,
                                                                                                                                                                                                                                                                const char *master_password,
                                                                                                                                                                                                                                                                uint8_t out_dek[VAULT_KEY_LEN]) {
                                                                                                                                                                                                                                                                if (!db || !master_password || !out_dek) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                randombytes_buf(out_dek, VAULT_KEY_LEN);

                                                                                                                                                                                                                                                                uint8_t salt[VAULT_SALT_LEN];
                                                                                                                                                                                                                                                                int alg = 0;
                                                                                                                                                                                                                                                                uint64_t opslimit = 0;
                                                                                                                                                                                                                                                                size_t memlimit = 0;
                                                                                                                                                                                                                                                                uint8_t *verifier = NULL;
                                                                                                                                                                                                                                                                size_t verifier_len = 0;
                                                                                                                                                                                                                                                                uint8_t *wrapped_dek = NULL;
                                                                                                                                                                                                                                                                size_t wrapped_len = 0;

                                                                                                                                                                                                                                                                if (!wrap_dek_for_password(master_password,
                                                                                                                                                                                                                                                                out_dek,
                                                                                                                                                                                                                                                                salt,
                                                                                                                                                                                                                                                                &alg,
                                                                                                                                                                                                                                                                &opslimit,
                                                                                                                                                                                                                                                                &memlimit,
                                                                                                                                                                                                                                                                &verifier,
                                                                                                                                                                                                                                                                &verifier_len,
                                                                                                                                                                                                                                                                &wrapped_dek,
                                                                                                                                                                                                                                                                &wrapped_len)) {
                                                                                                                                                                                                                                                                crypto_wipe(out_dek, VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                const char *sql =
                                                                                                                                                                                                                                                                "INSERT INTO meta (id, version, salt, kdf_alg, opslimit, memlimit, verifier, wrapped_dek) "
                                                                                                                                                                                                                                                                "VALUES (1, ?, ?, ?, ?, ?, ?, ?);";
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
                                                                                                                                                                                                                                                                ok = (sqlite3_bind_int(stmt, 1, VAULT_FORMAT_VERSION) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 2, salt, (int)VAULT_SALT_LEN, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int(stmt, 3, alg) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int64(stmt, 4, (sqlite3_int64)opslimit) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int64(stmt, 5, (sqlite3_int64)memlimit) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 6, verifier, (int)verifier_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 7, wrapped_dek, (int)wrapped_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(stmt) == SQLITE_DONE);
                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                free(verifier);
                                                                                                                                                                                                                                                                free(wrapped_dek);
                                                                                                                                                                                                                                                                if (!ok) {
                                                                                                                                                                                                                                                                crypto_wipe(out_dek, VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_unlock_vault(sqlite3 *db,
                                                                                                                                                                                                                                                                const char *master_password,
                                                                                                                                                                                                                                                                uint8_t out_dek[VAULT_KEY_LEN]) {
                                                                                                                                                                                                                                                                if (!db || !master_password || !out_dek) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                const char *sql =
                                                                                                                                                                                                                                                                "SELECT version, salt, kdf_alg, opslimit, memlimit, verifier, wrapped_dek "
                                                                                                                                                                                                                                                                "FROM meta WHERE id = 1;";
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_step(stmt) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                int version = sqlite3_column_int(stmt, 0);
                                                                                                                                                                                                                                                                const uint8_t *salt = sqlite3_column_blob(stmt, 1);
                                                                                                                                                                                                                                                                int salt_len = sqlite3_column_bytes(stmt, 1);
                                                                                                                                                                                                                                                                int alg = sqlite3_column_int(stmt, 2);
                                                                                                                                                                                                                                                                sqlite3_int64 ops_raw = sqlite3_column_int64(stmt, 3);
                                                                                                                                                                                                                                                                sqlite3_int64 mem_raw = sqlite3_column_int64(stmt, 4);
                                                                                                                                                                                                                                                                const uint8_t *verifier = sqlite3_column_blob(stmt, 5);
                                                                                                                                                                                                                                                                int verifier_len = sqlite3_column_bytes(stmt, 5);
                                                                                                                                                                                                                                                                const uint8_t *wrapped_dek = sqlite3_column_blob(stmt, 6);
                                                                                                                                                                                                                                                                int wrapped_len = sqlite3_column_bytes(stmt, 6);

                                                                                                                                                                                                                                                                bool params_valid = (version == VAULT_FORMAT_VERSION &&
                                                                                                                                                                                                                                                                salt != NULL && salt_len == (int)VAULT_SALT_LEN &&
                                                                                                                                                                                                                                                                verifier != NULL && verifier_len > 0 &&
                                                                                                                                                                                                                                                                wrapped_dek != NULL && wrapped_len > 0 &&
                                                                                                                                                                                                                                                                ops_raw > 0 && mem_raw > 0 &&
                                                                                                                                                                                                                                                                (uint64_t)mem_raw <= (uint64_t)SIZE_MAX &&
                                                                                                                                                                                                                                                                crypto_kdf_params_valid(alg, (uint64_t)ops_raw, (size_t)mem_raw));

                                                                                                                                                                                                                                                                if (params_valid) {
                                                                                                                                                                                                                                                                uint8_t *kek = sodium_malloc(VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                if (kek) {
                                                                                                                                                                                                                                                                uint64_t opslimit = (uint64_t)ops_raw;
                                                                                                                                                                                                                                                                size_t memlimit = (size_t)mem_raw;
                                                                                                                                                                                                                                                                uint8_t verifier_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                uint8_t dek_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                size_t verifier_aad_len = 0;
                                                                                                                                                                                                                                                                size_t dek_aad_len = 0;

                                                                                                                                                                                                                                                                if (crypto_derive_key(master_password, salt, opslimit, memlimit, alg, kek) &&
                                                                                                                                                                                                                                                                build_meta_aad(AAD_DOMAIN_VERIFIER,
                                                                                                                                                                                                                                                                version,
                                                                                                                                                                                                                                                                alg,
                                                                                                                                                                                                                                                                opslimit,
                                                                                                                                                                                                                                                                memlimit,
                                                                                                                                                                                                                                                                salt,
                                                                                                                                                                                                                                                                verifier_aad,
                                                                                                                                                                                                                                                                &verifier_aad_len) &&
                                                                                                                                                                                                                                                                build_meta_aad(AAD_DOMAIN_DEK,
                                                                                                                                                                                                                                                                version,
                                                                                                                                                                                                                                                                alg,
                                                                                                                                                                                                                                                                opslimit,
                                                                                                                                                                                                                                                                memlimit,
                                                                                                                                                                                                                                                                salt,
                                                                                                                                                                                                                                                                dek_aad,
                                                                                                                                                                                                                                                                &dek_aad_len)) {
                                                                                                                                                                                                                                                                uint8_t *dec_canary = NULL;
                                                                                                                                                                                                                                                                size_t dec_canary_len = 0;
                                                                                                                                                                                                                                                                if (crypto_decrypt(kek,
                                                                                                                                                                                                                                                                verifier,
                                                                                                                                                                                                                                                                (size_t)verifier_len,
                                                                                                                                                                                                                                                                verifier_aad,
                                                                                                                                                                                                                                                                verifier_aad_len,
                                                                                                                                                                                                                                                                &dec_canary,
                                                                                                                                                                                                                                                                &dec_canary_len)) {
                                                                                                                                                                                                                                                                size_t expected_len = sizeof(CANARY_TEXT) - 1U;
                                                                                                                                                                                                                                                                if (dec_canary_len == expected_len &&
                                                                                                                                                                                                                                                                sodium_memcmp(dec_canary, CANARY_TEXT, expected_len) == 0) {
                                                                                                                                                                                                                                                                uint8_t *dec_dek = NULL;
                                                                                                                                                                                                                                                                size_t dec_dek_len = 0;
                                                                                                                                                                                                                                                                if (crypto_decrypt(kek,
                                                                                                                                                                                                                                                                wrapped_dek,
                                                                                                                                                                                                                                                                (size_t)wrapped_len,
                                                                                                                                                                                                                                                                dek_aad,
                                                                                                                                                                                                                                                                dek_aad_len,
                                                                                                                                                                                                                                                                &dec_dek,
                                                                                                                                                                                                                                                                &dec_dek_len)) {
                                                                                                                                                                                                                                                                if (dec_dek_len == VAULT_KEY_LEN) {
                                                                                                                                                                                                                                                                memcpy(out_dek, dec_dek, VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sodium_free(dec_dek);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sodium_free(dec_canary);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sodium_free(kek);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                if (!ok) {
                                                                                                                                                                                                                                                                crypto_wipe(out_dek, VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_change_master_password(sqlite3 *db,
                                                                                                                                                                                                                                                                const char *old_password,
                                                                                                                                                                                                                                                                const char *new_password,
                                                                                                                                                                                                                                                                const uint8_t current_dek[VAULT_KEY_LEN]) {
                                                                                                                                                                                                                                                                if (!db || !old_password || !new_password || !current_dek) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                uint8_t *verified_dek = sodium_malloc(VAULT_KEY_LEN);
                                                                                                                                                                                                                                                                if (!verified_dek) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool verified = db_unlock_vault(db, old_password, verified_dek) &&
                                                                                                                                                                                                                                                                (sodium_memcmp(verified_dek, current_dek, VAULT_KEY_LEN) == 0);
                                                                                                                                                                                                                                                                sodium_free(verified_dek);
                                                                                                                                                                                                                                                                if (!verified) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                uint8_t salt[VAULT_SALT_LEN];
                                                                                                                                                                                                                                                                int alg = 0;
                                                                                                                                                                                                                                                                uint64_t opslimit = 0;
                                                                                                                                                                                                                                                                size_t memlimit = 0;
                                                                                                                                                                                                                                                                uint8_t *verifier = NULL;
                                                                                                                                                                                                                                                                size_t verifier_len = 0;
                                                                                                                                                                                                                                                                uint8_t *wrapped_dek = NULL;
                                                                                                                                                                                                                                                                size_t wrapped_len = 0;

                                                                                                                                                                                                                                                                if (!wrap_dek_for_password(new_password,
                                                                                                                                                                                                                                                                current_dek,
                                                                                                                                                                                                                                                                salt,
                                                                                                                                                                                                                                                                &alg,
                                                                                                                                                                                                                                                                &opslimit,
                                                                                                                                                                                                                                                                &memlimit,
                                                                                                                                                                                                                                                                &verifier,
                                                                                                                                                                                                                                                                &verifier_len,
                                                                                                                                                                                                                                                                &wrapped_dek,
                                                                                                                                                                                                                                                                &wrapped_len)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool nested_tx = false;
                                                                                                                                                                                                                                                                if (!tx_begin_immediate(db, "cpass_rekey", &nested_tx)) {
                                                                                                                                                                                                                                                                free(verifier);
                                                                                                                                                                                                                                                                free(wrapped_dek);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                const char *sql =
                                                                                                                                                                                                                                                                "UPDATE meta SET version = ?, salt = ?, kdf_alg = ?, opslimit = ?, "
                                                                                                                                                                                                                                                                "memlimit = ?, verifier = ?, wrapped_dek = ? WHERE id = 1;";
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = NULL;
                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
                                                                                                                                                                                                                                                                ok = (sqlite3_bind_int(stmt, 1, VAULT_FORMAT_VERSION) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 2, salt, (int)VAULT_SALT_LEN, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int(stmt, 3, alg) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int64(stmt, 4, (sqlite3_int64)opslimit) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int64(stmt, 5, (sqlite3_int64)memlimit) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 6, verifier, (int)verifier_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 7, wrapped_dek, (int)wrapped_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(stmt) == SQLITE_DONE &&
                                                                                                                                                                                                                                                                sqlite3_changes(db) == 1);
                                                                                                                                                                                                                                                                sqlite3_finalize(stmt);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                free(verifier);
                                                                                                                                                                                                                                                                free(wrapped_dek);

                                                                                                                                                                                                                                                                if (ok) {
                                                                                                                                                                                                                                                                if (!tx_commit(db, "cpass_rekey", nested_tx)) {
                                                                                                                                                                                                                                                                tx_rollback(db, "cpass_rekey", nested_tx);
                                                                                                                                                                                                                                                                ok = false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                tx_rollback(db, "cpass_rekey", nested_tx);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool encrypt_entry_blobs(const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                const VaultEntry *entry,
                                                                                                                                                                                                                                                                const uint8_t entry_uuid[ENTRY_UUID_LEN],
                                                                                                                                                                                                                                                                uint8_t **out_meta_blob,
                                                                                                                                                                                                                                                                size_t *out_meta_len,
                                                                                                                                                                                                                                                                uint8_t **out_sec_blob,
                                                                                                                                                                                                                                                                size_t *out_sec_len) {
                                                                                                                                                                                                                                                                *out_meta_blob = NULL;
                                                                                                                                                                                                                                                                *out_meta_len = 0;
                                                                                                                                                                                                                                                                *out_sec_blob = NULL;
                                                                                                                                                                                                                                                                *out_sec_len = 0;

                                                                                                                                                                                                                                                                EncryptScratch *scratch = sodium_malloc(sizeof(*scratch));
                                                                                                                                                                                                                                                                if (!scratch) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                size_t meta_pt_len = 0;
                                                                                                                                                                                                                                                                size_t sec_pt_len = 0;
                                                                                                                                                                                                                                                                uint8_t meta_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                uint8_t sec_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                size_t meta_aad_len = 0;
                                                                                                                                                                                                                                                                size_t sec_aad_len = 0;

                                                                                                                                                                                                                                                                if (pack_meta(entry, scratch->packed_meta, sizeof(scratch->packed_meta), &meta_pt_len) &&
                                                                                                                                                                                                                                                                pack_secret(entry, scratch->packed_sec, sizeof(scratch->packed_sec), &sec_pt_len) &&
                                                                                                                                                                                                                                                                build_entry_aad(AAD_DOMAIN_ENTRY_META, entry_uuid, meta_aad, &meta_aad_len) &&
                                                                                                                                                                                                                                                                build_entry_aad(AAD_DOMAIN_ENTRY_SEC, entry_uuid, sec_aad, &sec_aad_len) &&
                                                                                                                                                                                                                                                                crypto_encrypt(key,
                                                                                                                                                                                                                                                                scratch->packed_meta,
                                                                                                                                                                                                                                                                meta_pt_len,
                                                                                                                                                                                                                                                                meta_aad,
                                                                                                                                                                                                                                                                meta_aad_len,
                                                                                                                                                                                                                                                                out_meta_blob,
                                                                                                                                                                                                                                                                out_meta_len) &&
                                                                                                                                                                                                                                                                crypto_encrypt(key,
                                                                                                                                                                                                                                                                scratch->packed_sec,
                                                                                                                                                                                                                                                                sec_pt_len,
                                                                                                                                                                                                                                                                sec_aad,
                                                                                                                                                                                                                                                                sec_aad_len,
                                                                                                                                                                                                                                                                out_sec_blob,
                                                                                                                                                                                                                                                                out_sec_len) &&
                                                                                                                                                                                                                                                                *out_meta_len <= (size_t)INT_MAX &&
                                                                                                                                                                                                                                                                *out_sec_len <= (size_t)INT_MAX) {
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                sodium_free(scratch);
                                                                                                                                                                                                                                                                if (!ok) {
                                                                                                                                                                                                                                                                free(*out_meta_blob);
                                                                                                                                                                                                                                                                free(*out_sec_blob);
                                                                                                                                                                                                                                                                *out_meta_blob = NULL;
                                                                                                                                                                                                                                                                *out_sec_blob = NULL;
                                                                                                                                                                                                                                                                *out_meta_len = 0;
                                                                                                                                                                                                                                                                *out_sec_len = 0;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool decrypt_meta_blob_into(const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                int64_t id,
                                                                                                                                                                                                                                                                const uint8_t *entry_uuid,
                                                                                                                                                                                                                                                                int uuid_len,
                                                                                                                                                                                                                                                                const uint8_t *meta_blob,
                                                                                                                                                                                                                                                                int meta_len,
                                                                                                                                                                                                                                                                uint8_t *scratch_pt,
                                                                                                                                                                                                                                                                size_t scratch_cap,
                                                                                                                                                                                                                                                                VaultSummary *out_summary) {
                                                                                                                                                                                                                                                                if (!entry_uuid || uuid_len != (int)ENTRY_UUID_LEN) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                uint8_t aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                size_t aad_len = 0;
                                                                                                                                                                                                                                                                if (!build_entry_aad(AAD_DOMAIN_ENTRY_META, entry_uuid, aad, &aad_len)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                size_t pt_len = 0;
                                                                                                                                                                                                                                                                if (!decrypt_aead_into(key, meta_blob, meta_len, aad, aad_len, scratch_pt, scratch_cap, &pt_len)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = unpack_meta(scratch_pt, pt_len, id, out_summary);
                                                                                                                                                                                                                                                                crypto_wipe(scratch_pt, pt_len);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_add_entry(sqlite3 *db,
                                                                                                                                                                                                                                                                const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                const VaultEntry *entry,
                                                                                                                                                                                                                                                                int64_t *out_id) {
                                                                                                                                                                                                                                                                if (!db || !key || !entry) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (out_id) {
                                                                                                                                                                                                                                                                *out_id = 0;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                uint8_t entry_uuid[ENTRY_UUID_LEN];
                                                                                                                                                                                                                                                                randombytes_buf(entry_uuid, sizeof(entry_uuid));

                                                                                                                                                                                                                                                                uint8_t *meta_blob = NULL;
                                                                                                                                                                                                                                                                size_t meta_len = 0;
                                                                                                                                                                                                                                                                uint8_t *sec_blob = NULL;
                                                                                                                                                                                                                                                                size_t sec_len = 0;
                                                                                                                                                                                                                                                                if (!encrypt_entry_blobs(key, entry, entry_uuid, &meta_blob, &meta_len, &sec_blob, &sec_len)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                const char *sql =
                                                                                                                                                                                                                                                                "INSERT INTO entries (entry_uuid, meta_blob, secret_blob) VALUES (?, ?, ?);";
                                                                                                                                                                                                                                                                bool cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = db_stmt_acquire(db, STMT_ADD_ENTRY, sql, &cached);
                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (stmt) {
                                                                                                                                                                                                                                                                if (sqlite3_bind_blob(stmt, 1, entry_uuid, (int)ENTRY_UUID_LEN, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 2, meta_blob, (int)meta_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(stmt, 3, sec_blob, (int)sec_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(stmt) == SQLITE_DONE) {
                                                                                                                                                                                                                                                                sqlite3_int64 row_id = sqlite3_last_insert_rowid(db);
                                                                                                                                                                                                                                                                if (row_id > 0) {
                                                                                                                                                                                                                                                                if (out_id) {
                                                                                                                                                                                                                                                                *out_id = (int64_t)row_id;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                db_stmt_release(stmt, cached);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                free(meta_blob);
                                                                                                                                                                                                                                                                free(sec_blob);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                static bool grow_summary_list(VaultSummary **list, size_t *capacity, size_t count) {
                                                                                                                                                                                                                                                                size_t new_cap = (*capacity == 0) ? 16U : (*capacity * 2U);
                                                                                                                                                                                                                                                                if (new_cap <= *capacity || new_cap > SIZE_MAX / sizeof(VaultSummary)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                VaultSummary *next = calloc(new_cap, sizeof(VaultSummary));
                                                                                                                                                                                                                                                                if (!next) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                if (*list && count > 0) {
                                                                                                                                                                                                                                                                memcpy(next, *list, count * sizeof(VaultSummary));
                                                                                                                                                                                                                                                                crypto_wipe(*list, count * sizeof(VaultSummary));
                                                                                                                                                                                                                                                                free(*list);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                *list = next;
                                                                                                                                                                                                                                                                *capacity = new_cap;
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_list_entries(sqlite3 *db,
                                                                                                                                                                                                                                                                const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                const char *search_query,
                                                                                                                                                                                                                                                                VaultSummary **out_list,
                                                                                                                                                                                                                                                                size_t *out_count) {
                                                                                                                                                                                                                                                                if (!db || !key || !out_list || !out_count) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                *out_list = NULL;
                                                                                                                                                                                                                                                                *out_count = 0;

                                                                                                                                                                                                                                                                const char *sql = "SELECT id, entry_uuid, meta_blob FROM entries ORDER BY id ASC;";
                                                                                                                                                                                                                                                                bool cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = db_stmt_acquire(db, STMT_LIST_ENTRIES, sql, &cached);
                                                                                                                                                                                                                                                                if (!stmt) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                ListScratch *scratch = sodium_malloc(sizeof(*scratch));
                                                                                                                                                                                                                                                                if (!scratch) {
                                                                                                                                                                                                                                                                db_stmt_release(stmt, cached);
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memset(scratch, 0, sizeof(*scratch));

                                                                                                                                                                                                                                                                bool has_filter = (search_query && search_query[0] != '\0');
                                                                                                                                                                                                                                                                size_t capacity = 0;
                                                                                                                                                                                                                                                                size_t count = 0;
                                                                                                                                                                                                                                                                VaultSummary *list = NULL;

                                                                                                                                                                                                                                                                int rc;
                                                                                                                                                                                                                                                                while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                sqlite3_int64 row_id = sqlite3_column_int64(stmt, 0);
                                                                                                                                                                                                                                                                const uint8_t *entry_uuid = sqlite3_column_blob(stmt, 1);
                                                                                                                                                                                                                                                                int uuid_len = sqlite3_column_bytes(stmt, 1);
                                                                                                                                                                                                                                                                const uint8_t *meta_blob = sqlite3_column_blob(stmt, 2);
                                                                                                                                                                                                                                                                int meta_len = sqlite3_column_bytes(stmt, 2);

                                                                                                                                                                                                                                                                if (row_id <= 0) {
                                                                                                                                                                                                                                                                rc = SQLITE_CORRUPT;
                                                                                                                                                                                                                                                                break;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                if (!decrypt_meta_blob_into(key,
                                                                                                                                                                                                                                                                (int64_t)row_id,
                                                                                                                                                                                                                                                                entry_uuid,
                                                                                                                                                                                                                                                                uuid_len,
                                                                                                                                                                                                                                                                meta_blob,
                                                                                                                                                                                                                                                                meta_len,
                                                                                                                                                                                                                                                                scratch->pt,
                                                                                                                                                                                                                                                                sizeof(scratch->pt),
                                                                                                                                                                                                                                                                &scratch->summary)) {
                                                                                                                                                                                                                                                                rc = SQLITE_AUTH;
                                                                                                                                                                                                                                                                break;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool match = !has_filter ||
                                                                                                                                                                                                                                                                str_contains_ci(scratch->summary.title, search_query) ||
                                                                                                                                                                                                                                                                str_contains_ci(scratch->summary.username, search_query) ||
                                                                                                                                                                                                                                                                str_contains_ci(scratch->summary.url, search_query);

                                                                                                                                                                                                                                                                if (match) {
                                                                                                                                                                                                                                                                if (count == capacity && !grow_summary_list(&list, &capacity, count)) {
                                                                                                                                                                                                                                                                rc = SQLITE_NOMEM;
                                                                                                                                                                                                                                                                break;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memcpy(&list[count++], &scratch->summary, sizeof(VaultSummary));
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                crypto_wipe(&scratch->summary, sizeof(scratch->summary));
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                sodium_free(scratch);
                                                                                                                                                                                                                                                                db_stmt_release(stmt, cached);

                                                                                                                                                                                                                                                                if (rc != SQLITE_DONE) {
                                                                                                                                                                                                                                                                if (list) {
                                                                                                                                                                                                                                                                crypto_wipe(list, count * sizeof(VaultSummary));
                                                                                                                                                                                                                                                                free(list);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                if (count > 1) {
                                                                                                                                                                                                                                                                qsort(list, count, sizeof(VaultSummary), cmp_summary);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                *out_list = list;
                                                                                                                                                                                                                                                                *out_count = count;
                                                                                                                                                                                                                                                                return true;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_get_entry_summary(sqlite3 *db,
                                                                                                                                                                                                                                                                const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                int64_t id,
                                                                                                                                                                                                                                                                VaultSummary *out_summary) {
                                                                                                                                                                                                                                                                if (!db || !key || !out_summary || id <= 0) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memset(out_summary, 0, sizeof(*out_summary));

                                                                                                                                                                                                                                                                const char *sql = "SELECT id, entry_uuid, meta_blob FROM entries WHERE id = ?;";
                                                                                                                                                                                                                                                                bool cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = db_stmt_acquire(db, STMT_GET_SUMMARY, sql, &cached);
                                                                                                                                                                                                                                                                if (!stmt) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(stmt) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                sqlite3_int64 row_id = sqlite3_column_int64(stmt, 0);
                                                                                                                                                                                                                                                                const uint8_t *entry_uuid = sqlite3_column_blob(stmt, 1);
                                                                                                                                                                                                                                                                int uuid_len = sqlite3_column_bytes(stmt, 1);
                                                                                                                                                                                                                                                                const uint8_t *meta_blob = sqlite3_column_blob(stmt, 2);
                                                                                                                                                                                                                                                                int meta_len = sqlite3_column_bytes(stmt, 2);

                                                                                                                                                                                                                                                                if (row_id == (sqlite3_int64)id) {
                                                                                                                                                                                                                                                                uint8_t *scratch_pt = sodium_malloc(META_PACKED_MAX);
                                                                                                                                                                                                                                                                if (scratch_pt) {
                                                                                                                                                                                                                                                                ok = decrypt_meta_blob_into(key,
                                                                                                                                                                                                                                                                id,
                                                                                                                                                                                                                                                                entry_uuid,
                                                                                                                                                                                                                                                                uuid_len,
                                                                                                                                                                                                                                                                meta_blob,
                                                                                                                                                                                                                                                                meta_len,
                                                                                                                                                                                                                                                                scratch_pt,
                                                                                                                                                                                                                                                                META_PACKED_MAX,
                                                                                                                                                                                                                                                                out_summary);
                                                                                                                                                                                                                                                                sodium_free(scratch_pt);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                db_stmt_release(stmt, cached);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_get_entry(sqlite3 *db,
                                                                                                                                                                                                                                                                const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                int64_t id,
                                                                                                                                                                                                                                                                VaultEntry *out_entry) {
                                                                                                                                                                                                                                                                if (!db || !key || !out_entry || id <= 0) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                memset(out_entry, 0, sizeof(*out_entry));

                                                                                                                                                                                                                                                                const char *sql =
                                                                                                                                                                                                                                                                "SELECT id, entry_uuid, meta_blob, secret_blob FROM entries WHERE id = ?;";
                                                                                                                                                                                                                                                                bool cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = db_stmt_acquire(db, STMT_GET_ENTRY, sql, &cached);
                                                                                                                                                                                                                                                                if (!stmt) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = false;
                                                                                                                                                                                                                                                                if (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(stmt) == SQLITE_ROW) {
                                                                                                                                                                                                                                                                sqlite3_int64 row_id = sqlite3_column_int64(stmt, 0);
                                                                                                                                                                                                                                                                const uint8_t *entry_uuid = sqlite3_column_blob(stmt, 1);
                                                                                                                                                                                                                                                                int uuid_len = sqlite3_column_bytes(stmt, 1);
                                                                                                                                                                                                                                                                const uint8_t *meta_blob = sqlite3_column_blob(stmt, 2);
                                                                                                                                                                                                                                                                int meta_len = sqlite3_column_bytes(stmt, 2);
                                                                                                                                                                                                                                                                const uint8_t *sec_blob = sqlite3_column_blob(stmt, 3);
                                                                                                                                                                                                                                                                int sec_len = sqlite3_column_bytes(stmt, 3);

                                                                                                                                                                                                                                                                if (row_id == (sqlite3_int64)id &&
                                                                                                                                                                                                                                                                entry_uuid != NULL && uuid_len == (int)ENTRY_UUID_LEN &&
                                                                                                                                                                                                                                                                meta_blob != NULL && meta_len > 0 &&
                                                                                                                                                                                                                                                                sec_blob != NULL && sec_len > 0) {
                                                                                                                                                                                                                                                                uint8_t *scratch_pt = sodium_malloc(SECRET_PACKED_MAX);
                                                                                                                                                                                                                                                                if (scratch_pt) {
                                                                                                                                                                                                                                                                uint8_t meta_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                uint8_t sec_aad[AAD_MAX_LEN];
                                                                                                                                                                                                                                                                size_t meta_aad_len = 0;
                                                                                                                                                                                                                                                                size_t sec_aad_len = 0;
                                                                                                                                                                                                                                                                size_t meta_pt_len = 0;
                                                                                                                                                                                                                                                                size_t sec_pt_len = 0;

                                                                                                                                                                                                                                                                if (build_entry_aad(AAD_DOMAIN_ENTRY_META, entry_uuid, meta_aad, &meta_aad_len) &&
                                                                                                                                                                                                                                                                build_entry_aad(AAD_DOMAIN_ENTRY_SEC, entry_uuid, sec_aad, &sec_aad_len) &&
                                                                                                                                                                                                                                                                decrypt_aead_into(key,
                                                                                                                                                                                                                                                                meta_blob,
                                                                                                                                                                                                                                                                meta_len,
                                                                                                                                                                                                                                                                meta_aad,
                                                                                                                                                                                                                                                                meta_aad_len,
                                                                                                                                                                                                                                                                scratch_pt,
                                                                                                                                                                                                                                                                META_PACKED_MAX,
                                                                                                                                                                                                                                                                &meta_pt_len) &&
                                                                                                                                                                                                                                                                unpack_meta_fields(scratch_pt,
                                                                                                                                                                                                                                                                meta_pt_len,
                                                                                                                                                                                                                                                                out_entry->title,
                                                                                                                                                                                                                                                                sizeof(out_entry->title),
                                                                                                                                                                                                                                                                out_entry->username,
                                                                                                                                                                                                                                                                sizeof(out_entry->username),
                                                                                                                                                                                                                                                                out_entry->url,
                                                                                                                                                                                                                                                                sizeof(out_entry->url))) {
                                                                                                                                                                                                                                                                crypto_wipe(scratch_pt, meta_pt_len);
                                                                                                                                                                                                                                                                if (decrypt_aead_into(key,
                                                                                                                                                                                                                                                                sec_blob,
                                                                                                                                                                                                                                                                sec_len,
                                                                                                                                                                                                                                                                sec_aad,
                                                                                                                                                                                                                                                                sec_aad_len,
                                                                                                                                                                                                                                                                scratch_pt,
                                                                                                                                                                                                                                                                SECRET_PACKED_MAX,
                                                                                                                                                                                                                                                                &sec_pt_len) &&
                                                                                                                                                                                                                                                                unpack_secret(scratch_pt,
                                                                                                                                                                                                                                                                sec_pt_len,
                                                                                                                                                                                                                                                                out_entry->password,
                                                                                                                                                                                                                                                                sizeof(out_entry->password),
                                                                                                                                                                                                                                                                out_entry->notes,
                                                                                                                                                                                                                                                                sizeof(out_entry->notes),
                                                                                                                                                                                                                                                                out_entry->totp,
                                                                                                                                                                                                                                                                sizeof(out_entry->totp),
                                                                                                                                                                                                                                                                &out_entry->passkey)) {
                                                                                                                                                                                                                                                                out_entry->id = id;
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                crypto_wipe(scratch_pt, sec_pt_len);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                sodium_free(scratch_pt);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                db_stmt_release(stmt, cached);
                                                                                                                                                                                                                                                                if (!ok) {
                                                                                                                                                                                                                                                                crypto_wipe(out_entry, sizeof(*out_entry));
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_update_entry(sqlite3 *db,
                                                                                                                                                                                                                                                                const uint8_t key[VAULT_KEY_LEN],
                                                                                                                                                                                                                                                                const VaultEntry *entry,
                                                                                                                                                                                                                                                                bool *out_updated) {
                                                                                                                                                                                                                                                                if (!db || !key || !entry || !out_updated || entry->id <= 0) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                *out_updated = false;

                                                                                                                                                                                                                                                                bool nested_tx = false;
                                                                                                                                                                                                                                                                if (!tx_begin_immediate(db, "cpass_upd_entry", &nested_tx)) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                uint8_t entry_uuid[ENTRY_UUID_LEN];
                                                                                                                                                                                                                                                                bool found = false;
                                                                                                                                                                                                                                                                bool ok = false;

                                                                                                                                                                                                                                                                bool sel_cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *sel_stmt = db_stmt_acquire(
                                                                                                                                                                                                                                                                db,
                                                                                                                                                                                                                                                                STMT_SEL_UUID,
                                                                                                                                                                                                                                                                "SELECT entry_uuid FROM entries WHERE id = ?;",
                                                                                                                                                                                                                                                                &sel_cached);
                                                                                                                                                                                                                                                                if (sel_stmt) {
                                                                                                                                                                                                                                                                if (sqlite3_bind_int64(sel_stmt, 1, (sqlite3_int64)entry->id) == SQLITE_OK) {
                                                                                                                                                                                                                                                                int rc = sqlite3_step(sel_stmt);
                                                                                                                                                                                                                                                                if (rc == SQLITE_ROW) {
                                                                                                                                                                                                                                                                const uint8_t *uuid_blob = sqlite3_column_blob(sel_stmt, 0);
                                                                                                                                                                                                                                                                int uuid_len = sqlite3_column_bytes(sel_stmt, 0);
                                                                                                                                                                                                                                                                if (uuid_blob && uuid_len == (int)ENTRY_UUID_LEN) {
                                                                                                                                                                                                                                                                memcpy(entry_uuid, uuid_blob, ENTRY_UUID_LEN);
                                                                                                                                                                                                                                                                found = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else if (rc == SQLITE_DONE) {
                                                                                                                                                                                                                                                                ok = true; /* Entry does not exist; *out_updated stays false */
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                db_stmt_release(sel_stmt, sel_cached);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                if (found) {
                                                                                                                                                                                                                                                                uint8_t *meta_blob = NULL;
                                                                                                                                                                                                                                                                size_t meta_len = 0;
                                                                                                                                                                                                                                                                uint8_t *sec_blob = NULL;
                                                                                                                                                                                                                                                                size_t sec_len = 0;

                                                                                                                                                                                                                                                                if (encrypt_entry_blobs(key, entry, entry_uuid, &meta_blob, &meta_len, &sec_blob, &sec_len)) {
                                                                                                                                                                                                                                                                bool upd_cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *upd_stmt = db_stmt_acquire(
                                                                                                                                                                                                                                                                db,
                                                                                                                                                                                                                                                                STMT_UPD_ENTRY,
                                                                                                                                                                                                                                                                "UPDATE entries SET meta_blob = ?, secret_blob = ? WHERE id = ?;",
                                                                                                                                                                                                                                                                &upd_cached);
                                                                                                                                                                                                                                                                if (upd_stmt) {
                                                                                                                                                                                                                                                                if (sqlite3_bind_blob(upd_stmt, 1, meta_blob, (int)meta_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_blob(upd_stmt, 2, sec_blob, (int)sec_len, SQLITE_STATIC) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_bind_int64(upd_stmt, 3, (sqlite3_int64)entry->id) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(upd_stmt) == SQLITE_DONE &&
                                                                                                                                                                                                                                                                sqlite3_changes(db) == 1) {
                                                                                                                                                                                                                                                                *out_updated = true;
                                                                                                                                                                                                                                                                ok = true;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                db_stmt_release(upd_stmt, upd_cached);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                free(meta_blob);
                                                                                                                                                                                                                                                                free(sec_blob);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                if (ok) {
                                                                                                                                                                                                                                                                if (!tx_commit(db, "cpass_upd_entry", nested_tx)) {
                                                                                                                                                                                                                                                                tx_rollback(db, "cpass_upd_entry", nested_tx);
                                                                                                                                                                                                                                                                *out_updated = false;
                                                                                                                                                                                                                                                                ok = false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                } else {
                                                                                                                                                                                                                                                                tx_rollback(db, "cpass_upd_entry", nested_tx);
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool db_delete_entry(sqlite3 *db, int64_t id, bool *out_deleted) {
                                                                                                                                                                                                                                                                if (!db || !out_deleted || id <= 0) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                *out_deleted = false;

                                                                                                                                                                                                                                                                const char *sql = "DELETE FROM entries WHERE id = ?;";
                                                                                                                                                                                                                                                                bool cached = false;
                                                                                                                                                                                                                                                                sqlite3_stmt *stmt = db_stmt_acquire(db, STMT_DEL_ENTRY, sql, &cached);
                                                                                                                                                                                                                                                                if (!stmt) {
                                                                                                                                                                                                                                                                return false;
                                                                                                                                                                                                                                                                }

                                                                                                                                                                                                                                                                bool ok = (sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id) == SQLITE_OK &&
                                                                                                                                                                                                                                                                sqlite3_step(stmt) == SQLITE_DONE);
                                                                                                                                                                                                                                                                if (ok) {
                                                                                                                                                                                                                                                                *out_deleted = (sqlite3_changes(db) > 0);
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                                db_stmt_release(stmt, cached);
                                                                                                                                                                                                                                                                return ok;
                                                                                                                                                                                                                                                                }
