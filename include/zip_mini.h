#ifndef ZIP_MINI_H
#define ZIP_MINI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZIP_MINI_MAX_OUT_LEN (32U * 1024U * 1024U)

/* IEEE 802.3 CRC-32 */
uint32_t zip_crc32(const uint8_t *data, size_t len);

/*
 * Pure-C11 RFC 1951 raw DEFLATE inflate (block types 0, 1, 2).
 * Allocates NUL-terminated *out_buf via sodium_malloc() capped at max_out_len
 * (must be <= ZIP_MINI_MAX_OUT_LEN). Caller frees *out_buf with lockfast_secret_free().
 */
bool zip_inflate_raw(const uint8_t *src,
                     size_t src_len,
                     size_t max_out_len,
                     uint8_t **out_buf,
                     size_t *out_len,
                     char *err_buf,
                     size_t err_cap);

/*
 * Scans ZIP Central Directory without extracting or inflating to check whether
 * an entry matches exact target_name or optional suffix_fallback (e.g. "/data.pgp").
 */
bool zip_has_entry(const uint8_t *zip_buf,
                   size_t zip_len,
                   const char *target_name,
                   const char *suffix_fallback);

/*
 * Extracts target_name (with fallback suffix /data.json|data.json or
 * /data.pgp|data.pgp when matching Proton Pass archives) from a ZIP archive in
 * memory (STORE or DEFLATE).
 * Allocates NUL-terminated *out_buf via sodium_malloc().
 * Caller frees *out_buf with lockfast_secret_free().
 */
bool zip_extract_file_locked(const uint8_t *zip_buf,
                             size_t zip_len,
                             const char *target_name,
                             uint8_t **out_buf,
                             size_t *out_len,
                             char *err_buf,
                             size_t err_cap);

/*
 * Writes a single-entry standard ZIP (method 0 STORE, CRC-32, DOS timestamp)
 * directly to out_path opened with O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW (0600).
 * Unlinks out_path on any write error.
 */
bool zip_write_single_store_file(const char *out_path,
                                 const char *entry_name,
                                 const uint8_t *data,
                                 size_t data_len,
                                 char *err_buf,
                                 size_t err_cap);

#endif /* ZIP_MINI_H */
