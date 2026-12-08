#ifndef VAULT_H
#define VAULT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_TITLE_LEN 128
#define MAX_USER_LEN  128
#define MAX_URL_LEN   256
#define MAX_PASS_LEN  256
#define MAX_NOTES_LEN 512
#define MAX_TOTP_LEN  256

/* Full decrypted record: created only when inspecting, adding, or updating a single entry */
typedef struct {
    int64_t id;
    char    title[MAX_TITLE_LEN];
    char    username[MAX_USER_LEN];
    char    url[MAX_URL_LEN];
    char    password[MAX_PASS_LEN];
    char    notes[MAX_NOTES_LEN];
    char    totp[MAX_TOTP_LEN];
} VaultEntry;

/* Lightweight metadata row: keeps passwords out of RAM during list/search */
typedef struct {
    int64_t id;
    char    title[MAX_TITLE_LEN];
    char    username[MAX_USER_LEN];
    char    url[MAX_URL_LEN];
} VaultSummary;

bool vault_is_ascii_ctrl(char c);
bool vault_buf_has_ctrl(const char *buf, size_t len);
bool vault_str_has_ctrl(const char *s);
bool vault_utf8_next_cp(const char *s, size_t *offset, uint32_t *out_cp, bool *out_valid);
bool vault_is_disallowed_cp(uint32_t cp);
bool vault_parse_nonneg_int(const char *str, int max_val, int *out_val);
bool vault_parse_entry_id(const char *str, int64_t *out_id);

#endif /* VAULT_H */
