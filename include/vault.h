#ifndef VAULT_H
#define VAULT_H

#ifndef LOCKFAST_VERSION
#define LOCKFAST_VERSION "dev"
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_TITLE_LEN 128
#define MAX_USER_LEN  128
#define MAX_URL_LEN   256
#define MAX_PASS_LEN  256
#define MAX_NOTES_LEN 512
#define MAX_TOTP_LEN  256

#define MAX_PK_ID_LEN      256
#define MAX_PK_SHORT_LEN   64
#define MAX_PK_KEYVAL_LEN  2048
#define MAX_PK_FIELD_LEN   256
#define MAX_PK_COUNTER_LEN 32
#define MAX_PK_BOOL_LEN    16
#define MAX_PK_DATE_LEN    64

#define VAULT_PASSKEY_FIELD_COUNT 13U

typedef struct {
    bool present;
    char credential_id[MAX_PK_ID_LEN];
    char key_type[MAX_PK_SHORT_LEN];
    char key_algorithm[MAX_PK_SHORT_LEN];
    char key_curve[MAX_PK_SHORT_LEN];
    char key_value[MAX_PK_KEYVAL_LEN];
    char rp_id[MAX_PK_FIELD_LEN];
    char user_handle[MAX_PK_FIELD_LEN];
    char user_name[MAX_PK_FIELD_LEN];
    char counter[MAX_PK_COUNTER_LEN];
    char rp_name[MAX_PK_FIELD_LEN];
    char user_display_name[MAX_PK_FIELD_LEN];
    char discoverable[MAX_PK_BOOL_LEN];
    char creation_date[MAX_PK_DATE_LEN];
} VaultPasskey;

/* Full decrypted record: created only when inspecting, adding, or updating a single entry */
#define MAX_FOLDER_LEN     128
#define MAX_COLLECTION_LEN 256

typedef struct {
    int64_t      id;
    char         title[MAX_TITLE_LEN];
    char         username[MAX_USER_LEN];
    char         url[MAX_URL_LEN];
    char         folder[MAX_FOLDER_LEN];
    char         collection[MAX_COLLECTION_LEN];
    char         password[MAX_PASS_LEN];
    char         notes[MAX_NOTES_LEN];
    char         totp[MAX_TOTP_LEN];
    VaultPasskey passkey;
} VaultEntry;

/* Lightweight metadata row: keeps passwords out of RAM during list/search */
typedef struct {
    int64_t id;
    char    title[MAX_TITLE_LEN];
    char    username[MAX_USER_LEN];
    char    url[MAX_URL_LEN];
    char    folder[MAX_FOLDER_LEN];
    char    collection[MAX_COLLECTION_LEN];
} VaultSummary;

bool vault_passkey_is_valid(const VaultPasskey *pk);
bool vault_passkey_field_meta(size_t index, size_t *out_offset, size_t *out_cap);
void vault_passkey_format_summary(const VaultPasskey *pk, char *out, size_t cap);
bool vault_summary_is_valid(const VaultSummary *summary);
bool vault_entry_is_valid(const VaultEntry *entry);

bool vault_is_ascii_ctrl(char c);
bool vault_buf_has_ctrl(const char *buf, size_t len);
bool vault_str_has_ctrl(const char *s);
bool vault_utf8_next_cp(const char *s, size_t *offset, uint32_t *out_cp, bool *out_valid);
bool vault_is_disallowed_cp(uint32_t cp);
bool vault_parse_nonneg_int(const char *str, int max_val, int *out_val);
bool vault_parse_entry_id(const char *str, int64_t *out_id);

#endif /* VAULT_H */
