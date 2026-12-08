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

/* Full decrypted record: created only when inspecting, adding, or updating a single entry */
typedef struct {
    int64_t id;
    char    title[MAX_TITLE_LEN];
    char    username[MAX_USER_LEN];
    char    url[MAX_URL_LEN];
    char    password[MAX_PASS_LEN];
    char    notes[MAX_NOTES_LEN];
} VaultEntry;

/* Lightweight metadata row: keeps passwords out of RAM during list/search */
typedef struct {
    int64_t id;
    char    title[MAX_TITLE_LEN];
    char    username[MAX_USER_LEN];
    char    url[MAX_URL_LEN];
} VaultSummary;

#endif /* VAULT_H */
