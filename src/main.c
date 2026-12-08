#define _POSIX_C_SOURCE 200809L

#include "crypto.h"
#include "db.h"
#include "vault.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <conio.h>
#else
#include <sys/resource.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#define VAULT_DB_PATH "vault.db"

typedef enum {
    INPUT_OK = 0,
    INPUT_EOF,
    INPUT_TOO_LONG,
    INPUT_INTERRUPTED,
    INPUT_ERROR
} InputStatus;

enum {
    SECRET_SLOT_MASTER_KEY = 0,
    SECRET_SLOT_PASS1,
    SECRET_SLOT_PASS2,
    SECRET_SLOT_ENTRY,
    SECRET_SLOT_GEN,
    SECRET_SLOT_COUNT
};

typedef struct {
    void * volatile ptr;
    volatile size_t len;
} SecretSlot;

static SecretSlot g_secret_slots[SECRET_SLOT_COUNT];
static volatile sig_atomic_t g_term_signal = 0;
static volatile sig_atomic_t g_in_critical_op = 0;
static volatile sig_atomic_t g_termios_active = 0;

#ifndef _WIN32
static struct termios g_saved_termios;
#endif

static void register_secret(size_t slot, void *ptr, size_t len) {
    if (slot >= SECRET_SLOT_COUNT) {
        return;
    }
    g_secret_slots[slot].len = len;
    atomic_signal_fence(memory_order_release);
    g_secret_slots[slot].ptr = ptr;
    atomic_signal_fence(memory_order_seq_cst);
}

static void unregister_secret(size_t slot) {
    if (slot >= SECRET_SLOT_COUNT) {
        return;
    }
    g_secret_slots[slot].ptr = NULL;
    atomic_signal_fence(memory_order_release);
    g_secret_slots[slot].len = 0;
    atomic_signal_fence(memory_order_seq_cst);
}

static void free_secret(size_t slot, void *ptr) {
    unregister_secret(slot);
    if (ptr) {
        sodium_free(ptr);
    }
}

static void async_wipe_bytes(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static void wipe_registered_secrets_async(void) {
    for (size_t i = 0; i < SECRET_SLOT_COUNT; i++) {
        void *p = g_secret_slots[i].ptr;
        atomic_signal_fence(memory_order_acquire);
        size_t len = g_secret_slots[i].len;
        if (p != NULL && len > 0) {
            async_wipe_bytes(p, len);
        }
    }
}

#ifndef _WIN32
static void handle_term_signal(int sig) {
    int saved_errno = errno;

    if (g_termios_active) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_saved_termios);
        g_termios_active = 0;
    }

    if (g_term_signal != 0) {
        wipe_registered_secrets_async();
        _exit(128 + sig);
    }

    g_term_signal = sig;
    if (!g_in_critical_op) {
        wipe_registered_secrets_async();
    }

    errno = saved_errno;
}

static bool install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_term_signal;
    sigfillset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so blocking read() wakes on signal */

    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGHUP, &sa, NULL) != 0) {
        return false;
    }
    return true;
}

static bool harden_process(void) {
    umask(0077);

    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        return false;
    }

#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return false;
    }
#endif

    return install_signal_handlers();
}
#else
static bool harden_process(void) {
    return true;
}
#endif

static bool begin_critical_op(void) {
    g_in_critical_op = 1;
    atomic_signal_fence(memory_order_seq_cst);
    if (g_term_signal != 0) {
        g_in_critical_op = 0;
        atomic_signal_fence(memory_order_seq_cst);
        return false;
    }
    return true;
}

static void end_critical_op(void) {
    atomic_signal_fence(memory_order_release);
    g_in_critical_op = 0;
    atomic_signal_fence(memory_order_seq_cst);
}

static InputStatus read_line(char *buf, size_t size) {
    if (!buf || size == 0) {
        return INPUT_ERROR;
    }
    buf[0] = '\0';

#ifdef _WIN32
    size_t idx = 0;
    bool overflow = false;
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {
        if (ch == '\0') {
            overflow = true;
            continue;
        }
        if (idx + 1 < size) {
            buf[idx++] = (char)ch;
        } else {
            overflow = true;
        }
    }
    if (ch == EOF && idx == 0 && !overflow) {
        return INPUT_EOF;
    }
    if (idx > 0 && buf[idx - 1] == '\r') {
        idx--;
    }
    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }
    buf[idx] = '\0';
    return INPUT_OK;
#else
    size_t idx = 0;
    bool overflow = false;
    bool has_nul = false;

    for (;;) {
        if (g_term_signal != 0) {
            crypto_wipe(buf, size);
            return INPUT_INTERRUPTED;
        }

        char ch = 0;
        ssize_t n = read(STDIN_FILENO, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_term_signal != 0) {
                    crypto_wipe(buf, size);
                    return INPUT_INTERRUPTED;
                }
                continue;
            }
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }

        if (n == 0) {
            if (idx == 0 && !overflow && !has_nul) {
                return INPUT_EOF;
            }
            break;
        }

        if (ch == '\n') {
            break;
        }

        if (ch == '\0') {
            has_nul = true;
            continue;
        }

        if (!overflow && idx + 1 < size) {
            buf[idx++] = ch;
        } else {
            overflow = true;
        }
    }

    if (idx > 0 && buf[idx - 1] == '\r') {
        idx--;
    }

    if (has_nul) {
        crypto_wipe(buf, size);
        return INPUT_ERROR;
    }

    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }

    buf[idx] = '\0';
    return INPUT_OK;
#endif
}

/* Cross-platform hidden password prompt (disables terminal echo, bypasses stdio buffers) */
static InputStatus read_password(const char *prompt, char *buf, size_t size) {
    if (!buf || size == 0) {
        return INPUT_ERROR;
    }
    buf[0] = '\0';

    printf("%s", prompt);
    fflush(stdout);

#ifdef _WIN32
    size_t idx = 0;
    bool overflow = false;
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n' && ch != EOF) {
        if (ch == 0 || ch == 0xE0) {
            (void)_getch();
            continue;
        }
        if ((ch == '\b' || ch == 127)) {
            if (idx > 0 && !overflow) {
                idx--;
            }
        } else if (ch >= 32) {
            if (idx + 1 < size) {
                buf[idx++] = (char)ch;
            } else {
                overflow = true;
            }
        }
    }
    printf("\n");
    if (ch == EOF && idx == 0 && !overflow) {
        return INPUT_EOF;
    }
    if (overflow) {
        crypto_wipe(buf, size);
        return INPUT_TOO_LONG;
    }
    buf[idx] = '\0';
    return INPUT_OK;
#else
    struct termios old_t, new_t;
    bool has_tty = (tcgetattr(STDIN_FILENO, &old_t) == 0);
    if (has_tty) {
        g_saved_termios = old_t;
        atomic_signal_fence(memory_order_release);
        g_termios_active = 1;
        atomic_signal_fence(memory_order_seq_cst);

        new_t = old_t;
        new_t.c_lflag &= ~(tcflag_t)ECHO;
        while (tcsetattr(STDIN_FILENO, TCSANOW, &new_t) != 0) {
            if (errno == EINTR) {
                if (g_term_signal != 0) {
                    g_termios_active = 0;
                    crypto_wipe(buf, size);
                    return INPUT_INTERRUPTED;
                }
                continue;
            }
            g_termios_active = 0;
            crypto_wipe(buf, size);
            return INPUT_ERROR;
        }
    }

    InputStatus status = read_line(buf, size);

    if (has_tty && g_termios_active) {
        while (tcsetattr(STDIN_FILENO, TCSANOW, &old_t) != 0 && errno == EINTR) {
        }
        g_termios_active = 0;
        atomic_signal_fence(memory_order_seq_cst);
    }

    printf("\n");
    return status;
#endif
}

static bool report_bad_input(InputStatus status, const char *label, size_t max_chars) {
    if (status == INPUT_EOF || status == INPUT_INTERRUPTED || status == INPUT_ERROR) {
        return false;
    }
    if (status == INPUT_TOO_LONG) {
        printf("%s too long (maximum %zu characters).\n", label, max_chars);
    }
    return true;
}

static bool parse_entry_id(const char *str, int *out_id) {
    if (!str || str[0] < '0' || str[0] > '9' || !out_id) {
        return false;
    }
    errno = 0;
    char *endptr = NULL;
    long val = strtol(str, &endptr, 10);
    if (errno != 0 || endptr == str || *endptr != '\0' || val <= 0 || val > INT_MAX) {
        return false;
    }
    *out_id = (int)val;
    return true;
}

static bool handle_add(sqlite3 *db, const uint8_t master_key[VAULT_KEY_LEN]) {
    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(entry, 0, sizeof(*entry));
    register_secret(SECRET_SLOT_ENTRY, entry, sizeof(*entry));

    bool keep_running = true;
    InputStatus st;

    printf("Title (e.g., GitHub): ");
    fflush(stdout);
    st = read_line(entry->title, sizeof(entry->title));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Title", sizeof(entry->title) - 1);
        goto cleanup;
    }
    if (entry->title[0] == '\0') {
        printf("Title cannot be empty.\n");
        goto cleanup;
    }

    printf("Username / Email: ");
    fflush(stdout);
    st = read_line(entry->username, sizeof(entry->username));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Username", sizeof(entry->username) - 1);
        goto cleanup;
    }

    printf("URL: ");
    fflush(stdout);
    st = read_line(entry->url, sizeof(entry->url));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "URL", sizeof(entry->url) - 1);
        goto cleanup;
    }

    char choice[8];
    printf("Generate strong random password? [Y/n]: ");
    fflush(stdout);
    st = read_line(choice, sizeof(choice));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Choice", sizeof(choice) - 1);
        goto cleanup;
    }

    if (choice[0] == 'n' || choice[0] == 'N') {
        st = read_password("Password: ", entry->password, sizeof(entry->password));
        if (st != INPUT_OK) {
            keep_running = report_bad_input(st, "Password", sizeof(entry->password) - 1);
            goto cleanup;
        }
    } else {
        crypto_generate_password(entry->password, 20);
        printf("Generated password: %s\n", entry->password);
    }

    printf("Notes (optional): ");
    fflush(stdout);
    st = read_line(entry->notes, sizeof(entry->notes));
    if (st != INPUT_OK) {
        keep_running = report_bad_input(st, "Notes", sizeof(entry->notes) - 1);
        goto cleanup;
    }

    if (!begin_critical_op()) {
        keep_running = false;
        goto cleanup;
    }
    bool saved = db_add_entry(db, master_key, entry);
    end_critical_op();

    if (saved) {
        printf("Saved '%s' to vault.\n", entry->title);
    } else {
        printf("Error: could not save entry.\n");
    }

    if (g_term_signal != 0) {
        keep_running = false;
    }

cleanup:
    free_secret(SECRET_SLOT_ENTRY, entry);
    return keep_running;
}

static bool handle_list(sqlite3 *db, const uint8_t master_key[VAULT_KEY_LEN], const char *filter) {
    VaultSummary *list = NULL;
    size_t count = 0;

    if (!begin_critical_op()) {
        return false;
    }
    bool ok = db_list_entries(db, master_key, filter, &list, &count);
    end_critical_op();

    if (!ok) {
        printf("Error reading vault entries.\n");
        return g_term_signal == 0;
    }

    if (count == 0) {
        printf("No entries found.\n");
        free(list);
        return g_term_signal == 0;
    }

    printf("\n%-5s | %-22s | %-24s | %s\n", "ID", "Title", "Username", "URL");
    printf("------+------------------------+--------------------------+--------------------\n");
    for (size_t i = 0; i < count; i++) {
        printf("%-5d | %-22.22s | %-24.24s | %s\n",
               list[i].id, list[i].title, list[i].username, list[i].url);
    }
    printf("\n");

    crypto_wipe(list, count * sizeof(VaultSummary));
    free(list);
    return g_term_signal == 0;
}

static bool handle_view(sqlite3 *db, const uint8_t master_key[VAULT_KEY_LEN]) {
    char id_buf[32];
    printf("Enter entry ID to decrypt: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1);
    }

    int id = 0;
    if (!parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    VaultEntry *entry = sodium_malloc(sizeof(*entry));
    if (!entry) {
        fprintf(stderr, "Error: out of locked memory.\n");
        return true;
    }
    memset(entry, 0, sizeof(*entry));
    register_secret(SECRET_SLOT_ENTRY, entry, sizeof(*entry));

    bool keep_running = true;
    if (!begin_critical_op()) {
        keep_running = false;
        goto cleanup;
    }
    bool ok = db_get_entry(db, master_key, id, entry);
    end_critical_op();

    if (g_term_signal != 0) {
        keep_running = false;
        goto cleanup;
    }

    if (!ok) {
        printf("Entry #%d not found or decryption failed.\n", id);
        goto cleanup;
    }

    printf("\n--- Entry #%d ---\n", entry->id);
    printf("Title:    %s\n", entry->title);
    printf("Username: %s\n", entry->username);
    printf("URL:      %s\n", entry->url);
    printf("Password: %s\n", entry->password);
    if (entry->notes[0] != '\0') {
        printf("Notes:    %s\n", entry->notes);
    }
    printf("----------------\n\n");

cleanup:
    free_secret(SECRET_SLOT_ENTRY, entry);
    return keep_running;
}

static bool handle_delete(sqlite3 *db) {
    char id_buf[32];
    printf("Enter entry ID to delete: ");
    fflush(stdout);
    InputStatus st = read_line(id_buf, sizeof(id_buf));
    if (st != INPUT_OK) {
        return report_bad_input(st, "Entry ID", sizeof(id_buf) - 1);
    }

    int id = 0;
    if (!parse_entry_id(id_buf, &id)) {
        printf("Invalid entry ID.\n");
        return true;
    }

    if (!begin_critical_op()) {
        return false;
    }
    bool deleted = false;
    bool ok = db_delete_entry(db, id, &deleted);
    end_critical_op();

    if (ok && deleted) {
        printf("Deleted entry #%d.\n", id);
    } else {
        printf("Entry #%d not found.\n", id);
    }
    return g_term_signal == 0;
}

int main(void) {
    if (!harden_process()) {
        fprintf(stderr, "Fatal: failed to apply process security hardening.\n");
        return 1;
    }

    if (!crypto_init()) {
        fprintf(stderr, "Fatal: failed to initialize libsodium.\n");
        return 1;
    }

    sqlite3 *db = NULL;
    if (!db_open(VAULT_DB_PATH, &db)) {
        fprintf(stderr, "Fatal: failed to open %s.\n", VAULT_DB_PATH);
        return 1;
    }

    bool initialized = false;
    if (!db_is_initialized(db, &initialized)) {
        fprintf(stderr, "Fatal: failed to inspect vault metadata.\n");
        db_close(db);
        return 1;
    }

    uint8_t *master_key = sodium_malloc(VAULT_KEY_LEN);
    char *pass1 = sodium_malloc(MAX_PASS_LEN);
    char *pass2 = sodium_malloc(MAX_PASS_LEN);
    if (!master_key || !pass1 || !pass2) {
        fprintf(stderr, "Fatal: failed to allocate locked memory.\n");
        free_secret(SECRET_SLOT_PASS2, pass2);
        free_secret(SECRET_SLOT_PASS1, pass1);
        free_secret(SECRET_SLOT_MASTER_KEY, master_key);
        db_close(db);
        return 1;
    }

    memset(master_key, 0, VAULT_KEY_LEN);
    memset(pass1, 0, MAX_PASS_LEN);
    memset(pass2, 0, MAX_PASS_LEN);

    register_secret(SECRET_SLOT_MASTER_KEY, master_key, VAULT_KEY_LEN);
    register_secret(SECRET_SLOT_PASS1, pass1, MAX_PASS_LEN);
    register_secret(SECRET_SLOT_PASS2, pass2, MAX_PASS_LEN);

    int exit_code = 0;

    if (!initialized) {
        printf("Creating new encrypted vault (%s)\n", VAULT_DB_PATH);
        InputStatus st1 = read_password("Set master password: ", pass1, MAX_PASS_LEN);
        if (st1 != INPUT_OK) {
            (void)report_bad_input(st1, "Master password", MAX_PASS_LEN - 1);
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }

        InputStatus st2 = read_password("Confirm master password: ", pass2, MAX_PASS_LEN);
        if (st2 != INPUT_OK) {
            (void)report_bad_input(st2, "Master password", MAX_PASS_LEN - 1);
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }

        if (pass1[0] == '\0' || strcmp(pass1, pass2) != 0) {
            printf("Passwords did not match or were empty.\n");
            exit_code = 1;
            goto shutdown;
        }

        free_secret(SECRET_SLOT_PASS2, pass2);
        pass2 = NULL;

        if (!begin_critical_op()) {
            exit_code = 128 + (int)g_term_signal;
            goto shutdown;
        }
        printf("Deriving master key with Argon2id...\n");
        bool ok = db_init_vault(db, pass1, master_key);
        end_critical_op();

        free_secret(SECRET_SLOT_PASS1, pass1);
        pass1 = NULL;

        if (!ok || g_term_signal != 0) {
            if (!ok) {
                fprintf(stderr, "Failed to initialize vault.\n");
            }
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }
        printf("Vault initialized and unlocked.\n");
    } else {
        free_secret(SECRET_SLOT_PASS2, pass2);
        pass2 = NULL;

        InputStatus st = read_password("Enter master password: ", pass1, MAX_PASS_LEN);
        if (st != INPUT_OK) {
            (void)report_bad_input(st, "Master password", MAX_PASS_LEN - 1);
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }

        if (!begin_critical_op()) {
            exit_code = 128 + (int)g_term_signal;
            goto shutdown;
        }
        printf("Unlocking vault...\n");
        bool ok = db_unlock_vault(db, pass1, master_key);
        end_critical_op();

        free_secret(SECRET_SLOT_PASS1, pass1);
        pass1 = NULL;

        if (!ok || g_term_signal != 0) {
            if (g_term_signal == 0) {
                printf("Access denied: wrong master password.\n");
            }
            exit_code = (g_term_signal != 0) ? (128 + (int)g_term_signal) : 1;
            goto shutdown;
        }
        printf("Vault unlocked.\n");
    }

    for (;;) {
        if (g_term_signal != 0) {
            break;
        }

        printf("\n[1] Add entry  [2] List all  [3] Search  [4] View/Decrypt  [5] Delete  [6] Gen password  [0] Lock & Exit\n> ");
        fflush(stdout);

        char cmd[16];
        InputStatus st = read_line(cmd, sizeof(cmd));
        if (st == INPUT_EOF) {
            printf("\n");
            break;
        }
        if (st == INPUT_INTERRUPTED || st == INPUT_ERROR) {
            break;
        }
        if (st == INPUT_TOO_LONG) {
            printf("Command too long.\n");
            continue;
        }

        if (strcmp(cmd, "1") == 0) {
            if (!handle_add(db, master_key)) {
                break;
            }
        } else if (strcmp(cmd, "2") == 0) {
            if (!handle_list(db, master_key, NULL)) {
                break;
            }
        } else if (strcmp(cmd, "3") == 0) {
            char query[128];
            printf("Search term: ");
            fflush(stdout);
            InputStatus qst = read_line(query, sizeof(query));
            if (qst == INPUT_EOF) {
                printf("\n");
                break;
            }
            if (qst == INPUT_INTERRUPTED || qst == INPUT_ERROR) {
                break;
            }
            if (qst == INPUT_TOO_LONG) {
                printf("Search term too long (maximum %zu characters).\n", sizeof(query) - 1);
                continue;
            }
            if (!handle_list(db, master_key, query)) {
                break;
            }
        } else if (strcmp(cmd, "4") == 0) {
            if (!handle_view(db, master_key)) {
                break;
            }
        } else if (strcmp(cmd, "5") == 0) {
            if (!handle_delete(db)) {
                break;
            }
        } else if (strcmp(cmd, "6") == 0) {
            char *gen = sodium_malloc(33);
            if (!gen) {
                fprintf(stderr, "Error: out of locked memory.\n");
                continue;
            }
            register_secret(SECRET_SLOT_GEN, gen, 33);
            crypto_generate_password(gen, 24);
            printf("Generated password: %s\n", gen);
            free_secret(SECRET_SLOT_GEN, gen);
        } else if (strcmp(cmd, "0") == 0) {
            break;
        } else {
            printf("Unknown option.\n");
        }
    }

shutdown:
    free_secret(SECRET_SLOT_PASS2, pass2);
    free_secret(SECRET_SLOT_PASS1, pass1);
    int sig = (int)g_term_signal;
    free_secret(SECRET_SLOT_MASTER_KEY, master_key);
    db_close(db);

    if (sig != 0) {
        printf("\nInterrupted; vault locked and memory wiped.\n");
        return 128 + sig;
    }

    if (exit_code == 0) {
        printf("Vault locked and memory wiped.\n");
    }
    return exit_code;
}
