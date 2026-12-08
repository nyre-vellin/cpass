# cpass

A hardened, offline CLI password manager written in C11, backed by SQLite and libsodium.

## Overview & Security Design (v3)

`cpass` uses a versioned v3 encrypted SQLite vault schema designed to keep secrets protected at rest, in memory, and in terminal output:

- **KEK / DEK Key Hierarchy:** On vault initialization, a random 32-byte Data Encryption Key (`DEK`) is generated and wrapped using an Argon2id (`crypto_pwhash_ALG_ARGON2ID13`) Key Encryption Key (`KEK`) derived from the master password (`VAULT_KDF_OPSLIMIT` = `MODERATE`, `VAULT_KDF_MEMLIMIT` = `MODERATE`). Vault unlocks validate KDF parameters within enforced bounds (`OPSLIMIT_INTERACTIVE`..`20`, `MEMLIMIT_INTERACTIVE`..`1 GiB`). Changing the master password only re-wraps the existing `DEK` under a fresh salt and `KEK`.
- **Authenticated Vault Metadata:** `meta.verifier` (`CPASS_VALID_VAULT_V3`) and `meta.wrapped_dek` are encrypted with XChaCha20-Poly1305 using domain-separated AAD (`CPASS_V3_VERIFIER` and `CPASS_V3_DEK`) that binds `version`, `kdf_alg`, `opslimit`, `memlimit`, and `salt`. Any tampering with KDF parameters or salt fails AEAD authentication.
- **Metadata / Secret Separation & Per-Entry UUID AAD:** Each row in `entries` stores a random 16-byte `entry_uuid` (`UNIQUE`) alongside separate `meta_blob` (`title`, `username`, `url`) and `secret_blob` (`password`, `notes`) ciphertexts authenticated with distinct domain tags (`CPASS_V3_META` and `CPASS_V3_SECRET`) plus `entry_uuid`. Listing and searching decrypt only `meta_blob`, keeping passwords and notes out of RAM.
- **Locked & Read-Only Key Memory:** Master password buffers, `KEK`, `DEK`, and decrypted entry structs are allocated with `sodium_malloc()`. Immediately after vault creation or unlock, the `DEK` page is locked read-only via `sodium_mprotect_readonly()` and unlocked with `sodium_mprotect_readwrite()` only when wiping/freeing on shutdown. `db_list_entries()` grows result arrays with a wipe-on-copy helper instead of `realloc()`.
- **Filesystem & SQLite Hardening:** Default vaults live inside a user-owned `0700` XDG directory (`$XDG_DATA_HOME/cpass` or `~/.local/share/cpass`). `db_open()` validates the parent directory (`O_DIRECTORY | O_NOFOLLOW`, owner UID match, non-world-writable), opens the vault via `openat(..., O_NOFOLLOW, 0600)`, enforces `0600` file permissions, sets `PRAGMA trusted_schema = OFF` and `PRAGMA secure_delete = ON`, and checks v3 schema compatibility *before* enabling `PRAGMA journal_mode = WAL` so older vaults are rejected without mutation. `db_close()` runs `sqlite3_wal_checkpoint_v2(..., SQLITE_CHECKPOINT_TRUNCATE)` to flush and truncate WAL frames before closing.
- **Process, Terminal & Signal Hardening:** Sets `umask(0077)`, disables core dumps (`RLIMIT_CORE = 0`, and `PR_SET_DUMPABLE = 0` on Linux), ignores `SIGPIPE`, and handles `SIGINT`/`SIGTERM`/`SIGHUP` via `sig_atomic_t` + a non-blocking self-pipe for clean exit and memory wiping. `read_password()` blocks termination signals with `sigprocmask()` around `tcsetattr()` transitions and unconditionally restores terminal `ECHO`. Terminal input rejects ASCII control characters, output sanitizes control characters, C1 codes, bidirectional overrides, and invalid UTF-8, and list columns align by display width (`wcwidth()`).
- **Idle Auto-Lock & Clipboard Auto-Clear:** Interactive input wraps `read()` in `poll()` using a `CLOCK_MONOTONIC` deadline (default `300` seconds) that locks the vault, wipes secrets, truncates WAL, and exits cleanly on timeout. Passwords can be copied over a pipe to `wl-copy` (Wayland) or `xclip` (X11) without exposing them in terminal scrollback or process arguments, with a background timer clearing the clipboard after `30` seconds.

## Dependencies

Required build and runtime dependencies:

- `gcc` or `clang` (C11)
- `make`
- `libsodium`
- `sqlite3`

**Fedora:**

```sh
sudo dnf install gcc make libsodium-devel sqlite-devel
```

**Debian / Ubuntu:**

```sh
sudo apt-get update && sudo apt-get install -y gcc make libsodium-dev libsqlite3-dev
```

Optional clipboard utilities (for copying passwords without printing to terminal scrollback):

- **Wayland:** `wl-copy` (from `wl-clipboard`)
- **X11:** `xclip`

## Build, Install & Test

Build the hardened release binary (`cpass` with `-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`):

```sh
make
```

Build the sanitizer-instrumented debug binary (`cpass_debug` with `-g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer`):

```sh
make debug
```

Build and run the unit test suite (`build/test/test_vault` under ASan + UBSan):

```sh
make test
```

Install and uninstall (`PREFIX` defaults to `$(HOME)/.local`, installing to `$(DESTDIR)$(PREFIX)/bin/cpass`):

```sh
make install
make uninstall
```

Remove all build artifacts:

```sh
make clean
```

## Usage

Run `cpass`:

```sh
cpass [OPTIONS]
```

### Default Vault Location

When `--vault` is not specified, `cpass` stores the database at:

- `$XDG_DATA_HOME/cpass/vault.db` (if `XDG_DATA_HOME` is set to an absolute path)
- `~/.local/share/cpass/vault.db` (fallback using `HOME` or `passwd` home directory)

The `cpass` directory is enforced to mode `0700` and `vault.db` to mode `0600`.

### CLI Flags & Environment Variables

| Option / Variable | Description | Default |
| --- | --- | --- |
| `--vault <path>`, `--vault=<path>` | Override path to the SQLite vault file | `$XDG_DATA_HOME/cpass/vault.db` |
| `--timeout <seconds>`, `--timeout=<seconds>` | Idle auto-lock timeout in seconds (`0` disables, max `86400`) | `300` |
| `-h`, `--help` | Show CLI usage and exit | — |
| `CPASS_TIMEOUT` | Environment fallback for `--timeout` (`0`..`86400`; overridden by `--timeout`) | `300` |

### Interactive Menu

New vaults require a master password of at least 8 characters. Existing vaults allow up to 3 unlock attempts before exiting. Once unlocked, `cpass` presents:

- `[1] Add` — Add a new entry (generates a 20-character random password by default or accepts a hidden custom password)
- `[2] List` — List all entries sorted case-insensitively by title (decrypts metadata only)
- `[3] Search` — Case-insensitive substring search across title, username, and URL (never decrypts passwords or notes)
- `[4] View` — Decrypt an entry by ID and copy its password to clipboard (with 30s auto-clear) or reveal it on screen
- `[5] Edit` — Update an entry's metadata, password, or notes (re-encrypts with fresh nonces under the same `entry_uuid`)
- `[6] Delete` — Inspect the entry title and prompt `[y/N]` before deleting
- `[7] Gen password` — Generate a 24-character random password and copy or reveal it
- `[8] Change master password` — Verify the current master password and re-wrap the `DEK` under a new master password
- `[0] Lock & Exit` — Wipe locked memory, truncate WAL, and exit

## License

Released under the [MIT License](LICENSE).
