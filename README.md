# cpass

A hardened, offline CLI password manager written in C11, backed by SQLite and libsodium.

## Architecture & Module Layout (v1.1)

`cpass` separates its UI-free core library from the CLI frontend:

- **Core library (`build/libcpass.a`):** Built from `src/crypto.c`, `src/db.c`, `src/clipboard.c`, `src/vault.c`, `src/totp.c`, and `src/transfer.c` (`build/debug/libcpass.a` in debug/sanitizer builds).
- **CLI frontend (`src/main.c`):** Handles argument/subcommand parsing, process/terminal/signal hardening, interactive prompts, and sanitized terminal rendering.

## Overview & Security Design (v3 Vault + v1.1 Features)

`cpass` uses a versioned v3 encrypted SQLite vault schema designed to keep secrets protected at rest, in memory, and in terminal output:

- **KEK / DEK Key Hierarchy:** On vault initialization, a random 32-byte Data Encryption Key (`DEK`) is generated and wrapped using an Argon2id (`crypto_pwhash_ALG_ARGON2ID13`) Key Encryption Key (`KEK`) derived from the master password (`VAULT_KDF_OPSLIMIT` = `MODERATE`, `VAULT_KDF_MEMLIMIT` = `MODERATE`). Vault unlocks validate KDF parameters within enforced bounds (`OPSLIMIT_INTERACTIVE`..`20`, `MEMLIMIT_INTERACTIVE`..`1 GiB`). Changing the master password only re-wraps the existing `DEK` under a fresh salt and `KEK`.
- **Authenticated Vault Metadata:** `meta.verifier` (`CPASS_VALID_VAULT_V3`) and `meta.wrapped_dek` are encrypted with XChaCha20-Poly1305 using domain-separated AAD (`CPASS_V3_VERIFIER` and `CPASS_V3_DEK`) that binds `version`, `kdf_alg`, `opslimit`, `memlimit`, and `salt`. Any tampering with KDF parameters or salt fails AEAD authentication.
- **Metadata / Secret Separation & Per-Entry UUID AAD:** Each row in `entries` stores a random 16-byte `entry_uuid` (`UNIQUE`) alongside separate `meta_blob` (`title`, `username`, `url`) and `secret_blob` (`password`, `notes`, optional `totp`) ciphertexts authenticated with distinct domain tags (`CPASS_V3_META` and `CPASS_V3_SECRET`) plus `entry_uuid`. Listing and searching decrypt only `meta_blob`, keeping passwords, notes, and TOTP secrets out of RAM.
- **TOTP 2FA (RFC 6238):** Built-in RFC 4648 Base32 decoding into `sodium_malloc()` locked memory (wiped immediately after HMAC computation), self-contained C11 SHA-1 / HMAC-SHA1, and libsodium streaming HMAC-SHA256 / HMAC-SHA512. Supports raw Base32 secrets and `otpauth://totp/...` URIs (`secret`, `digits` `6`/`8`, `period` `15..120`, `algorithm` `SHA1`/`SHA256`/`SHA512`). Stored strictly inside `secret_blob` as an optional 3rd length-prefixed field, maintaining full backward compatibility with existing 2-field v3 entries.
- **Encrypted `.cpass` Backups & Plaintext CSV Import:**
  - `.cpass` backups use a 52-byte header `[CPASSBK1 (8B) | version=1 (4B LE) | kdf_alg (4B LE) | opslimit (8B LE) | memlimit (8B LE) | salt (16B) | entry_count (4B LE)]` authenticated as AAD over a single Argon2id + XChaCha20-Poly1305 AEAD payload containing all entries (`title`, `username`, `url`, `password`, `notes`, `totp`). Exports open output paths with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`) to prevent symlink following or overwriting existing files. Imports validate header/KDF bounds and AEAD tags, run inside an atomic SQLite transaction, and skip exact `(title, username, url)` duplicates.
  - Plaintext CSV import uses a strict RFC 4180 parser (handling quoted fields, `""` escapes, CRLF/LF, and UTF-8 BOM stripping), auto-detects Bitwarden, Firefox, KeePassXC, and generic headers, falls back to URL hostname when title is empty, sanitizes control characters, wipes temporary entry buffers per row, commits atomically, and warns to securely delete the source CSV.
- **Locked & Read-Only Key Memory:** Master password buffers, `KEK`, `DEK`, Base32 key material, backup payloads, and decrypted entry structs are allocated with `sodium_malloc()`. Immediately after vault creation or unlock, the `DEK` page is locked read-only via `sodium_mprotect_readonly()` and unlocked with `sodium_mprotect_readwrite()` only when wiping/freeing on shutdown. `db_list_entries()` grows result arrays with a wipe-on-copy helper instead of `realloc()`.
- **Filesystem & SQLite Hardening:** Default vaults live inside a user-owned `0700` XDG directory (`$XDG_DATA_HOME/cpass` or `~/.local/share/cpass`). `db_open()` validates the parent directory (`O_DIRECTORY | O_NOFOLLOW`, owner UID match, non-world-writable), opens the vault via `openat(..., O_NOFOLLOW, 0600)`, enforces `0600` file permissions, sets `PRAGMA trusted_schema = OFF` and `PRAGMA secure_delete = ON`, and checks v3 schema compatibility *before* enabling `PRAGMA journal_mode = WAL` so older vaults are rejected without mutation. `db_close()` runs `sqlite3_wal_checkpoint_v2(..., SQLITE_CHECKPOINT_TRUNCATE)` to flush and truncate WAL frames before closing.
- **Process, Terminal & Signal Hardening:** Sets `umask(0077)`, disables core dumps (`RLIMIT_CORE = 0`, and `PR_SET_DUMPABLE = 0` on Linux), ignores `SIGPIPE`, and handles `SIGINT`/`SIGTERM`/`SIGHUP` via `sig_atomic_t` + a non-blocking self-pipe for clean exit and memory wiping. `read_password()` blocks termination signals with `sigprocmask()` around `tcsetattr()` transitions and unconditionally restores terminal `ECHO`. Terminal input rejects ASCII control characters, output sanitizes control characters, C1 codes, bidirectional overrides, and invalid UTF-8, and list columns align by display width (`wcwidth()`).
- **Idle Auto-Lock & Clipboard Auto-Clear:** Interactive input wraps `read()` in `poll()` using a `CLOCK_MONOTONIC` deadline (default `300` seconds) that locks the vault, wipes secrets, truncates WAL, and exits cleanly on timeout. Passwords and TOTP codes can be copied over a pipe to `wl-copy` (Wayland) or `xclip` (X11) without exposing them in terminal scrollback or process arguments, with a background timer clearing the clipboard after `30` seconds.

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

Optional clipboard utilities (for copying secrets without printing to terminal scrollback):

- **Wayland:** `wl-copy` (from `wl-clipboard`)
- **X11:** `xclip`

## Build, Install & Test

Build the static core library (`build/libcpass.a`) and hardened release binary (`cpass` with `-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`):

```sh
make
```

Build only the static core library (`build/libcpass.a`):

```sh
make lib
```

Build the sanitizer-instrumented debug binary (`cpass_debug` and `build/debug/libcpass.a` with `-g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer`):

```sh
make debug
```

Build and run the unit test suites (`build/test/test_vault` and `build/test/test_tui`, linked against `build/debug/libcpass.a` under ASan + UBSan):

```sh
make test
```

Build the optional zero-dependency TUI binary (`cpass-tui`, and `cpass-tui-debug` for sanitizer builds):

```sh
make tui
make tui-debug
```

Install and uninstall (`PREFIX` defaults to `$(HOME)/.local`, installing to `$(DESTDIR)$(PREFIX)/bin/`):

```sh
make install
make NATIVE=1 install install-tui
make uninstall
```

Remove all build artifacts:

```sh
make clean
```

## Usage

### Default Vault Location

When `--vault` is not specified, `cpass` stores the database at:

- `$XDG_DATA_HOME/cpass/vault.db` (if `XDG_DATA_HOME` is set to an absolute path)
- `~/.local/share/cpass/vault.db` (fallback using `HOME` or `passwd` home directory)

The `cpass` directory is enforced to mode `0700` and `vault.db` to mode `0600`.

### One-Shot CLI Subcommands

Bare `cpass [OPTIONS]` launches the interactive vault menu. The following one-shot subcommands provide fast scriptable and clipboard-first access:

```sh
cpass gen [length] [--reveal]             # Generate password (8..128, default 24; no vault needed)
cpass get <query> [--reveal]              # Match ID or title/username/URL; copy or print password
cpass totp <query> [--reveal]             # Match single entry; copy or print TOTP + remaining time
cpass export <file>                       # Prompt for backup passphrase and export encrypted .cpass
cpass import <file> [--format cpass|csv]  # Import encrypted .cpass backup or plaintext CSV
```

- By default, `gen`, `get`, and `totp` copy the secret to the clipboard with a 30-second auto-clear (`--reveal` prints to stdout instead).
- If `get` or `totp` matches multiple entries, `cpass` prints the matching summary table and exits non-zero.
- `import` auto-detects `.csv` files by extension (defaulting to `.cpass` otherwise) or honors `--format cpass|csv`.

### CLI Flags & Environment Variables

| Option / Variable | Description | Default |
| --- | --- | --- |
| `--vault <path>`, `--vault=<path>` | Override path to the SQLite vault file | `$XDG_DATA_HOME/cpass/vault.db` |
| `--timeout <seconds>`, `--timeout=<seconds>` | Idle auto-lock timeout in seconds (`0` disables, max `86400`) | `300` |
| `--reveal` | Print generated/fetched secret to stdout (`gen`, `get`, `totp`) | Copy to clipboard |
| `--format <cpass\|csv>`, `--format=<type>` | Specify import format (`import`) | Auto-detect (`.csv` -> CSV, else `.cpass`) |
| `-h`, `--help` | Show CLI usage and exit | — |
| `CPASS_TIMEOUT` | Environment fallback for `--timeout` (`0`..`86400`; overridden by `--timeout`) | `300` |

### Interactive Menu

New vaults require a master password of at least 8 characters. Existing vaults allow up to 3 unlock attempts before exiting. Once unlocked, `cpass` presents:

- `[1] Add` — Add a new entry (generates a 20-character random password by default or accepts a hidden custom password, plus optional hidden TOTP secret or `otpauth://` URI)
- `[2] List` — List all entries sorted case-insensitively by title (decrypts metadata only)
- `[3] Search` — Case-insensitive substring search across title, username, and URL (never decrypts secrets)
- `[4] View` — Decrypt an entry by ID, display live TOTP code + remaining seconds if configured, and copy password (`[c]`), copy TOTP (`[t]`), or reveal password (`[r]`)
- `[5] Edit` — Update an entry's metadata, password, notes, or TOTP (`[k]` keep, `[u]` update, `[c]` clear; re-encrypts with fresh nonces under the same `entry_uuid`)
- `[6] Delete` — Inspect the entry title and prompt `[y/N]` before deleting
- `[7] Gen password` — Generate a 24-character random password and copy or reveal it
- `[8] Change master password` — Verify the current master password and re-wrap the `DEK` under a new master password
- `[9] Export` — Export all entries into an encrypted `.cpass` backup with a confirmed backup password
- `[10] Import` — Import entries from an encrypted `.cpass` backup or plaintext CSV (Bitwarden, Firefox, KeePassXC, generic)
- `[0] Lock & Exit` — Wipe locked memory, truncate WAL, and exit

## Terminal UI (`cpass-tui`)

`cpass-tui` is an optional full-screen raw ANSI/VT100 frontend linked directly against `build/libcpass.a`. It accepts `--vault <path>`, `--timeout <seconds>` (fallback `CPASS_TIMEOUT`, default `300`), and `-h`/`--help`.

### Build & Install

```sh
make tui
make NATIVE=1 install install-tui
```

### Keybindings

| Key | Mode / Action |
| --- | --- |
| `j` / `Down`, `k` / `Up` | Move selection down / up |
| `g` / `Home`, `G` / `End` | Jump to first / last entry |
| `Ctrl+D` / `Ctrl+U`, `PgDn` / `PgUp` | Half-page / full-page scroll |
| `/` | Focus live case-insensitive filter (`Backspace`, `Ctrl+U`, `Enter`/`Esc` to nav, second `Esc` clears) |
| `Enter` / `l` / `Right` | Decrypt and inspect selected entry (with live TOTP countdown) |
| `h` / `Left` / `Esc` | Close inspected entry and wipe plaintext from RAM |
| `r` | Toggle password reveal in inspection view |
| `y` / `u` / `t` | Copy password / username / TOTP to clipboard (`30s` auto-clear) |
| `a` | Add entry modal (`Tab`/`Down`, `Shift+Tab`/`Up`, `Ctrl+G` gen 24-char pw, `Ctrl+R` mask, `Ctrl+S` save, `Esc` cancel) |
| `e` | Edit selected entry modal |
| `d` | Delete selected entry confirmation (`y`/`Y` confirms; any other key cancels) |
| `p` | Generate 24-char random password and copy to clipboard |
| `L` | Lock vault, wipe in-memory cache, and return to unlock prompt |
| `Ctrl+L` | Force full screen redraw |
| `q` / `Ctrl+C` | Lock vault, wipe memory, restore terminal, and exit |

### TUI Security Guarantees

- **Zero External UI Dependencies:** Built strictly on POSIX `termios`/`poll`/raw ANSI escapes with no `ncurses` or external UI libraries; untrusted vault strings are sanitized (`vault_utf8_next_cp()`, `vault_is_disallowed_cp()`, `wcwidth()`) to neutralize escape sequences, C1 controls, and BiDi overrides.
- **Locked Memory (`sodium_malloc`):** Master password prompts, the on-demand `VaultEntry` inspection buffer, add/edit modal form buffers, and quick-generated passwords live in `sodium_malloc()` pages and are wiped immediately on submit, cancel, navigation, lock, signal, or timeout.
- **Flicker-Free Single-Syscall Rendering (DEC 2026):** Frames assemble in a preallocated 64 KiB `FrameBuf` bracketed with DEC Mode 2026 synchronized updates (`\x1b[?2026h` ... `\x1b[?2026l`), flushed atomically, and wiped after each write.
- **Idle Auto-Lock & Zero-Idle-CPU Polling:** `poll()` sleeps for `session_remaining_ms()` (or 1 s intervals only while a live TOTP code is visible) and immediately locks the vault, restores the terminal, and wipes memory on expiry or `SIGINT`/`SIGTERM`/`SIGHUP`.

## License

Released under the [MIT License](LICENSE).
