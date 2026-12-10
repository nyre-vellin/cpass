# lockfast

A hardened, offline CLI password manager written in C11, backed by SQLite and libsodium.

## Download Prebuilt Binaries (Linux)

Zero-dependency static musl builds for Linux (`x86_64` and `aarch64`) are published on the [GitHub Releases](https://github.com/nyre-vellin/lockfast/releases) page.

### Quick Install (Linux x86_64 / aarch64, SHA-256 verified)

```bash
curl -fsSL https://raw.githubusercontent.com/nyre-vellin/lockfast/main/scripts/install.sh | sh
```

`scripts/install.sh` resolves the latest release tag via redirect, downloads the architecture-matched archive and `SHA256SUMS.txt`, and **verifies the exact SHA-256 checksum before extracting anything** (exiting non-zero without running `tar` on mismatch). Optional flags can be passed after `sh -s --` (or via `LOCKFAST_VERSION`, `LOCKFAST_PREFIX`, `LOCKFAST_REPO`, `LOCKFAST_BASE_URL`):

```bash
curl -fsSL https://raw.githubusercontent.com/nyre-vellin/lockfast/main/scripts/install.sh | \
  sh -s -- --version v2.7.1 --prefix "$HOME/.local" --verify-attestation
```

### Manual Download & Verification

If you prefer to download and inspect the archive yourself instead of piping `curl` to `sh`:

1. **Download** `lockfast-<version>-linux-x86_64-static.tar.gz` (or `lockfast-<version>-linux-aarch64-static.tar.gz`) and `SHA256SUMS.txt` from the release assets.
2. **Verify** the archive checksum (and optionally the GitHub build provenance attestation):

   ```sh
   sha256sum -c SHA256SUMS.txt
   # If you downloaded only one architecture tarball:
   # sha256sum --ignore-missing -c SHA256SUMS.txt

   # Optional: verify GitHub build provenance attestation (requires GitHub CLI)
   gh attestation verify lockfast-<version>-linux-x86_64-static.tar.gz --repo nyre-vellin/lockfast
   ```

3. **Extract and install** (installs `lockfast`, `lockfast-tui`, and `lockfast-agent` into `~/.local/bin` and the optional user systemd unit, or accepts `--prefix <dir>` / `--uninstall`):

   ```sh
   tar -xzf lockfast-<version>-linux-x86_64-static.tar.gz
   cd lockfast-<version>-linux-x86_64
   ./install.sh
   lockfast --version
   ```

   You can also skip installation and execute `./bin/lockfast`, `./bin/lockfast-tui`, or `./bin/lockfast-agent` directly from the extracted directory with zero shared-library dependencies.

### Fedora RPM

Build a local `.rpm` from [packaging/rpm/lockfast.spec](packaging/rpm/lockfast.spec) (requires `rpm-build`, `rpmdevtools`, `gcc`, `make`, `libsodium-devel`, `sqlite-devel`, and `systemd-rpm-macros`):

```sh
mkdir -p ~/rpmbuild/SOURCES
spectool -g -C ~/rpmbuild/SOURCES packaging/rpm/lockfast.spec
rpmbuild -ba packaging/rpm/lockfast.spec
```

You can also import [packaging/rpm/lockfast.spec](packaging/rpm/lockfast.spec) directly into Fedora COPR (SCM or Upload Spec build) to distribute `lockfast` via `dnf copr enable`.

## Architecture & Module Layout

`lockfast` separates its UI-free core library from its CLI, TUI, and key-caching agent frontends:

- **Core library (`build/liblockfast.a`):** Built from `src/crypto.c`, `src/bw_crypto.c`, `src/pgp_sym.c`, `src/proton_crypto.c`, `src/zip_mini.c`, `src/sss.c`, `src/db.c`, `src/clipboard.c`, `src/vault.c`, `src/totp.c`, `src/transfer.c`, `src/transfer_json.c`, `src/transfer_proton.c`, `src/runtime.c`, `src/sandbox.c`, `src/session.c`, and `src/agent_client.c` (`build/debug/liblockfast.a` in debug/sanitizer builds).
- **CLI frontend (`src/main.c`):** Handles argument/subcommand parsing, process/terminal/signal hardening, interactive prompts, and sanitized terminal rendering.
- **Terminal UI (`tui/`):** Optional zero-dependency raw ANSI/VT100 frontend (`lockfast-tui`).
- **Key-caching agent (`agent/agent_main.c`):** Optional Unix-domain-socket DEK cache daemon (`lockfast-agent`).

## Overview & Security Design (v3 Vault + v1.1 Features)

`lockfast` uses a versioned v3 encrypted SQLite vault schema designed to keep secrets protected at rest, in memory, and in terminal output:

- **KEK / DEK Key Hierarchy:** On vault initialization, a random 32-byte Data Encryption Key (`DEK`) is generated and wrapped using an Argon2id (`crypto_pwhash_ALG_ARGON2ID13`) Key Encryption Key (`KEK`) derived from the master password (`VAULT_KDF_OPSLIMIT` = `MODERATE`, `VAULT_KDF_MEMLIMIT` = `MODERATE`). Vault unlocks validate KDF parameters within enforced bounds (`OPSLIMIT_INTERACTIVE`..`20`, `MEMLIMIT_INTERACTIVE`..`1 GiB`). Changing the master password only re-wraps the existing `DEK` under a fresh salt and `KEK`.
- **Authenticated Vault Metadata:** `meta.verifier` (`LOCKFAST_VALID_VAULT_V3`) and `meta.wrapped_dek` are encrypted with XChaCha20-Poly1305 using domain-separated AAD (`LOCKFAST_V3_VERIFIER` and `LOCKFAST_V3_DEK`) that binds `version`, `kdf_alg`, `opslimit`, `memlimit`, and `salt`. Any tampering with KDF parameters or salt fails AEAD authentication.
- **Metadata / Secret Separation & Per-Entry UUID AAD:** Each row in `entries` stores a random 16-byte `entry_uuid` (`UNIQUE`) alongside separate `meta_blob` (`title`, `username`, `url`, optional `folder` and `collection`; compact 3-field wire layout preserved when both are empty) and `secret_blob` (`password`, `notes`, optional `totp`, optional `passkey` sub-blob) ciphertexts authenticated with distinct domain tags (`LOCKFAST_V3_META` and `LOCKFAST_V3_SECRET`) plus `entry_uuid`. Listing and searching decrypt only `meta_blob`, keeping passwords, notes, TOTP secrets, and passkey keys out of RAM.
- **TOTP 2FA (RFC 6238):** Built-in RFC 4648 Base32 decoding into `sodium_malloc()` locked memory (wiped immediately after HMAC computation), self-contained C11 SHA-1 / HMAC-SHA1, and libsodium streaming HMAC-SHA256 / HMAC-SHA512. Supports raw Base32 secrets and `otpauth://totp/...` URIs (`secret`, `digits` `6`/`8`, `period` `15..120`, `algorithm` `SHA1`/`SHA256`/`SHA512`). Stored strictly inside `secret_blob` as an optional 3rd length-prefixed field, maintaining full backward compatibility with existing 2-field v3 entries.
- **Passkeys (`VaultPasskey`) & Bitwarden / Vaultwarden JSON Transfer:**
  - `VaultPasskey` stores all 13 WebAuthn/FIDO2 passkey fields (`credentialId`, `keyType`, `keyAlgorithm`, `keyCurve`, `keyValue`, `rpId`, `userHandle`, `userName`, `counter`, `rpName`, `userDisplayName`, `discoverable`, `creationDate`) inside `secret_blob` as a backward-compatible 4th length-prefixed sub-blob while preserving 2-field and 3-field v3 entries unchanged.
  - `.lockfast` encrypted backups export as `LOCKFASTBK3` (same 55-byte AAD-authenticated header, Argon2id + XChaCha20-Poly1305) preserving `folder`, `collection`, and passkeys, while imports transparently accept `LOCKFASTBK1`, `LOCKFASTBK2`, and `LOCKFASTBK3`. Exports open output paths with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`) to prevent symlink following or overwriting existing files.
  - Pure-C11 RFC 8259 Bitwarden/Vaultwarden Personal and Organization JSON import and export (`transfer_import_bitwarden_json`, `transfer_export_bitwarden_json`, `transfer_export_bitwarden_org_json`) preserving `folders[]` / `folderId` and Organization `collections[]` / `organizationId` / `collectionIds`, plus password-protected encrypted JSON support (`transfer_export_bitwarden_json_encrypted`, `transfer_export_bitwarden_org_json_encrypted`, implemented cleanly with pure-C11 Argon2id, PBKDF2-SHA256, AES-256-CBC, and HMAC-SHA256 in `src/bw_crypto.c` with zero OpenSSL dependency) enable lossless `fido2Credentials` passkey and `totp` disaster-recovery transfers without ever writing plaintext to disk or `tmpfs`.
- **Offline Emergency Recovery (`lockfast emergency`):**
  - Pure-C11 constant-time M-of-N Shamir's Secret Sharing over `GF(2^8)` (`0x11B` polynomial, branchless Russian-peasant multiply and Fermat inversion in `src/sss.c` with zero lookup tables) splits 32-byte recovery keys into grouped Base32 shares with 4-byte BLAKE2b checksums (`LOCKFAST-S1-...`, or `1-of-1` `LOCKFAST-R1-...`).
  - Recovery keys wrap the vault `DEK` inside revocable SQLite `keyslots` using XChaCha20-Poly1305 authenticated with slot metadata AAD while keeping master-password Slot 0 (`meta`) untouched. Compromised slots can be revoked individually or invalidated globally with atomic vault `DEK` rotation (`--rotate-dek`).
  - Pure-C11 Proton Pass `.zip` (`Proton Pass/data.pgp` & `Proton Pass/data.json`), `.pgp`, and `data.json` import/export (`src/transfer_proton.c`, `src/pgp_sym.c`, `src/proton_crypto.c`, `src/zip_mini.c`) bridges **Vaultwarden/Bitwarden ↔ `lockfast` ↔ Proton Pass** with zero GnuPG/OpenSSL/zlib/msgpack-c dependencies: encrypts/decrypts password-protected Proton Pass OpenPGP backups natively in RFC 4880 format (AES-256-CFB + Iterated+Salted SHA-256 S2K + Tag 19 SHA-1 MDC), translates ECDSA P-256 passkeys (with pure-C11 NIST P-256 scalar multiplication fallback when PKCS#8 omits `[1]`) bidirectionally across Bitwarden PKCS#8 and Proton Pass `EC2`/`ES256` MessagePack `content` blobs, and preserves Ed25519 Proton Pass passkeys losslessly.
  - Plaintext CSV import uses a strict RFC 4180 parser (handling quoted fields, `""` escapes, CRLF/LF, and UTF-8 BOM stripping), auto-detects Bitwarden, Firefox, KeePassXC, and generic headers, falls back to URL hostname when title is empty, sanitizes control characters, wipes temporary entry buffers per row, commits atomically, and warns to securely delete the source CSV.
- **Locked & Read-Only Key Memory:** Master password buffers, `KEK`, `DEK`, Base32 key material, backup payloads, and decrypted entry structs are allocated with `sodium_malloc()`. Immediately after vault creation or unlock, the `DEK` page is locked read-only via `sodium_mprotect_readonly()` and unlocked with `sodium_mprotect_readwrite()` only when wiping/freeing on shutdown. `db_list_entries()` grows result arrays with a wipe-on-copy helper instead of `realloc()`.
- **Filesystem & SQLite Hardening:** Default vaults live inside a user-owned `0700` XDG directory (`$XDG_DATA_HOME/lockfast` or `~/.local/share/lockfast`). `db_open()` validates the parent directory (`O_DIRECTORY | O_NOFOLLOW`, owner UID match, non-world-writable), opens the vault via `openat(..., O_NOFOLLOW, 0600)`, enforces `0600` file permissions, sets `PRAGMA trusted_schema = OFF` and `PRAGMA secure_delete = ON`, and checks v3 schema compatibility *before* enabling `PRAGMA journal_mode = WAL` so older vaults are rejected without mutation. `db_close()` runs `sqlite3_wal_checkpoint_v2(..., SQLITE_CHECKPOINT_TRUNCATE)` to flush and truncate WAL frames before closing.
- **Process, Terminal & Signal Hardening:** Sets `umask(0077)`, disables core dumps (`RLIMIT_CORE = 0`, and `PR_SET_DUMPABLE = 0` on Linux), ignores `SIGPIPE`, and handles `SIGINT`/`SIGTERM`/`SIGHUP` via `sig_atomic_t` + a non-blocking self-pipe for clean exit and memory wiping. `read_password()` blocks termination signals with `sigprocmask()` around `tcsetattr()` transitions and unconditionally restores terminal `ECHO`. Terminal input rejects ASCII control characters, output sanitizes control characters, C1 codes, bidirectional overrides, and invalid UTF-8, and list columns align by display width (`wcwidth()`).
- **Idle Auto-Lock & Clipboard Auto-Clear:** Interactive input wraps `read()` in `poll()` using a `CLOCK_MONOTONIC` deadline (default `300` seconds) that locks the vault, wipes secrets, truncates WAL, and exits cleanly on timeout. Passwords and TOTP codes can be copied over a pipe to `wl-copy` (Wayland) or `xclip` (X11) without exposing them in terminal scrollback or process arguments, with a background timer clearing the clipboard after `30` seconds.
- **Linux Landlock LSM Sandboxing:** On Linux kernels supporting Landlock (ABI v1–v3+), `lockfast-agent` confines itself to its runtime socket directory after `listen()`, while `lockfast-tui` and one-shot `lockfast` commands (`gen`, `get`, `totp`, `import`, `export`) restrict filesystem access to the vault directory, optional agent socket directory, explicit transfer file parent, clipboard sockets, and read-only system runtime libraries. Gracefully degrades on unsupported kernels and can be bypassed with `--no-sandbox` or `LOCKFAST_NO_SANDBOX=1`.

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

Build the static core library (`build/liblockfast.a`) and hardened release binary (`lockfast` with `-O3 -flto=auto -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`):

```sh
make
```

Build only the static core library (`build/liblockfast.a`):

```sh
make lib
```

Build the sanitizer-instrumented debug binary (`lockfast_debug` and `build/debug/liblockfast.a` with `-g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer`):

```sh
make debug
```

Build and run the unit test suites (`test_vault`, `test_tui`, `test_agent`, `test_bw_crypto`, `test_proton_crypto`, `test_pgp_sym`, and `test_sss`, linked against `build/debug/liblockfast.a` under ASan + UBSan):

```sh
make test
```

Build the optional zero-dependency TUI (`lockfast-tui`, `lockfast-tui-debug`) and key-caching agent (`lockfast-agent`, `lockfast-agent-debug`) binaries:

```sh
make tui
make agent
make tui-debug
make agent-debug
```

Build and run all 9 Clang `libFuzzer` + ASan + UBSan harnesses (`fuzz_totp`, `fuzz_tui`, `fuzz_bw_json`, `fuzz_csv`, `fuzz_lockfast_backup`, `fuzz_bw_enc`, `fuzz_proton`, `fuzz_pgp`, `fuzz_sss`) against the seed corpora under `fuzz/corpus/` (requires `clang`):

```sh
make fuzz
make fuzz-smoke FUZZ_TIME=5
```

Install and uninstall (`PREFIX` defaults to `$(HOME)/.local`, installing to `$(DESTDIR)$(PREFIX)/bin/`):

```sh
make install
make NATIVE=1 install install-tui install-agent
make uninstall
```

Build portable static binaries (for example on Alpine/musl toolchains with `sqlite-static` and `libsodium-static`; disables `-march=native` and `-pie`):

```sh
make STATIC=1 all tui agent
```

Remove all build artifacts:

```sh
make clean
```

## Usage

### Default Vault Location

When `--vault` is not specified, `lockfast` stores the database at:

- `$XDG_DATA_HOME/lockfast/vault.db` (if `XDG_DATA_HOME` is set to an absolute path)
- `~/.local/share/lockfast/vault.db` (fallback using `HOME` or `passwd` home directory)

The `lockfast` directory is enforced to mode `0700` and `vault.db` to mode `0600`.

### One-Shot CLI Subcommands

Bare `lockfast [OPTIONS]` launches the interactive vault menu. The following one-shot subcommands provide fast scriptable and clipboard-first access:

```sh
lockfast gen [length] [--reveal]                            # Generate password (8..128, default 24; no vault needed)
lockfast get <query> [--reveal]                             # Match ID or title/username/URL; copy or print password
lockfast totp <query> [--reveal]                            # Match single entry; copy or print TOTP + remaining time
lockfast export <file> [--format lockfast|bitwarden-json|bitwarden-enc-json|bitwarden-org-json|bitwarden-org-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]
lockfast import <file> [--format lockfast|csv|bitwarden-json|bitwarden-enc-json|proton-pgp-zip|proton-pgp|proton-zip|proton-json]
lockfast emergency setup [--threshold M] [--shares N] [--label TEXT] # Create M-of-N Shamir (or 1-of-1) recovery shares
lockfast emergency status                                   # List active emergency recovery keyslots
lockfast emergency revoke <slot_id> [--rotate-dek]          # Revoke keyslot (optionally rotate vault DEK)
lockfast emergency recover                                  # Reconstruct recovery key offline & reset master password
lockfast agent [status|lock|stop]                           # Inspect, lock, or stop the lockfast-agent daemon
```

- By default, `gen`, `get`, and `totp` copy the secret to the clipboard with a 30-second auto-clear (`--reveal` prints to stdout instead).
- If `get` or `totp` matches multiple entries, `lockfast` prints the matching summary table and exits non-zero.
- `export` always defaults to encrypted `.lockfast`; exporting Bitwarden Personal/Organization JSON or Proton Pass archives requires `--format bitwarden-enc-json` (`bw-enc-json`), `--format bitwarden-org-enc-json` (`bw-org-enc-json`), `--format bitwarden-json` (`bw-json`), `--format bitwarden-org-json` (`bw-org-json`), `--format proton-pgp-zip` (`proton-enc-zip`), `--format proton-pgp`, `--format proton-zip`, or `--format proton-json`.
- `import` auto-detects `.csv` (CSV), `.zip` (automatically probing `Proton Pass/data.pgp` vs plaintext `Proton Pass/data.json`), `.pgp`/`.asc` (Proton Pass OpenPGP backup), and `.json` (automatically probing Proton Pass `data.json`, password-protected encrypted Bitwarden JSON, and plaintext Bitwarden JSON) by extension (defaulting to `.lockfast` otherwise) or honors `--format`.

### Zero-Plaintext Vaultwarden/Bitwarden ↔ `lockfast` ↔ Proton Pass Bridge

`lockfast` provides an end-to-end zero-plaintext offline archive and cross-platform migration bridge between **Vaultwarden/Bitwarden** and **Proton Pass** — preserving passkeys (`fido2Credentials` / `passkeys`) and TOTP secrets (`totp` / `totpUri`) without writing unencrypted secrets to disk or relying on external `gpg` or `OpenSSL` binaries:

- **Encrypted Wire & Backup Formats:** Reads/writes password-protected Bitwarden JSON (`--format bitwarden-enc-json`, Argon2id/PBKDF2 + AES-256-CBC + HMAC-SHA256) and Proton Pass OpenPGP backups (`--format proton-pgp-zip` / `--format proton-pgp`, pure-C11 RFC 4880 AES-256-CFB + Iterated+Salted SHA-256 S2K + Tag 19 SHA-1 MDC).
- **ECDSA P-256 Cross-Migration:** Translates P-256 passkeys bidirectionally between Bitwarden PKCS#8 (`keyValue`) and Proton Pass v1.45.0 `EC2`/`ES256` MessagePack `content` blobs (preserving UUID/binary `credentialId` and `userHandle`).
- **Ed25519 Lossless Proton Preservation:** Imports and exports Ed25519 (`OKP`/`EdDSA`) Proton Pass passkeys losslessly inside `lockfast` vaults and `.lockfast` / Proton Pass backups.

```sh
# 1. Import an encrypted Bitwarden/Vaultwarden JSON or Proton Pass PGP ZIP (auto-detected)
lockfast import vaultwarden_encrypted.json
lockfast import proton_pass_pgp_export.zip
lockfast import proton_pass_data.pgp

# 2. Keep encrypted offline backups (includes passwords, TOTP, and passkeys)
lockfast export offline-backup.lockfast

# 3. Export zero-plaintext encrypted archives for Proton Pass or Vaultwarden/Bitwarden (Personal or Organization)
lockfast export to_proton_encrypted.zip --format proton-pgp-zip
lockfast export restore_encrypted.json --format bitwarden-enc-json
lockfast export org_backup_encrypted.json --format bitwarden-org-enc-json

# 4. Set up 2-of-3 offline Shamir emergency recovery shares (or recover access later)
lockfast emergency setup --threshold 2 --shares 3 --label "Home + Safe"
lockfast emergency status
lockfast emergency recover
```

### CLI Flags & Environment Variables

| Option / Variable | Description | Default |
| --- | --- | --- |
| `--vault <path>`, `--vault=<path>` | Override path to the SQLite vault file | `$XDG_DATA_HOME/lockfast/vault.db` |
| `--timeout <seconds>`, `--timeout=<seconds>` | Idle auto-lock timeout in seconds (`0` disables, max `86400`) | `300` |
| `--no-agent` | Disable `lockfast-agent` key caching for this invocation | Agent enabled |
| `--no-sandbox` | Disable Linux Landlock filesystem sandbox for this invocation | Sandbox enabled |
| `--reveal` | Print generated/fetched secret to stdout (`gen`, `get`, `totp`) | Copy to clipboard |
| `--format <type>`, `--format=<type>` | Transfer format: `lockfast`, `csv` (import), `bitwarden-json` (`bw-json`), `bitwarden-enc-json` (`bw-enc-json`), `bitwarden-org-json` (`bw-org-json`), `bitwarden-org-enc-json` (`bw-org-enc-json`), `proton-pgp-zip` (`proton-enc-zip`), `proton-pgp`, `proton-zip`, or `proton-json` | Export: `lockfast`; Import: auto-detect (`.csv` / `.zip` / `.pgp` / `.asc` / `.json` / `.lockfast`) |
| `--threshold <M>`, `--shares <N>`, `--label <text>`, `--rotate-dek` | `lockfast emergency` options for M-of-N Shamir / 1-of-1 keyslot creation and revocation with DEK rotation | `2-of-3` |
| `-V`, `--version` | Print binary version and exit | — |
| `-h`, `--help` | Show CLI usage and exit | — |
| `LOCKFAST_TIMEOUT` | Environment fallback for `--timeout` (`0`..`86400`; overridden by `--timeout`) | `300` |
| `LOCKFAST_NO_AGENT` | Set to `1` to disable `lockfast-agent` communication | Unset |
| `LOCKFAST_NO_SANDBOX` | Set to `1` to disable Linux Landlock LSM sandboxing across `lockfast`, `lockfast-tui`, and `lockfast-agent` | Unset |
| `LOCKFAST_AGENT_SOCK` | Override Unix domain socket path for `lockfast-agent` (must be absolute) | `$XDG_RUNTIME_DIR/lockfast/agent.sock` |

### Interactive Menu

New vaults require a master password of at least 8 characters. Existing vaults allow up to 3 unlock attempts before exiting. Once unlocked, `lockfast` presents:

- `[1] Add` — Add a new entry (generates a 20-character random password by default or accepts a hidden custom password, plus optional hidden TOTP secret or `otpauth://` URI)
- `[2] List` — List all entries sorted case-insensitively by title (decrypts metadata only)
- `[3] Search` — Case-insensitive substring search across title, username, URL, folder, and collection (never decrypts secrets)
- `[4] View` — Decrypt an entry by ID, display live TOTP code + remaining seconds if configured, and copy password (`[c]`), copy TOTP (`[t]`), or reveal password (`[r]`)
- `[5] Edit` — Update an entry's metadata, password, notes, or TOTP (`[k]` keep, `[u]` update, `[c]` clear; re-encrypts with fresh nonces under the same `entry_uuid`)
- `[6] Delete` — Inspect the entry title and prompt `[y/N]` before deleting
- `[7] Gen password` — Generate a 24-character random password and copy or reveal it
- `[8] Change master password` — Verify the current master password and re-wrap the `DEK` under a new master password
- `[9] Export` — Export all entries into encrypted `.lockfast` (`[1]`), encrypted Bitwarden Personal/Organization JSON (`[2]`/`[3]`), encrypted Proton Pass PGP ZIP (`[4]`), encrypted Proton Pass `.pgp` (`[5]`), plaintext Bitwarden Personal/Organization JSON (`[6]`/`[7]`), plaintext Proton Pass ZIP (`[8]`), or plaintext Proton Pass JSON (`[9]`)
- `[10] Import` — Import entries from encrypted `.lockfast` (`[1]`), plaintext CSV (`[2]`), JSON (`[3]`, auto-detecting Bitwarden encrypted/plaintext or Proton Pass), Proton Pass ZIP (`[4]`, auto-detecting PGP-encrypted or plaintext), encrypted Proton Pass `.pgp` (`[5]`), or plaintext Proton Pass JSON (`[6]`)
- `[0] Lock & Exit` — Wipe locked memory, truncate WAL, and exit

## Terminal UI (`lockfast-tui`)

`lockfast-tui` is an optional full-screen raw ANSI/VT100 frontend linked directly against `build/liblockfast.a`. It accepts `--vault <path>`, `--timeout <seconds>` (fallback `LOCKFAST_TIMEOUT`, default `300`), `--no-agent` (fallback `LOCKFAST_NO_AGENT=1`), `--no-sandbox` (fallback `LOCKFAST_NO_SANDBOX=1`), `-V`/`--version`, and `-h`/`--help`. When `lockfast-agent` is running with a cached DEK, `lockfast-tui` unlocks cleanly without prompting for the master password; pressing `L` evicts the vault from `lockfast-agent` and requires manual unlock.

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
| `r` | Toggle password & notes reveal in inspection view |
| `y` / `u` / `t` | Copy password / username / TOTP to clipboard (`30s` auto-clear) |
| `a` | Add entry modal (`Tab`/`Down`, `Shift+Tab`/`Up`, `Ctrl+G` gen 24-char pw, `Ctrl+R` mask, `Ctrl+S` save, `Esc` cancel) |
| `e` | Edit selected entry modal |
| `d` | Delete selected entry confirmation (`y`/`Y` confirms; any other key cancels) |
| `p` | Generate 24-char random password and copy to clipboard |
| `L` | Lock vault, wipe in-memory cache, and return to unlock prompt |
| `Ctrl+L` | Force full screen redraw |
| `q` / `Ctrl+C` | Lock vault, wipe memory, restore terminal, and exit |

### TUI Security Guarantees

- **Zero External UI Dependencies:** Built strictly on POSIX `termios`/`poll`/raw ANSI escapes with no `ncurses` or external UI libraries; untrusted vault strings are sanitized (`vault_utf8_next_cp()`, `vault_is_disallowed_cp()`, `wcwidth()`) to neutralize escape sequences, C1 controls, and BiDi overrides, and detail values wrap cleanly with aligned continuation indentation while masking non-empty `Notes:` behind `r`.
- **Locked Memory (`sodium_malloc`):** Master password prompts, the on-demand `VaultEntry` inspection buffer, add/edit modal form buffers, and quick-generated passwords live in `sodium_malloc()` pages and are wiped immediately on submit, cancel, navigation, lock, signal, or timeout.
- **Flicker-Free Single-Syscall Rendering (DEC 2026):** Frames assemble in a preallocated 64 KiB `FrameBuf` bracketed with DEC Mode 2026 synchronized updates (`\x1b[?2026h` ... `\x1b[?2026l`), flushed atomically, and wiped after each write.
- **Idle Auto-Lock & Zero-Idle-CPU Polling:** `poll()` sleeps for `session_remaining_ms()` (or 1 s intervals only while a live TOTP code is visible) and immediately locks the vault, restores the terminal, and wipes memory on expiry or `SIGINT`/`SIGTERM`/`SIGHUP`.

## Key-Caching Agent (`lockfast-agent`)

`lockfast-agent` is an optional zero-dependency background key-caching daemon over Unix domain sockets that eliminates repeated Argon2id waits on `lockfast` CLI and `lockfast-tui` invocations while keeping cached keys strictly in guarded memory.

### Agent CLI & `systemd --user` Setup

```sh
make NATIVE=1 install install-tui install-agent
install -Dm0644 contrib/lockfast-agent.service ~/.config/systemd/user/lockfast-agent.service
systemctl --user daemon-reload
systemctl --user enable --now lockfast-agent.service
```

Manual management via `lockfast` or `lockfast-agent`:

```sh
lockfast-agent --daemon                         # Start detached in background
lockfast-agent --idle-timeout 900 --max-ttl 3600 --foreground
lockfast agent status                           # Show cached vault count, TTLs, and PID
lockfast agent lock                             # Wipe all cached DEKs without stopping daemon
lockfast agent stop                             # Wipe memory, remove socket, and shut down
```

`contrib/lockfast-agent.service` uses `Type=notify` (zero-dependency `NOTIFY_SOCKET` datagram readiness emitted right after `listen()`) and `lockfast-agent` supports `--no-sandbox` (or `LOCKFAST_NO_SANDBOX=1`) to opt out of Landlock confinement.

### Agent Security Guarantees

- **Zero Disk Persistence:** Cached `DEK`s never touch disk, swap, or SQLite; daemon crash or restart requires one normal master-password unlock.
- **No-Access Guarded Memory:** Each cached `DEK` lives in its own `sodium_malloc()` allocation locked with `sodium_mprotect_noaccess()` when idle and flipped to `sodium_mprotect_readonly()` only for the duration of an authorized `GET_DEK` transfer.
- **Kernel Peer Authentication (`SO_PEERCRED`):** The socket lives inside `$XDG_RUNTIME_DIR/lockfast/` (`0700` dir, `0600` socket, exclusive `flock()` lock; never falls back to `/tmp`), and every connection verifies peer `uid == geteuid()`.
- **Domain-Bound Cache Keys & Automatic Eviction:** Vaults are keyed by `BLAKE2b(realpath(vault_path) || meta.salt)`. Slots hold at most 4 vaults with LRU eviction, per-vault idle timeout (default `900s`), hard max TTL (default `3600s`), automatic eviction on `L` lock in `lockfast-tui`, and seamless invalidation/re-caching upon master password rotation.

## License

Released under the [MIT License](LICENSE).
