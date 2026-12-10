#!/bin/sh
set -eu

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Download, SHA-256 verify, and install prebuilt static Linux releases of lockfast.

Options:
  --version <tag>        Release tag to install (e.g. v2.7.1 or 2.7.1; default: latest)
  --prefix <dir>         Installation prefix (default: \$HOME/.local)
  --repo <owner/name>    GitHub repository (default: nyre-vellin/lockfast)
  --base-url <url>       Override release asset base URL (requires --version)
  --verify-attestation   Verify GitHub build provenance attestation using gh CLI
  -h, --help             Show this help message and exit

Environment overrides:
  LOCKFAST_VERSION          Same as --version
  LOCKFAST_PREFIX           Same as --prefix
  LOCKFAST_REPO             Same as --repo
  LOCKFAST_BASE_URL         Same as --base-url
EOF
}

is_valid_tag() {
    case "$1" in
        v[0-9]*)
            tag_rest="${1#v?}"
            case "$tag_rest" in
                "")
                    return 0
                    ;;
                *[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-]*)
                    return 1
                    ;;
                *)
                    return 0
                    ;;
            esac
            ;;
        *)
            return 1
            ;;
    esac
}

is_valid_repo() {
    case "$1" in
        */*/*|/*|*/|"")
            return 1
            ;;
        */*)
            repo_owner="${1%%/*}"
            repo_name="${1#*/}"
            case "$repo_owner" in
                ""|"."|".."|*[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-]*)
                    return 1
                    ;;
            esac
            case "$repo_name" in
                ""|"."|".."|*[!0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-]*)
                    return 1
                    ;;
            esac
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

TAG="${LOCKFAST_VERSION:-}"
PREFIX="${LOCKFAST_PREFIX:-}"
REPO="${LOCKFAST_REPO:-nyre-vellin/lockfast}"
BASE_URL="${LOCKFAST_BASE_URL:-}"
VERIFY_ATTESTATION=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'Error: --version requires a non-empty tag.\n' >&2
                exit 1
            fi
            TAG="$2"
            shift 2
            ;;
        --version=*)
            TAG="${1#--version=}"
            if [ -z "$TAG" ]; then
                printf 'Error: --version= requires a non-empty tag.\n' >&2
                exit 1
            fi
            shift
            ;;
        --prefix)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'Error: --prefix requires a non-empty directory.\n' >&2
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            if [ -z "$PREFIX" ]; then
                printf 'Error: --prefix= requires a non-empty directory.\n' >&2
                exit 1
            fi
            shift
            ;;
        --repo)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'Error: --repo requires a non-empty owner/name value.\n' >&2
                exit 1
            fi
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#--repo=}"
            if [ -z "$REPO" ]; then
                printf 'Error: --repo= requires a non-empty owner/name value.\n' >&2
                exit 1
            fi
            shift
            ;;
        --base-url)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'Error: --base-url requires a non-empty URL.\n' >&2
                exit 1
            fi
            BASE_URL="$2"
            shift 2
            ;;
        --base-url=*)
            BASE_URL="${1#--base-url=}"
            if [ -z "$BASE_URL" ]; then
                printf 'Error: --base-url= requires a non-empty URL.\n' >&2
                exit 1
            fi
            shift
            ;;
        --verify-attestation)
            VERIFY_ATTESTATION=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! is_valid_repo "$REPO"; then
    printf 'Error: invalid repository "%s" (expected owner/name).\n' "$REPO" >&2
    exit 1
fi

if [ -z "$PREFIX" ]; then
    if [ -z "${HOME:-}" ]; then
        printf 'Error: HOME is unset; specify --prefix <dir> or LOCKFAST_PREFIX.\n' >&2
        exit 1
    fi
    PREFIX="${HOME%/}/.local"
fi

OS_NAME=$(uname -s)
if [ "$OS_NAME" != "Linux" ]; then
    printf 'Error: unsupported operating system "%s" (lockfast prebuilt binaries require Linux).\n' "$OS_NAME" >&2
    exit 1
fi

RAW_ARCH=$(uname -m)
case "$RAW_ARCH" in
    x86_64|amd64)
        ARCH="x86_64"
        ;;
    aarch64|arm64)
        ARCH="aarch64"
        ;;
    *)
        printf 'Error: unsupported CPU architecture "%s" (supported: x86_64, aarch64).\n' "$RAW_ARCH" >&2
        exit 1
        ;;
esac

if command -v curl >/dev/null 2>&1; then
    FETCH_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
    FETCH_TOOL="wget"
else
    printf 'Error: curl or wget is required to download release assets.\n' >&2
    exit 1
fi

if ! command -v tar >/dev/null 2>&1; then
    printf 'Error: tar is required to extract release archives.\n' >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    SHA_TOOL="shasum"
elif command -v openssl >/dev/null 2>&1; then
    SHA_TOOL="openssl"
else
    printf 'Error: a SHA-256 verification tool (sha256sum, shasum, or openssl) is required.\n' >&2
    exit 1
fi

if [ "$VERIFY_ATTESTATION" -eq 1 ] && ! command -v gh >/dev/null 2>&1; then
    printf 'Error: --verify-attestation requires the GitHub CLI (gh) to be installed.\n' >&2
    exit 1
fi

if [ -n "$BASE_URL" ]; then
    while [ "${BASE_URL%/}" != "$BASE_URL" ]; do
        BASE_URL="${BASE_URL%/}"
    done
    if [ -z "$TAG" ]; then
        printf 'Error: --version (or LOCKFAST_VERSION) is required when --base-url is set.\n' >&2
        exit 1
    fi
fi

if [ -z "$TAG" ]; then
    LATEST_URL="https://github.com/${REPO}/releases/latest"
    printf 'Resolving latest release tag from %s...\n' "$LATEST_URL"
    if [ "$FETCH_TOOL" = "curl" ]; then
        EFFECTIVE_URL=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$LATEST_URL")
    else
        EFFECTIVE_URL=$(wget --max-redirect=5 -S -O /dev/null "$LATEST_URL" 2>&1 | \
            awk '/^[ \t]*[Ll]ocation:[ \t]*/ { loc = $2 } END { sub(/\r$/, "", loc); print loc }')
    fi
    case "$EFFECTIVE_URL" in
        */tag/*)
            TAG="${EFFECTIVE_URL##*/tag/}"
            TAG="${TAG%%[?#]*}"
            TAG="${TAG%/}"
            ;;
        *)
            printf 'Error: failed to resolve latest release tag from %s\n' "$LATEST_URL" >&2
            exit 1
            ;;
    esac
fi

case "$TAG" in
    v*) ;;
    *) TAG="v$TAG" ;;
esac

if ! is_valid_tag "$TAG"; then
    printf 'Error: invalid release tag "%s" (expected format v<version>, e.g. v2.7.1).\n' "$TAG" >&2
    exit 1
fi

TARBALL="lockfast-${TAG}-linux-${ARCH}-static.tar.gz"
if [ -n "$BASE_URL" ]; then
    TARBALL_URL="${BASE_URL}/${TARBALL}"
    SUMS_URL="${BASE_URL}/SHA256SUMS.txt"
else
    TARBALL_URL="https://github.com/${REPO}/releases/download/${TAG}/${TARBALL}"
    SUMS_URL="https://github.com/${REPO}/releases/download/${TAG}/SHA256SUMS.txt"
fi

download_file() {
    url="$1"
    dest="$2"
    if [ "$FETCH_TOOL" = "curl" ]; then
        curl -fsSL -o "$dest" "$url"
    else
        wget -q -O "$dest" "$url"
    fi
}

compute_sha256() {
    file="$1"
    case "$SHA_TOOL" in
        sha256sum)
            sha256sum "$file" | awk '{ print $1 }'
            ;;
        shasum)
            shasum -a 256 "$file" | awk '{ print $1 }'
            ;;
        openssl)
            openssl dgst -sha256 "$file" | awk '{ print $NF }'
            ;;
    esac
}

umask 077
BASE_TMP="${TMPDIR:-/tmp}"
WORK_DIR=""
cleanup() {
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

WORK_DIR=$(mktemp -d "${BASE_TMP%/}/lockfast-install.XXXXXX")

printf 'Downloading %s...\n' "$TARBALL_URL"
download_file "$TARBALL_URL" "$WORK_DIR/$TARBALL"

printf 'Downloading %s...\n' "$SUMS_URL"
download_file "$SUMS_URL" "$WORK_DIR/SHA256SUMS.txt"

EXPECTED_SHA=$(LOCKFAST_TARGET="$TARBALL" awk '
    {
        sub(/\r$/, "")
        hash = substr($0, 1, 64)
        sep = substr($0, 65, 1)
        rest = substr($0, 65)
        if (length(hash) == 64 && hash !~ /[^0-9A-Fa-f]/ && (sep == " " || sep == "\t")) {
            sub(/^[ \t]+\*?/, "", rest)
            if (rest == ENVIRON["LOCKFAST_TARGET"]) {
                count++
                found = hash
            }
        }
    }
    END {
        if (count == 1) {
            print found
        }
    }
' "$WORK_DIR/SHA256SUMS.txt")

if [ -z "$EXPECTED_SHA" ]; then
    printf 'Error: exact checksum entry for %s not found (or ambiguous) in SHA256SUMS.txt\n' "$TARBALL" >&2
    exit 1
fi

ACTUAL_SHA=$(compute_sha256 "$WORK_DIR/$TARBALL")
EXPECTED_SHA_LC=$(printf '%s' "$EXPECTED_SHA" | tr 'ABCDEF' 'abcdef')
ACTUAL_SHA_LC=$(printf '%s' "$ACTUAL_SHA" | tr 'ABCDEF' 'abcdef')

case "$ACTUAL_SHA_LC" in
    *[!0123456789abcdef]*|"")
        printf 'Error: failed to compute valid SHA-256 digest for %s\n' "$TARBALL" >&2
        exit 1
        ;;
esac
if [ "${#ACTUAL_SHA_LC}" -ne 64 ]; then
    printf 'Error: unexpected SHA-256 digest length for %s\n' "$TARBALL" >&2
    exit 1
fi

if [ "$ACTUAL_SHA_LC" != "$EXPECTED_SHA_LC" ]; then
    printf 'Error: SHA-256 checksum verification failed for %s\n' "$TARBALL" >&2
    printf '  Expected: %s\n' "$EXPECTED_SHA_LC" >&2
    printf '  Actual:   %s\n' "$ACTUAL_SHA_LC" >&2
    exit 1
fi

printf 'Verified SHA-256 checksum for %s (%s)\n' "$TARBALL" "$ACTUAL_SHA_LC"

if [ "$VERIFY_ATTESTATION" -eq 1 ]; then
    printf 'Verifying GitHub build provenance attestation...\n'
    gh attestation verify "$WORK_DIR/$TARBALL" --repo "$REPO"
fi

tar -xzf "$WORK_DIR/$TARBALL" -C "$WORK_DIR"

EXTRACT_DIR="$WORK_DIR/lockfast-${TAG}-linux-${ARCH}"
if [ ! -f "$EXTRACT_DIR/install.sh" ]; then
    printf 'Error: installer not found inside extracted archive (%s/install.sh)\n' "$EXTRACT_DIR" >&2
    exit 1
fi

sh "$EXTRACT_DIR/install.sh" --prefix "$PREFIX"
