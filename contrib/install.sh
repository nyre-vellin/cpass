#!/bin/sh
set -eu

usage() {
    cat <<EOF
Usage: $0 [--prefix <dir>] [--uninstall] [-h|--help]

Install lockfast binaries and systemd user service from a release tarball.

Options:
  --prefix <dir>   Install binaries into <dir>/bin (default: \$HOME/.local)
  --uninstall      Remove installed binaries and systemd user service
  -h, --help       Show this help message and exit
EOF
}

strip_trailing_slashes() {
    d="$1"
    while [ "${d%/}" != "$d" ] && [ "$d" != "/" ]; do
        d="${d%/}"
    done
    printf '%s' "$d"
}

PREFIX=""
UNINSTALL=0

while [ "$#" -gt 0 ]; do
    case "$1" in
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
        --uninstall)
            UNINSTALL=1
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

DEFAULT_PREFIX=""
if [ -n "${HOME:-}" ]; then
    DEFAULT_PREFIX=$(strip_trailing_slashes "$HOME")/.local
    if [ "$DEFAULT_PREFIX" = "//.local" ]; then
        DEFAULT_PREFIX="/.local"
    fi
fi

if [ -z "$PREFIX" ]; then
    if [ -z "$DEFAULT_PREFIX" ]; then
        printf 'Error: HOME is unset; specify --prefix <dir>.\n' >&2
        exit 1
    fi
    PREFIX="$DEFAULT_PREFIX"
fi

case "$PREFIX" in
    /*) ;;
    *) PREFIX="$(pwd)/$PREFIX" ;;
esac
PREFIX=$(strip_trailing_slashes "$PREFIX")

if [ "$PREFIX" = "/" ]; then
    BINDIR="/bin"
else
    BINDIR="$PREFIX/bin"
fi

SYSTEMD_USER_DIR=""
if [ -n "${XDG_CONFIG_HOME:-}" ]; then
    SYSTEMD_USER_DIR="$(strip_trailing_slashes "$XDG_CONFIG_HOME")/systemd/user"
elif [ -n "${HOME:-}" ]; then
    HOME_CLEAN=$(strip_trailing_slashes "$HOME")
    if [ "$HOME_CLEAN" = "/" ]; then
        SYSTEMD_USER_DIR="/.config/systemd/user"
    else
        SYSTEMD_USER_DIR="$HOME_CLEAN/.config/systemd/user"
    fi
fi

if [ "$UNINSTALL" -eq 1 ]; then
    for bin in lockfast lockfast-tui lockfast-agent; do
        target="$BINDIR/$bin"
        if [ -e "$target" ] || [ -L "$target" ]; then
            rm -f "$target"
            printf 'Removed %s\n' "$target"
        fi
    done

    if [ -n "$SYSTEMD_USER_DIR" ]; then
        unit="$SYSTEMD_USER_DIR/lockfast-agent.service"
        if [ -e "$unit" ] || [ -L "$unit" ]; then
            if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
                systemctl --user disable --now lockfast-agent.service >/dev/null 2>&1 || true
            fi
            rm -f "$unit"
            printf 'Removed %s\n' "$unit"
            if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
                systemctl --user daemon-reload >/dev/null 2>&1 || true
            fi
        fi
    fi

    printf 'Uninstall complete.\n'
    exit 0
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$SCRIPT_DIR/bin/lockfast" ]; then
    BIN_SRC_DIR="$SCRIPT_DIR/bin"
    SERVICE_SRC="$SCRIPT_DIR/contrib/lockfast-agent.service"
elif [ "$(basename -- "$SCRIPT_DIR")" = "contrib" ] && [ -f "$(dirname -- "$SCRIPT_DIR")/lockfast" ]; then
    BIN_SRC_DIR="$(dirname -- "$SCRIPT_DIR")"
    SERVICE_SRC="$SCRIPT_DIR/lockfast-agent.service"
else
    printf 'Error: could not locate lockfast binaries (expected %s/bin/lockfast).\n' "$SCRIPT_DIR" >&2
    exit 1
fi

mkdir -p "$BINDIR"
for bin in lockfast lockfast-tui lockfast-agent; do
    src="$BIN_SRC_DIR/$bin"
    if [ ! -f "$src" ]; then
        printf 'Error: missing binary %s\n' "$src" >&2
        exit 1
    fi
    tmp="$BINDIR/.$bin.tmp.$$"
    cp "$src" "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$BINDIR/$bin"
    printf 'Installed %s -> %s/%s\n' "$bin" "$BINDIR" "$bin"
done

SERVICE_INSTALLED=0
if [ -n "$SYSTEMD_USER_DIR" ] && [ -f "$SERVICE_SRC" ]; then
    mkdir -p "$SYSTEMD_USER_DIR"
    SERVICE_DST="$SYSTEMD_USER_DIR/lockfast-agent.service"
    SERVICE_TMP="$SYSTEMD_USER_DIR/.lockfast-agent.service.tmp.$$"
    if [ "$PREFIX" != "$DEFAULT_PREFIX" ]; then
        EXEC_PATH="$BINDIR/lockfast-agent"
        TAB_CHAR=$(printf '\t')
        case "$EXEC_PATH" in
            *" "*|*"$TAB_CHAR"*)
                EXEC_SPEC="\"$EXEC_PATH\""
                ;;
            *)
                EXEC_SPEC="$EXEC_PATH"
                ;;
        esac
        LOCKFAST_AGENT_EXEC="$EXEC_SPEC" awk '
            /^ExecStart=/ {
                rest = $0
                sub(/^ExecStart=[^ ]*/, "", rest)
                print "ExecStart=" ENVIRON["LOCKFAST_AGENT_EXEC"] rest
                next
            }
            { print }
        ' "$SERVICE_SRC" > "$SERVICE_TMP"
    else
        cp "$SERVICE_SRC" "$SERVICE_TMP"
    fi
    chmod 0644 "$SERVICE_TMP"
    mv -f "$SERVICE_TMP" "$SERVICE_DST"
    SERVICE_INSTALLED=1
    printf 'Installed systemd user unit -> %s\n' "$SERVICE_DST"

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
    fi
fi

printf '\nNext steps:\n'
case ":${PATH:-}:" in
    *":$BINDIR:"*)
        printf '  1. Confirmed %s is already in your PATH.\n' "$BINDIR"
        ;;
    *)
        printf '  1. Add %s to your PATH (for example, in ~/.profile or ~/.bashrc):\n' "$BINDIR"
        printf '       export PATH="%s:$PATH"\n' "$BINDIR"
        ;;
esac
printf '  2. Verify the installation:\n'
printf '       lockfast --version\n'
if [ "$SERVICE_INSTALLED" -eq 1 ]; then
    printf '  3. (Optional, systemd) Enable the key-caching agent service:\n'
    printf '       systemctl --user enable --now lockfast-agent.service\n'
fi
