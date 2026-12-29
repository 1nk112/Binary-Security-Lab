#!/usr/bin/env bash
# Optional convenience setup for Ubuntu/Debian/WSL2.
#
# Usage:
#   bash scripts/setup_linux.sh                 # check tools, create .venv, install pwntools
#   bash scripts/setup_linux.sh --apt           # also install missing system packages (needs sudo)
#   bash scripts/setup_linux.sh --no-venv       # skip venv/pwntools installation
#
# If the WSL VM itself is hung, fix that first; see MANUAL_VERIFICATION.md.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"
cd "${ROOT}"

INSTALL_APT=0
USE_VENV=1

while [ "$#" -gt 0 ]; do
    case "$1" in
        --apt) INSTALL_APT=1 ;;
        --no-venv) USE_VENV=0 ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

SYSTEM_TOOLS=(gcc gdb make python3 readelf objdump)
missing=()
for tool in "${SYSTEM_TOOLS[@]}"; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        missing+=("${tool}")
    fi
done

if [ "${#missing[@]}" -gt 0 ]; then
    printf 'Missing system tools: %s\n' "${missing[*]}"
    if [ "${INSTALL_APT}" -eq 1 ]; then
        if ! command -v apt-get >/dev/null 2>&1; then
            printf 'apt-get is not available on this system. Install gcc, gdb, make, python3, binutils manually.\n' >&2
            exit 1
        fi
        if ! command -v sudo >/dev/null 2>&1; then
            printf 'sudo is required for --apt. Run the apt-get command below as root manually.\n' >&2
            exit 1
        fi
        printf 'Installing: build-essential gdb python3-venv python3-pip\n'
        sudo apt-get update
        sudo apt-get install -y build-essential gdb python3-venv python3-pip
    else
        cat <<'EOF'
Install them with:
  sudo apt-get update
  sudo apt-get install -y build-essential gdb python3 python3-venv python3-pip
Or re-run this script with --apt.
EOF
        exit 1
    fi
fi

if [ "${USE_VENV}" -eq 1 ]; then
    if [ ! -x "${ROOT}/.venv/bin/python" ]; then
        printf 'Creating .venv ...\n'
        python3 -m venv "${ROOT}/.venv"
    fi
    printf 'Installing Python dependencies into .venv ...\n'
    "${ROOT}/.venv/bin/python" -m pip install --upgrade pip
    "${ROOT}/.venv/bin/python" -m pip install -r requirements.txt
    "${ROOT}/.venv/bin/python" -c 'import pwnlib; print("pwntools", pwnlib.__version__)'
fi

printf '\nSetup checks complete.\n'
printf 'Next: bash scripts/env_check.sh && bash scripts/verify_linux.sh\n'
