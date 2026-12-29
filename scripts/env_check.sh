#!/usr/bin/env bash
# Day 01 environment check for the ELF Binary Vulnerability Analysis & Verification Lab.
#
# Usage:
#   bash scripts/env_check.sh [OUTPUT_FILE]
#
# Default output file: reports/evidence/day01-environment.txt
# The script is intended for Ubuntu 24.04 (WSL2) or a comparable Linux host.
# It never installs anything.

set -u -o pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"
cd "${ROOT}" || exit 1

OUTPUT="${1:-reports/evidence/day01-environment.txt}"
mkdir -p "$(dirname -- "${OUTPUT}")"

CRITICAL_TOOLS=(gcc gdb make python3 readelf objdump nm)
OPTIONAL_TOOLS=(file patchelf checksec)
missing=0

main() {
    printf '===== Day 01 environment check =====\n'
    printf 'timestamp_utc: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf 'hostname     : %s\n' "$(uname -n)"
    printf 'uname        : %s\n' "$(uname -a)"
    printf 'architecture : %s\n' "$(uname -m)"
    printf 'working_dir  : %s\n' "$(pwd)"
    printf '\n--- OS release ---\n'
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        printf 'PRETTY_NAME: %s\n' "${PRETTY_NAME:-unknown}"
        printf 'VERSION_ID : %s\n' "${VERSION_ID:-unknown}"
        printf 'ID         : %s\n' "${ID:-unknown}"
    else
        printf '/etc/os-release not found\n'
    fi
    if command -v ldd >/dev/null 2>&1; then
        printf 'glibc/libc : %s\n' "$(ldd --version 2>&1 | head -n 1)"
    fi
    if [ -r /proc/sys/kernel/randomize_va_space ]; then
        printf 'ASLR       : /proc/sys/kernel/randomize_va_space=%s\n' \
            "$(cat /proc/sys/kernel/randomize_va_space)"
    fi
    if [ -r /proc/cpuinfo ]; then
        printf 'cpu        : %s\n' "$(grep -m1 'model name' /proc/cpuinfo | sed 's/^[^:]*: *//' || true)"
    fi

    printf '\n--- Required tools ---\n'
    local tool path
    for tool in "${CRITICAL_TOOLS[@]}"; do
        if path="$(command -v "${tool}" 2>/dev/null)"; then
            printf '%-10s OK      %s\n' "${tool}" "${path}"
        else
            printf '%-10s MISSING\n' "${tool}"
            missing=$((missing + 1))
        fi
    done

    printf '\n--- Optional tools ---\n'
    for tool in "${OPTIONAL_TOOLS[@]}"; do
        if path="$(command -v "${tool}" 2>/dev/null)"; then
            printf '%-10s OK      %s\n' "${tool}" "${path}"
        else
            printf '%-10s not installed (optional)\n' "${tool}"
        fi
    done

    printf '\n--- Versions ---\n'
    if command -v gcc >/dev/null 2>&1; then
        printf 'gcc: %s\n' "$(gcc --version 2>/dev/null | head -n 1)"
    fi
    if command -v gdb >/dev/null 2>&1; then
        printf 'gdb: %s\n' "$(gdb --version 2>/dev/null | head -n 1)"
    fi
    if command -v make >/dev/null 2>&1; then
        printf 'make: %s\n' "$(make --version 2>/dev/null | head -n 1)"
    fi
    if command -v python3 >/dev/null 2>&1; then
        printf 'python3: %s\n' "$(python3 --version 2>&1)"
        printf 'python3 executable: %s\n' "$(command -v python3)"
    fi
    if command -v readelf >/dev/null 2>&1; then
        printf 'readelf: %s\n' "$(readelf --version 2>/dev/null | head -n 1)"
    fi

    printf '\n--- pwntools (needed for the exploit scripts) ---\n'
    local py="python3"
    if [ -x "${ROOT}/.venv/bin/python" ]; then
        py="${ROOT}/.venv/bin/python"
        printf 'using venv interpreter: %s\n' "${py}"
    fi
    if "${py}" -c 'import pwnlib; print("pwntools:", pwnlib.__version__)' 2>/dev/null; then
        :
    else
        printf 'pwntools: NOT IMPORTABLE with %s\n' "${py}"
        printf 'Install with: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt\n'
    fi

    printf '\n--- Project directories ---\n'
    find . -maxdepth 2 -type d \
        -not -path './.git*' -not -path './.venv*' -not -path './build*' \
        | sort

    printf '\n--- Project files (top level) ---\n'
    find . -maxdepth 1 -type f -printf '%f\n' 2>/dev/null | sort || ls -1

    printf '\n--- Verdict ---\n'
    if [ "${missing}" -gt 0 ]; then
        printf 'FAIL: %d required tool(s) missing. Install the packages listed in MANUAL_VERIFICATION.md.\n' "${missing}"
        return 1
    fi
    printf 'PASS: all required base tools are present. Check pwntools output above before running exploits.\n'
    return 0
}

main | tee "${OUTPUT}"
