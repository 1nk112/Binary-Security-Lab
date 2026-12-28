#!/usr/bin/env bash
# End-to-end Linux verification harness.
#
# Run from anywhere; the script locates the repository root itself.
#   bash scripts/verify_linux.sh
#
# Outputs:
#   reports/evidence/linux/*.log   per-step logs
#   reports/evidence/linux/summary.txt
#   reports/evidence/day01-environment.txt (via scripts/env_check.sh)
#
# It expects an Ubuntu/WSL environment with gcc, gdb, make, python3, binutils
# and pwntools installed in .venv (recommended) or the active python3.
# No target is remote; every experiment is a local process.

set -u -o pipefail
export LC_ALL=C
export PYTHONUNBUFFERED=1

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
ROOT="$(cd -- "${SCRIPT_DIR}/.." >/dev/null 2>&1 && pwd)"
cd "${ROOT}" || exit 1

EVIDENCE_DIR="${EVIDENCE_DIR:-${ROOT}/reports/evidence/linux}"
mkdir -p "${EVIDENCE_DIR}"
rm -f "${EVIDENCE_DIR}"/*.log "${EVIDENCE_DIR}"/summary.txt

if [ -x "${ROOT}/.venv/bin/python" ]; then
    PY="${ROOT}/.venv/bin/python"
else
    PY="python3"
fi

PASS=0
FAIL=0
FAILED=()

if command -v timeout >/dev/null 2>&1; then
    TIMEOUT_CMD=(timeout --foreground 180)
else
    TIMEOUT_CMD=()
fi

print_header() {
    printf '\n===== %s =====\n' "$1"
}

pass() {
    PASS=$((PASS + 1))
    printf 'PASS: %s\n' "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    FAILED+=("$1")
    printf 'FAIL: %s\n' "$1"
}

# run_step NAME CMD...
run_step() {
    local name="$1"
    shift
    local log="${EVIDENCE_DIR}/${name}.log"
    print_header "${name}"
    printf '$ %s\n' "$*"
    "${TIMEOUT_CMD[@]}" "$@" >"${log}" 2>&1
    local rc=$?
    cat "${log}"
    if [ "${rc}" -eq 0 ]; then
        pass "${name}"
    else
        fail "${name} (exit ${rc}; see ${log})"
    fi
    return 0
}

# expect_in_log LABEL PATTERN LOG_NAME
expect_in_log() {
    local label="$1"
    local pattern="$2"
    local log="${EVIDENCE_DIR}/${3}.log"
    if [ -f "${log}" ] && grep -Eq -- "${pattern}" "${log}"; then
        pass "${label}"
    else
        fail "${label} (pattern not found: ${pattern})"
    fi
}

# expect_absent_in_log LABEL PATTERN LOG_NAME
expect_absent_in_log() {
    local label="$1"
    local pattern="$2"
    local log="${EVIDENCE_DIR}/${3}.log"
    if [ -f "${log}" ] && grep -Eq -- "${pattern}" "${log}"; then
        fail "${label} (unexpected pattern found: ${pattern})"
    else
        pass "${label}"
    fi
}

printf 'ELF Binary Vulnerability Analysis & Verification Lab - Linux verification\n'
printf 'root     : %s\n' "${ROOT}"
printf 'python   : %s\n' "${PY}"
printf 'evidence : %s\n' "${EVIDENCE_DIR}"

# ---------------------------------------------------------------------------
# 0. Environment
# ---------------------------------------------------------------------------
run_step "00-environment" bash scripts/env_check.sh
if [ -f "${ROOT}/reports/evidence/day01-environment.txt" ]; then
    cp -f "${ROOT}/reports/evidence/day01-environment.txt" \
        "${EVIDENCE_DIR}/day01-environment.txt"
    pass "day01-environment-file"
fi

# ---------------------------------------------------------------------------
# 1. Build and tool tests
# ---------------------------------------------------------------------------
run_step "01-build" make clean all
run_step "02-elfscope-tests" env PYTHONPATH=tools "${PY}" -m unittest discover -s tests -v

# ---------------------------------------------------------------------------
# 2. ELF inspections (evidence for report)
# ---------------------------------------------------------------------------
run_step "03-elfscope-info-stack-vuln" \
    "${PY}" tools/run_elfscope.py info build/stack_overflow/vulnerable --format text
run_step "04-elfscope-security" \
    "${PY}" tools/run_elfscope.py security \
        build/stack_overflow/vulnerable \
        build/stack_overflow/fixed \
        build/format_string/vulnerable \
        build/format_string/fixed \
        build/memory_layout/layout_demo --format markdown
run_step "05-elfscope-compare-stack" \
    "${PY}" tools/run_elfscope.py compare \
        build/stack_overflow/vulnerable build/stack_overflow/fixed --format markdown
run_step "06-elfscope-compare-format" \
    "${PY}" tools/run_elfscope.py compare \
        build/format_string/vulnerable build/format_string/fixed --format markdown
run_step "07-elfscope-inventory" \
    "${PY}" tools/run_elfscope.py inventory build --format markdown

# ---------------------------------------------------------------------------
# 3. Memory layout demo
# ---------------------------------------------------------------------------
run_step "08-memory-layout" ./build/memory_layout/layout_demo

# ---------------------------------------------------------------------------
# 4. Stack overflow: exploit and fixed-version check
# ---------------------------------------------------------------------------
run_step "09-stack-exploit" "${PY}" experiments/stack_overflow/exploit.py
expect_in_log "09-stack-exploit-marker" 'PWNED_BY_RET2WIN' "09-stack-exploit"
expect_in_log "09-stack-exploit-flag" 'FLAG\{stack_overflow_lab_local_only\}' "09-stack-exploit"

run_step "10-stack-fixed-check" "${PY}" experiments/stack_overflow/check_fixed.py
expect_absent_in_log "10-stack-fixed-no-hijack" 'PWNED_BY_RET2WIN' "10-stack-fixed-check"

# ---------------------------------------------------------------------------
# 5. Format string: exploit and fixed-version check
# ---------------------------------------------------------------------------
run_step "11-format-exploit" "${PY}" experiments/format_string/exploit.py
expect_in_log "11-format-exploit-granted" '\[\+\] Access granted\.' "11-format-exploit"
expect_in_log "11-format-exploit-flag" 'FLAG\{format_string_lab_local_only\}' "11-format-exploit"

run_step "12-format-fixed-check" "${PY}" experiments/format_string/check_fixed.py
expect_absent_in_log "12-format-fixed-no-grant" '\[\+\] Access granted\.' "12-format-fixed-check"

# ---------------------------------------------------------------------------
# 6. GDB evidence (scripts are expected to finish with GDB_EVIDENCE_OK markers)
# ---------------------------------------------------------------------------
run_gdb_step() {
    local name="$1"
    local script="$2"
    local binary="$3"
    local expected="$4"
    if [ ! -f "${script}" ]; then
        fail "${name} (missing ${script})"
        return 0
    fi
    run_step "${name}" gdb -q -batch -x "${script}" --args "${binary}"
    expect_in_log "${name}-sentinel" "${expected}" "${name}"
}

run_gdb_step "13-gdb-stack-overflow" \
    "experiments/stack_overflow/gdb/inspect_overflow.gdb" \
    "build/stack_overflow/vulnerable" \
    'GDB_EVIDENCE_OK: stack_overflow'
run_gdb_step "14-gdb-stack-frame" \
    "experiments/stack_overflow/gdb/inspect_frame.gdb" \
    "build/stack_overflow/vulnerable" \
    'GDB_EVIDENCE_OK: stack_frame'
run_gdb_step "15-gdb-format" \
    "experiments/format_string/gdb/inspect_vprintf.gdb" \
    "build/format_string/vulnerable" \
    'GDB_EVIDENCE_OK: format_string'

# ---------------------------------------------------------------------------
# 7. Summary
# ---------------------------------------------------------------------------
SUMMARY="${EVIDENCE_DIR}/summary.txt"
{
    printf 'ELF Binary Vulnerability Analysis & Verification Lab\n'
    printf 'Linux verification summary\n'
    printf 'timestamp_utc: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf 'python       : %s\n' "${PY}"
    printf 'passed       : %d\n' "${PASS}"
    printf 'failed       : %d\n' "${FAIL}"
    if [ "${FAIL}" -gt 0 ]; then
        printf '\nfailed checks:\n'
        for item in "${FAILED[@]}"; do
            printf '  - %s\n' "${item}"
        done
    fi
    printf '\nper-step logs:\n'
    find "${EVIDENCE_DIR}" -maxdepth 1 -type f -name '*.log' -printf '  %f\n' 2>/dev/null | sort
} | tee "${SUMMARY}"

printf '\nEvidence: %s\n' "${EVIDENCE_DIR}"
if [ "${FAIL}" -gt 0 ]; then
    printf 'RESULT: FAIL (%d check(s) failed)\n' "${FAIL}"
    exit 1
fi
printf 'RESULT: PASS (%d check(s) passed)\n' "${PASS}"
exit 0
