# ELF Binary Vulnerability Analysis & Verification Lab
# Local, self-contained Linux x86-64 lab targets.
#
# Safety: these binaries are deliberately vulnerable teaching targets.
# Never expose them on a network or run them outside a local lab environment.

CC      ?= gcc
PYTHON  ?= python3
BUILD   := build

# ---------------------------------------------------------------------------
# Target paths
# ---------------------------------------------------------------------------
STACK_VULN  := $(BUILD)/stack_overflow/vulnerable
STACK_FIXED := $(BUILD)/stack_overflow/fixed
FMT_VULN    := $(BUILD)/format_string/vulnerable
FMT_FIXED   := $(BUILD)/format_string/fixed
LAYOUT_DEMO := $(BUILD)/memory_layout/layout_demo

ALL_BINS := $(STACK_VULN) $(STACK_FIXED) $(FMT_VULN) $(FMT_FIXED) $(LAYOUT_DEMO)

# ---------------------------------------------------------------------------
# Compile profiles
#
# stack vulnerable : no canary, no PIE, executable stack, no RELRO, no FORTIFY
# stack fixed      : PIE, canary, NX, full RELRO, FORTIFY_SOURCE
# format vulnerable: PIE, canary, NX, full RELRO, NO FORTIFY (required so the
#                    deliberate %n experiment is not blocked by glibc)
# format fixed     : PIE, canary, NX, full RELRO, FORTIFY_SOURCE
# layout demo      : no canary, no PIE (address-region demonstration only)
# ---------------------------------------------------------------------------

COMMON_WARNINGS := -Wall -Wextra

STACK_VULN_CFLAGS := $(COMMON_WARNINGS) -O0 -g -fno-omit-frame-pointer \
	-fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
STACK_VULN_LDFLAGS := -no-pie -Wl,-z,execstack -Wl,-z,norelro

HARDEN_CFLAGS := $(COMMON_WARNINGS) -O2 -g -fstack-protector-strong -fPIE \
	-fstack-clash-protection -D_FORTIFY_SOURCE=2 \
	-Wformat=2 -Werror=format-security
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

FMT_VULN_CFLAGS := $(COMMON_WARNINGS) -O0 -g -fno-omit-frame-pointer \
	-fstack-protector-strong -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
FMT_VULN_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack

LAYOUT_CFLAGS := $(COMMON_WARNINGS) -O0 -g -fno-omit-frame-pointer \
	-fno-stack-protector -fno-pie -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
LAYOUT_LDFLAGS := -no-pie -Wl,-z,norelro -Wl,-z,noexecstack

# ---------------------------------------------------------------------------
# Phony targets
# ---------------------------------------------------------------------------
.PHONY: all clean test verify help

all: $(ALL_BINS)

help:
	@printf '%s\n' \
		'ELF Binary Vulnerability Analysis & Verification Lab' \
		'' \
		'  make all     Build all lab binaries into build/' \
		'  make test    Run ELFScope unit tests (Python standard library only)' \
		'  make verify  Run the full Linux verification harness (WSL/Ubuntu)' \
		'  make clean   Remove build/' \
		'  make help    Show this help' \
		'' \
		'Linux build prerequisites: gcc, make, gdb, python3, pwntools.' \
		'See README.md and MANUAL_VERIFICATION.md.'

# ---------------------------------------------------------------------------
# Build rules
# ---------------------------------------------------------------------------
$(STACK_VULN): src/stack_overflow/vulnerable.c | $(BUILD)/stack_overflow
	$(CC) $(STACK_VULN_CFLAGS) -o $@ $< $(STACK_VULN_LDFLAGS)

$(STACK_FIXED): src/stack_overflow/fixed.c | $(BUILD)/stack_overflow
	$(CC) $(HARDEN_CFLAGS) -o $@ $< $(HARDEN_LDFLAGS)

$(FMT_VULN): src/format_string/vulnerable.c | $(BUILD)/format_string
	$(CC) $(FMT_VULN_CFLAGS) -o $@ $< $(FMT_VULN_LDFLAGS)

$(FMT_FIXED): src/format_string/fixed.c | $(BUILD)/format_string
	$(CC) $(HARDEN_CFLAGS) -o $@ $< $(HARDEN_LDFLAGS)

$(LAYOUT_DEMO): src/memory_layout/layout_demo.c | $(BUILD)/memory_layout
	$(CC) $(LAYOUT_CFLAGS) -o $@ $< $(LAYOUT_LDFLAGS)

$(BUILD)/stack_overflow $(BUILD)/format_string $(BUILD)/memory_layout:
	@mkdir -p $@

# ---------------------------------------------------------------------------
# Developer utilities
# ---------------------------------------------------------------------------
test:
	PYTHONPATH=tools $(PYTHON) -m unittest discover -s tests -v

verify:
	bash scripts/verify_linux.sh

clean:
	rm -rf $(BUILD)
