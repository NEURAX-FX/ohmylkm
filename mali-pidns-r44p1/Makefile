# SPDX-License-Identifier: GPL-2.0-only
ifneq ($(KERNELRELEASE),)
obj-m := mali_pidns.o
else
KDIR ?=
JOBS ?= 2
HOSTCC ?= cc

.PHONY: all modules clean test
all: modules
modules:
	@test -n "$(KDIR)" || { echo 'Set KDIR to the matching prepared kernel build directory' >&2; exit 1; }
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH=arm64 LLVM=1 LLVM_IAS=1 -j$(JOBS) modules
clean:
	@test -n "$(KDIR)"
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" clean
test:
	@set -eu; bin=$$(mktemp /tmp/mali-pidns-test.XXXXXX); \
	trap 'rm -f "$$bin"' EXIT; \
	for src in tests/logic_test.c tests/dump_guard_test.c; do \
		$(HOSTCC) -std=c11 -Wall -Wextra -Werror "$$src" -o "$$bin"; \
		"$$bin"; \
	done
endif
