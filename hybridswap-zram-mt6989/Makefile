# SPDX-License-Identifier: GPL-2.0-only
ifneq ($(KERNELRELEASE),)
obj-m := hyb_zram_quiet.o
else
KDIR ?=
JOBS ?= 2
HOSTCC ?= cc

.PHONY: all modules clean test
all: modules

modules:
	@test -n "$(KDIR)" && test -s "$(KDIR)/Module.symvers" || \
		{ echo 'Set KDIR to the exact prepared kernel output with Module.symvers' >&2; exit 1; }
	@case "$(JOBS)" in 1|2) ;; *) echo 'JOBS must be 1 or 2' >&2; exit 1 ;; esac
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH=arm64 LLVM=1 LLVM_IAS=1 LOCALVERSION= -j$(JOBS) modules

clean:
	@test -n "$(KDIR)"
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" clean

test:
	@set -eu; bin=$$(mktemp /tmp/hyb-zram-quiet-test.XXXXXX); \
	trap 'rm -f "$$bin"' EXIT; \
	$(HOSTCC) -std=c11 -O2 -Wall -Wextra -Werror tests/log_filter_test.c -o "$$bin"; \
	"$$bin"
endif
