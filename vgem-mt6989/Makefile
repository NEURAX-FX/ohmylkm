# SPDX-License-Identifier: GPL-2.0-only
ifneq ($(KERNELRELEASE),)
obj-m := vgem.o
vgem-y := vgem_drv.o vgem_fence.o
else
KDIR ?=
JOBS ?= 2

.PHONY: all modules clean

all: modules

modules:
	@test -n "$(KDIR)" || { echo 'Set KDIR to the matching prepared kernel build directory' >&2; exit 1; }
	@case "$(JOBS)" in 1|2) ;; *) echo 'JOBS must be 1 or 2' >&2; exit 1 ;; esac
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH=arm64 LLVM=1 LLVM_IAS=1 LOCALVERSION= -j$(JOBS) modules

clean:
	@test -n "$(KDIR)" || { echo 'Set KDIR to clean the matching prepared kernel build directory' >&2; exit 1; }
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" clean
endif
