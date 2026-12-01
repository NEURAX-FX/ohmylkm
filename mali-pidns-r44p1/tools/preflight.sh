#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Read-only device preflight. Does not load anything or write tracing controls.
set -eu
if [ "$(id -u)" != 0 ]; then
    echo 'Run as root on the Android device.' >&2
    exit 1
fi
uname -a
printf '\nGPU context-init symbol (use the exact module suffix as driver=):\n'
if ! awk '$3 == "kbase_context_common_init" { print; found=1 } END { exit !found }' /proc/kallsyms; then
    echo 'Required symbol absent; no guessed addresses or offsets.' >&2
    exit 1
fi
printf '\nOptional dump guard symbol (required only for dump_guard=1):\n'
awk '$3 == "kbasep_csf_sync_kcpu_dump_locked" { print }' /proc/kallsyms
printf '\nExported helper and kprobe symbols:\n'
awk '$3 == "find_get_pid" || $3 == "__task_pid_nr_ns" || $3 == "register_kprobe" {print}' /proc/kallsyms
printf '\nRunning kernel config (when exposed):\n'
if [ -r /proc/config.gz ]; then
    zcat /proc/config.gz | grep -E 'CONFIG_(PID_NS|KPROBES|KALLSYMS|MODVERSIONS|CFI_CLANG|STRICT_MODULE_RWX|MODULE_SIG_FORCE|FUNCTION_TRACER|LIVEPATCH|ARM64_BTI_KERNEL|SHADOW_CALL_STACK|DYNAMIC_SCS|ARM64_PTR_AUTH_KERNEL)(=| is)'
else
    echo '/proc/config.gz unavailable; obtain the exact build config separately.'
fi
printf '\nGlobal Kprobes switch (never changed by this script):\n'
if [ -r /sys/kernel/debug/kprobes/enabled ]; then
    enabled=$(cat /sys/kernel/debug/kprobes/enabled)
    printf '%s\n' "$enabled"
    if [ "$enabled" != 1 ]; then
        echo 'Kprobes globally disabled; workaround cannot operate.' >&2
        exit 1
    fi
else
    echo 'Global switch unavailable; require observed hits from a controlled ioctl smoke.'
fi
printf '\nModule and Mali device:\n'
cat /proc/modules
ls -l /dev/mali0
printf '\nThis preflight is NOT ABI verification or authorization to force-load.\n'
