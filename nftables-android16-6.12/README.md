# nftables-android16-6.12

Out-of-tree `nf_tables` + `nf_flow_table` LKM set built against Ylarod's `android16-6.12` DDK (`/opt/ddk/kdir/android16-6.12`, `6.12.76-4k`, AArch64, 4K pages, `CONFIG_CFI_CLANG=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_EXTENDED_MODVERSIONS=y`, `CONFIG_GENDWARFKSYMS=y`, `CONFIG_DEBUG_INFO_BTF_MODULES=y`) without modifying `/opt/ddk`.

## Modules (21)

- Core: `nf_tables.ko` (with `NF_TABLES_INET`, `NF_TABLES_IPV4`, `NF_TABLES_IPV6`, `NF_TABLES_ARP`, `NF_TABLES_NETDEV`)
- Match / action / NAT: `nft_ct`, `nft_nat`, `nft_chain_nat`, `nft_masq`, `nft_limit`, `nft_redir`, `nft_log`, `nft_fib`, `nft_fib_ipv4`, `nft_fib_ipv6`, `nft_fib_inet`, `nft_reject`, `nft_reject_ipv4`, `nft_reject_ipv6`, `nft_reject_inet`
- Flow offload: `nf_flow_table`, `nf_flow_table_inet`, `nft_flow_offload`
- Transparent proxy / socket: `nft_tproxy`, `nft_socket`

### Why `NF_TABLES_BRIDGE` is excluded

The `android16-6.12` GKI kernel has `CONFIG_NETFILTER_FAMILY_BRIDGE` disabled (`struct netns_nf` has no `hooks_bridge[]`, and `nf_hook_entry_head()` has no `NFPROTO_BRIDGE` branch). Enabling bridge nftables would either shift `struct netns_nf` (breaking host ABI) or fail at hook registration (`-EAFNOSUPPORT`).

## Host ABI Preservation (3 patches)

1. `0001-preserve-struct-net-move-nft-state-to-pernet.patch`: removes `struct netns_nftables nft` from `struct net`, moves `gencursor` and `base_seq` into `struct nftables_pernet`, and exports `nf_tables_net_id`.
2. `0002-nft-chain-nat-inet-family-ops-adapter.patch`: replaces missing host symbols `nf_nat_inet_register_fn` / `nf_nat_inet_unregister_fn` with dual IPv4 + IPv6 registration backed by `chain_alloc_size` in `nft_chain_type`.
3. `0003-flowtable-private-pernet-host-abi.patch`: removes `struct netns_ft ft` from `struct net` and `offload_timeout` from `struct nf_tcp_net` / `struct nf_udp_net`, moving them into private pernet storage (`nf_flow_table_net_id`).

## DDK Build Fixes (without touching `/opt/ddk`)

- **Strict `modpost`**: Ylarod's DDK comments out `check_exports(mod)` and `s->module = exp->module` in `scripts/mod/modpost.c`, which produces empty `__versions` / `__version_ext_crcs` and empty `MODULE_INFO(depends)`. `scripts/build.py` compiles an unpatched `modpost` in `work/host/modpost` and passes `MODPOST=...` to Kbuild so all 534 modversion CRCs and real inter-module dependencies are emitted.
- **Split BTF**: `vmlinux` contains duplicate `struct module` BTF entries (ids 257 and 28464), causing `distilled_base` relocation to reject `.BTF.base`. Passing `MODULE_PAHOLE_FLAGS=` emits standard split `.BTF` against `vmlinux` (all 21/21 pass `bpftool --base-btf vmlinux`).

## Build, Verify, Package

```bash
JOBS=2 python3 nftables-android16-6.12/scripts/build.py
python3 nftables-android16-6.12/scripts/verify.py
python3 nftables-android16-6.12/scripts/package.py
```

## Magisk / KernelSU / APatch ZIPs (no `META-INF`, no `/system` overlay)

- `magisk/nftables-android16-6.12-magisk-v1.0.zip`: stores `.ko` under `$MODDIR/modules/` and loads in topological dependency order at `post-fs-data` on boot.
- `magisk/nftables-android16-6.12-magisk-v1.0-hotload.zip`: `SKIPUNZIP=1`, extracts `.ko` directly to `/data/local/tmp/nftables-android16-6.12/modules/`, hot-loads in-place in topological dependency order during `customize.sh` (live Android `BOOTMODE=true`), and persists at `post-fs-data` on reboot.

## Runtime Caveats (important)

1. **Untrimmed ksymtab required (`CONFIG_TRIM_UNUSED_KSYMS=n`)**: Of 256 unique host symbols imported by these 21 modules, **172** are in Android 16 6.12's GKI KMI symbol lists (`gki/aarch64/symbols/*`), while **84** (e.g. `nf_nat_ipv4_register_fn`, `nf_ct_netns_get`, `nf_tproxy_get_sock_v4`, `nf_send_reset`, `nf_nat_setup_info`, `nf_log_packet`, `cgroup_get_from_path`, etc.) are exported in the DDK's untrimmed `vmlinux` (`CONFIG_TRIM_UNUSED_KSYMS=n`) but trimmed on official Google-signed stock GKI kernels (`CONFIG_TRIM_UNUSED_KSYMS=y`). On an untrimmed custom/KSU 6.12 kernel (like the DDK config or KSU kernels built with `TRIM_UNUSED_KSYMS=n`), all 256 resolve; on a trimmed stock GKI kernel, `insmod` will fail with `Unknown symbol`.
2. **4K page size & `CONFIG_LTO_NONE` / KCFI**: Built for `6.12.76-4k` (`CONFIG_ARM64_4K_PAGES=y`, `CONFIG_CFI_CLANG=y`, `CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y`). 16K-page kernels or kernels with mismatched KMI CRCs will reject load via `module_layout` / symbol CRCs.
3. **Module signature / lockdown**: Built modules are unsigned; target kernel must have `CONFIG_MODULE_SIG_FORCE=n`.
