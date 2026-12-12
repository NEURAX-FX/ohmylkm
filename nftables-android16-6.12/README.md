# nftables-android16-6.12

Out-of-tree `nf_tables` + `nf_flow_table` + `nft_gki_shim` LKM set built against Ylarod's `android16-6.12` DDK (`/opt/ddk/kdir/android16-6.12`, `clang-r536225`) without modifying `/opt/ddk`, adapted for stock Google-signed Android 16 6.12 GKI kernels (`CONFIG_TRIM_UNUSED_KSYMS=y`, `CONFIG_CFI_CLANG=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_EXTENDED_MODVERSIONS=y`, `CONFIG_ARM64_4K_PAGES=y`, `CONFIG_LTO_NONE=y`).

## Target Device Extraction (`boot.img` -> `inputs/`)

Place the device's original `boot.img` at `nftables-android16-6.12/boot.img` (gitignored) and extract the real kernel tables:

```bash
python3 nftables-android16-6.12/scripts/extract_boot.py
```

This extracts (all gitignored under `inputs/`):
- `inputs/boot-image/Image`: raw ARM64 kernel image
- `inputs/target.config`: live kernel `.config` from `IKCONFIG`
- `inputs/boot-image/target.btf`: embedded `vmlinux` BTF
- `inputs/boot-image/target.kallsyms`: full kernel symbol table (132,200 symbols on `6.12.69-android16-6-g5fd39602326e-ab16372235-4k`)
- `inputs/Module.symvers`: real exported `__ksymtab`/`__kcrctab` table (9,933 symbols under `CONFIG_TRIM_UNUSED_KSYMS=y`)

## Modules (39 in real-target mode)

- GKI trimmed-ksymtab shim (loads first): `nft_gki_shim.ko` — resolves all 101 trimmed host symbols present in `vmlinux` kallsyms (100 functions + `audit_enabled`) via kprobe-located `kallsyms_lookup_name` and exports KCFI-matching typed wrappers (`101/101` outgoing KCFI typeids statically verified bit-for-bit against `Image[fn-4]`).
- Core & helpers: `nf_tables.ko` (`NF_TABLES_INET`, `NF_TABLES_IPV4`, `NF_TABLES_IPV6`, `NF_TABLES_ARP`, `NF_TABLES_NETDEV`, built-in `nft_objref`), `nfnetlink_osf`, `nf_dup_netdev`
- Match / action / NAT / netdev: `nft_ct`, `nft_nat`, `nft_chain_nat`, `nft_masq`, `nft_limit`, `nft_redir`, `nft_log`, `nft_compat`, `nft_connlimit`, `nft_numgen`, `nft_queue`, `nft_quota`, `nft_tunnel`, `nft_hash`, `nft_osf`, `nft_xfrm`, `nft_dup_netdev`, `nft_fwd_netdev`, `nft_fib`, `nft_fib_ipv4`, `nft_fib_ipv6`, `nft_fib_inet`, `nft_fib_netdev`, `nft_reject`, `nft_reject_ipv4`, `nft_reject_ipv6`, `nft_reject_inet`, `nft_reject_netdev`, `nft_dup_ipv4`, `nft_dup_ipv6`
- Flow offload: `nf_flow_table`, `nf_flow_table_inet`, `nft_flow_offload`
- Transparent proxy / socket: `nft_tproxy`, `nft_socket`

### Excluded modules (hard host ABI blockers)

- `NF_TABLES_BRIDGE` (`nf_conntrack_bridge`, `nft_meta_bridge`, `nft_reject_bridge`): 6.12 GKI disables `CONFIG_NETFILTER_FAMILY_BRIDGE` (`struct netns_nf` has no `hooks_bridge[]`, `nf_hook_entry_head()` has no `NFPROTO_BRIDGE` branch).
- `NFT_SYNPROXY` (`nf_synproxy_core`, `nft_synproxy`): 6.12 GKI disables `CONFIG_NETFILTER_SYNPROXY` and `CONFIG_SYN_COOKIES`; enabling it mutates `enum nf_ct_ext_id` / `struct nf_ct_ext` and requires built-in `nf_ct_ext_type_len[NF_CT_EXT_SYNPROXY]`.

## Host ABI Preservation (5 patches)

1. `0001-preserve-struct-net-move-nft-state-to-pernet.patch`: removes `struct netns_nftables nft` from `struct net`, moves `gencursor` and `base_seq` into `struct nftables_pernet`, and exports `nf_tables_net_id`.
2. `0002-nft-chain-nat-inet-family-ops-adapter.patch`: replaces missing host symbols `nf_nat_inet_register_fn` / `nf_nat_inet_unregister_fn` with dual IPv4 + IPv6 registration backed by `chain_alloc_size` in `nft_chain_type`.
3. `0003-flowtable-private-pernet-host-abi.patch`: removes `struct netns_ft ft` from `struct net` and `offload_timeout` from `struct nf_tcp_net` / `struct nf_udp_net`, moving them into private pernet storage (`nf_flow_table_net_id`).

4. `0004-audit-enabled-indirect-for-gki-shim.patch`: redirects `audit_enabled` in `include/linux/audit.h` through `(*nft_gki_audit_enabled_ptr)` exported by `nft_gki_shim.ko`.
5. `0005-align-6.12.69-conncount-and-nf-queue-abi.patch`: aligns `struct nf_conncount_list` and `struct nf_queue_entry` from DDK 6.12.76 headers back to real target 6.12.69 `target.btf`.
## Build, Verify, Package

```bash
python3 nftables-android16-6.12/scripts/extract_boot.py
JOBS=8 python3 nftables-android16-6.12/scripts/build.py
python3 nftables-android16-6.12/scripts/verify.py
python3 nftables-android16-6.12/scripts/package.py
```

## Magisk / KernelSU / APatch ZIPs (no `META-INF`, no `/system` overlay)

- `magisk/nftables-android16-6.12-magisk-v1.1.zip`: stores 39 `.ko` under `$MODDIR/modules/` and loads in topological dependency order at `post-fs-data` on boot.
- `magisk/nftables-android16-6.12-magisk-v1.1-hotload.zip`: `SKIPUNZIP=1`, extracts 39 `.ko` directly to `/data/local/tmp/nftables-android16-6.12/modules/`, hot-loads in-place in topological dependency order during `customize.sh` (`BOOTMODE=true`), and persists at `post-fs-data` on reboot.

## Runtime Requirements

- Target kernel must match the extracted `boot.img` ABI (`6.12.69-android16-6-g5fd39602326e-ab16372235-4k`, 4K pages, `CONFIG_KPROBES=y`, `CONFIG_MODULE_SIG_FORCE=n`, `module_layout` CRC `0x797f2b3e`).
- Static verification checks all 22 host struct layouts against `target.btf`, all 39 split `.BTF` sections against `target.btf`, all modversion CRCs against real `inputs/Module.symvers`, all 101/101 `nft_gki_shim.ko` outgoing KCFI typeids + 7/7 host callback KCFI typeids against `Image[fn-4]`, and zero collisions with `protected_symbol_exports[]`.
