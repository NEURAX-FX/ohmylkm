# storage-mt6989 构建与验证记录

本记录绑定下方列出的二进制；重新构建后必须重新核对哈希。

## 交付物（storage-mt6989/output/）

| 模块 | 大小 | SHA256 |
|---|---|---|
| btrfs.ko | 28,910,200 | `cacced1c453d6f7701f27d693cfd16cdbfc1d44a4063bde2ac91ad4167ff10e4` |
| nvmet.ko | 2,398,032 | `04b83d9c561d17cb0cff6b303af20dc7d1c58251b3e92010388ce2033a321c66` |
| nvme-loop.ko | 505,928 | `8c3321319348f8c1cf336f0f347417b7787dacf2c8844bbfd2274a4b7ce84614` |
| nvme-fabrics.ko | 493,296 | `8cd997c4374683222277c292614cc9f98cba2ba9fef2fadb0e18f7dd9693ec65` |
| raid6_pq.ko | 557,320 | `9d16859bb547480882a0957eb5c358c11cb7854c113f37540d85571a5f96af23` |
| xor.ko | 281,216 | `0b717a312108d8f2c86d11bf7582adc4d108fc191b632c59bed64f062d3e4568` |
| xor-neon.ko | 163,984 | `da863e5929c5574836c0620c164d23dd4a6cd1537a94fc31d175a8c3ddd85e23` |
| xxhash_generic.ko | 254,240 | `6b8fd51ba34ed616d36a38a2e3828a8bd68da7a4f476e3be21ca8349292eb275` |

vermagic（全部一致）：`6.1.115-android14-oki-xiaoxiaow SMP preempt mod_unload modversions aarch64`

## 来源

- 驱动源码：`nftables-mt6989/work/kernel-abi-port`（上游 OnePlusOSS 固定提交
  `b1ea2c8ce2ef0f73927a593aa450f88143e3584a`）。`patches/btrfs/` 为有序的
  22 个内核补丁，支持带等级的 defrag、文件及目录压缩属性和 ZSTD 负等级。
  NVMe target 的改动见
  `patches/nvmet-buf-wasync.patch`：`nvmet_file_execute_rw()` 的
  IOCB_NOWAIT 快速路径原先只检查 `FMODE_NOWAIT`，而 F2FS 只设置该标志、
  不设置 `FMODE_BUF_WASYNC`，缓存写入在 `generic_write_checks_count()`
  处被以 -EINVAL 拒绝并最终表现为块设备 EIO。现按读写方向分别要求
  `FMODE_BUF_RASYNC`（读）与 `FMODE_BUF_WASYNC`（写），不满足时走
  `buffered_io_wq` 阻塞路径；直接 I/O、FUA、Flush、Discard 路径不变。
- 静态验证证据：`nftables-mt6989/work/boot-recovery/` 下的 `Image` 和
  `target.config`，以及 `nftables-mt6989/inputs/Module.symvers`。三者均与
  存储验证器固定哈希一致。当前 `inputs/boot-image/Image` 和 `inputs/target.config`
  来自不同构建，不能替代验证器指定的镜像和配置。

## 配置

相对宿主配置的全部差异（`olddefconfig` 后逐项核对，其余任何差异会使构建失败）：

```
CONFIG_NVME_TARGET=m            CONFIG_RAID6_PQ=m
CONFIG_NVME_TARGET_LOOP=m       CONFIG_RAID6_PQ_BENCHMARK=y
CONFIG_NVME_FABRICS=m           CONFIG_XOR_BLOCKS=m
CONFIG_BTRFS_FS=m               CONFIG_CRYPTO_XXHASH=m
CONFIG_BTRFS_FS_POSIX_ACL=y
```

`NVME_FABRICS`、`RAID6_PQ`、`XOR_BLOCKS`、`CRYPTO_XXHASH` 是 Kconfig `select`
自动推导的；`BTRFS_FS_POSIX_ACL=y` 是唯一偏离 Kconfig 默认值的选择（各发行版
内核均启用；只影响 `fs/btrfs` 目录内代码）。`NVME_TARGET`、`BTRFS_FS` 等选项
在核心代码（`include/`、`block/`、`mm/` 等）中没有任何 C 级引用，启用它们
不改变任何宿主结构体布局。

## 执行结果

| 检查 | 结果 |
|---|---|
| prepare（scripts/config + olddefconfig + 漂移闸门 + modules_prepare） | 通过 |
| 8 个模块全部链接成功（依赖序 M= 构建，KBUILD_EXTRA_SYMBOLS 串联） | 通过 |
| Btrfs 逐补丁 ARM64 模块编译、链接与 modpost | 22/22 |
| Linux 6.1.115 x86_64 QEMU：比较 defrag、属性与挂载等级的编码数据，验证继承、重新挂载、标志修改和只读文件系统检查 | 通过 |
| MT6989 物理设备：用户报告本次 Btrfs 全部实机测试通过 | 通过 |
| 静态验证：858 个导入全部有提供者；866 个 CRC 全部与提供者一致 | 通过 |
| vermagic 与宿主 Image 内唯一 vermagic 字符串相等 | 通过 |
| modinfo depends 与实际使用提供者一致；4 条 softdep 全部有归宿 | 通过 |
| 验证器负例测试（12 类故障，控制组通过） | 12/12 |
| 验证输入（Image / symvers / target.config）SHA256 与固定值一致 | 通过 |

## 限制

- QEMU 使用应用同一组补丁的上游 6.1.115 内核；物理设备测试由用户在
  MT6989 实机完成并报告全部通过。
- 模块无 `.BTF` 节（宿主无 `vmlinux` ELF）。
- 加载需要 vermagic、modversions、签名与 SELinux 策略全部匹配；禁止强制加载
  不匹配的模块。
