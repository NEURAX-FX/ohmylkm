# MT6989 Mali r44p1 PID Namespace 与 KCPU dump 辅助 LKM

**不替换原厂 Mali 模块。** `mali_pidns.c` 对 context 创建中的一条已验证调用打 Kprobe，修复全局 TGID 被当作当前 PID Namespace 编号查找的问题。不会改 `kctx->pid/tgid`，不会复制私有 `kbase_context`，不会接管 GPU scheduler、MMU 或恢复流程。

v1.1 新增可选 `dump_guard=1`：在准确的 `kbasep_csf_sync_kcpu_dump_locked` 入口对 `file == NULL` 的 dmesg 转储直接返回 0，避免已报告的 256 字节拼接越界。**这是止崩 mitigation，不是 Fence hang 或缓冲区实现的根治。** 不修改 Fence、GPU 队列、超时阈值或后续 recovery/reset。

**设备证据：用户报告原 v1.0 PID 修复正常工作；随后报告 Fence timeout 的原厂 KCPU dump 内 `BRK #0x5512` 崩溃。新 v1.1 dump guard 仅完成本地编译/行为检查，尚未由用户在设备验证。** 本地保存构建配置仍为 `CONFIG_PID_NS=n`，不能从前版成功外推新 guard 的硬件安全或其他内核的 ABI；禁止强制加载。需保留准确运行内核的配置、生成头文件、编译器和 `Module.symvers`，vermagic 相同不足以证明 ABI 一致。

完整设备修复补丁归档于 [`patches/mali-pidns-r44p1.patch`](patches/mali-pidns-r44p1.patch)。

## 文件

| 文件 | 用途 |
|---|---|
| `mali_pidns.c` | 调用点发现、验证、Kprobe 和只读计数器 |
| `pidns_logic.h` | 严格 AArch64 BL/PLT 解码和 TGID 参数变换 |
| `tests/logic_test.c` | 解码边界、错误机器码、PID/TGID 与 observe 模式行为测试 |
| `dump_guard_logic.h` / `tests/dump_guard_test.c` | PAC/SCS 入口校验、NULL-file 返回与 SP/X18/FP/LR 保持行为测试 |
| `tools/build.sh` | 显式匹配构建环境；默认拒绝 PID_NS=n 配置 |
| `tools/verify_ko.py` | 对给定目标 symvers 检查未定义符号和全部导入 CRC |
| `tools/preflight.sh` | 设备只读检查，不加载模块、不修改 tracing |
| `tools/ioctl_probe.c` | CSF 1.21 VERSION_CHECK/SET_FLAGS，支持非主线程创建 |
| `AUDIT.md` | 全 r44p1 审计、覆盖边界、剩余风险 |

## 为什么这样修

原代码先保存 init namespace 中的 `current->tgid`，再调用按当前 namespace 查找的 `find_get_pid(kctx->tgid)`。子 namespace 中会找不到 task，或者碰撞到另一个 task。`-ESRCH → NULL → -ENOMEM` 是误导性的错误传播。

LKM 在 `kbase_context_common_init` 中找到唯一 `BL find_get_pid`，在该调用之前只把 W0 改为 `__task_pid_nr_ns(current, PIDTYPE_TGID, NULL)`。原调用随后照常执行，取得带引用的正确 `struct pid`；原 `pid_task/get_task_struct/put_pid`、mmgrab、错误回滚和 teardown 不变。非 leader 线程使用 TGID，绝不替换成 TID。初始 namespace 中两个编号相同，不改寄存器。

这与源码首选修复目的相同，但**不是**全驱动 PID Namespace 修复；其余 lookup 不能用当前任务的虚拟 TGID 代替目标 context 的 TGID，详见审计报告。

## 调用点与安全门

- 默认匹配 `mali_kbase_mt6989_r44:kbase_context_common_init`；从设备 `/proc/kallsyms` 确认实际模块名。内建驱动传 `driver=`。
- 只接受精确符号名、模块归属和有界 kallsyms 区间，扫描上限 16 KiB；该区间不是 ELF `st_size` 保证，可能包含对齐填充。
- 只接受 AArch64 BL 直接指向 `find_get_pid`，或者 Linux 6.1 标准三指令 module PLT：`ADRP x16; ADD x16,x16,#imm12; BR x16`。不猜偏移；内联、LTO clone、未知 veneer、符号裁剪、多个/零个候选均拒绝。
- 注册 disabled callsite probe，复核实际地址和保存的原 opcode，再 enable。运行中 W0 必须等于当前进程全局 TGID，否则不改并累计 `mismatches`。
- 安装时已聚合/共享的 callsite probe 拒绝；运行中发现聚合则停止修正并累计 `conflicts`。**禁止同时在该调用点添加 Kprobe、perf probe、BPF kprobe 或其他修改寄存器的插桩。** 无公开 API 可原子独占该地址；不能保证恶意或违规并发新增探针时的控制流，检测后停止测试并卸载。
- `locally_enabled` 只表示本 probe 的本地 flags，不代表全局启用或实际命中。全局 disarm 会暂停修复；检查 `/sys/kernel/debug/kprobes/enabled`（若可读）并用 ioctl 前后 hits 增量证明运行。模块不自动修改全局开关。
- PID probe handler 无分配、无阻塞锁、无 GPU 私有指针；RCU 在内核 helper 内部处理，不修改 PC/LR/返回值。可选 dump guard 则在验证的未执行 prologue 入口设置 X0=0、PC=原始 X30 并返回 1，使 Kprobes 不执行该入口指令；SP、X18、X29、X30 均不变。
- 仅由 Kprobes 内核框架管理 breakpoint 与原始 BL 模拟；**不直接写只读代码、不改 RWX、不用 `/dev/kmem` 或停用 CFI**。不需要 CONFIG_LIVEPATCH，也不依赖 Ftrace。
- 所有 handler 在 `unregister_kprobe` 同步完成后才能卸载。GPU 模块卸载时 Kprobes 标记 probe GONE；不自动跟踪模块重载，必须卸载/重载辅助 LKM。禁止 force unload。
- observe 也会安装 breakpoint，不是零风险。首次测试需可恢复设备、空闲 GPU 和可用重启手段；不在日常使用中的 GPU 上冒险。

## 构建

准备的 `KDIR` 必须是**运行内核的准确构建输出**，含 `.config`、生成头文件和真实 `Module.symvers`；模块签名要求也必须满足。

```sh
cd /home/neurax/ohmylkm/mali-pidns-r44p1
make test
KDIR=/path/to/exact/kernel/out \
TOOLCHAIN_BIN=/path/to/matching/clang/bin \
./tools/build.sh
python3 tools/verify_ko.py mali_pidns.ko /path/to/exact/Module.symvers \
  --llvm-bin /path/to/matching/clang/bin
modinfo mali_pidns.ko
```

本机已有环境的**非部署编译检查**，可复现命令：

```sh
W=/home/neurax/ohmylkm/nftables-mt6989/work
KDIR="$W/build-abi-port" TOOLCHAIN_BIN="$W/toolchain/bin" HOST_TOOLS="$W/host" \
ALLOW_NO_PID_NS_BUILD_TEST=1 ./tools/build.sh \
  "HOSTCC=gcc -std=gnu11 -isystem $W/host-compat/usr/include -I$W/host/usr/include"
```

该配置的 `PID_NS=n`、`FUNCTION_TRACER=n` 与用户报告的当前内核不同；即使 CRC 检查通过，也不能把这个文件当作已经验证可加载。不要启用 ignore-modversions/ignore-vermagic，不要伪造 CRC，不要对原 `.ko` 改 vermagic。

## 手动加载与回滚

**先准备匹配内核重编译的 `.ko`。以下只在你自己的可恢复测试机执行，不提供自动启动脚本。**

```sh
# Android root shell
sh /data/local/tmp/preflight.sh
# 从输出读取实际模块名，例：mali_kbase_mt6989_r44
insmod /data/local/tmp/mali_pidns.ko driver=mali_kbase_mt6989_r44 apply=0
dmesg | tail -n 40
cat /sys/module/mali_pidns/parameters/locally_enabled
cat /sys/module/mali_pidns/parameters/hits
cat /sys/module/mali_pidns/parameters/namespace_hits
cat /sys/module/mali_pidns/parameters/mismatches
cat /sys/module/mali_pidns/parameters/conflicts
cat /sys/module/mali_pidns/parameters/nmissed
```

observe 下跑一次普通及 PID namespace ioctl probe。需要 `locally_enabled=1`、`mismatches=0`、`conflicts=0`、`nmissed=0`，且 probe 前后 `hits` 确实增加；子 namespace 的 `namespace_hits` 应增加，`rewritten` 应为 0。若可读，全局 `kprobes/enabled` 也必须为 1。observe 不会修复失败。若 `insmod` 拒绝、计数不增或异常计数非零，保留 dmesg，停止，不传猜测偏移。apply 模式也必须重新观察 hits/rewritten 增量，不能仅凭本地 flags 判断生效。

```sh
rmmod mali_pidns
# GPU 空闲时显式开启修复
insmod /data/local/tmp/mali_pidns.ko driver=mali_kbase_mt6989_r44 apply=1
# 重跑验收，然后查看 rewritten 和错误日志
cat /sys/module/mali_pidns/parameters/rewritten
# 回滚：停止测试任务后移除辅助模块；不卸载原厂 GPU
rmmod mali_pidns
```

卸载只停止今后参数修正，不反向修改已经正确创建的 context；其原有引用仍由原驱动正常释放。加载前创建且缓存了错误 task 的旧 context 不会被追修，测试必须重新打开 `/dev/mali0`。

## v1.1：Fence timeout 的 KCPU dump 止崩保护

用户日志显示 `kbasep_csf_sync_kcpu_dump_locked+0x854` 中 `BRK #0x5512`，与 256 字节数组累计长度 305、剩余 -49 的源码缺陷相符。`csf/mali_kbase_csf_kcpu.c:2268-2270` 先取 `kcpu_queues.lock`，调用该函数时传 NULL，返回后由 caller 解锁，再继续原 PID 诊断、条件 GPU reset/跨队列 recovery。被跳过的 callee 不承担 caller 锁的释放。

本保护不全局 hook snprintf/vsnprintf、不复制 kbase 私有结构、不写 text。入口仅允许 PACIASP 或 kernel dynamic-SCS push，加已知合法的栈分配指令；符号必须为准确 offset 0、正确模块、Kprobe 标记函数入口，BTI kernel 配置拒绝。在入口指令执行前返回，所以没有 PAC 需要认证、也没有 SCS push 或 SP 需要回滚。未知入口/共享 probe/注册失败时拒绝加载整个新模块，不保留半套活动探针。

```sh
# 停止测试负载后，在 Android root shell 中替换辅助模块；不要卸载原厂 Mali
rmmod mali_pidns
insmod /data/local/tmp/mali_pidns-v1.1-dump-guard.ko \
  driver=mali_kbase_mt6989_r44 apply=1 dump_guard=1
dmesg | tail -n 60
for p in apply dump_guard locally_enabled dump_locally_enabled dump_hits dump_skipped dump_conflicts dump_invalid dump_nmissed; do
  printf '%s=' "$p"
  cat "/sys/module/mali_pidns/parameters/$p"
done
```

`dump_guard=0` 是缺省，行为与原 PID-only 版本一致；`apply=0 dump_guard=1` 只启用 dump 保护而不修正 PID 参数，但现有 context 初始化调用点仍须通过校验。两个本地 enabled 状态不代表全局 Kprobes 开启。

| 参数/计数 | 含义 |
|---|---|
| `dump_hits` | dump 函数入口命中总数（包括非 NULL file） |
| `dump_skipped` | 成功跳过的 NULL-file dump 次数 |
| `dump_conflicts` | 发现共享/聚合 probe，不再重定向 |
| `dump_invalid` | PC 或原始 LR 不符合入口返回不变量，不重定向 |
| `dump_locally_enabled` / `dump_nmissed` | 本 probe flags 状态／漏命中数；不能替代实际命中证明 |

**限制与测试：**

- 非 NULL 的 debugfs `sync` dump 仍运行原代码，**也仍有同类越界缺陷**。保留不是修好；不要主动读取它来做压力测试。
- Fence 仍可能超时、GPU 仍可能 reset。保护只跳过一段详细诊断文本；后续原厂 PID/RCU 诊断与 recovery 风险未修改，不能承诺所有超时场景都不崩。
- 全局 disarm、同址插桩、nested Kprobe 漏命中、原厂 GPU 模块卸载都会让保护失效。`dump_conflicts/dump_invalid/dump_nmissed` 非零时停止测试；禁止 force load/unload、禁止同址其他插桩。
- 不主动注入 Fence hang。先完成普通 Android/chroot/Namespace ioctl 与 Vulkan 回归；若原工作负载自然再出现 timeout，`dump_skipped` 应增加且该次不再进入受保护 dump。没有出现 timeout 时，零计数不能证明止崩路径已覆盖。
- 回滚：`rmmod mali_pidns`，再按原命令加载保留的 `mali_pidns-v1.0.ko`。默认不做开机自动加载或 Magisk 打包。

## 设备回归

在 Fedora AArch64 rootfs 内编译：

```sh
cc -O2 -Wall -Wextra -pthread ioctl_probe.c -o /usr/local/bin/mali-ioctl-probe
```

沿用已验证的 HAL/libhybris 环境变量、设备 bind mount 和权限，不通过修改 SELinux/memlock 混淆结果。`ROOTFS` 换成同一套 rootfs；`unshare` 使用 Fedora/util-linux 的版本。Android 宿主 Vulkan 测试使用现有可用应用/工具，不强行套 Fedora 命令。

```sh
chroot "$ROOTFS" /usr/local/bin/mali-ioctl-probe
chroot "$ROOTFS" unshare --ipc /usr/local/bin/mali-ioctl-probe
chroot "$ROOTFS" unshare --pid --fork /usr/local/bin/mali-ioctl-probe
chroot "$ROOTFS" unshare --pid --fork --mount-proc /usr/local/bin/mali-ioctl-probe
# 非主线程：仍应绑定进程 leader，而不是执行线程 TID
chroot "$ROOTFS" unshare --pid --fork --mount-proc /usr/local/bin/mali-ioctl-probe --thread
```

| 场景 | ioctl 目标 | Vulkan 目标 |
|---|---|---|
| 普通 Android 原生进程 | SET_FLAGS=0 | 原生 GPU 工作正常 |
| 普通 chroot | SET_FLAGS=0 | 原厂 Mali 设备 |
| unshare --ipc | SET_FLAGS=0 | 原厂 Mali 设备 |
| unshare --pid --fork | SET_FLAGS=0 | 原厂 Mali 设备 |
| unshare --pid --fork --mount-proc | SET_FLAGS=0 | 原厂 Mali 设备 |
| DroidSpaces 独立 PID Namespace | SET_FLAGS=0 | 原厂 Mali 设备 |

在各 Fedora/DroidSpaces 场景中再执行现有 `vulkaninfo --summary`，核对：

```text
KBASE_IOCTL_SET_FLAGS(create_flags=0) = 0
deviceName = Mali-G720-Immortalis MC12
driverID = DRIVER_ID_ARM_PROPRIETARY
```

其后执行有界的顺序 100 次 ioctl open/create/close、两个 namespace 并发创建、`--thread` 和正常进程退出。观察 `mismatches/nmissed` 始终为 0；GPU 使用页在任务结束并空闲后应回到稳定基线，不能要求共享池瞬间归零。持续检查 dmesg 的 UAF、refcount、RCU stall、lockdep、GPU reset/MMU fault 等异常，并做一次卸载后普通 Android/chroot 回归。

**不在生产设备主动制造 OOM、Fence hang、MMU fault、冻结恢复或强杀 GPU worker。** v1.1 只可选跳过一条 NULL-file KCPU 诊断 dump；这些故障的产生、调度和恢复逻辑均未修复。其余审计发现仍需专用故障注入环境验证。
