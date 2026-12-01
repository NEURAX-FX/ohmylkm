# r44p1 PID Namespace 审计记录

## 来源与验证边界

- 模块仓库 `OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_mt6989`，分支 `oneplus/mt6989_v_15.0.2_ace5_race`，提交 `e7320c9131c8fa539dc0e3899e7c81eba901da21`。
- Linux 仓库 `/home/neurax/android_kernel_oneplus_mt6989`，相同分支，提交 `b1ea2c8ce2ef0f73927a593aa450f88143e3584a`，Makefile 为 6.1.115。
- 下文驱动相对路径根：`vendor/mediatek/kernel_modules/gpu/gpu_mali/mali_avalon/mali-r44p1/drivers/gpu/arm/midgard/`。未检查/修改旧 r32p1 来代替目标。
- 全 r44p1 指定 PID API/字段搜索覆盖 54 个命中文件；大文件分页补齐。发现 6 个 `find_get_pid`、6 个相应 `pid_task`、1 个 `find_task_by_vpid`、2 个 `task_pid_nr`；没有其他数值 PID 任务查询、Linux 进程信号发送路径。
- 源码查证不是设备运行证据。用户已经复现的 ioctl 错误不重复确认。本机 adb 只有 offline emulator，没有在线物理设备；未加载此 LKM。

## Context 初始化及生命周期

`context/mali_kbase_context.c:138-180` 保存全局 PID/TGID，`find_get_pid(kctx->tgid)` 却使用 `task_active_pid_ns(current)`，可返回 NULL 或碰撞到错误 task。`kernel/pid.c:315-319,439-470` 证明各 API 语义。原始 RCU 覆盖 `pid_task` 和 `get_task_struct`；`put_pid` 配对正确，不是本身的引用泄漏。

`context/backend/mali_kbase_context_csf.c:163-180` 将 init 失败转换为 NULL；`mali_kbase_core_linux.c:630-635` 转为 ENOMEM。无需伪造成功或绕过 mm/alloc 初始化。

源码首选修复 `get_task_pid(current, PIDTYPE_TGID)` 正确：helper 内部取得 RCU 并增加 pid 引用；外层 RCU 仍需覆盖后续 `pid_task`/task 引用操作。建议对应 `pid_task(..., PIDTYPE_TGID)` 明确线程组语义；非 leader 创建仍得到 leader。已有 `put_pid` 保留，不能额外 put 两次。

`get_task_struct` 的引用保存在 `kctx->task`，仅 `filp != NULL`；内核 context 为 NULL。插入进程 rbtree 失败时 `:217-222` 释放 mm/task；正常 `:308-311` 释放。CSF init 表 `context/backend/mali_kbase_context_csf.c:87-117` 反向 teardown，先从设备列表移除、取消 CSF/KCPU worker，最后 common_term。KCPU 的 `cancel_work_sync/kthread_cancel_work_sync` 位于 `csf/mali_kbase_csf_kcpu.c:2470-2487`。

LKM 不改这些代码，只让该次 `find_get_pid` 收到它所需要的当前 namespace TGID，所以原引用链和错误回滚仍执行。相比用 kretprobe 替换返回值，不会遗失原函数已经取得的错误 pid 引用；相比整函数接管，不复制布局/初始化顺序。

## 所有 lookup 及本 LKM 覆盖

| 源码位置 | 分类/影响 | LKM处理与风险 |
|---|---|---|
| `context/mali_kbase_context.c:150` | 确认错误；用户 ioctl 当前进程，创建失败或缓存错误 task | 唯一已修复点；运行时 BL 精确校验，W0 校正。内核插桩本身风险中；无设备实测不能降为低风险 |
| `csf/mali_kbase_csf_kcpu.c:2275-2286` | MT6989 timeout kernel worker 实际处于 init namespace，因此该 worker lookup 的编号域相符；仍有 PID 重用及 `pid_task` 后缺外层 RCU/task 引用的生命周期风险 | 不热改；仅打印名称/状态，背景应用控制使用缓存 comm；不能替换成 worker 的 TGID |
| `platform/mtk_platform_common/mtk_platform_qinspect_recovery.c:522-535` | CPU queue ioctl（core `:1826-1840`）直接在用户 namespace 调用，确认编号域错；决定 zombie/dead/frozen 是否跳过恢复。KCPU worker 调用则编号域相符 | 不热改；控制路径高风险，必须按目标 context 身份修复，不能用 current 代替 |
| `platform/mtk_platform_common/mtk_platform_debug.c:2107-2122` | 扩展发现；继承调用者 namespace，控制 CPU queue dump 是否跳过 | 不热改；`csf.lock` 消费式解锁契约必须保留。RCU 原来覆盖 task 读取 |
| `platform/mtk_platform_common/mtk_platform_memtrack.c:126` | worker 路径编号域相符，但 osvelte `lowmem_dbg` 同步 proc read 可在读者 namespace 执行，存在错名风险 | 不热改；现有 RCU 正确，但裸 comm 与 PID 重用仍需审查 |
| `device/mali_kbase_device.c:220` | OOM notifier 同步继承分配者 namespace，原字段为创建线程 TID；条件编号域错。MT6989 OOT `OOM_LOG_REDUCE=y` 时 lookup 被编译掉 | 不热改；保留 PIDTYPE_PID，不能直接换 leader task。原 `pid_task(NULL)` 与条件 comm、`put_pid(NULL)` 都安全，不是假定空指针崩溃 |
| `platform/mtk_platform_common/mtk_platform_debug_dump_as_status.c:39` | 条件显示 lookup；对象未列入该平台 Kbuild，未找到调用方 | 不热改；持 hwaccess spinlock 并保留 AS ctx 引用。6.1 IRQ/preemption-disabled 区域有隐式 RCU 保证，不能仅凭没写 rcu_read_lock 就断言 UAF |

独立恢复路径仍有错误，因此本交付不能称为“所有 PID Namespace GPU 故障恢复均已修复”。普通 context 创建是本 LKM 的范围；未经验证的危险补丁不扩散到其余点。

## 为什么不直接在所有地方用 kctx->task

`kctx->task` 引用避免 task_struct 被释放，但**不保证它始终是线程组当前 leader，也不阻止数值 PID 重用**。非 leader `exec()` 的 `fs/exec.c:1090-1162` 使用 `exchange_tids/transfer_pid` 更换 leader，旧 task 可以保留引用但处于 EXIT_DEAD。恢复决策直接读旧 task 会改变行为。需要 leader 时应通过保存 task 的 TGID pid identity 在 RCU 下解析，或在 context 生命周期保存适当的 `struct pid`；这需要源码级设计和配置匹配，不能在未确认 GPU 结构布局时用 LKM 猜偏移。

任务名建议 `get_task_comm`，避免并发修改 comm 的读取；它的 task_lock 是原子上下文可用的自旋锁，但必须检查与已有 hwaccess/CSF 锁序，不能不经审计全局替换。

## memtrack 的外部 PID 参数

`mtk_platform_memtrack.c:181-207` 的 `kctx->tgid == pid` 要求 **init namespace TGID**。不能全部 reinterpret 成 vpid：

- OPlus `vendor/oplus/kernel/mm/mm_osvelte/proc-memstat.c:140-141,280-317` 批量枚举 process leader 并传 `p->pid`，与 Mali 全局编号一致。
- 同文件 `:216-240` 的单 PID ioctl 先 `find_task_by_vpid(pid)`，却把原输入 integer 继续传入 `__proc_mtrack_memstat`，经 `sys-memstat.c:77-84` 原样送到 Mali。这是另一个确认存在的接口域不一致；子 namespace 中 GPU 统计可能为零或错归属，条件为 osvelte/endpoint/flags 启用。
- 正确修复位置是单 PID ioctl 在解析得到 task 后传其全局 TGID，不能改 Mali 比较规则破坏 bulk 调用。本 LKM 不碰该外部模块。
- `lowmem-dbg.c:589-595,630` 同步 proc read 和 `:540-546` work item 都能触发 dump；不能只按 worker 作无风险判断。
- 回调只返回首个 context 而不是所有同 TGID context 总和，是独立统计限制，不属于此次编号修正。

## 对外 PID 与其他分类

- **已正确**：process rbtree `context.c:51-126,271-290` 使用全局 TGID，`kctx_list_lock` 保护；不转为虚拟编号，否则跨 namespace 冲突。
- **已正确**：CSF/AS scheduler 通过 queue/group/kctx 指针、AS 数组与引用选择上下文；MMU page/bus fault worker 和 tiler OOM 使用已保留 context，不根据日志 PID 重新找进程。priority policy 传 current task 指针。process_mm 使用 mmgrab 和指针归属检查。
- **下游影响**：mem_pool `:74-86` 对 kernel worker 分配检查保存 page_owner 的退出/致命信号；使用 context 的 task 引用而不重新按整数查询。修复 context 初始化同时避免错误 owner 造成的分配取消。
- **仅显示/追踪**：debugfs 的全局 `tgid_context-id` 目录、CSF worker 名称、MMU fault 日志、timeline、trace_gpu_mem、ktrace 的当前 TID。不改这些编号。
- **条件接口问题**：core `:1763-1794` 的用户 `fence_wait->pid` 原样送入按 global TGID 选择的 platform debug `:2251-2267`；UAPI 仅写 Process ID。用户传 vpid 时会选错或选不到 dump context。不改变正常执行归属，本 LKM 不改。
- **条件 TID/TGID 问题**：MMU CSF `:219,737-738` 的 by-setting debug 使用 `kctx->pid`，而具体 group dump 按 TGID 匹配；非 leader 创建时可丢诊断，独立于 Namespace。
- **未激活**：GED fence debug 旧 callback 在 `mtk_platform_debug.c:2515-2533` 初始化/终止显式置 NULL；未找到活动 `kctx->tgid → GED` 任务控制路径。memory/cache aggregate hook 不带 PID。
- **独立生命周期风险**：debug dump `:2257-2268` 选到 kctx 后释放列表锁再取 csf.lock，通用外部 context 路径可能缺 lifetime reference；memtrack `:120-151` 解列表锁后使用 kctx_max，同样有条件 UAF 风险。没有把这些改成未经验证的 LKM 写指针。
- **独立 PID 重用**：context 通过继承/传递 FD 活得比创建进程久时，全局 TGID 重用可能让 rbtree 统计合并，数值 lookup 也可能找到新进程。task 引用不阻止 IDR 中的 PID 号码回收。不是 vpid 化能解决。

## 风险与检查结果

| 项目 | 实际结果 |
|---|---|
| 本地 `make test` | BL 正负边界、严格 PLT 编码、TGID/非 leader TID 拒绝、observe/mismatch/无效 PID 通过 |
| ARM64 Kbuild | 本地 6.1.115 prepared ABI-port 环境 CC/MODPOST/LD 成功；BTF 因缺 vmlinux 跳过 |
| 输入配置 | 保存的目标 PID_NS=n、FUNCTION_TRACER=n，与当前复现场景不匹配；构建 wrapper 默认拒绝，显式 build-test 才允许 |
| 导入 CRC | `verify_ko.py` 对给定 Module.symvers 验证 23 个导入/24 个版本项，包括 module_layout；不代表在线设备 ABI |
| 静态检查 | shell `sh -n` 通过；checkpatch strict：0 errors、1 warning（刻意锁定 6.1.115）、3 checks（共享头用户态分支的标准整数类型），退出 1，未声称无警告 |
| 实际函数抽取烟测 | shared probe 修正前失败、修正后通过；实际 handler 在共享时不改 W0/PC，实际 activation helper 拒绝共享与全局 disarm 模型。内核 primitive 使用模型，不能替代活体 Kprobe 测试 |
| ioctl probe | 宿主编译成功；`/dev/null` 的 leader/nonleader 错误路径均正确返回 ENOTTY；非 GPU 成功路径证据 |
| 实际 GPU ioctl/Vulkan、Kprobe 加载/卸载、RCU/恢复压力 | 未运行，无在线物理设备 |
| ASan/UBSan 宿主测试 | 链接器缺 libasan/libubsan，未完成；普通 -Werror 行为测试运行通过 |

调用点扫描只验证目标函数/调用机器码和参数不变量，**不证明整个出厂二进制等同于公开源码**；模块必须先 observe 并核对实际调用点和计数。符号/指令形态不匹配必须修分析而不是绕过门禁。

## 独立审查与裁决

- 修复 Important 1：Kprobes 同址注册会聚合且复制旧 opcode，不能靠 opcode 相同排除冲突。添加安装前/后聚合检查和运行中 `conflicts` 保护。仍无法通过公共 API 排他锁住地址，部署必须禁止并发第三方插桩；违反时不承诺恢复原控制流，代价是 workaround 停止或其他 handler 自身造成风险。
- 修复 Important 2：`enable_kprobe` 成功不等于全局开启。enable 后检查本地 disabled；改名 `locally_enabled`，preflight 只读检查全局开关，要求实际 hits/rewritten 增量。管理员全局 disarm 后修复暂停，不擅自 override。
- 审查未裁定的整机 ABI、设备 ioctl/Vulkan、广泛恢复路径，保留为未验证/未修复，不以本地测试替代。
- kallsyms 范围是 next-symbol 区间不是 ELF `st_size`；保留精确符号/唯一 BL/运行时参数门并明确限制，不声称拿到了出厂 ELF 函数边界。

## v1.1 NULL-file KCPU dump mitigation

用户报告 v1.0 在其设备正常使用 GPU，随后提交 Fence timeout 后 `kbasep_csf_sync_kcpu_dump_locked+0x854` 的 `BRK #0x5512`。日志中的累计长度 305、数组 256、剩余 -49 与 `csf/mali_kbase_csf_sync_debugfs.c:195-208,323-335,364-376,438` 的非饱和 snprintf 累加相符。后续本地 Clang bounds trap 实验也产生相同 BRK 编码。此前“与 PID 修复完全无关”的措辞过强：日志证明直接 trap 在 dump，不在 PID probe；**不能单凭此排除上游 Fence timeout 与 Namespace 工作负载的关联**，也不能断言 trap 前已经发生物理栈覆盖。

用户已批准的 LKM 止崩方案只覆盖 `kbasep_csf_sync_kcpu_dump_locked(kctx, NULL)`：在准确入口跳回原始 LR，返回 0，不执行该 callee 的 PAC/SCS、栈帧、锁或数据访问。该 callee 的 `kcpu_queues.lock` 由 caller 在 `mali_kbase_csf_kcpu.c:2268-2270` 持有和解锁；跳过后原有 PID 诊断、reset/recovery 条件继续。非 NULL 的 debugfs caller 正常执行，因此相同 buffer 缺陷在该路径仍然存在。

实现安全约束：`dump_guard=0` 缺省不注册新 probe；启用时要求正确 module-qualified symbol、offset 0、ON_FUNC_ENTRY、已知 PACIASP/dynamic-SCS push 加合法 SP 分配的 prologue。BTI kernel 配置拒绝；未知入口、共享探针或失败均回滚整个模块安装。不改 SP、X18、X29、X30，不调用原厂代码、不读 kctx、无新增引用。不把 guard 宣称为真正修复 snprintf 或 GPU stall。

全局 disarm、nested Kprobe 漏命中、第三方插桩或模块卸载导致保护不能可靠执行；计数器明确暴露这些边界。同址 probe 运行中变化不能通过公共 API 原子排他，应禁止并发插桩。后续未修复的原厂诊断 PID/RCU 风险仍在，不能承诺所有 Fence timeout 不会以其他原因崩溃。

### v1.1 验证与独立审查结果

- 新 `make test` 覆盖 NULL/非 NULL、关闭/共享、PC/LR 不匹配、PAC/SCS 入口合法性、负向 prologue，以及完整寄存器快照（仅 X0/PC 允许变化）；通过。
- 抽取实际 `dump_guard_pre` 的临时宿主烟测验证返回 1/0、计数、SP/SCS/FP/LR/PSTATE 保持；抽取实际 register/enable/unregister 函数的模型烟测验证 PAC/SCS 成功、符号/入口/opcode/读指令/共享/全局 disarm/enable 错误路径只注销一次。模型 primitive 不能替代实际 Kprobe。
- ARM64 CC/MODPOST/LD 通过；BTF 仍因无 vmlinux 跳过。导入仍为 23 个、24 项 CRC 与原目标 symvers 一致；新 guard 没增加 GPU 私有符号依赖。反汇编确认 handler 在保存的 pt_regs 中只存 X0 与 PC。
- checkpatch：新 guard 头与测试 0 errors/warnings/checks；主文件 0 errors，保留原版本锁定的 1 warning。shell syntax 和 diff whitespace 检查通过。
- 独立审查未发现额外静态实现问题，但结论 **Mergeable: no**，唯一 Important 是真实目标的注册/ABI/NULL-file 返回集成未验证。裁决：该问题不标为已解决；只交付手动受控测试版，禁止自动加载、强制加载或为验证主动制造 GPU timeout。设备验证前不称为已证明稳定的止崩方案。

未覆盖风险包括非 NULL debugfs 的原越界和 KCPU 后续原 PID/RCU 诊断，仍按前文保留。用户之前的 PID-only 设备成功报告不替代新 guard 的验证。
