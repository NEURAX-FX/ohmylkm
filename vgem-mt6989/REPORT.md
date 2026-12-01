# VGEM 本地构建验证记录

## 当前构建：binary 和 timeline syncobj

外部模块的 `vgem_driver.driver_features` 在 GEM 和 RENDER 之外声明 `DRIVER_SYNCOBJ`、`DRIVER_SYNCOBJ_TIMELINE`。未修改目标内核树。

- `vgem.ko`：532480 字节；SHA256：`c6e6fb2628e886743ae5de69d9cb3a355a2d988e080c2f17028e2aa548069146`
- vermagic：`6.1.115-android14-oki-xiaoxiaow SMP preempt mod_unload modversions aarch64`
- `tools/build.sh` 校验本地源码哈希并完成目标 Kbuild；`tools/verify.sh` 确认 52 个导入均有导出、53 个 CRC 与目标 `Module.symvers` 匹配。
- 未加载模块；未在设备上验证 syncobj ioctl。

## 补丁前的基线构建

以下验证和审查结果只对应补丁前的二进制。

### 交付物

- 模块：`vgem.ko`（532480 字节，ELF64 little-endian AArch64）
- SHA256：`ed192292b5168ba90702e9cc2f3506c71e583d83b744d779887fada83d0d6cc9`
- vermagic：`6.1.115-android14-oki-xiaoxiaow SMP preempt mod_unload modversions aarch64`
- 许可证：`GPL and additional rights`

此记录绑定上述二进制；重新构建后应重新核对哈希和验证结果。二进制及 Kbuild 中间文件保留在本地，不纳入 Git。

### 实施范围

不需要内核源码补丁。三个驱动源文件保持 pinned OnePlus Linux 6.1.115 提交 `b1ea2c8ce2ef0f73927a593aa450f88143e3584a` 的内容不变；新增外部 Kbuild、构建及导入 CRC 校验入口。`SOURCES.sha256` 校验通过，源文件与 nft 项目内核树对应文件逐字节一致。

目标配置已有 `CONFIG_DRM=y` 和 `CONFIG_DRM_GEM_SHMEM_HELPER=y`，但未启用 `CONFIG_DRM_VGEM`。不修改该目标配置，通过外部 `obj-m` 编译 VGEM。

### 执行结果

| 检查 | 结果 |
|---|---|
| 清理本工程产物后，直接执行 `tools/build.sh` | exit 0 |
| 直接执行 `tools/verify.sh` | exit 0；52 个导入全部导出，53 个 CRC 全部匹配目标原始 symvers |
| 目标 config / symvers 与 nft manifest 固定哈希 | 匹配 |
| `module_layout` 与其他导入 CRC | 全部匹配，无伪造版本或强制加载 |
| `__this_module` 节大小 | 1088 字节 |
| 可定位宿主函数的 KCFI typeword 与目标 Image | 15/15 匹配 |
| 两个模块本地 fence ioctl 的宿主调用点 KCFI | 未独立检查，不计入 15 项通过结果 |
| 文档中的直接 Makefile 构建入口 | exit 0 |
| nftables 现有测试 | 22/22 通过 |
| Mali 现有逻辑测试 | 通过 |

另外执行了 10 个拒绝路径 smoke：脚本和 Makefile 的 `JOBS=3`、缺失 KDIR、已有 VGEM=y/m、缺失内建 shmem helper、源文件校验失败、缺失所需导出、CRC 不一致、缺失 `__versions`。两个 shell 脚本语法检查通过。负例均使用临时副本，不修改原始目标输入或最终模块；临时文件已清理。

### 限制

- Kbuild 因缺少 `vmlinux` 跳过模块 BTF 生成；该产物没有 `.BTF` 节。
- 未执行 `insmod`，未修改设备、内核镜像、SELinux 或模块加载策略。
- 静态检查不是实机运行保证。设备必须运行匹配的内核；签名策略、权限、GEM/PRIME/fence 功能与卸载仍需单独实机验证。禁止忽略 vermagic、modversion 或 KCFI，禁止强制加载。

### 独立审查

只读独立审查结论：可合入，无 Critical 或 Important 问题。

暂缓的 Minor：给验证器传入不存在的 symvers 或 LLVM 工具路径时，可能显示 Python traceback，而不是简短诊断；仍会以非零状态退出，不会把失败报告为通过。未为本次直接编译任务扩展这部分错误提示。

决策：保留独立分支与现有用户改动，不自动提交或推送；不修改上游驱动，不新增自动加载器；导入/CRC 与已检查的宿主 KCFI 结果不替代完整 ABI 或实机验证。设备加载、设备节点行为、完整回调 KCFI/嵌套类型和签名策略检查留给单独授权的设备验证。
