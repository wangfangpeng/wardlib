# wardlib 宿主验证报告

[账号层宿主验证](./reviews/acct-host.md)记录各构建组合、模块覆盖、故障注入与外部待验项。

[PRE-02 稳定身份与代次](./reviews/acct-pre02.md) 验证同名重建、配置和锁定状态变化、恢复检查点与旧请求冲突。

[2026-12-26 兼容修复与账号层准备](./reviews/libacct-review.md)在原有基线上追加验证，既有验收报告保留当时结果。

[2026-12-21 阶段一功能验收](./reviews/phase1-acceptance/)按 FR-W-01～16 逐项记录验收判据、实测结果和待补证据。可查阅 [PDF 报告](./reviews/phase1-acceptance/wardlib-acceptance-50a7e1b.pdf)、[Word 报告](./reviews/phase1-acceptance/wardlib-acceptance-50a7e1b.docx)和[测试明细](./reviews/phase1-acceptance/wardlib-evidence-50a7e1b.zip)。

[阶段一收尾](./reviews/phase1-close.md)记录独立构建、检测工具、覆盖率、合成样本和私有包探测结果。

[DEV-09 阶段一宿主集成](./reviews/dev-09.md) 记录 8 组静态和动态构建、头文件、导出符号和命令行实测。

[DEV-08 兼容预览](./reviews/dev-08.md) 包含复现命令、宿主实测和待验范围。

[DEV-07 评分与生成](./reviews/dev-07.md) 包含复现命令、宿主实测和待验范围。

[DEV-06 原生检查](./reviews/dev-06.md) 包含复现命令、宿主实测和待验范围。

[DEV-05 词库与编译工具](./reviews/dev-05.md) 包含复现命令、宿主实测和待验范围。

[DEV-04 字符与基础规则](./reviews/dev-04.md) 包含复现命令、宿主实测和待验范围。

[DEV-03 原生策略与快照](./reviews/dev-03.md) 包含复现命令、宿主实测和待验范围。

公共层测试和评审分别见 [DEV-01](./reviews/dev-01.md) 和 [DEV-02](./reviews/dev-02.md)。下文保留 DEV-00 的原始结果。

**2026-12-19 · 基线 `86d1f8f` 加本地工程变更**　执行 Codex。复现见[构建规范](./coding_standard.md)，用例来源与复核意见见[评审记录](./reviews/dev-00.md)。

## 结论与范围

验证对象为 `tests/dev00` 和工程配置。RelWithDebInfo、Release、Debug 三种模式各通过 **40/40** 项 CTest 检查。这是同一组检查的三次运行。可据此继续使用宿主工程框架。没有运行产品功能、上游差分、正式性能采样或自研 OS 验收。门禁 A 保持待签。

| 项 | 实测环境 |
| --- | --- |
| 宿主 | macOS 26.6.2（25G83），arm64，macOS SDK 26.5 |
| 构建 | Homebrew CMake 与 CTest 4.5.1，Unix Makefiles，GNU Make 3.81 |
| 编译与检查 | Apple Clang 21.0.0（clang-2100.1.1.101），Apple clang-format 21.0.0，LLVM 21.0.0 |
| 选项 | HOST，CLI_PROFILE=core，两套适配和动态 PAM 开关默认开启，IPMI 与 GSHADOW 默认关闭。只检查配置 |

## 先验用例与实测

| 用例 | 执行或观测方法 | 本机结果 |
| --- | --- | --- |
| D00-01 | 独立目录配置、构建，运行 `dev00_c99` 和 `dev00_c11` | 两种客户端都从内部共享库得到预期值。摘要明确 HOST、Mach-O、A1～A4 未签、TARGET 未验 |
| D00-02 | `profile.*` 按两组布尔项生成四种配置 | 双开为标准候选，其余三组为裁剪。检查命令退出码及 CMP-04 提示 |
| D00-03 | 分别编译窄化、VLA、缺原型、两个上限外接口 | 5 种编译均按预期诊断失败。只证明此宿主与当前特性宏的行为 |
| D00-04 | 检查标准宏和实际编译参数，扫描正常文件和四个禁用标识符 | C99、C11 均通过。`strcpy`、`gets`、`sprintf`、`strtok` 各自被识别 |
| D00-05 | PIC 对象经归档链接进共享库，分别引用公开及隐藏符号 | `ar qc` 仅含对象。`nm -gU` 只见 `_probe_export`，内部符号链接失败。`otool -hv` 确认客户端为 PIE |
| D00-06 | 对比三种模式的 `compile_commands.json`、链接行与编译期断言 | 两种优化构建有效参数为 `-O2`、强化等级 2，Debug 为 `-O0`、等级 0。对象使用 PIC，客户端使用 PIE，无 ELF 链接参数 |
| D00-07 | `no_products`、构建目标列表和产品、安装开关负例 | 未发现产品库、公开头、`.pc` 或安装规则。两个开关各自开启均被拒绝 |
| D00-08 | 单独执行 ASan、UBSan 故障探针，指定不存在的分析器 | 两类注入均命中特定诊断和非零返回。工具缺失明确阻断配置，见下表 |
| D00-09 | 临时源码副本内构建，非法、空、大小写错误的 profile，非法布尔项和角色 | 全部拒绝且诊断匹配 |
| D00-10 | TARGET 无工具链，HOST 传目标工具链 | 两种均在配置时拒绝 |
| D00-11 | 动态 PAM 无共享库、库型全关、检测器并用、强化与 Debug 或 `-O0` 冲突 | 各自拒绝并匹配原因 |
| D00-12 | 缺失的交叉编译器路径，再用 macOS 编译器和 SDK 尝试配置 Linux ARM64 | 缺编译器时报错。平台宏探针也拒绝了错误 SDK，报告 `Wrong target platform`。四类真实目标环境仍待补测 |

### 补充复测

在带空格的新目录按 README 的命令完成干净构建，40/40 通过。关闭动态 PAM 和共享库并使用 `full` 时正确标为裁剪。关闭 `BUILD_TESTING` 后目标列表无测试和安装项，`ctest --no-tests=error` 如期返回失败。在同一构建树从 HOST 改为 TARGET 被拒绝。另将 `CLI_PROFILE` 设为 `standard`，同时开启 IPMI、GSHADOW 和强化要求，配置与夹具构建成功，仍不产生上述产品功能。

### 评审后反向验证

仅在任务区的临时副本修改探针和诊断，正常源码在独立构建树复测。

| 改动 | 观测 |
| --- | --- |
| 用 `-fno-stack-protector` 关闭保护 | 配置因缺少强栈保护失败。用相同探针和正常优化参数另行编译，`nm -u` 可见 `___stack_chk_fail` 和 `___stack_chk_guard` |
| 注入含 `warning: synthetic -z ignored` 的编译诊断 | 试编译返回 0，外层配置仍因诊断匹配失败。仅验证拦截规则 |
| 用 macOS 工具链分别声明 riscv32 和 riscv64 | 缺失位宽时均触发 `Wrong RISC-V XLEN`。再分别注入 32、64 两个宏值，四组中只有两组位宽冲突触发该诊断。四组均因平台不匹配而被拒绝 |
| 保留变量名，把 `Invalid` 改成无关错误 | 5 个配置负例均判为失败。恢复后 5 项通过 |

## 独立检测与缺口

| 检测 | 结果 | 解释 |
| --- | --- | --- |
| ASan | 3/3 | 正常调用两项和专用堆越界诊断一项 |
| UBSan | 3/3 | 正常调用两项和专用有符号加法溢出诊断一项 |
| TSan | 2/2 | 两个客户端带插桩运行。尚无产品并发场景 |
| LLVM 覆盖率 | 2/2，合并并读取成功 | 只验证采集链路。没有核心模块覆盖率结论 |
| LSan | 未验证 | 本机 Apple Clang 拒绝 `-fsanitize=leak`，配置失败。需在支持的环境复测 |
| clang-tidy、cppcheck | 未验证 | 本次未找到可用工具，启用静态分析在查找 clang-tidy 时停止 |

覆盖率构建后，在该构建树的 `tests/dev00` 目录执行下列命令可复查 macOS 的探针数据。

```sh
xcrun llvm-profdata merge -sparse *.profraw -o dev00.profdata
xcrun llvm-cov report ./dev00_c11 -object ./libdev00_bridge.dylib -instr-profile=dev00.profdata
```

**待补验证**　最低 CMake 版本、Linux 宿主与 GCC、交叉 SDK、ARM32、ARM64、RISC-V、x86_64、目标 ELF 加固、glibc 2.34 接口边界和自研 OS 均无实测结论。后续按 TST-01～04、07、08 和各阶段适用项补证。只有负例通过时，不给被拒绝的工具或平台记通过。
