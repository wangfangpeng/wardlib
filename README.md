# wardlib

面向自研嵌入式操作系统（BMC 等大型嵌入式管理控制器场景）的纯 C 认证与账号安全套件，旨在替代开源三件套 **`Linux-PAM` + `shadow` + `cracklib`**（并吸收 `libpwquality` 核心能力），同时保持对 Linux 迁移代码的源码接口级与接口功能级兼容。

## 架构概览

采用“**对内重新分层融合，对外兼容 Linux 接口**”的三层共享内核架构：

1. **公共层 `common`**：安全内存清零、恒定时间比较、原子持久化、审计回调。
2. **第 1 层 `wardlib`**：口令安全引擎（单文件 `.wdict` 词库、多词库叠加、变形检测、策略与评分、`<crack.h>` / `<pwquality.h>` 兼容层）。
3. **第 2 层 `libacct` + CLI**：统一账号与凭据事务内核（掉电原子写、依赖自研 C 库 `libcrypt` 与 `$sm3$`、失败锁定、历史口令、Linux 兼容 CLI 工具集）。
4. **第 3 层 `ward-pam`（暂定名）**：嵌入式 PAM 框架（`libpam` + `libpam_misc`、静态内置核心模块 + `dlopen` 第三方 `.so` 双模式、统一审计）。
5. **可选特性**：IPMI 凭据扩展（首版标准镜像不交付，编译和运行均关闭）。

## 开发与验证

**2027-01-01　[libacct 26 项交付与验收差距](docs/development/reviews/acct-workspace-closeout.md) · [隔离候选与运行方法](docs/development/reviews/acct-workspace.md) · [139 项命令观测](docs/development/reviews/acct-workspace-coverage.md)**　已提供静态和共享库、20 个对外符号、core 9 个与 standard 12 个命令入口，另附初始化、预检、状态、恢复、回执和通知工具。支持私有工作区配置写回与备份、模板目录交付与托管迁移、大组分行存储、计数列举和原子清除、期限交互、固定前缀、成员委托、事件重投与候选表联合预检。已增加[配置项实测](docs/development/reviews/acct-workspace-settings.csv)和[隔离 Linux 对照](docs/development/reviews/acct-workspace-linux.md)。仅在私有目录操作合成数据，预览默认关闭。支持范围见逐项观测，正式准入及设备验收仍待核。

**2026-12-28　[libacct 事务恢复与家目录联动](docs/development/reviews/acct-integration.md) · [shadow 4.14.3 的 52 项逐项对照](docs/development/reviews/acct-command-scope.md#52-项逐项对照)**　[账号层源码](src/libacct/)与[回归用例](tests/acct/)限隔离 HOST。新增 32 项受限功能，10 项按策略拒绝，10 项按构建配置裁剪。真实 CLI、提供方、目标板和产品签署仍待完成。

**2026-12-27　[libacct 宿主验证](docs/development/reviews/acct-host.md) · [分批交付](docs/development/reviews/acct-evidence.md) · [AC-00 产品输入](docs/development/templates/libacct-input.md)**　01～03 已选 A。宿主模型默认关闭，设备验证和团队会签继续按[准入登记表](docs/development/templates/libacct-entry.csv)跟踪。

**2026-12-26　[libacct 规格和设计](./docs/design/libacct/) · [开发计划](./docs/development/libacct-plan.md) · [阶段一兼容复测](./docs/development/reviews/libacct-review.md)**　已开展设计和离线验证。产品验收与阶段二正式启动按 SRS 门禁办理。

**2026-12-21　[阶段一功能验收报告与测试明细](./docs/development/reviews/phase1-acceptance/)**　基线 `50a7e1b` 的宿主功能回归通过，正式产品验收暂缓。

**2026-12-20　阶段一宿主工程收尾。** `main` 收录 DEV-01～09 的私有源码和验证工具。按[产品决策 01～07](./docs/architecture_decisions.md)落实阶段一验收范围与账号层默认策略。预览默认关闭。A1～A4 联签、自研 OS 及目标板验收仍待完成，阶段二尚未启动。

[收尾记录与复测方法](./docs/development/reviews/phase1-close.md) · [下阶段待办](./docs/development/plan.md) · [团队签署表](./docs/development/templates/gate-a-tracker.csv)

[原生引擎源码](./src/wardlib/) 位于 `src/wardlib`。阶段一预览包含对应批次及其全部前置实现。账号层模型单独启用。

| 宿主预览开关 | 实现与验证 |
| --- | --- |
| `-DWARD_ACCT_PREVIEW=ON` | [libacct 候选库、命令和进程级检查](docs/development/reviews/acct-workspace.md)。使用独立 HOST 构建目录，配合 `-DCLI_PROFILE=standard` 和 `-DENABLE_GSHADOW=ON` 复现标准组合 |
| `-DWARD_ACCT_MODEL=ON` | [libacct 宿主开发与验证](./docs/development/reviews/acct-host.md) · [PRE-02](./docs/development/reviews/acct-pre02.md)。独立开关，叠加 DEV-02 验证本地存储，叠加 DEV-06 联测原生检查及批次，限定 HOST |
| `-DWARD_DEV03_PREVIEW=ON` | [DEV-03 原生策略与快照](./docs/development/reviews/dev-03.md) |
| `-DWARD_DEV04_PREVIEW=ON` | [DEV-04 字符与基础规则](./docs/development/reviews/dev-04.md) |
| `-DWARD_DEV05_PREVIEW=ON` | [DEV-05 词库与编译工具](./docs/development/reviews/dev-05.md) |
| `-DWARD_DEV06_PREVIEW=ON` | [DEV-06 原生检查](./docs/development/reviews/dev-06.md) |
| `-DWARD_DEV07_PREVIEW=ON` | [DEV-07 评分与生成](./docs/development/reviews/dev-07.md) |
| `-DWARD_DEV08_PREVIEW=ON` | [DEV-08 兼容预览](./docs/development/reviews/dev-08.md) |

[兼容层源码](./src/wardlib/compat/) 与[命令行源码](./src/tools/) 随 DEV-08 启用。进入可信工作区后可一次验证整个阶段一预览。

```sh
cmake -S . -B build/host -DWARD_DEV08_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/host --parallel 4
ctest --test-dir build/host --no-tests=error --output-on-failure
```

[DEV-09 宿主集成](./docs/development/reviews/dev-09.md) 另提供八组开关与链接验证。所有词库夹具只含合成数据，不能用于产品。调用 `ward-check --compat-cracklib` 会向标准输出回显明文。

默认构建运行 **DEV-00 工程检查**。A1～A4 签署期间，可在独立的 HOST 构建目录启用 `-DWARD_DEV01_PREVIEW=ON`，验证 [DEV-01 公共层 C01～C04](./docs/development/reviews/dev-01.md)。启用 `-DWARD_DEV02_PREVIEW=ON` 可一次构建两批，增加 [DEV-02 文件、随机源和审计 C05～C09](./docs/development/reviews/dev-02.md)。阶段一尚未正式放行，没有可安装的认证库、命令或公开头文件。

在 macOS 或 Linux 宿主使用 CMake 3.20 及以上、Clang 或 GCC 和 Make，在仓库根目录执行以下命令。

```sh
cmake -S . -B build/default -G "Unix Makefiles" -DWARD_BUILD_ROLE=HOST
cmake --build build/default
ctest --test-dir build/default --no-tests=error --output-on-failure
```

- [门禁 A 已选方案、签署缺口与回填表](./docs/development/gate_a.md) · 12 月 19 日四项选择均采用 A，工程签署待补
- [开发批次与门禁 A](./docs/development/plan.md) · [编码与构建规范](./docs/development/coding_standard.md) · [需求追踪](./docs/development/traceability.md)
- [兼容差异登记](./docs/development/compatibility.md) · [测试报告](./docs/development/test_report.md) · [DEV-00 联合评审](./docs/development/reviews/dev-00.md)

## 文档目录

### 设计 v0.1　全套框架和规格、第一阶段详细设计

- [整体框架与设计目标](./docs/design/framework.md) · [全套功能与兼容规格](./docs/design/specifications.md)
- [common 公共层](./docs/design/common.md) · [wardlib 口令引擎](./docs/design/wardlib.md) · [兼容接口与工具](./docs/design/compatibility.md)
- [阶段一验证与交付判据](./docs/design/validation.md) · [联合评审记录](./docs/design/review.md)

### 需求与架构基线

- [软件需求分析说明书（SRS v1.7 冻结候选稿）](./docs/requirements_specification.md)（对标 Linux-PAM 1.5.3、shadow 4.14.3、CrackLib 2.9.11、libpwquality 1.4.5）
- [套件整体架构设计 v0.2](./docs/architecture_design.md)（认证框架、账号事务与工具、口令引擎、可选 IPMI 及迁移恢复）
- [架构产品决策单](./docs/architecture_decisions.md)（含 12 月 20 日阶段过渡决策 01～07，D01/B2 由业务与安全团队联合决定）
- [架构联合评审与验收追踪](./docs/architecture_review.md)（12 组审查意见、22 项专项验收及签署条件）
- [SRS v1.6 联合技术评审报告](./docs/srs_v1.6_joint_review.md)（14 项建议已纳入 v1.7，逐项对照见需求文档第 10.2 节）
- [SRS v1.5 复审报告](./docs/srs_v1.5_review.md)（报告中全部 16 项问题已在 v1.6 中修复）
- [SRS v1.2 独立技术评审](./docs/srs_v1.2_technical_review.md)（评审中全部 19 项问题已在 v1.4/v1.5 中合入）
- [SRS v1.1 审查报告](./docs/srs_review.md)（报告中全部 20 项问题已在 v1.2 中修复）
- [SRS v1.2 决策参考：libcrypt 归属与 IPMI 支持范围](./docs/decision_brief.md)
