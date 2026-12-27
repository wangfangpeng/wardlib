# libacct 宿主开发与验证

基于 [PRE-02](acct-pre02.md) 提交 `f65628c`。本页记录 macOS arm64 的预研和可执行测试，按[开发计划](../libacct-plan.md)定位到 AC-00～11。**阶段二产品准入仍待签署。** [按批次交付清单](acct-evidence.md)列出各批源码、用例、设计与设备缺口。[入口登记表](../templates/libacct-entry.csv)是实际状态依据。

## 目前能运行的路径

| 路径 | 已核对范围 | 仍待验证或实现 |
| --- | --- | --- |
| [平台](acct-platform.md) | 19 项候选原型、C99/C11、元数据和链接探针 | 自研 SDK、逐架构运行、链接归属、ABI 与安装 |
| [账号写者](acct-writer.md) | 四表、身份、历史、账号与组事务、受信批量变更、回执和审计 | 实际引导、平台提供者、重哈希与迁移写回、跨进程持久化 |
| [恢复](acct-transaction.md) | 抽象多参与者、固定名称合成文件和进程中断 | 账号文件与历史、账本、回执、通知同事务，以及真实掉电 |
| [策略](acct-policy.md)与[账本](acct-ledger.md) | 六态、通道、时钟、重复结算、定向查询与清除 | B2、B4、B5 签署、真实持久与临时计数域、执行端联合验权 |
| [命令范围](acct-command-scope.md) | 合成参数、受限执行、独立帮助、默认值候选和日期输出 | 剩余参数、设备配置、目录副作用、完整命令、权限与原版差分 |
| [交付核对](acct-evidence.md) | 可重跑的批次与来源一致性核对 | 产品验收、设备差异与板上资源实测 |

## 构建与复验

在仓库根目录使用已有 CMake、CTest、C 编译器和 Python 3.9 以上版本。[构建入口](../../../tests/acct/CMakeLists.txt)仅在 `WARD_ACCT_MODEL=ON` 时启用，默认关闭。要求 HOST 且开启测试。TARGET 或关闭测试的组合必须配置失败。测试程序直接编入私有源文件。候选头只做编译验证，不能与私有声明混用，未创建产品库、安装规则或可部署命令。

```sh
b=build/acct-host
cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DBUILD_TESTING=ON \
  -DWARD_ACCT_MODEL=ON -DWARD_DEV06_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$b" --parallel 4
ctest --test-dir "$b" -L acct -j 4 --no-tests=error --output-on-failure
python3 -B tests/acct/catalog.py
python3 -B tests/acct/recovery.py
python3 -B tests/acct/command_scope.py
python3 -B tests/acct/evidence.py
```

去掉 DEV-06 可运行独立内存子集。另启 DEV-02 加入隔离存储、日志和故障注入。DEV-06 累计启用底层依赖，并接入原生检查与批次。DEV-08 组合用无标签过滤的 CTest 复跑前一阶段。各检测器用独立构建目录。故障注入夹具在构建目录中运行，受限环境返回跳过时须单独核实。

## 验证记录

本轮使用 Apple Clang 21、Homebrew LLVM 23.1.6、CMake / CTest 4.5.1 和 cppcheck 2.22。下表各次测试均为实际运行，无跳过和失败。另有[模糊测试记录](acct-fuzz.md)，短轮运行不能代替长期 TST-04。

### 组合结果

第一列测试数为打开 `WARD_ACCT_MODEL` 并运行全部 CTest。第二列为在该模型上启用 DEV-06，按 `acct` 标签计数，包含独立文件存储和批次。Release 两列均使用累计 DEV-08，同一用例可能出现在多列，不相加。静态分析另以 DEV-06 全量运行 214 项。143 个账号层 CTest 条目含 33 个 C 测试、103 个源码检查、4 个 Python 检查、2 个负配置和 1 个元数据检查。其中[日志故障](../../../tests/acct/faults.cmake)、[存储故障](../../../tests/acct/storage_faults.cmake)和[目录准备故障](../../../tests/acct/home_stage_faults.cmake)另行注册了上述条目中的 3 个 C 测试和 5 个源码检查。

| 组合 | 全部注册用例通过数 | 账号层通过数 | 附加参数 |
| --- | ---: | ---: | --- |
| 静态分析 | 130/130 | 143/143 | `WARD_ENABLE_STATIC_ANALYSIS=ON`，指定 clang-tidy、cppcheck |
| Release | 292/292 | 143/143 | `CMAKE_BUILD_TYPE=Release`，`WARD_DEV08_PREVIEW=ON` |
| Debug | 168/168 | 143/143 | `CMAKE_BUILD_TYPE=Debug` |
| ASan | 131/131 | 143/143 | `WARD_ENABLE_ASAN=ON` |
| UBSan | 131/131 | 143/143 | `WARD_ENABLE_UBSAN=ON` |
| TSan | 130/130 | 143/143 | `WARD_ENABLE_TSAN=ON` |
| LSan | 130/130 | 143/143 | `WARD_ENABLE_LSAN=ON`，LLVM 23 Clang |

[命令核对](acct-command-scope.md)逐项映射 71/123 行 shadow 选项。剩余 52 行未映射，覆盖 100 种长短拼写的拒绝测试。映射和拒绝两项都不代表原版差分通过。12 批交付清单、19 个候选原型、38 条命令的 262 行清单、79 个配置项和 20 个项目用例均通过静态核对。3 个模糊入口各执行 10,000 次短测。默认值编辑与回读在首轮另执行 36,277,515 次，组名解析修订后独立复跑 25,006,760 次。

交叉复核后，主组按数字和名称采用相同的权限与配置约束，歧义数字组名拒绝。带隐式变更的创建和删除必须通过同一批次的权限检查。写入前按稳定身份检查最终期限组合，合法的联合修改允许中途出现暂时不一致。试验覆盖身份变化、读快照误用、准备机会耗尽和后继提交令原快照失效。

### 合并覆盖

只统计 `src/libacct` 下的 C 实现，合并账号测试可执行文件产生的 LLVM 计数。30 个源文件的行覆盖率与分支覆盖率各自超过 85%。行计数、区域计数和语句计数的口径不同。以下没有把行覆盖率直接签作 TST-01 语句覆盖率。未统计未建成的目标后端、CLI 或平台算法行为。

| 源文件 | 已覆盖行 | 行覆盖率 | 已覆盖分支 | 分支覆盖率 |
| --- | ---: | ---: | ---: | ---: |
| age_display.c | 116/116 | 100.00% | 66/69 | 95.65% |
| batch.c | 170/176 | 96.59% | 110/127 | 86.61% |
| chpasswd.c | 214/224 | 95.54% | 200/222 | 90.09% |
| command.c | 529/539 | 98.14% | 561/594 | 94.44% |
| credential.c | 172/178 | 96.63% | 191/214 | 89.25% |
| defaults.c | 253/254 | 99.61% | 275/284 | 96.83% |
| diagnose.c | 198/198 | 100.00% | 178/180 | 98.89% |
| dispatch.c | 593/622 | 95.34% | 564/622 | 90.68% |
| domain.c | 883/935 | 94.44% | 688/782 | 87.98% |
| executor.c | 160/163 | 98.16% | 277/282 | 98.23% |
| failcmd.c | 68/72 | 94.44% | 52/58 | 89.66% |
| failure.c | 361/361 | 100.00% | 414/444 | 93.24% |
| home.c | 190/191 | 99.48% | 337/340 | 99.12% |
| home_gate.c | 153/158 | 96.84% | 182/198 | 91.92% |
| home_plan.c | 130/132 | 98.48% | 91/96 | 94.79% |
| home_stage.c | 407/427 | 95.32% | 391/446 | 87.67% |
| identity.c | 313/318 | 98.43% | 325/330 | 98.48% |
| image.c | 499/529 | 94.33% | 566/626 | 90.42% |
| inventory.c | 224/228 | 98.25% | 257/281 | 91.46% |
| journal.c | 382/405 | 94.32% | 341/388 | 87.89% |
| ledger.c | 360/372 | 96.77% | 263/286 | 91.96% |
| policy.c | 347/350 | 99.14% | 429/472 | 90.89% |
| preflight.c | 127/129 | 98.45% | 122/130 | 93.85% |
| records.c | 104/104 | 100.00% | 140/140 | 100.00% |
| sort.c | 94/95 | 98.95% | 70/72 | 97.22% |
| storage.c | 298/310 | 96.13% | 316/360 | 87.78% |
| transaction.c | 474/476 | 99.58% | 568/576 | 98.61% |
| usage.c | 137/140 | 97.86% | 135/140 | 96.43% |
| user_defaults.c | 415/415 | 100.00% | 412/412 | 100.00% |
| verify.c | 145/145 | 100.00% | 128/128 | 100.00% |
| **合计** | 8516/8762 | 97.19% | 8649/9299 | 93.01% |

复验时创建新目录，防止历史计数混入。以下命令使用 Apple 工具链，在仓库根目录执行。

```sh
set -eu
mkdir -p build
b=$(mktemp -d build/acct-coverage-XXXXXX)
cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DBUILD_TESTING=ON \
  -DWARD_ACCT_MODEL=ON -DWARD_DEV06_PREVIEW=ON \
  -DCMAKE_C_FLAGS=-fprofile-update=atomic -DWARD_ENABLE_COVERAGE=ON \
  -DWARD_LLVM_COV="$(xcrun --find llvm-cov)" -DWARD_LLVM_PROFDATA="$(xcrun --find llvm-profdata)"
cmake --build "$b" --parallel 4
ctest --test-dir "$b" -L acct -j 4 --no-tests=error --output-on-failure
p=$b/tests/acct
xcrun llvm-profdata merge -sparse "$p"/*.profraw -o "$p/all.profdata"
set -- "$p/acct_records"
for bin in "$p"/acct_*; do
  if test -x "$bin" && test -f "$bin" && test "$bin" != "$p/acct_records" && test "$bin" != "$p/acct_platform"; then
    set -- "$@" -object "$bin"
  fi
done
xcrun llvm-cov report "$@" -instr-profile="$p/all.profdata" src/libacct/*.c
```

## 评审和外部输入

Codex 负责实现、复验与整合，子任务并行核对。Antigravity 独立审核准入判据，认可仅在默认关闭的宿主范围推进。第一轮按接口、内存镜像、账号域、存储、事务、策略、失败记账、执行端、格式分类、凭据适配与调度共 11 组复核。操作预留跨期、回执过期、通知确认、授权变化、协议重试、时钟退化及格式检查等问题已修订并通过相应复审。

随后双方对五组跨模块问题完成复审，以下结论限当轮 HOST 快照。

| 复审范围 | 结论及回归依据 |
| --- | --- |
| [账号写入](acct-writer.md) | 准备后按稳定编号再次去重，独立检查非目标行、表与历史。原解析器已限制第 3～8 列，仅第 9 列允许完整无符号范围，新增读端范围复核与边界回归 |
| [日志和恢复](acct-transaction.md)与[家目录](acct-home.md) | 写入同步时重新核对目录和文件身份。曾疑似无限重试的主备次序异常，原协调者已会转维护，当前在加载时更早拒绝。未决交付须完整匹配当前尝试 |
| [批量适配](acct-chpasswd.md) | 同批要求一致的质量上下文、配置版本、回调和提供方上下文，逐笔复验。独立帮助已同步清单 |
| [账本](acct-ledger.md)与[迁移预检](acct-preflight.md) | 重新验权后先按原号查回执，再判新操作限制。重试不重复结算，不清除后续失败。增加无效输入和报告容量边界用例 |
| [命令调度](acct-command.md) | 复核数字组名与 GID 反查、隐式组、交付前检查，以及帮助标志作为值和选项结束符的处理 |

增量复审分两部分，Antigravity 均确认无阻塞。

- [日志补测](acct-transaction.md)包含 136 组检查点故障、8 个旧代重开窗口、跨重开复用 8 个回执槽。136 组中 38 组恢复旧代、75 组恢复新代、23 组部分写入进入维护。另审查了迁移清单入参和准备阶段临时区清理。
- [命令补测](acct-command-scope.md)核对了按授权收窄普通号段、取消可选登录记录初始化、默认值类型检查，以及当时 54 项未映射选项的明确拒绝。当时 `groupmod -a` 的两种形式都保留待测，后续已在隔离 Linux 实测。

Antigravity 在首轮复核了 14 组构建记录、27 个源文件的覆盖统计、命令映射、故障计数及入口登记，确认同意本轮默认关闭的 HOST 整合。团队会签、产品验收和 CMP-05 均未放行。

### `69cfec7` 之后的命令增量

`groupadd.01` 从未映射项进入[受信创建子集](acct-command.md)。同名无变更与普通取消分别检查操作标记、代次、审计、通知、过期和槽复用。新增双快照并发、授权复核、保留号、预算临界值和回绕分配测试。Antigravity 同意受限 HOST 实现。按复审建议补上帮助中的配置前提、清单解析对块注释换行的处理，并用同一空闲编号验证满表拒绝及增加容量后提交成功。上方统计为包含本次改动的宿主复跑结果。后续[原版对照](acct-shadow-groups.md)覆盖组命令的 94 个样例，目标板待验。

### `10669ff` 之后的组命令增量

`groupmod.01` 作为无值标志映射，必须与非空 `-U` 联用。追加权限与替换权限分立。`groupadd -f` 增加成员、收窄范围和显式编号的组合。Antigravity 复审指出无收窄权限或越界时不应优先返回保留号冲突。新增回归在修正前失败，改为先校验权限与范围后通过。复审确认该阻塞已消除，同意受限 HOST 实现及 94 例对照判据。20 例目录观察另审，补齐 [AG-08 和 AG-09](../compatibility.md) 后复审通过。

`acct.groups` 在两个配置下回放同一组样例，核对主组引用、成员及管理员集合、帮助请求、同名回执与普通编辑代次。当时复跑上表 14 组配置，两组 Release 均启用累计 DEV-08，分别通过 276 项。单独的 Linux 编译测了 5 个自研用例程序，不能替代自研 OS、SDK 或真实 CLI 的验收。

### `00d1db3` 之后的迁移与模板准备

[迁移预检](acct-preflight.md)用原版的 27 组成员差异复测阻断和定位。[家目录准备](acct-home.md)新增实际隔离复制、复验和故障注入。两项均通过当时的宿主组合。另在只启用账号模型和累计 DEV-02 的 Release 构建中通过 200/200 项，其中账号层 131 项。仅开启 BUILD_TESTING、保持账号模型默认关闭时通过 40/40 项，无账号层测试或构建目标。Linux 独立编译的 10 个自研用例程序均以非 root 身份执行，涵盖 groups、dispatch、image、command、usage、records、diagnose、preflight、home_stage 和 home_stage_faults。原版 30 例家目录观察另计。Antigravity 同意成员诊断和限定在独占夹具内的模板准备，未放行真实账号变更或设备交付。

### `bb36062` 之后的家目录规划与事务衔接

[家目录规划](acct-home.md)按 30 组原版参数回放，另以 16 组原版追加配置观察核对重复键差异。新增的 `home_plan` 和 `home_gate` 分别验证创建计划、暂存树与合成事务回执的衔接。HOST 选项映射仍为 71/123 行。当时的 14 组配置均包含这些改动。单独启用账号模型和累计 DEV-02 的 Release 通过 209/209 项，其中账号层 140 项。

隔离 Linux 的 GCC 严格编译要求避免整型提升后的反码比较告警。日志帧改为验证两个互补字节之和等于 `UCHAR_MAX`，持久格式不变。上一轮 10 个程序和本轮新增的 2 个程序均在虚拟机内以非 root 身份通过。原版观察、自研 HOST 测试与目标板验收分别计数。

### `017aff3` 之后的配置预检和目录诊断

[只读预检](acct-home.md)回放原有 30 组和新增 24 组路径参数，并以 16 组完整配置验证 AH-04 的来源、键和行号。`acct.home_stage_faults` 共 54 组，覆盖暂存残留、目标晚到和子项失败的不同处理。两种顺序均以 `-d` 优先，仍须通过变更权限及目录副作用检查。已有命令映射数保持 71/123。[AH-05 已选 A](../compatibility.md)，共享父目录由部署预建。

上方 14 组构建和 30 个源文件的覆盖统计包含此次改动。隔离 Linux 以非 root 身份复跑原有 12 个自研程序。设备环境与 CLI 差分仍须独立验证。

### `88555ac` 之后的目录终态和 chage 查询

[家目录验证](acct-home.md)增加逐级父目录句柄、末级定位、终态实物复验与回执丢失后的幂等重读。24 项原版参数回放覆盖 8 项拒绝、8 项跳过准备和 8 项暂存。实际移动或移除仅在测试夹具发生，未开放命令执行入口。[AH-06 已选 A](../compatibility.md)，已核实提交且交付明确失败时沿用 12。设备诊断与授权查询另验。

[chage 只读差分](acct-age-display.md)覆盖 66 项。`88555ac` 上有 22 项显示和 2 项拼写差异，修订后输出全部一致。命令映射维持 71/123。合并覆盖按 30 个源文件统计。Linux 隔离环境另以非 root 身份复跑 12 个程序，不计作设备验收。在 macOS 的 Release 目录中把进程文件描述符上限设为 48 后，暂存、事务衔接和故障注入三个测试通过。日期往返与调度在 UTC 和 EST5 下分别通过。

### 尚需外部确认的事项

- 阶段二前须补齐 A、B1、B2、B3.1/2、B4.1/2、B5.1/2、B7.1 和 LIBC 共 11 行。B2 保留两条路径，交业务、安全和 C 库联合决策。首版 IPMI 关闭，仍需存量处置和关闭依据。
- [AC-00 产品输入 01～03](../templates/libacct-input.md)已全部选 A。首发标准镜像和 AST2600 级代表板须补具体版本与预采样结果。逐类核实必需通道及策略交集。连续未授时启动次数上限、累计等待上限及恢复责任人须共同签署，不能借用普通锁定时间。
- 联调前另核 CLI 能力，AT-16 正式采样前核 B1+B7 的板级负载、并发、吞吐、分位和总内存。产品差异由测试团队独立核对后交产品负责人终审。
