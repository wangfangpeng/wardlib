# libacct 设计复审和阶段一复测

2026-12-26 · 基线 `33de8a6`。Codex 负责设计、整合与验证，三个子任务分别处理 K01～03、Q03 和 Q09，Antigravity 使用 Gemini Neon、XHigh 只读审查。下列结果不变更 [2026-12-21 的验收报告](phase1-acceptance/)，也不代替签署。

## 阶段一兼容证据

| 范围 | 原因与处理 | 同一 Release 构建复测 |
| --- | --- | --- |
| [K01～03](compat-k.md) | 旧版本先查询身份，UID 未找到时仍可能放行。调整为词库、结构、身份再检查词条。K02 保持显式输入 | K01 280 与 K02 360 次结果、英文诊断及查询次数一致，消除 9 次误放行。共享库历史样本 162/162。原版并发与产品映射仍待证 |
| [Q03](compat-q03.md) | 仅兼容入口改用包含单名 .conf 的候选全集，验权后按首次后缀位置筛选。空键返回 -5 并保留部分应用结果。C06 原有规则保持 | 56 组从 20 组一致增至 38。余 18 组是路径或类型、权限限制，均明确拒绝。静态和共享输出一致 |
| [Q09](compat-q09.md) | 保持可读返回值，生产实现不变。新增独立黑盒探针 | 每库 384 组，372 组与原版相同。12 组仅在有详情、非空缓冲且容量为零时返回的指针不同。两种链接逐项一致 |

Q03 与 Q09 的差分脚本都按保留差异返回非零，未计为全通过。K 的独立 UID 注入对照限静态链接，动态覆盖另列。详见各记录中的重放命令。合成原版采用工作区隔离构建，不读取设备账号。

### 产品负责人已决定 01、02 均选 A

| 事项 | 生效策略 | 未选方案及影响 |
| --- | --- | --- |
| 01 · Q03 路径 | A 保留验权和规范路径要求，先清点并迁移设备路径。文件系统分量上限为 255 字节时主文件名最多 253 字节，给 .d 留空间 | B 对无法迁移的具体路径另做受控适配，先评估归属、目录和链接风险，不整体放宽 |
| 02 · Q09 零容量 | A 保留线程私有可读文本，仅接受上述 12 组所代表的单一条件下的指针差异 | B 若已有调用者依赖指针相等，先复核未写入缓冲绝不会被当作字符串读取，再修订契约与测试 |

[本轮决策](../../architecture_decisions.md)已写入开发基线。设备路径、调用者和测试团队的独立复核仍需按构建补证，并在正式验收前完成 CMP-05 具名终审。K02 缺失用户名、持续 ERANGE、分配失败与超限不得算作原版等价。若有设备依赖再单列。B2 按此前决定留业务和安全团队联合选型，B 项责任分配见[计划](../libacct-plan.md)。

### 回归方法

沿用[阶段一收尾](phase1-close.md)的工具和构建选项。macOS arm64，Apple Clang 21.0.0，CMake/CTest 4.5.1，Python 3.9.6，Homebrew LLVM 23.1.6、cppcheck 2.22.0、pkgconf 3.0.11。未新增安装。先在仓库根目录执行下列命令。

```sh
cmake -S . -B build/joint-Release -DWARD_DEV08_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/joint-Release --parallel 4
ctest --test-dir build/joint-Release -j 4 --no-tests=error --output-on-failure
python3 tests/dev09/packages.py build/joint-Release
python3 tests/dev09/host.py
```

将构建目录和类型分别替换为 Debug、RelWithDebInfo，另建默认关闭预览的构建。检测项按[各自独立构建](../coding_standard.md)，保留 `-DWARD_DEV08_PREVIEW=ON`。LSan 单独使用 Homebrew LLVM，静态分析显式定位 clang-tidy 与 cppcheck。首次扫描发现 facade 夹具打开第二个文件失败或读写中断时存在未关闭文件的路径，现先关闭所有已开流再断言。

| 宿主组合 | 通过情况 |
| --- | --- |
| 阶段一 Release、Debug、RelWithDebInfo | 各 149/149，私有静态与共享 pkg-config 客户端通过 |
| 默认不启预览 | 40/40 |
| 阶段一 ASan、UBSan、TSan、LSan | 113/113、112/112、111/111、111/111 |
| 阶段一静态分析 | clang-tidy 和 cppcheck 处理 124 个 C 编译单元，零告警，111/111 |
| 兼容开关与链接 | 8/8 个组合，定向 216/216，另核对产物、导出与命令 |

## 账号层 PRE 预备验证

本节为 [17130ce](https://github.com/wangfangpeng/wardlib/commit/17130ce12cb39279f254a0af79678df8acb6839b) 的 PRE-01 记录。下列命令与数量对应当时版本。当前身份与代次验证的复测方式见 [PRE-02](acct-pre02.md)。

`WARD_ACCT_MODEL` 默认关闭。仅在 HOST 和 BUILD_TESTING=ON 时生成测试程序。无正式账号库、安装、特权操作、设备文件或凭据。复现方式如下。

```sh
cmake -S . -B build/acct -DWARD_ACCT_MODEL=ON
cmake --build build/acct --parallel 4
ctest --test-dir build/acct -L acct --no-tests=error --output-on-failure
python3 tests/acct/catalog.py
python3 tests/acct/recovery.py
```

- [命令和配置清单](../../design/libacct/README.md)对照公开手册输入，完成 38 个入口、262 行、79 个配置键与 20 个项目用例的静态核对。可指定 `--manuals` 指向英文 man 目录复测。构建选项、发行版差异、登录交互和设备文件状态均未实测。
- [私有 C 模型](../../../src/libacct/records.h)按字节解析 7/9/4/4 字段，校验主组、保护表映射、root、重复成员、拆分组与开关。覆盖显式长度、空值、数值溢出、控制字符、成员与行数上限。输入由调用方持有，工作区固定容量且每次清空。仅处理合成四表，不覆盖 opasswd、NSS、元数据、真实文件或授权。
- [恢复模型](../../../tests/acct/recovery.py)用三个符号化参与者及其备份演练提交前、标记可见但同步未证实、持久决定、部分替换、应答、终态及回收。验证 19 个起始样例，去重后 17 种状态，另做 294 次再次中断检查。包含失去挂载、后继代、绑定冲突、回执过期、容量耗尽。仅验证逻辑，不能折算为 TST-05 的任何一次掉电。
- PRE 专项 9/9，单独构建 Debug 与 RelWithDebInfo 各 49/49，叠加阶段一预览的 Release 158/158。独立 PRE 静态检查 11/11，ASan、UBSan 各 12/12，TSan、LSan 各 11/11。分别显式请求 TARGET、关闭测试、产品或安装均按预期遭到拒绝。普通配置不会生成验证目标。

**模型代码覆盖率。** Apple Clang 插桩后只运行 PRE 专项，`src/libacct/records.c` 与 `verify.c` 合计 225/225 行、228/228 分支、12/12 函数。仅指这两份合成验证代码，未覆盖所有输入组合，也不能抵扣正式 TST-01。用独立的新目录和匹配版本的 LLVM 工具重测。

```sh
b=build/acct-cov
cmake -S . -B "$b" -DWARD_ACCT_MODEL=ON -DWARD_ENABLE_COVERAGE=ON \
    -DWARD_LLVM_COV="$(xcrun --find llvm-cov)" -DWARD_LLVM_PROFDATA="$(xcrun --find llvm-profdata)"
cmake --build "$b" --target acct_records --parallel 4
ctest --test-dir "$b" -L acct --no-tests=error --output-on-failure
p="$b/tests/acct"
xcrun llvm-profdata merge -sparse "$p"/records-*.profraw -o "$p/records.profdata"
xcrun llvm-cov report "$p/acct_records" -instr-profile="$p/records.profdata" \
    src/libacct/records.c src/libacct/verify.c
```

## 复审记录

| 主题 | 审查意见与处理 | 结论 |
| --- | --- | --- |
| 全量规格 | 补项目验收矩阵、Linux-PAM 入口、P1-2、passwd 保护范围和非确定输出判据。补齐 su 停止选项解析、构建条件和默认键 | 第二轮同意，4 项阻塞已关闭。FL05 补充 --conf 后单独复审同意，发行包待验 |
| 框架与详设 | P 备齐替换文件、双稳定页、审计和回执，决定后零新建。受信状态页保护只读路径，补取消和失败合并契约、模式锁、时钟下界、维护槽与真实身份授权。复核取消操作号、受信事件和出参，失败锁态变化按最新版本处理 | 第三轮同意，6 项阻塞全部关闭。设备持久性、时钟和平台接口待证 |
| 阶段一兼容 | 补 K 复现和边界、静动态 facade、Q03 共享库命令及 C06 原生断言 | 第二轮同意，3 项阻塞已关闭。Q03、Q09 均选 A，设备待签 |
| 开发计划 | 拆分库与 CLI、前置 ID 和管道能力、明确重哈希写回和各批联验、正式性能归 AC-11，补齐 B 项与 PAM 后续范围 | 第二轮同意，5 项阻塞已关闭 |
| PRE 前置判据 | Antigravity 提出零分配、显式字节切片、空与 0 分离、失败无内容输出、gshadow 开关、拆分组、丢应答和后继代判定 | 同意无 I/O 预备批次。按建议明确 opasswd 后置、NIS 占位拒绝、区分限访与维护 |
| PRE 实现 | 修复无活动项却残留重做标志、后继代与副本不符、代次领先副本三处遗漏。补齐失败断言、非零 UID 重复、分片首行错误和数值边界 | 第二轮同意，3 项阻塞已关闭 |

技术审查不代表产品批准。[正式进入阶段二所需证据](../templates/libacct-entry.csv)尚未齐备。
