# 阶段一工程收尾与验收交接

**2026-12-20　·　HOST 验证记录**　开发基线 `b79db14`，验证提交 [`fd4036c`](https://github.com/wangfangpeng/wardlib/commit/fd4036c0a98f1e343a17c4cce5b51b6ffb92288a)，Git 树 `85d2b0d1bddae6770c0af75dcc8ea5c9a76e16b5`。适用范围见[过渡决策 01～07](../../architecture_decisions.md)、[SRS §8.3、§9、§11](../../requirements_specification.md)和[后续安排](../plan.md)。

按产品负责人授权，`main` 收录阶段一预览及测试。预览默认关闭，`WARD_BUILD_PRODUCT` 和 `WARD_ENABLE_INSTALL` 仍拒绝开启。口令与词库样本均为合成数据。产品安装、正式验收、阶段二启动及发布均未放行。

## 本次改动

- [兼容配置读取](../../../src/wardlib/compat/read.c)在清零失败后仍持有内存。现在按完整容量兜底清零并释放，保留更早的解析错误。注入测试在实际释放前逐字节核验，检查仅释放一次。
- [词库编译](../../../src/tools/pack.c)在写入词条视图前复核预分配容量。测试逐一模拟字段写入失败，确认不返回部分映像，区分发布前失败和发布后需复核的状态。
- [DEV-09 用例](../../../tests/dev09/)补齐路径、配置、内存、快照、文件关闭、输入流读错和输出管道关闭。故障替身只编入独立测试目标。测试断言只报告文件与行号。
- 静态分析显式启用 `clang-analyzer-*` 并保留告警即错误。cppcheck 按编译单元选择语言标准和宿主 OS。编译器专用宏探针由编译器执行，cppcheck 不模拟该项。仅对两处有意测试非法枚举的断言标注相应规则。未关停其他检查。

## 环境与实测

macOS arm64，CMake/CTest 4.5.1，Unix Makefiles，Python 3.9.6。普通构建、ASan、UBSan、TSan 和覆盖率使用 Apple Clang 21.0.0。另用 Homebrew LLVM 23.1.6 作 LSan、libFuzzer 与 clang-tidy，cppcheck 2.22.0，pkgconf 3.0.11。工具按本机登记路径调用，无需切换系统编译器。当前 Homebrew 未能完成 LLVM 安装后处理，所用命令分别通过实测。未升级其他软件。

| 验证 | 最终树结果 | 证据边界 |
| --- | --- | --- |
| Release、Debug、RelWithDebInfo | 149/149、149/149、149/149 | 独立构建目录 |
| 关闭宿主预览 | 40/40 | 保留工程探针，检查无产品与安装目标 |
| ASan、UBSan、TSan、LSan | 113/113、112/112、111/111、111/111 | 分四次构建，不合并检测器 |
| 静态分析、LLVM 覆盖率 | 111/111、111/111 | clang-tidy 和 cppcheck 检查编译单元，覆盖率另建 |
| 两个兼容开关 × 静态或动态 | 8/8。双开各 31 项，仅 CrackLib 各 26 项，仅 pwquality 各 27 项，双关各 24 项 | 检查选中库、关闭行为、头、符号和 CLI |
| pkg-config | 静态、动态均通过 | 临时前缀、隔离搜索路径，核对实际双库客户端的 12 个函数签名和 53 项常量，无系统安装 |
| libFuzzer + ASan | 完成 1,000,000 次，未报告崩溃或内存耗尽 | 同一回调覆盖 .wdict、原生接口、原生与兼容配置读取，固定初始种子，单输入上限 8192 字节。本次为限次运行，持续执行仍需独立任务 |

首轮部分测试和评审遇主机长时间停顿，保留日志并新建目录复测，单项时限不变。词库测试补齐映射回退、读入失败、清零失败与关闭失败的组合，改用独立私有目录。上表各组 CTest 均在最后一次改动后重新运行。首次复测配置对照漏带两份分片，补齐同一组 `10.conf`、`20.conf` 后再比较。结果只统计完整成功的对应批次。

### LLVM 覆盖范围

| 范围 | 行 | 分支 |
| --- | --- | --- |
| common | 720/734（98.09%） | 461/496（92.94%） |
| wardlib 原生引擎 | 1553/1609（96.52%） | 1501/1616（92.88%） |
| 词库工具与检查命令 | 385/395（97.47%） | 321/348（92.24%） |
| 兼容层与 ward-check（含重复统计） | 936/949（98.63%） | 774/832（93.03%） |
| src 全部 C 文件，去重 | 3482/3572（97.48%） | 2959/3186（92.88%） |

按源码路径汇总 LLVM 行和分支覆盖。覆盖率合并 46 份运行记录并加载 40 个可执行文件。公共层、原生引擎、兼容层和工具按目录统计，分母随测试编译配置变化。行覆盖与 TST-01 的语句覆盖口径须单独核对。宿主记录不能用作目标板结论。

### 固定版本对照

复用隔离构建的 CrackLib 2.9.11 与 libpwquality 1.4.5。Q07 两组 1,217 和 21,000 次检查均未见分值或错误码差异。K01 16 次、K02 162 次、配置 11 组、显式 CLI 12 组一致。默认 CLI 四组标记未回显。兼容分值继续精确对齐，原生评分独立。

自研版本六线程各 32 轮通过。隔离原版的同一并行探针再次因 SIGSEGV 退出，未取得有效对照，根因待查。Q03、Q09 和 FR-W-12 的设备适用性及处置见[差异登记](../compatibility.md)，本轮没有批准例外。

## 复测入口

从可信仓库根目录运行，各级目录不得允许其他用户写入。先完成标准宿主构建，再运行多组合和临时包探测。`pkg-config` 或 `pkgconf` 须能独立执行。

```sh
cmake -S . -B build/standard -DWARD_DEV08_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/standard --parallel 4
ctest --test-dir build/standard --no-tests=error --output-on-failure
python3 tests/dev09/host.py
python3 tests/dev09/packages.py build/standard
```

按[构建规范](../coding_standard.md)在独立目录启用 `WARD_ENABLE_ASAN`、`WARD_ENABLE_UBSAN`、`WARD_ENABLE_TSAN`、`WARD_ENABLE_LSAN`、`WARD_ENABLE_COVERAGE` 或 `WARD_ENABLE_STATIC_ANALYSIS`。静态分析可指定 `WARD_STATIC_ANALYZER` 和 `WARD_CPPCHECK`。并发覆盖率构建追加 `-DCMAKE_C_FLAGS=-fprofile-update=atomic`。使用与编译器匹配的 llvm-profdata 汇总 profraw，用 llvm-cov 同时加载原生工具、所有测试程序和注入对象对应的可执行文件。

在能链接 libFuzzer 和 ASan 的 Clang 环境下，将 `FUZZ_CC` 指向该编译器。语料目录仅放合成数据。以独立任务运行时可改用时长上限，保留失败样本和最近的语料目录。

```sh
cmake -S . -B build/fuzz -DCMAKE_C_COMPILER="$FUZZ_CC" -DWARD_DEV08_PREVIEW=ON \
  -DWARD_ENABLE_ASAN=ON -DWARD_DEV09_FUZZ=ON
cmake --build build/fuzz --target dev09_fuzz --parallel 4
mkdir -p build/fuzz/seeds build/fuzz/results
cp build/fuzz/src/wardlib/compat/fixtures/baseline.wdict build/fuzz/seeds/
cp tests/dev09/input.txt build/fuzz/seeds/sample
printf 'minlen=12\nminclass=2\n' > build/fuzz/seeds/policy
build/fuzz/tests/dev09/fuzz/dev09_fuzz -seed=20261220 -runs=1000000 -max_len=8192 \
  -rss_limit_mb=512 -timeout=15 -artifact_prefix=build/fuzz/results/ build/fuzz/seeds
```

## 待交接

1. A1～A4 团队回填、联签，补自研 C 库、公司算法库、正式词表及授权、设备包、实际调用者和 SDK 证据。
2. 在目标系统核对安装后的包发现、头、ELF、符号与链接、词库发布和回退、设备日志、并发与内存。先签 B1、B7 性能项，再按 AT-16 正式采样。缺少吞吐门槛时不判通过。
3. B2 仍保留双路径，不默认部署代理或授予代验权限。阶段二须通过阶段一验收、完成 B1～B4、B5 写入和 B7 掉电分配签署，并核验第 9 章到期接口。

## 联合评审

Antigravity 在实现前列出验证重点，随后审查改动并复核。根据评审意见调整了静态库链接顺序、libFuzzer 链接探测、两套配置解析器的调用断言和测试目录隔离。最后一轮复核确认词库回退与清理用例符合所有权约定。Codex 与 Antigravity 同意将通过宿主验证的预览合入 `main`，保持默认关闭。

发布和词库测试的清零替身只模拟失败，保留内存所有权供调用方兜底清零和释放。`dev09.publish` 和 `dev09.resources` 均已在 LSan 下复核。已核对 `tests/dev09` 中仅 `dev09_resources` 编译带故障替身的 `dictionary.c`。目标系统仍须复核 C 库符号与链接顺序。
