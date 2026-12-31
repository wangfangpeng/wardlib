# E02　阶段一补证与正式验收缺口

2026-12-31　·　[源码 4fdd688](https://github.com/wangfangpeng/wardlib/commit/4fdd68870de2fb4e0994124f060ab107daa007d2)　·　[任务清单](../libacct-product-backlog.md)　·　[门禁 A](../gate_a.md)　·　[原验收记录](phase1-acceptance/README.md)

**阶段一 HOST 预览可以继续用于回归。正式验收仍待补证。** 本轮补测自 [50a7e1b](phase1-acceptance/README.md) 后变更的公共层目录枚举、CrackLib 身份处理与 pwquality 配置读取。保留原报告的 16 项功能需求及 14 项宿主检查通过、2 项部分验证的历史结论。FR-W-12、FR-W-13 的产品结论仍待设备差分。未批准兼容例外，未签署 A1～A4，未启用产品、安装或账号模型。

## 1. 构建与交付核对

从 Git 归档独立构建。macOS arm64，Apple Clang 21.0.0、CMake / CTest 4.5.1、Python 3.9.6、pkgconf 3.0.11。常规配置使用 HOST、`CLI_PROFILE=standard` 和累计 DEV-08，两套兼容开关均开，静态及共享同时构建。`CLI_PROFILE` 与下表两套兼容开关分别登记。

Release、Debug 和 RelWithDebInfo 分别通过 **149/149** 项 CTest，无跳过。各自另跑原验收使用的 36 项独立 C99 检查，分别通过 **36/36**。与[原验收 ZIP](phase1-acceptance/wardlib-evidence-50a7e1b.zip)逐项核对，149 项测试名、36 项预期与实际结果、8 组构建开关和检查数一致。三种构建复用同一组样本，分别记录。

[开关检查](../../../tests/dev09/host.py)另用 8 个独立 Release 构建，按该脚本的默认 `CLI_PROFILE=core`。每个构建只选择一种链接形式，静态组同时关闭 `ENABLE_PAM_DLOPEN`。以下按组选取 dev08、dev09 和无产品目标检查，与常规套件重叠。

| CrackLib | pwquality | 仅静态 | 仅共享 | 保留与关闭行为 |
| --- | --- | ---: | ---: | --- |
| 开 | 开 | 31/31 | 31/31 | 两套头与库齐备，动态导出分别为 3、9 项 |
| 开 | 关 | 26/26 | 26/26 | 无 pwquality 头和库，CrackLib 仍可用 |
| 关 | 开 | 27/27 | 27/27 | 无 CrackLib 头和库，pwquality 可用，兼容 CLI 模式拒绝 |
| 关 | 关 | 24/24 | 24/24 | 无两套适配头或库，保留原生 CLI，兼容模式拒绝 |

各组核对库种类和头文件，动态组逐库核对导出集合，另验 `ward-check` 正常输入、内嵌 NUL、超长行和显式兼容模式。关闭 CrackLib 时显式兼容命令返回 2 且无输出。没有把裁剪组合视作另一个首发镜像。

- **库和工具**　检查 `common`、`dev03_engine`、两套适配、`ward-pack` 和 `ward-check` 的私有产物。[隔离 pkg-config 客户端](../../../tests/dev09/packages.py)静态和动态均通过。静态客户端将公共层和引擎归档中的对象临时合成 `libward.a`。仍缺目标 `libward`、正式头和符号、安装树、版本与发行包实测。
- **词库**　按[格式 v1](dev-05.md)复验[合成词表](../../../tests/dev08/words.txt)。原版打包、解包后与输入逐字节一致。候选保留全部 10 词，9 块、2,376 字节，与构建夹具逐字节相同。正式词表授权、版本、发布与重载流程、跨架构产物和设备预算仍需核定。

## 2. A3 原版对照补录

[对照环境表](../templates/a3-environments.csv)基线含 4 种软件、原版及设备共 8 行，仅 shadow 原版行已有实际来源。本轮补录 CrackLib 与 libpwquality 两项上游 HOST 证据。设备 4 行仍待填，Linux-PAM 原版另验。补丁清单与责任人按实际登记。

本次复用 [DEV-08 的隔离原版](dev-08.md)。两份发布包 SHA-256 复算与原记录相同。静态原版与候选独立链接，`LC_ALL=C`，只用合成夹具。源包摘要只用于核对留存文件。下表记录本机已构建的静态归档，其他工具链应另行留存。

| 上游版本 | 本机配置与依赖 | 本次链接的原版静态归档 SHA-256 |
| --- | --- | --- |
| CrackLib 2.9.11 | 默认词库为工作区合成前缀。关闭 Python、zlib、NLS 与共享库 | `1a61b3374a25f25b48764fccf50d2bfb04df04e6464a62311cd1c06848cccbd0` |
| libpwquality 1.4.5 | 静态链接上述 CrackLib。关闭 PAM、Python、NLS 与共享库 | `85e3d2091e62e6d0c6b21d198451d194fa781dbe1cf5e2bda5f5953c7f99701b` |

| 项目 | 本次 Release 复测 | 仍需提交的证据 |
| --- | --- | --- |
| [接口与常量](../../../tests/dev08/oracle/abi.c) | C99 对照 12 个原型、53 项常量。原版和候选静态、共享结果相同 | 各架构真实调用者源码重编、静动态链接、导出集合、安装和关闭行为。按 CMP-03 不要求二进制级兼容 |
| [FR-W-12、K01～03](compat-k.md) | 静态 K01 280 次、K02 360 次，合计 640 次输出一致。核对 K03 路径语义与指针稳定性。UID 查询使用合成替身 | K02 缺参、持续 ERANGE、分配失败、字段超限仍缺可比原版结果。补旧前缀、正式词库、设备 NSS 和业务场景。原版并发此前异常退出，仍无有效并发对照 |
| [Q03 配置目录](compat-q03.md) | 静态和共享各 56 项，38 项一致，18 项差异。两份日志逐字节相同。差分程序均按预期返回 1。差异为原版 0、候选 -3 | 保留逐级验权，逐台账核对类型、目录与文件权限、软链、点段、空段、分量长度和分片次序。验证调用方处理加载失败的行为 |
| [Q09 零容量](compat-q09.md) | 静态和共享各 384 项，12 项指针差异。均限于有详情、非空缓冲、容量为 0。原版返回未写入的原指针，候选返回线程私有文本 | 逐调用方确认是否依赖地址相等、如何处理返回串和辅助信息。在设备构建上复测 |
| [Q07 分值](../../../tests/dev08/oracle/compare.py) | 两种链接各 21,000 次，18,828 次通过、2,172 次拒绝，分值或负错误码差异均为 0。单独的 1,217 次沿用 [DEV-08C](dev-08.md)记录 | 兼容分值按原版精确判定，原生评分独立。补设备输入和按分值设阈值的业务复核 |

[差异登记](../compatibility.md)中的 Q03 与 Q09 均已选 A。正式差分前，由研发按设备构建登记影响和风险，测试团队独立复核，产品负责人本人逐项具名终审。FR-W-12 新发现差异另报，分值差异不予豁免。

## 3. A1～A4 与退出条件

[跟踪表](../templates/gate-a-tracker.csv)列有 14 项签署材料和 5 项后续验证，未发现签署记录。以下按[阶段一计划](../plan.md)和 [SRS §5.2、§8、§9](../../requirements_specification.md)评审。

| 组别 | 本次可核对的工程事实 | 责任方下一步 |
| --- | --- | --- |
| A1 · 5 项 | [C 库表](../templates/a1-libc.csv)含 40 组、1,105 个接口或约束与架构组合。ARM32 有 277 行，ARM64、RISC-V、x86_64 各 276 行，实现状态均待填。Apple HOST 采用 `memset_s`、`getentropy` | C 库团队按 glibc 2.34 参照补自研接口状态、LIBC-ACK-01～04、维护与变更机制、互通样例排期、外部 NSS 及 AT-14 的权限预期 |
| A2 · 2 项 | Release 下 `otool -L` 核对两套共享适配和两个工具，除库自身标识，只见系统 libSystem，未新增对 libcrypto 的动态依赖 | 密码库、C 库与 OS 团队补公司库名称、版本、接口、授权与维护方。复核 CRYPTO-04/05 四架构、线程、全局状态、依赖图和早期启动或维护环境的可用性。OpenSSL 3.5 LTS 仅作开发参照 |
| A3 · 4 项 | 前两节给出标准预览、裁剪组合和两项原版对照 | 产品、项目与测试团队核实设备清单、必交范围、实际调用者、P0/P1 取舍和退出方法。补 CMP-04/05 记录与终审人，按 E05 提交性能证据 |
| A4 · 3 项 | [规则与限额](../gate_a.md)已有选择。可复用原生规则、词库重载、生成边界及合成向量 | 产品、研发及测试核实 ASM-01/06 适用性和规则联签，指定 AT-11/18 样例责任人和版本。测量词库、临时堆、退役快照、重载和总内存。单次临时堆 64,000 字节与设备总预算分别核对 |

**阶段一 TST-07 子集。** 基础联调前核实 FILE 的只读映射和读取回退、RAND-01、STR-01、MATCH-01 和 THR-01 的适用接口。Release 归档和共享库外部引用复核发现 [配置枚举](../../../src/common/names.c)使用 `fdopendir`、`readdir`、`dirfd`、`closedir`，故 DIR-01 这些子集也须前移。未见 `glob`、`globfree`、`fnmatch` 引用，MATCH-01 按实际构建复核适用性。[身份适配](../../../src/wardlib/compat/identity.c)在 K01 和 Q07 分别涉及 `getuid`、`getpwuid_r` 与 `getpwnam_r`。按架构复验宏、内联、线程、映射回退、目录顺序与身份解析，补自研库编译、静动态链接、运行和外部符号证据。Apple 替代路径无法确认目标 `explicit_bzero` 和 `getrandom` 语义。

### 验收场景与证据边界

| 项目 | 证据与剩余工作 |
| --- | --- |
| TST-01 · AT-11/12 | 复验规则、边界、分片、两库重载与保留旧快照、映射回退、分配失败。LLVM 代码行和分支实测见下表。TST-01 核心模块语句、分支均须 ≥85%，代码行结果不能替代语句覆盖 |
| TST-02 · AT-11/17/18/22 | 前述 K、Q 差分，另以合成标记复核 CLI 流和生成失败清理。仍需核实设备审计与测试产物、真实调用方、发行版差分和正式词表 |
| TST-03 · AT-19 | Debug 独立构建 ASan 113/113、UBSan 112/112、LSan 111/111、TSan 111/111。Release 静态分析构建 111/111，clang-tidy 与 cppcheck 按项目规则检查通过。目标产物待验 |
| TST-04 | [收尾记录](phase1-close.md)已有 1,000,000 次限量测试。此后公共层和适配层有改动，原轮次不计入本基线。词库、原生检查和配置入口持续测试仍待补 |
| TST-07 · AT-19 | 宿主头、链接、导出和部分外部依赖已查。目标 C 库适用子集与目标包按上节复验 |
| TST-08 · AT-12/16/18 | 缺指定标准镜像、AST2600 级代表板、并发与内存预算及正式签署。按 E05 开展预采样，再签署 B1/B7 性能项。CTest 耗时不作为业务延时 |

**本次覆盖率。** 单独 Debug 构建通过 111/111 项 CTest。合并 46 份测试 profile，加载 40 个可执行文件，按源文件路径汇总。公共层、原生引擎、工具和适配层分别列示。`ward-check` 同时归入工具与适配层，合计按 36 个不同 C 文件去重。未纳入账号层、测试和头文件。

| 模块 | 行 | 分支 |
| --- | ---: | ---: |
| common | 727/741（98.11%） | 465/500（93.00%） |
| wardlib 原生引擎 | 1,553/1,609（96.52%） | 1,501/1,616（92.88%） |
| 工具 | 385/395（97.47%） | 321/348（92.24%） |
| 适配层及 ward-check | 951/968（98.24%） | 783/842（92.99%） |
| 阶段一去重 | 3,504/3,598（97.39%） | 2,972/3,200（92.88%） |

## 4. 复现与交接

在可信目录从上述 Git 提交导出干净快照。已有 CMake、CTest、支持 C99 和 C11 的编译器及 Python 3.9 以上版本可用时，在快照根目录执行。独立的 36 项客户端沿用工作区旧验收材料，不属于 CTest，原始结果见[原验收包](phase1-acceptance/wardlib-evidence-50a7e1b.zip)。

```sh
set -eu
for kind in Release Debug RelWithDebInfo
do
    b="build/$kind"
    cmake -S . -B "$b" -DWARD_DEV08_PREVIEW=ON -DCLI_PROFILE=standard -DCMAKE_BUILD_TYPE="$kind"
    cmake --build "$b" --parallel 4
    ctest --test-dir "$b" -j 3 --no-tests=error --output-on-failure
done
python3 -B tests/dev09/host.py
python3 -B tests/dev09/packages.py build/Release
```

检测器、静态分析和覆盖率分别在新构建目录按[工程收尾说明](phase1-close.md)启用。本次 LSan 使用 Homebrew LLVM 23.1.6，其余构建使用 Apple Clang。静态分析使用 clang-tidy 23.1.6、cppcheck 2.22.0。覆盖率首次配置未在 PATH 找到 `llvm-cov`，通过 `xcrun -f` 明确指定同版本 `WARD_LLVM_COV` 和 `WARD_LLVM_PROFDATA` 后重配，保留 `-DCMAKE_C_FLAGS=-fprofile-update=atomic`。

对照按 [K](compat-k.md)、[Q03](compat-q03.md)、[Q09](compat-q09.md) 和 [DEV-08 公开探针](dev-08.md)分别独立编译。Q07 与 ABI 增测静态时，使用与 Q03 相同的引擎和公共层归档，同时链接两套静态适配，加 `-pthread`。对比完整日志并逐项检查差异类型。没有设备包和自研系统数据时，保留未验状态。
