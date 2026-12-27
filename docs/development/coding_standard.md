# C 工程与测试规范

**适用范围**　DEV-00 先用内部夹具验证规则。产品开发遵循 [SRS](../requirements_specification.md) 的 CON-01～05、NFR-SEC、NFR-MNT、IP-01～04 和[详细设计](../design/framework.md)。采用 CMake 3.20 起的单配置构建，推荐 `Unix Makefiles`。本轮实际版本见[测试报告](./test_report.md)。

## 编码与审查

- 实现使用 C99 或 C11，默认 C11 并关闭语言扩展。接口头及通用夹具分别验证 C99、C11。编译器可见性属性限定于平台边界。使用 4 空格缩进和仓库 `.clang-format`。禁止 VLA、隐式窄化、未对齐指针解引用和未声明调用。
- 公开接口注明参数及单位、返回值、所有权、失效时点、并发限制、错误时输出和清理责任。私有头随组件放在 `src`，默认隐藏符号，显式列出导出项。禁止把内部结构或测试开关带入兼容头。
- 状态与业务结果分开。先初始化出参，先检查长度加乘和剩余空间，再做复制或分配。首个系统错误及时保存。每个成功取得的资源有且仅有一个释放责任方。敏感区按实际容量清理，禁止直接 `realloc`。
- 禁用 `gets`、`strcpy`、`strcat`、`sprintf`、`strtok`，禁用上限外的 `arc4random*`、`strlcpy`、`strlcat` 与 `C.UTF-8` 依赖。`cmake/check_source.cmake` 对指定文件逐词预检，注释也参与，无法覆盖宏展开与间接调用。接口上限最终按 TST-07 核对特性宏、头、链接和外部符号。
- 库不修改进程级 `umask`、区域设置或信号处理器。锁外回调。错误、审计、测试断言和报告不得包含明文或可逆凭据。FR-W-14 的显式兼容输出只在隔离环境即时比较。
- 依据公开标准、接口说明及黑盒观察独立实现。禁止复制或改写上游实现，原版测试留在对照环境。词表须有来源和许可，发布前归档相似度扫描。

## 构建约束

| 项 | 规则 |
| --- | --- |
| `WARD_BUILD_ROLE` | 默认 `HOST`。`TARGET` 使用独立目录、显式工具链、CPU 和 SDK 根目录。禁止在同一构建树切换角色 |
| `BUILD_TESTING` | 默认 ON。OFF 时只校验配置和工具链，不生成 DEV-00 测试程序 |
| `WARD_DEV01_PREVIEW` | 默认 OFF。仅 HOST 且 `BUILD_TESTING=ON` 可启用，构建私有归档和 C01～C04 测试。见[验证命令与平台限制](./reviews/dev-01.md) |
| `WARD_DEV02_PREVIEW` | 默认 OFF。仅 HOST 且 `BUILD_TESTING=ON` 可启用。包含 DEV-01 及其测试，新增 C05～C09 和隔离的故障测试。见[命令及结果](./reviews/dev-02.md) |
| `WARD_DEV03_PREVIEW` | 默认 OFF。只允许 HOST 且 `BUILD_TESTING=ON`，包括前序各批。见[DEV-03 原生策略与快照](./reviews/dev-03.md) |
| `WARD_DEV04_PREVIEW` | 默认 OFF。只允许 HOST 且 `BUILD_TESTING=ON`，包括前序各批。见[DEV-04 字符与基础规则](./reviews/dev-04.md) |
| `WARD_DEV05_PREVIEW` | 默认 OFF。只允许 HOST 且 `BUILD_TESTING=ON`，包括前序各批。见[DEV-05 词库与编译工具](./reviews/dev-05.md) |
| `WARD_DEV06_PREVIEW` | 默认 OFF。只允许 HOST 且 `BUILD_TESTING=ON`，包括前序各批。见[DEV-06 原生检查](./reviews/dev-06.md) |
| `WARD_DEV07_PREVIEW` | 默认 OFF。只允许 HOST 且 `BUILD_TESTING=ON`，包括前序各批。见[DEV-07 评分与生成](./reviews/dev-07.md) |
| `WARD_DEV08_PREVIEW` | 默认 OFF。只允许 HOST 且 `BUILD_TESTING=ON`，包括前序各批。见[DEV-08 兼容预览](./reviews/dev-08.md) |
| `WARD_ACCT_MODEL` | 默认 OFF。仅 HOST、BUILD_TESTING=ON，Python 3.9 起。[账号层宿主验证](./reviews/acct-host.md)可单独运行。存储和日志复用 DEV-02，原生检查及批次复用 DEV-06。仅隔离测试目录允许合成文件写入，无发布库、安装或设备写入目标。保留 [PRE-01](./reviews/libacct-review.md) 和 [PRE-02](./reviews/acct-pre02.md) 的历史记录 |
| `WARD_DEV09_FUZZ` | 默认 OFF。仅在 DEV-08 HOST、pwquality、ASan 和带 libFuzzer 的 Clang 下使用。见[收尾复测](./reviews/phase1-close.md) |
| `CMAKE_BUILD_TYPE` | 默认 `RelWithDebInfo`。它与 `Release` 使用 `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2`。`Debug` 用 `-O0 -g` 和显式等级 0，标为 NON_HARDENED。`WARD_REQUIRE_FORTIFY=ON` 拒绝 Debug 或显式 `-O0` |
| FR-B-04 | `ENABLE_CRACKLIB_COMPAT`、`ENABLE_PWQUALITY_COMPAT`、`ENABLE_PAM_DLOPEN` 默认 ON。`ENABLE_IPMI_CRED`、`ENABLE_GSHADOW` 默认 OFF。`CLI_PROFILE` 可选 `core`、`standard`、`full`，默认 `core` |
| 静态和共享 | `WARD_BUILD_SHARED` 与 `WARD_BUILD_STATIC` 默认均 ON，至少一项开启。启用动态 PAM 必须保留共享库。配置选择只描述未来产品，内部夹具始终测试两种链接 |
| 产品与安装 | `WARD_BUILD_PRODUCT` 和 `WARD_ENABLE_INSTALL` 仅接受 OFF。所有布尔项传 `ON` 或 `OFF` |

编译选项由 `ward_apply_flags` 私有绑定，启用 `-Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes -Wvla -fstack-protector-strong -fvisibility=hidden`。夹具限定 `_POSIX_C_SOURCE=200809L`。产品使用批准的扩展接口时按编译单元登记特性宏和接口范围。

共享库与归档复用的对象为 PIC。Linux 动态可执行文件要求 `-fPIE` 和 `-pie`，共享库与可执行文件链接要求 `-Wl,-z,relro,-z,now`。归档不使用这些链接项。macOS 采用 Mach-O 和平台 PIE。实际 ELF 属性与符号版本留至具备工具链和产物时核对。

## 执行与复测

在仓库根目录执行下列命令。负例只检查预期诊断，不接受启动失败、超时或任意非零返回。故障注入仅用于独立测试进程。

```sh
cmake -S . -B build/host -G "Unix Makefiles" -DWARD_BUILD_ROLE=HOST -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/host --verbose
ctest --test-dir build/host --no-tests=error --output-on-failure
```

单独建目录运行检测。把下面的 `ASAN` 分别替换为 `UBSAN`、`LSAN`、`TSAN`、`COVERAGE` 或 `STATIC_ANALYSIS`。工具缺失或不支持时需登记为未验证。

```sh
mode=ASAN
cmake -S . -B "build/$mode" -G "Unix Makefiles" "-DWARD_ENABLE_${mode}=ON"
cmake --build "build/$mode" --verbose
ctest --test-dir "build/$mode" --no-tests=error --output-on-failure
```

覆盖率使用 Clang。DEV-02 并发用例使用 `-DCMAKE_C_FLAGS=-fprofile-update=atomic`，另见[覆盖率复现步骤](./reviews/dev-02.md)。macOS 的 LLVM 工具不在 PATH 时给配置命令追加 `-DWARD_LLVM_COV="$(xcrun --find llvm-cov)"` 和 `-DWARD_LLVM_PROFDATA="$(xcrun --find llvm-profdata)"`。用独立的新目录收集本轮数据，避免合入旧计数。静态分析需同时具备 clang-tidy 和 cppcheck。正式验收按核心模块分别统计语句、分支，二者均须达到 85%，不得用行覆盖率代替。

交叉构建前导出 `WARD_CC`（交叉编译器绝对路径）、`WARD_SYSROOT`（SDK 根目录绝对路径）和 `WARD_CPU`（如 `armv7`、`aarch64`、`riscv64` 或 `x86_64`）。模板在首次配置时缓存这三项，切换 SDK 时使用新构建目录。RISC-V 需明确选择 `riscv32` 或 `riscv64` 并与编译器报告的位宽相符。模板适用于编译器已选定目标三元组的 Linux SDK。按实际 SDK 单独管理其他工具链文件。

```sh
cmake -S . -B "build/target-$WARD_CPU" -G "Unix Makefiles" \
  -DWARD_BUILD_ROLE=TARGET -DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/toolchains/linux.cmake"
cmake --build "build/target-$WARD_CPU" --verbose
```

TARGET 仅编译和链接，不在宿主直接执行。宿主 `ward-pack` 以后由独立的 HOST 构建树提供。交叉编译成功、目标板运行和自研 OS 验收分别留证。

## 阶段一兼容与集成夹具

DEV-08 在构建目录按适配器隔离客户端头。预览目标名保留 dev08 前缀，不安装。仅在启用两个适配器的测试构建内编译独立故障注入对象。Apple 平台在需要文件及账号声明的单元中启用 `_DARWIN_C_SOURCE`，Linux 行为待验。Q09 使用 C11 线程私有缓冲，客户程序可用 C99。

运行 `python3 tests/dev09/host.py` 复核八组开关和导出符号。宿主使用 Python 3.9.6、系统 nm、CMake/CTest 4.5.1 及 Apple Clang。保持构建根及祖先可信，避免组写、其他用户写和软链跳转。输出记录保存在每次新建的 build 子目录。元数据模板只做内存渲染检查，不能替代 pkg-config 链接探测。
