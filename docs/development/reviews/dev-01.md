# DEV-01 公共层宿主验证与联合评审

**2026-12-19 · 基线 `a02d0e3`**　Codex 负责实现和实测，Antigravity（Gemini Neon，XHigh）负责独立审查。范围限定为 [C01～C04](../../design/common.md) 的私有宿主候选。A1～A4 仍待[责任方签署](../gate_a.md)，接口未冻结，无产品、安装或 TARGET 放行。

**评审结论**　Codex 与 Antigravity 一致同意当前 DEV-01 宿主候选实现。三轮审查后没有遗留的阻塞意见。

## 实现与用例

[私有头文件](../../../src/common/ward_common.h)定义状态、所有权和字节单位。常规测试链接私有 PIC 归档 `libdev01_common.a`。下表中的用例位于 [tests/dev01](../../../tests/dev01/)，CTest 名称以 `dev01.` 开头。

| 契约 | 实现与用例 | 观察结果 |
| --- | --- | --- |
| C01 | [error.c](../../../src/common/error.c) · errors、threads | 已知、未知、负值和零值映射符合预期。首个逻辑错误或系统错误不被清理覆盖。8 个线程各做 10,000 次独立操作 |
| C02 · FR-C-01 | [memory.c](../../../src/common/memory.c) · wipe、wipe_failure、before_free | 空区、非法描述符、重复清理和完整容量擦除通过。Apple 独立故障进程覆盖超限和擦除失败，失败时所有权保留 |
| C03 · FR-C-02 | [memory.c](../../../src/common/memory.c) · compare、threads | 空输入、同址、首尾差异及长度 1～257 的 33,153 个单比特差异位置验证通过。零长度相等仅代表区间比较结果 |
| C04 · FR-C-03 | [bounds.c](../../../src/common/bounds.c) · bounds、endian | 加乘溢出、文本容量、内嵌 NUL、重叠及邻接、2/4/8 字节非对齐小端读写和越界均符合约定。写失败未破坏原字段 |

四项 `source.*` 检查覆盖私有头和三个实现文件。另两项拒绝 TARGET 或关闭测试时启用预览。独立确认 `WARD_BUILD_PRODUCT` 和 `WARD_ENABLE_INSTALL` 各自与预览同时开启时配置失败。全新默认构建中预览为 OFF，目标列表无 DEV-01。

## 复现

在仓库根目录用独立构建目录执行。可加 `-L dev01` 单跑本批。

```sh
cmake -S . -B build/dev01 -G "Unix Makefiles" \
  -DWARD_BUILD_ROLE=HOST -DBUILD_TESTING=ON -DWARD_DEV01_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev01 --parallel 4
ctest --test-dir build/dev01 --no-tests=error --output-on-failure
```

将 Release 替换为 Debug 或 RelWithDebInfo 时另建目录。检测模式按[构建规范](../coding_standard.md)逐项开启，保留 `-DWARD_DEV01_PREVIEW=ON`，使用默认 RelWithDebInfo，每次从干净的构建目录开始。覆盖率和反汇编分开采集。

## 本机结果

macOS 26.6.2 arm64，SDK 26.5，Apple Clang 和 LLVM 21.0.0，CMake / CTest 4.5.1，GNU Make 3.81。下列各行重复使用部分用例，不能累加为独立用例数。

| 构建 | 通过 / 运行 | 说明 |
| --- | --- | --- |
| 预览关闭 | 40 / 40 | DEV-00 回归 |
| Release、Debug、RelWithDebInfo | 各 53 / 53 | 每种均含 40 项工程检查及 13 项 DEV-01 检查 |
| ASan | 17 / 17 | 含释放前观察和 DEV-00 检测器自检 |
| UBSan | 16 / 16 | 含 DEV-00 检测器自检 |
| TSan、LLVM 覆盖率 | 各 15 / 15 | 含并发用例 |
| C99、C11 独立编译 | 各 6 / 6 | 三个实现单元和六组常规客户端分别用同一标准编译运行 |

- **文本复制交叉检查**　另用临时程序遍历 16 字节区内所有合法源和目标起点、源长度和目标容量。每组分别覆盖无 NUL 和每个单一 NUL 位置。用逐字节枚举判交集，与实现的地址差算法独立。核对返回值、写入长度及全区字节，Release、ASan、UBSan 各通过 148,257 种组合，未计入 CTest 和覆盖率。
- **释放前观察**　Clang ASan 的释放钩子检查 257 字节活块，确认整块清零且只释放一次。临时副本故意少擦一个字节，断言按预期失败。测试不读取已释放内存。
- **优化产物**　Release 有效选项为 `-O2`、`-fPIC`、`-fvisibility=hidden`、`_FORTIFY_SOURCE=2`。`nm -m` 显示 11 个私有函数。`otool -rv` 和 `otool -tvV` 核对 `memory.c.o`，两个清零路径均保留 `memset_s` 调用，释放路径先清零后 `free`。比较循环逐字节读取两端、异或并归并，回跳由公开长度控制，末尾 `cmp/cset` 未见按数据提前退出。此结论仅适用于该构建。
- **覆盖率**　仅统计 `src/common`。六组常规客户端合并的行覆盖为 204/208（98.08%），分支为 132/134（98.51%）。未覆盖的两条路径为 Apple 超限和清零失败。另计隔离故障程序后为 208/208 行、134/134 分支。此为宿主 LLVM 行和分支数据，不能据此判定产品语句覆盖达标。
- **工具限制**　三个实现单元通过 Clang 内置静态分析，源文件和测试通过 clang-format 检查。独立 LSan 探针因 Apple 编译器不支持而失败，未找到 clang-tidy、cppcheck，项目静态分析配置未通过。

### 复核覆盖率

在 macOS 的覆盖率构建目录下进入 `tests/dev01`，确认本次用例已执行。第一组只取链接常规归档的六个程序。第二组加入单独编译的 Apple 故障程序。

```sh
xcrun llvm-profdata merge -sparse bounds-*.profraw compare-*.profraw endian-*.profraw \
  errors-*.profraw threads-*.profraw wipe-*.profraw -o common.profdata
xcrun llvm-cov report dev01_errors -object dev01_bounds -object dev01_wipe \
  -object dev01_compare -object dev01_endian -object dev01_threads \
  -instr-profile=common.profdata -ignore-filename-regex='tests/'
xcrun llvm-profdata merge -sparse *.profraw -o combined.profdata
xcrun llvm-cov report dev01_errors -object dev01_bounds -object dev01_wipe \
  -object dev01_compare -object dev01_endian -object dev01_threads -object dev01_wipe_failure \
  -instr-profile=combined.profdata -ignore-filename-regex='tests/'
```

## 联合评审

1. Antigravity 先审查接口、所有权和测试方案。Codex 据此补齐逻辑首因、缺失错误号、释放前检查、清零失败保权及重叠输入保护。
2. Antigravity 审查源文件、测试、构建配置和优化产物后同意宿主候选，提出补测建议。Codex 将失败前出参预置为非零，补充未映射的正错误号，并复现长度加一溢出时改写目标首字节的问题。修订后溢出与重叠均不写数据区，独立长度出参置零，常规文本失败仍复位可写目标。
3. Antigravity 复核第二轮后的所有代码差异、修订后的复制函数和八组实测结果，确认溢出处理及新增断言符合约定，同意当前版本。Codex 在全新构建目录重跑，测试汇总、覆盖率和 Release 清零与比较对象的检查结果一致。

## 签署后复核

按[开发计划](../plan.md)核对签署版本和适用接口。宿主探针优先选择 `explicit_bzero`，本机仅能使用 Apple 预览专用的 `memset_s`。FR-C-01 仍需核实 glibc 2.34 接口上限及自研 C 库真实清零路径。待补 Linux ELF、目标工具链、32 位溢出边界、各架构优化产物及目标板测试。C05～C09 属 DEV-02。
