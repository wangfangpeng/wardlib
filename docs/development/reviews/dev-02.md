# DEV-02 公共层文件、随机源与审计

**2026-12-19 · 代码基线 `3ae1969`**　Codex 实现并实测。Antigravity（Gemini Neon，XHigh）独立审查。[详细设计](../../design/common.md) · [私有声明](../../../src/common/ward_io.h) · [用例](../../../tests/dev02/)

**结论**　Codex 与 Antigravity 一致同意 C05～C09 宿主候选，未遗留阻塞项。此结论不代替团队签署及目标平台验收。

## 开发范围

本批在独立分支上补齐 C05～C09 的宿主候选。默认构建保持 DEV-00，单独启用 DEV-01 时也不会构建 DEV-02。预览模式禁止 TARGET、关闭测试、构建产品或安装。A1、A2 采用[开发约定](../gate_a.md)，A1～A4 签署状态不变。

| 契约 | 实现 | 已核对行为 |
| --- | --- | --- |
| C05 | [file.c](../../../src/common/file.c) | 目录和叶名校验，链接、管道与权限拒绝，同描述符回读，空文件、嵌入零的二进制和 65,537 字节跨块读写，截断、追加、路径替换、分配和关闭失败 |
| C06 | [names.c](../../../src/common/names.c) | 分片排序、计数和总字节边界，匹配名指向不可信对象时报错，枚举失败不交付部分列表。6 个线程共用目录描述符各执行 100 次枚举、整读和随机填充 |
| C07 | [publish.c](../../../src/common/publish.c) | 验证预期版本、空文件、权限、排他创建、临时名碰撞、短写、中断、同步与关闭失败、目标变更、临时名被替换及清理失败 |
| C08 | [random.c](../../../src/common/random.c)、[entropy.c](../../../src/common/entropy.c) | 常规调用及两个独立注入层。分块、中断、短返回、零进展、部分成功后失败、清零异常。失败时检查整个缓冲区 |
| C09 | [audit.c](../../../src/common/audit.c) | 仅传枚举和计数，拒绝非法值。必需接收端缺失、回调报错和同步重入分别验证。自由文本不进入本接口 |

### 单文件发布判定

| 注入场景 | 观察结果 |
| --- | --- |
| 创建、属主、权限、写入、文件同步或关闭失败 | 未发布。旧内容保持，未碰撞的自有临时文件按身份清理 |
| 临时名在同步期间被删除、替换或增加硬链接 | 检测到冲突，拒绝替换，不删除身份或归属无法确认的文件 |
| 写入空间不足且清理失败 | 原始错误与清理错误分开报告 |
| 重命名报错，旧目标及原临时文件均能核实 | 未发布。删除经确认的自有临时文件 |
| 真实替换后模拟系统调用报错，或替换后目录同步失败 | 需核验。新内容可见，未删除目标或盲目回退 |
| 同目录替换及两次同步成功 | 已持久发布。复读与预期一致 |

上层负责可信根、写入串行化、取消管理和生效复核。版本比较用于发现变化，不保证多文件一致性。阶段二账号事务、崩溃恢复及 PAM 完整审计字段另行实现。

## 验证结果

macOS 26.6.2 arm64、SDK 26.5、Apple Clang / LLVM 21.0.0、CMake / CTest 4.5.1、GNU Make 3.81。检测构建只运行适用子集，同一用例跨配置重复执行。

| 配置 | 通过 / 运行 |
| --- | --- |
| 预览关闭、仅 DEV-01 | 40/40、53/53 |
| DEV-02 Release、Debug、RelWithDebInfo | 各 69/69，含 16 项 DEV-02 检查 |
| ASan、UBSan、TSan | 33/33、32/32、31/31 |
| LLVM 覆盖率 | 31/31 |
| C99 独立编译 | 6 个实现单元，files、events、parallel 三组客户端通过 |

- `dev02.archive` 自动检查实际编译参数和归档符号。Release 归档使用 PIC 和隐藏可见性。`nm -m` 显示 13 个私有函数，未引用故障桩或 OpenSSL。clang-format 和 Clang 内置分析通过。
- 仅统计本批源码。常规程序的 LLVM 行覆盖为 374/538 行（69.52%），分支为 243/380（63.95%）。加入隔离的故障程序后为 523/538 行（97.21%）、342/380 分支（90.00%）。行覆盖不能替代正式语句覆盖。
- 将单进程文件描述符上限设为 32 后，五组 DEV-02 程序各重复五次，均通过。单独使用去掉 PIC 的参数记录、注入归档、缺少 DEV-02 定义的归档，三组负例均被归档检查拒绝。
- 待补 glibc 2.34 与自研 C 库实测、Linux `getrandom`、跨架构与 32 位边界、特权属主及真实目标文件系统的同步与掉电测试。Apple 的 `getentropy`、`memset_s` 仅用于宿主试验。独立 LSan、clang-tidy、cppcheck 沿用 [DEV-01 工具缺口](./dev-01.md)。

## 复现

在仓库根目录使用独立的构建目录。只运行本批时在 CTest 命令中加 `-L dev02`。检测构建按[编码规范](../coding_standard.md)分别启用并保留预览开关。

```sh
cmake -S . -B build/dev02 -G "Unix Makefiles" \
  -DWARD_BUILD_ROLE=HOST -DBUILD_TESTING=ON -DWARD_DEV02_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev02 --parallel 4
ctest --test-dir build/dev02 --output-on-failure --no-tests=error
```

覆盖率构建时额外指定 `-DCMAKE_C_FLAGS=-fprofile-update=atomic`。未开启时曾出现并发用例执行 600 次、插桩仅记 598 次的偏差。开启后单独核对 `parallel` 的 `ward_entropy_chunk` 计数为 600，以上数据采用原子计数。

在全新覆盖率构建的 `tests/dev02` 目录执行下列命令。文件过滤排除客户端和 DEV-01 实现，第一组统计常规调用，第二组还包括重编译的隔离副本。

```sh
scope='tests/|src/common/(bounds|error|memory)\.c'
xcrun llvm-profdata merge -sparse events-*.profraw files-*.profraw parallel-*.profraw -o normal.profdata
xcrun llvm-cov report dev02_files -object dev02_events -object dev02_parallel \
  -ignore-filename-regex="$scope" -instr-profile=normal.profdata
xcrun llvm-profdata merge -sparse *.profraw -o all.profdata
xcrun llvm-cov report dev02_files -object dev02_events -object dev02_parallel \
  -object dev02_faults -object dev02_provider -ignore-filename-regex="$scope" -instr-profile=all.profdata
```

## 联合评审

1. Antigravity 在审阅实现前核对 A1、A2 和接口契约，要求验证叶名、所有权、错误清零、发布三态及并发。Codex 采用 `openat(dirfd, ".", …)` 创建独立枚举位置，避免多个读者共享目录偏移。平台随机源单独编译，故障程序隔离。
2. Codex 增补读取期间返回 ENOENT 的反例，避免把读错当作可选配置缺失。Clang 分析发现 `dirfd` 失败路径，现已在访问前检查，测试确认目录流关闭一次。
3. Antigravity 第二轮要求在目录流接管前复核目录信任属性，枚举后通过 `dirfd` 复验，并排除无前缀 `.conf`。发布时先私有写满，再设置最终属主和权限，替换前重验单一链接。Codex 据此改动实现、增加目录权限变化、临时名消失和硬链接等用例，并将归档验证加入 CTest。
4. 第三轮复核覆盖第二轮以来的全部源码、构建与测试差异。Antigravity 确认三个问题均已落实，增量无阻塞意见，同意当前宿主版本。
