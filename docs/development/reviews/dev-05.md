# DEV-05　词库文件、编译与重载

Codex 实现。[格式与查询](../../../src/wardlib/format.c) · [映射与回退](../../../src/wardlib/dictionary.c) · [编译](../../../src/tools/pack.c) · [命令行](../../../src/tools/ward-pack.c) · [用例](../../../tests/dev05/)

## 适用范围

- FR-W-01～03 的私有预览。按格式 v1 生成小端映像，读写两端检查两处 CRC32、桶及块索引、词数、UTF-8、前缀、全局顺序和零填充。查询以折叠键定位，再按调用模式确认原字节、折叠或前缀匹配。
- FR-W-11、15 的实际文件加载器。发布者负责串行写入，加载期由上层持有同一发布保护或固定不可变目录。禁止原地修改已发布文件。映射失败才回退同一描述符整读。预算包含回退尾零。校验失败拒绝整组。版本清单切换及多文件管理端仍待集成。
- 离线命令默认最短 3 码点、最长 128 字节，输出上限 4,000,000 字节。最多 128 个输入、总计 64,000,000 字节或 1,000,000 行。按输入文件一次整读，在总量内逐行解析。另需行视图数组、排序空间及输出缓冲。仅在操作者控制祖先路径的可信目录使用，目录、文件须属当前有效用户且组和其他用户不可写。输出为 0600。退出 0 成功，1 失败，2 用法错误，3 需复核发布结果。

```sh
cmake -S . -B build/dev05 -DWARD_DEV05_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev05 --parallel 4
ctest --test-dir build/dev05 --output-on-failure --no-tests=error
# 在满足上述条件的离线目录，使用已获授权词表
build/dev05/src/tools/ward-pack -o demo.wdict list1.txt list2.txt
```

## 验证与结论

macOS arm64、Apple Clang、CMake/CTest 4.5.1。三种常规构建各 102/102，ASan 66/66、UBSan 65/65、TSan 64/64、覆盖率构建 64/64。C99 独立编译、三个客户端运行、格式检查及 Clang 分析通过。LLVM 行覆盖 448/489，分支覆盖 332/438，分支低于 85% 目标，故障注入继续补齐。无目标板验收结论。

`dev05.format` 覆盖最小布局、截断、逐字节翻转、重算校验值后的结构破坏、128 个同键变体、重排及查词。`dev05.load` 和 `dev05.fallback` 验证重载失败保留旧组、持有旧读者时切换和强制映射失败。`dev05.cli` 核对构建报告、原文件保护和脱敏。

Antigravity（Gemini Neon，XHigh）独立复核后同意本批提交，无阻塞项。后续建议覆盖输入清零、发布结果核验、回退多一字节的临界预算和读失败。
