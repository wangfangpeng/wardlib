# DEV-04　字符与基础规则

Codex 实现。[解码](../../../src/wardlib/utf8.c) · [基础规则](../../../src/wardlib/basic.c) · [双语原因表](../../../src/wardlib/result.c) · [用例](../../../tests/dev04/)

输入采用只读字节视图，区分空值与缺失。解码按标量逐次推进，拒绝过长编码、孤立续字节、截断、代理项和超出 Unicode 范围的值。独立输入最多 4096 字节。长度在码点与原始字节间切换。通道可以收紧长度和可打印 ASCII 限制。字符计数、正负 credit、连续重复、同类、键盘及字母数字序列、回文依次判断。未命中仅表示继续下一阶段。技术错误与规则首因分开，静态英中提示只含规则信息。

```sh
cmake -S . -B build/dev04 -DWARD_DEV04_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev04 --parallel 4
ctest --test-dir build/dev04 --output-on-failure --no-tests=error
```

- macOS arm64、Apple Clang、CMake/CTest 4.5.1。三种常规构建各 90/90，ASan 54/54、UBSan 53/53、TSan 52/52、覆盖率构建 52/52。C99 独立编译运行、格式检查和 Clang 分析通过。
- `dev04.utf8` 遍历 U+0000 至 U+10FFFF 并检查上界外一位，另测非法字节与嵌入零。`dev04.basic` 覆盖 V08～V10 适用子项、通道收紧、开关和首因。LLVM 统计本批三个实现文件行覆盖 185/190，分支覆盖 166/178。目标板和正式语句覆盖待验。
- Antigravity（Gemini Neon，XHigh）同意提交，无阻塞意见。键盘行首的反引号、波浪号和参数边界建议在完整检查联调时补充。DEV-06 还需区分输入硬限和策略拒绝。
