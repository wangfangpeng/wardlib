# DEV-06　原生检查、上下文和词库规则

Codex 实现。[检查入口](../../../src/wardlib/check.c) · [词库规则](../../../src/wardlib/rules.c) · [用例](../../../tests/dev06/)

## 约定和范围

- FR-W-04～08、16 的宿主预览。沿用实际词库加载器和不可变快照。拒绝与技术失败分开，反馈仅包含首个原因、参数及内置文案。
- 接受显式长度、通道限制和上下文。缺少旧值时必须显式标注。标志只描述原文不可用，不授予重置权限。禁用词最多 256 项、合计 4096 字节。
- 按[详细设计](../../design/wardlib.md)执行独立派生、精确去重和跨库计数。候选、派生和子串起点各有独立上限。词库不可用、版本不一致或资源超限不可报告通过。

```sh
cmake -S . -B build/dev06 -DWARD_DEV06_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev06 --parallel 4
ctest --test-dir build/dev06 --output-on-failure --no-tests=error
```

## 验证与评审

在 macOS arm64 上用 Apple Clang、CMake/CTest 4.5.1 验证。修订后源码树 `163eaac6` 的 Release、Debug、RelWithDebInfo 各 109/109，ASan 73/73、UBSan 72/72、TSan 71/71、覆盖率构建 71/71。两个客户端 C99 运行、格式检查及 Clang 分析通过。LLVM 对 check.c 和 rules.c 合计行覆盖 477/501，分支 383/426（89.91%）。目标板资源峰值、时延及联签样例仍待验证。

Antigravity（Gemini Neon，XHigh）首轮指出短用户名漏检、空旧值被当作有效上下文、测试去重后需重跑。按 FR-W-06 将三码点下限仅用于 GECOS 分词，拒绝未声明跳过的空旧值，补齐禁用词、词库提供方校验及回归。修订版经复审同意提交。
