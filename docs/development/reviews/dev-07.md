# DEV-07　原生评分与生成

Codex 实现。[接口](../../../src/wardlib/strength.h) · [评分](../../../src/wardlib/score.c) · [生成](../../../src/wardlib/generate.c) · [用例](../../../tests/dev07/)

## 行为与决定

- FR-W-09、10 的 HOST 预览。评分模型 v1 按[引擎 §6](../../design/wardlib.md)返回分值、首因、模型与启发式比特估计。估计值不能证明实际强度。兼容接口 Q07、Q08 另行对照。
- 产品负责人决定拒绝只能生成一种结果的策略。类别配额或正抵扣已限定唯一字符时在取随机数前拒绝。上下文及词库也会压缩选择范围，64 次内须取得两个不同的合格值才交付首个。仅观察到一个时保守返回 POLICY_INFEASIBLE，极窄的可行集合也可能触发。没有合格值时报 GEN_EXHAUSTED。
- 每次采样最多 128 次。输出容量包括 NUL，不足返回 TOO_LARGE。失败清零输出和长度。Apple 宿主使用公共层 getentropy，Linux getrandom 和目标板另验。

```sh
cmake -S . -B build/dev07 -DWARD_DEV07_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev07 --parallel 4
ctest --test-dir build/dev07 --output-on-failure --no-tests=error
```

## 验证与评审

macOS arm64、Apple Clang、CMake/CTest 4.5.1。源码树 `7166d816` 的三种常规构建各 116/116，ASan 80/80、UBSan 79/79、TSan 和覆盖率各 78/78，默认关闭预览 40/40。C99 独立运行、格式和 Clang 分析通过。LLVM 对 score.c 和 generate.c 合计行覆盖 279/294，分支 216/242（89.26%）。

Antigravity（Gemini Neon，XHigh）首轮提出唯一结果的契约冲突及非法集合的错误优先级。按产品决定同步更新 AT-18，非法输入先校验。补齐得分 0、扣分、类别变化、并发重载及采样边界。复审发现清零注入可能被旧代号断言遮蔽，已为该组重建上下文并验证实际检查次数 0 与 64。最终复审同意提交。
