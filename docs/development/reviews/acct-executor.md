# AC-08 本地执行端离线验证

依据 [SEC-PRIV-02～04、FR-W-16 与 AT-02/04/14](../../requirements_specification.md)、[执行端边界](../../design/libacct/framework.md)及[开发计划](../libacct-plan.md)。[私有接口](../../../src/libacct/executor.h)、[实现](../../../src/libacct/executor.c)及[测试](../../../tests/acct/executor.c)仅验证合成元数据。不读取口令、不启动辅助程序、不授予权限，也不直接记账。

## 验证范围

| 项目 | 已验证行为 |
| --- | --- |
| 用途 | 本人管道校验与本人改密分别授权。真实 UID、唯一身份与目标稳定标识必须吻合。受信组只读检查仅含有效组匹配且文件为 0640 root:shadow 的夹具，拒绝 0600、异主、可组写和组不符。管理员查询、清除与本地最终结算各自要求独立授权，模型仅接收真实及有效 UID 均为 0 的这三类调用。管道入口拒绝所有写用途，代验始终关闭 |
| 复验 | 只接收用途、目标、请求号和操作号。受信提供方独立给出授权以及当前观察，前后两次均核实真实与有效 UID/GID、进程及出生标识、业务主体、服务、会话、启动号、域、目标、代次与权限范围。到达授权截止时刻、签发时间为 0、撤销、时钟回退及更换调用绑定均拒绝 |
| 合成帧 | 40 字节小端头含版本、长度、请求号、操作号、服务和会话。正文仅允许固定占位字节，最后一个 NUL 后必须到 EOF。测试 8 种长度和 40 种分片大小的 320 个组合，逐一截断最大帧的 553 个字节位置。另测错误头、错绑、提前关闭、内嵌 NUL、尾随字节、超限、超时和适配器返回矛盾长度。零长度只核对分帧 |
| 重试 | 最长帧逐字节读到 EOF 需要 554 次有效调用，另设总计 16 次零进展重试预算。补测额外 9～16 次 AGAIN 均成功，第 17 次拒绝。读完一包头后持续无进展共调用 18 次。每次读取向适配器传入同一绝对截止值 |
| 重放 | 独立执行流要求请求号和操作号递增。准入后即消费，后续故障、撤权及同号重试均不再次处理管道。跨请求并发与回执交由[失败状态服务](acct-ledger.md)验证 |

## 复测

Apple Clang 严格 C11、ASan 加 UBSan、TSan、LSan、clang-tidy、cppcheck 与源码检查通过。llvm-cov 仅统计 executor.c，行覆盖 160/163，分支覆盖 277/282。

```sh
mkdir -p build/ac-failure
cc -std=c11 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -Wvla -O2 -Isrc/libacct -Itests/harness src/libacct/executor.c tests/acct/executor.c \
  -o build/ac-failure/executor
build/ac-failure/executor
```

真实进程身份来源、权限切换、系统文件权限、补充组、管道描述符、阻塞截止、字符集与密码校验、PAM 延时、端到端记账和 B2 代验选型仍待集成。16 次重试为宿主测试边界。受信提供方须独立核实调用上下文，内部诊断不得直接暴露给业务调用者。
