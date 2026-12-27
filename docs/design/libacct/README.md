# libacct 设计与验收入口

2026-12-26 · 基线 `33de8a6` · Codex 主设计，Antigravity 独立审查。双方已就规格、框架、详设、计划及 PRE 模型达成技术一致。范围覆盖本地账号内核、非 PAM 命令、受限辅助程序和后续 PAM 接入点。当前处于产品准入前的设计与宿主验证阶段。

| 顺序 | 文档 | 可核对的交付物 |
| --- | --- | --- |
| 1 | [功能与兼容规格](compatibility.md) | 38 个 shadow 命令入口，另列 Linux-PAM faillock 和项目专项。逐项区分必须、条件、选配和范围外 |
| 2 | [命令和模式](commands.tsv) · [配置键](settings.tsv) | 262 行命令与模式，79 个 login.defs 键，按固定版本公开手册追溯 |
| 3 | [总体框架](framework.md) | 单向依赖、接口、所有权、执行身份和错误分类 |
| 4 | [记录、业务与状态](operations.md) · [持久决定与恢复](transaction.md) | 变更集合、有效期、通道、计数、跨挂载点、应答丢失、重启和维护 |
| 5 | [开发和验收计划](../../development/libacct-plan.md) · [准入登记](../../development/templates/libacct-entry.csv) | 离线验证、AC-00～11 的直接依赖和移交条件 |
| 6 | [复审与实测](../../development/reviews/libacct-review.md) | 规格和计划的复审记录、宿主验证、阶段一兼容修复与差异 |
| 7 | [PRE-02 实测](../../development/reviews/acct-pre02.md) | 稳定身份、归属、旧请求与检查点复验，限合成记录 |
| 8 | [宿主开发与验证](../../development/reviews/acct-host.md) | AC-00～11 对应的源码、验证结果、外部条件与复审状态 |

## 如何使用清单

例如 `chpasswd.01` 按手册核对算法选项，再关联 AC11 和 AC15 的单项与整批判据，最后在 AC-09 和 PAM 移交时分两种构建留证。`gpasswd.04` 用 -Q 切根，`gpasswd.06` 的 -R 管理组访问限制，不能直接复用 useradd 的解析分支。`FL02` 单列授权定向清除，不计入 shadow 命令数量。

在仓库根目录执行 `python3 tests/acct/catalog.py`，核对编号、分组、链接、配置与专项映射。可选 `--manuals PATH` 指向已核验版本的公开英文 man 目录，比对页面、别名、选项条目和配置键类型。脚本不联网，不执行上游命令。通过清单检查仅说明静态映射齐备，镜像、权限、退出码、交互及副作用必须另测。
