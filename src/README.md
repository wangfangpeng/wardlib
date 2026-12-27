# 产品源码边界

DEV-00 的可编译样例全部放在 [tests/dev00](../tests/dev00)。本目录按[整体框架](../docs/design/framework.md)随各批次引入真实实现。[common](./common/) 仅用于宿主验证，分为 [DEV-01 C01～C04](../docs/development/reviews/dev-01.md) 和 [DEV-02 C05～C09](../docs/development/reviews/dev-02.md)。

| 目录 | 责任 | 首次引入 |
| --- | --- | --- |
| `common/` | 无上层依赖的内部 C 原语，私有头与实现同目录 | DEV-01 |
| `wardlib/` | [原生口令引擎](./wardlib/)，依赖公共层 | DEV-03 |
| `tools/` | 宿主和设备各自编译的命令 | DEV-05 |
| `wardlib/compat/` | 两套独立适配层，各自调用原生引擎 | DEV-08 |
| [libacct/](./libacct/) | [账号层宿主实现](../docs/development/reviews/acct-host.md)，包括四表、身份、策略、失败计数、提交恢复、批次与命令适配。仅合成数据及测试目录，默认关闭。设备后端待取证 | [PRE](../docs/development/libacct-plan.md) |
| `helper/` | 受限执行入口 | 阶段二起 |
| `wardpam/`、`ipmicred/` | PAM 和可选组件 | 阶段三 |

各批次只将明确列出的文件编入目标。测试专用宏与故障注入不得进入交付构建。
