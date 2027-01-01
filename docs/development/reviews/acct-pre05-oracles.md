# PRE-05 补证与原版复现

2027-01-01 · [编号总表](../../../tests/acct/pre05_commands.tsv) · [验收口径](acct-pre05.md) · [环境登记](../templates/a3-environments.csv) · [Linux-PAM 1.5.3](acct-pre05-pam.md)

**R14 原版观测空白从 64 个编号降到 0 个。** 保留原有 657 条观察及其关联，在 59 个 shadow 编号和 5 个 faillock 编号下新增 132 条。同一脚本的两次冷启动仅计一份。139 个编号已有 789 条观察，114 个编号同时有零与非零退出样例，18 个仅有零退出，7 个仅有非零退出。单侧结果不外推另一侧。补证未改变设备、正式候选和原始流比对列。

| 原版 | 编号 | 样例 | 零退出 | 非零退出 | 进一步核验 |
| --- | ---: | ---: | ---: | ---: | --- |
| [shadow 4.14.3](../../../tests/acct/pre05_shadow.tsv) | 59 | 119 | 65 | 54 | 39 次改变至少一个被观察文件，54 个非零退出样例均未改变这些文件 |
| [Linux-PAM 1.5.3](../../../tests/acct/pre05_pam.tsv) | 5 | 13 | 7 | 6 | 空计数文件及去向、配置与选择器优先级。未验证非空账本、实际授权或认证链路 |

这批原版实测已补 [64 个编号的预览回放汇总](acct-pre05-pairs.csv)。[shadow](acct-shadow-pairs.md) 核对退出、文件集合及两路输出，[faillock](acct-pam-pairs.md) 核对退出和两路输出。逐项结果只适用于已登记的合成环境。

## shadow 4.14.3

复用 ARM64 离线内存客体、原先固定的 shadowgrp 工具及补充命令。上游归档未打补丁。核心工具编译选项为 `--prefix=/usr --sysconfdir=/etc --without-libpam --disable-nls --without-selinux --without-audit --without-acl --without-attr --without-nscd --without-sssd --disable-logind --enable-shadowgrp`。Linux 6.12.115-0-virt、glibc 2.36、GCC 12.2.0、C 语言环境、UTC。命令以临时客体 UID 0 运行。无联网、宿主目录或持久盘。

| 输入或输出 | SHA-256 |
| --- | --- |
| 原版发布归档 | `6969279236fe3152768573a38c9f83cb9ca109851a5a990aec1fc672ac2cfcd2` |
| 原有工具归档 | `7a508729962209611e23155d425464057935c5c420fa754aa13868da8e66f793` |
| 补充工具归档 | `88931a650c6100eae75471a7ec38b994bbd785490e13ea992e2a6aea1c2e31ed` |
| 两次基准启动的控制台记录 | `5472f8c9266522c4d9fd39ca35917e007326586def38120c0e0b9a5ccd49a786` |

将 [客体脚本](../../../tests/acct_cli/oracle_shadow.sh) 作为 `/work/run.guest` 交给既有隔离引导程序。仅在专用 RAM 虚拟机中放入上表两份工具归档里的 8 个命令，位置为 `/work/tools/`，另放置内容为 `ward-shadow-4.14.3` 的 `/work/ward-pre05` 标记。PID 1 是 BusyBox，启动脚本建立 proc、sysfs 和 devtmpfs 后直接由 Bash 执行。每个样例使用独立临时账号表和目录。严禁在宿主执行客体脚本。原始归档、工具二进制与原始账号文件不入库。

每行记录程序摘要、样例号、退出、两路输出长度和摘要。[变化表](../../../tests/acct_cli/oracle_shadow_effects.tsv)按相同编号与探针关联。位值 1、2、4、8、16 分别表示 passwd、shadow、group、gshadow、default/useradd 的文件内容变化。掩码不表示变更后字段逐字相同，亦不包含备份、私有元数据、时间、权限或目录变化。

- chage.01 的 2023-02-29 被原版接受，单列为 rollover。另用不可解析的日期复核非零退出。候选继续拒绝无效日历日期。
- 7 个帮助编号分别取短、长选项。gpasswd.00 仅用输入结束或缺组，usermod.00 仅用存在或不存在的目标。两者的原版样例均未成功。
- chpasswd 只测帮助、空输入、无效行或选项解析。未传入口令对，无法据此断言成功设置、算法可用或提供方互通。

两次独立冷启动完成后，从仓库根目录执行。比对器仅接收本地的两份日志路径，拒绝把重复路径作为两次启动。

```sh
python3 -B tests/acct_cli/check_shadow_oracle.py "$LOG_A" "$LOG_B"
python3 -B tests/acct/pre05.py
```

[原版校验](../../../tests/acct/pre05.py)还复核编号、探针关联、上下文、输入指纹和旧样例。当时历史记录缺少 85 个标准输出、73 个标准错误的长度。R16 从原始日志补齐全部长度，另增 14 条原版记录。现况见 [PRE-05 汇总](acct-pre05.md)。当前取得的是命令行为证据。正式 CMP-05 批准、产品设备验收及未覆盖的退出分支仍须单独复核。
