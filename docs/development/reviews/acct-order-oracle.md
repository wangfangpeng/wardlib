# 组改名、成员改名与管理员顺序

2027-01-01 · [原版夹具](../../../tests/acct_cli/oracle_order.sh) · [逐例结果](../../../tests/acct_cli/order_pairs.tsv) · [候选回放](../../../tests/acct_cli/order_pairs.py) · [分片对照](acct-split-oracle.md)

## 判据

本组用 13 种操作分别测试 `MAX_MEMBERS_PER_GROUP` 为 0、1、2 的情况。0 表示不分片。39 个样例每次都从新夹具开始，单独登记，不累加到 37 条分片用例、139 项命令证据或设备结果。组表中被改名的组后还有另一组，便于区分保留原行和移至末尾。七名合成用户中，第七名引用该组为主组。初始成员为 `12345`，管理员为 `642`，第 4 名同时属于两列。

上游为 [A3](../templates/a3-environments.csv) 的 shadow 4.14.3、无 PAM、启用 shadowgrp。3 个上游工具仅在 Linux 6.12.115-0-virt aarch64 内存客体以 UID 0 操作每例新建的临时表，无共享目录、持久盘或外部网络，使用 C 语言环境、UTC。两个独立冷启动的完整日志 SHA-256 均为 `ac2b3102e7cb642a3ca279e29a2ee9c9576cdfbfb0145fa162157b5787911e1c`。全部退出 0，原名不变的 3 个账号改名请求各输出 20 字节，其余 stdout 为空，全部 stderr 为空。

| 操作 | 每种宽度下的原版行为 |
| --- | --- |
| group-same、group-gid | 指定原组名时两表行序不动。另在指定原名的同时把 GID 改为 2300，主组引用随之改变 |
| group-new、group-append、group-all | 新组名移至 group、gshadow 的末尾，全部物理分片保持连续。伴随追加时，原版只在 group 加上第六名成员，gshadow 仍为原五人。管理员顺序均不变。group-all 同时改号，主组引用更新 |
| member-same | 账号名称不变，四张表的行序和引用都不变。stdout 是 `usermod: no changes` 加换行 |
| member-only | 仅在成员列中的第一名改为新名 8，成员列变成 `23458`，管理员仍为 `642` |
| admin-only | 仅在管理员列中的第六名改为 8，管理员列变成 `428`，成员仍为 `12345` |
| member-admin | 第四名改为 8，原先出现的两个列表分别删去旧名、在各自末尾加入新名。成员为 `12358`，管理员为 `628` |
| admin-list、member-list、both-lists、lists-reverse | `gpasswd -A` 按输入替换管理员为 `531`，`-M` 替换成员为 `154`。单独指定时另一列不动，同时指定时顺序无影响 |

三种真正的账号改名均将对应行移至 passwd 和 shadow 的末尾。成员及管理员名单各自处理，不因改名而新增原先没有的权限。改组名同时替换为空的情形沿用[历史 q08、q12](../../../tests/acct/group_combined.tsv)的记录。这里新增的显式替换由 `gpasswd` 单独测试，不视为 `groupmod` 改名同时替换的完整覆盖。

## 预览对照与范围

standard、gshadow 开启的预览有 33 项在全部核对字段上与原版一致。39 项的退出码、group 物理行、passwd 及 shadow 的账号次序、主组编号、两路输出长度与摘要都一致。gshadow 有 33 项一致。另 6 项为 `group-append` 和 `group-all` 在三种宽度下的结果。原版保护表成员列仍为 `12345`，预览按 [AG-01](../../architecture_decisions.md) 同步为 `123456`。这些项目仍需在 [CMP-05 兼容差异评审](../compatibility.md)中保留，不能据此认定两表行为完全等价。

本组对预览另核初始四表投影、两种同名操作的投影不变，以及各命令完成后四张表与对应的同代备份逐字相同。Darwin arm64 Release 与独立 Linux aarch64 客体逐列对上。Linux 采用 GCC 12.2.0、glibc 2.36、UID 1001，无原版工具或系统账号表。两次冷启动与候选 26 共用 186 项源码和测试输入清单 `608a64324debbfac99d2749d5b51a55d6de37bdaa6e0ca4990771a76d6321d35`，由专用客体各自先执行这 39 项再执行 37 项分片回归。

两份完整预览日志的 SHA-256 分别为 `5f881b1f7b91a67c7be68310b7bc887736fd70dc04df0a6a041182a1852da6db` 和 `e4548e32f279fa249182fc8fad2d0c458fc1b5b3a90df2af44998fce03aca535`。首份多一行内核 `hrtimer` 中断耗时提示，其他内容逐字一致。按原序提取以 `CANDIDATE` 或 `PREVIEW` 加制表符开头的全部 76 行，保留原 CRLF，两个结果的 SHA-256 均为 `cc8da63b70447440ecae36cff25bc87d455e7e70b264cabfd5f339c1d82811b8`。

表内 `r、b、p、q、t` 分别表示初始组、基础组、原组、改名后组和尾组。账号次序中的 `r` 为初始账号，名单和账号次序中的数字为合成账号代号。`group` 保存每行的组代号、GID 与成员顺序，`gshadow` 保存组代号、管理员与成员顺序，`-` 表示空列表。`passwd_order`、`shadow_order` 仅记录账号标签次序，`primary` 为第七名的主组编号。两路标准流只登记长度和 SHA-256。未记录口令列或原始输出。检查范围不含系统身份、权限或锁文件、设备挂载、NSS、导入、生产授权及服务副作用。

## 复核

按[工作区说明](acct-workspace.md)生成 standard、gshadow 开启的无检测器构建，将 `b` 指向其构建目录，在仓库根执行。若已有审核过的原版冷启动日志，可附加 `--logs FIRST SECOND` 核原始记录。脚本固定原版脚本摘要和逐行原版投影，常规复核仅运行合成预览程序。

```sh
python3 -B tests/acct_cli/order_pairs.py --bin "$b/acct/bin"
ctest --test-dir "$b" -R '^workspace\.(order_pairs|split_pairs|split_groups|split_restart|group_pages|group_diagnostics)$' \
  --no-tests=error --output-on-failure
```

上述 6 项回归在 Darwin 上通过。另核对了重复传入同一个原版文件、缺少一个场景及改动原版列 3 个反例，逐一拒绝。
