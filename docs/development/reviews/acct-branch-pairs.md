# PRE-05　八个编号的非零退出与回放

R16 为原来只有零退出的 8 个编号补了 14 条 shadow 4.14.3 原版记录。相同向量在 R15 已有 4 条退出码相同，1 条连双流也相同。此次 14 条退出码和标准输出全部相同，10 条标准错误也逐字相同。原版与工作区均未改动所比五个文件。4 条诊断差异沿用 [R15-01](../../architecture_decisions.md)，后续产品审定仍单列。

| 编号与输入 | 条数 | 原版退出 | R15 → R16 退出 | R16 标准错误对照 |
| --- | ---: | ---: | --- | --- |
| chage.04、.06，列出不存在的账号，含 ISO 日期形式 | 4 | 1 | 6 → 1 | 相同，51 字节 |
| groupadd.04，号段覆盖缺少等号 | 2 | 3 | 2 → 3 | 相同，32 字节 |
| useradd.00，重复账号 | 1 | 9 | 9 → 9 | 相同，36 字节 |
| useradd.04，相对家目录 | 2 | 3 | 2 → 3 | 原版 43 字节，工作区隐藏路径后 32 字节 |
| useradd.16，先禁用再要求创建家目录 | 2 | 2 | 2 → 2 | 首行相同，用法仅列预览支持项及工作区入口，2086 与 1768 字节 |
| userdel.00，目标不存在 | 1 | 6 | 6 → 6 | 相同，38 字节 |
| usermod.04，相对家目录 | 2 | 3 | 2 → 3 | 相同，42 字节 |

## 证据和复核

- [补充参数](../../../tests/acct_cli/oracle_branches.sh)和[回放程序](../../../tests/acct_cli/branch_pairs.py)复用[原版客体](acct-pre05-oracles.md)的固定夹具。Linux ARM64，启用 shadowgrp 和 subid，关闭 PAM、SELinux、NLS，客体内 UID 0。隔离内存盘，无网络、宿主挂载或真实账号。两次冷启动记录逐字相同，观测只计一次。
- [原版表](../../../tests/acct/pre05_branches.tsv)保留二进制摘要、退出码及两条流的长度和 SHA-256。[文件表](../../../tests/acct_cli/oracle_branch_effects.tsv)记录 passwd、shadow、group、gshadow、default/useradd 内容变化，14 个掩码均为 0。工作区还校验拒绝前后的文件标识和内容，见[回放表](../../../tests/acct_cli/branch_pairs.tsv)。掩码不能证明没有临时文件、锁或元数据操作。
- 客体脚本 SHA-256 为 `553653710df5e0da7d5fd66586cf03ce77c62f842f6419e5f2c9ee9e426e789a`，内存盘为 `ebb03f7689e48c47a48abf77f5d6059fd398e41db220aeafc587a89f90d1457e`，每次原版日志为 `49705ee509cdf8d2a946915649794784f592e97d46956739c06d2b370b09d5f1`。
- 在仓库根目录执行下列命令。BIN 指向已构建的 standard、启用 gshadow 的预览命令目录。可省去 `--logs` 后的整段日志检查，仅复测工作区。若需生成原版脚本，`--emit` 只输出脚本，仅可在上述空客体中执行。

```sh
python3 -B tests/acct_cli/branch_pairs.py --bin "$BIN" --logs "$RUN1" "$RUN2"
python3 -B tests/acct/pre05.py
```

[PRE-05 汇总](acct-pre05.md)仍有 17 个单侧编号。帮助、交互、无操作参数和条件编译场景按各自条件记录，不能把其他参数引发的错误算到帮助选项上。
