# R17 · useradd -D 同值编辑与 PRE-05 配对变化

2027-01-01 · AC-04a / AC-09c · HOST standard，启用 gshadow

**与 R15 相比，132 条配对中有一条消除了文件变化集合的差异。** `useradd.32/short` 的退出码和两路输出始终相同。R17 在有资格补齐配置的九键输入上执行 `useradd -D -s /bin/sh`，SHELL 已为该值，文件因追加缺失的 `USRSKEL=/usr/etc/skel` 而改变。`useradd.32/invalid` 仍保留非法路径脱敏，故仍有差异的编号数保持 40。两版本的[这一条实测记录](acct-pre05-r17.csv)按原字段并列。

| 共用样本和口径 | R15 | R17 |
| --- | ---: | ---: |
| shadow 4.14.3，119 条所比项全同 | 74 | 75 |
| 其中五文件变化集合相同 | 115 | 116 |
| Linux-PAM 1.5.3，13 条所比项全同 | 3 | 3 |
| 全部 132 条中所比项全同 | 77 | 78 |
| 仍有差异的样本 | 55 | 54 |
| 所有样本均一致的编号 | 24 / 64 | 24 / 64 |
| 所有样本退出码均一致的编号 | 58 / 64 | 58 / 64 |

两版本的退出码、标准输出、标准错误分别仍有 10、25、38 条差异。文件变化集合差异从 4 条降至 3 条。各字段可以重叠。两路输出分别核对字节数和 SHA-256。[shadow](../../../tests/acct_cli/shadow_pairs.tsv) 的文件集合只比较 passwd、shadow、group、gshadow、default/useradd 的内容是否变化。第五位对应 `16`，`0` 表示五项均无内容变化。集合相同不能证明写入字节、备份或恢复语义相同。[faillock](../../../tests/acct_cli/pam_pairs.tsv) 仅比较退出码和两路流。另行[补测的 14 条分支](acct-branch-pairs.md)未并入 132 条。

## 写回边界

- [同值补行](../../../src/libacct/api_settings.c)限显式 CLI 编辑，要求已有其余九项、无未知键告警、缺 USRSKEL、源文件已有末尾换行，且受信工作区能确认第二模板不存在。只补固定默认行，继续受配置长度、代次和事务校验约束。不能据此读取宿主模板或取得复制第二棵树的权限。
- 只读 `useradd -D` 不补行。原文件已有 USRSKEL（含显式空值）、还缺其他项、存在未知键时，同值赋值不触发该补行。完整文件再次同值编辑，配置和备份均不轮换。旧版本无效输入、受保护键及合法变更限制不变。
- [专项回归](../../../tests/acct_cli/secondary.py)区分首次补行与再次同值，检查实测配置字节、前版备份和重试时的 inode、状态与事件。[配置事务测试](../../../tests/acct_cli/configuration.c)另核验中断、旧格式与受信计划。账号表同代备份和 `default/useradd-` 保存变更前配置属于两种用途。
- 历史差异编号 `R15-STD-GS/useradd.32/short` 保留在[原 55 条底稿](acct-pre05-deltas.csv)，当前导出不再列入。余 54 条继续按 [R15 已选处理](../../architecture_decisions.md)的 40、3、10 条及既有严格日期校验 1 条跟踪。沿用原差异编号，`HOST候选版本` 标为 R17。设备、具名复核和审批各栏保持空白，未代签或改变 CMP-05 的终审条件。

## 复核方式

[汇总工具](../../../tests/acct_cli/pair_coverage.py)固定核验新旧两份 119 行结果的摘要。增量表第一行来自 `b2e4c04` 已保存的 R15 结果，第二行来自 R17 重新执行的结果。工具仅以同一 `case_id/probe` 的历史实测行替换当前表中这一行，再验证还原表的完整摘要。其余 118 行及 13 条 PAM 记录保持原字节。还原历史表不重新执行旧版二进制。

[原 64 编号汇总](acct-pre05-pairs.csv)和原 55 条底稿保留原路径。默认运行同查新旧版本。[逐样例工具](../../../tests/acct_cli/pair_deltas.py)核验当前列表仅移除这一个样例，其余字段除候选版本外逐项相同。`--csv` 只向标准输出生成当前结果，加 `--r15` 选择历史版。以下命令在仓库根目录执行，不改写台账。

```sh
python3 -B tests/acct_cli/pair_coverage.py
python3 -B tests/acct_cli/pair_deltas.py
python3 -B tests/acct_cli/pair_coverage.py --r15 --csv | cmp - docs/development/reviews/acct-pre05-pairs.csv
python3 -B tests/acct_cli/pair_deltas.py --r15 --csv | cmp - docs/development/reviews/acct-pre05-deltas.csv
python3 -B tests/acct_cli/pair_coverage.py --r15-shadow-tsv | shasum -a 256
python3 -B tests/acct_cli/pair_coverage.py --csv | shasum -a 256
python3 -B tests/acct_cli/pair_deltas.py --csv | shasum -a 256
```

| 产物 | SHA-256 |
| --- | --- |
| R15 还原 shadow 119 行 | `7305f31951c72de7d240cf384660b50b1518a3d93988f1416f84e826e2cd04d0` |
| R17 实测 shadow 119 行 | `4f0881d59671090f9a5f8acbe76089af7a00b4900d586161bdde8f108622cff0` |
| R17 汇总导出 | `c047f54071c228d2d680ded8dae46b00806cee7602f779259d8b0cca0818f7ca` |
| R17 差异导出 | `d041286fb774a0f209191c6b57e6b7ab77fef8f0f132043dad999bd8f880f75a` |

以临时副本核对 45 个异常输入，逐格改变增量表的 39 个表头或数据值，另测当前表被旧表替换、多一空行、样本改名、历史底稿替换、审批栏误填和历史汇总误用当前值，均被拒绝。
