# AC-10 · pwck 和 grpck 排序的 HOST 验证

[命令清单](../../design/libacct/commands.tsv)中的 pwck.06、grpck.04 按 shadow 4.14.3 的 pwck(8)、grpck(8) 手册核对。[当前命令范围](acct-command-scope.md)仅支持独立 `-s` 或 `--sort`，不带值、其他选项或文件名。只读检查仍使用 `-r`，静默选项仅用于只读检查。

| 入口 | 目标表与顺序 | 未参与排序的表 |
| --- | --- | --- |
| pwck -s | passwd 按 UID 数值升序，shadow 按对应的账号名同序 | group、gshadow、历史和身份映射 |
| grpck -s | group 按 GID 数值升序，启用 gshadow 时按对应的组名同序 | passwd、shadow、历史和身份映射 |

## 候选、权限与提交

1. [调度器](../../../src/libacct/dispatch.c)要求排序工具单独授权、管理员身份与操作号交付。账号域用受信检查点核对活动快照后，[准备阶段](../../../src/libacct/domain.c)按操作号范围选择对应表。只接受单一账号域或组域范围。
2. [排序核心](../../../src/libacct/sort.c)在调用者提供的独立缓冲区生成候选。先检验全部表、引用和名称与 UID 投影。只排序最多 64 个行号，按无符号数值直接比较。允许域启用拆分能力，实际存在拆分组时两种排序都拒绝，避免为一个保护记录推断多个归属。
3. 主记录和保护记录按原始名称精确匹配，按原始行复制，保留前导零、空字段、成员顺序和全部其他字段。按[记录契约](../../design/libacct/operations.md)只给重写表补缺少的末尾 LF。表空间不足时整份候选清空，源镜像保持不变。
4. [身份投影](../../../src/libacct/identity.c)按名称核对 UID。稳定身份、身份版本、历史归属和历史内容沿用原序。候选须通过 `ac_image_check`，账号域再用独立检查点复核。单独调用排序函数不会授权或提交。事务推进域代次，已排序的内容再次排序仍保持同样的表字节。

## 实测

[排序用例](../../../tests/acct/sort.c)覆盖主表和保护表分别乱序、64 行逆序、最大 GID 和 UID、前导零、不启用 gshadow、拆分冲突、身份与历史不符、保护表失配、单行超限、恰好满表、补 LF 空间不足、反复排序及排序后改名保留历史。失败校验候选清空、索引清空和源镜像不变。

[参数](../../../tests/acct/command.c)、[帮助](../../../tests/acct/usage.c)和[调度](../../../tests/acct/dispatch.c)验证了长短选项、混合拒绝、工具授权、非管理员拒绝、账号和组各自的事务范围、交付失败与回执。Apple Clang 21.0.0 严格 Release、ASan、UBSan、clang-tidy、cppcheck 和源码检查通过。llvm-cov 仅统计 sort.c，覆盖 94/95 行与 70/72 个分支。索引完整性校验已经拒绝缺失的配对行，保留复制过程中的缺行防御。

```sh
b=build/acct-sort-local/model
cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DWARD_ACCT_MODEL=ON -DBUILD_TESTING=ON \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$b" --parallel 4 --target acct_sort acct_image acct_identity acct_command \
  acct_usage acct_domain acct_dispatch acct_failcmd acct_age_display acct_user_defaults
ctest --test-dir "$b" -R '^acct\.(sort|image|identity|command|usage|domain|dispatch|failcmd|age_display|user_defaults|command_scope)$' --output-on-failure
```

验证仅使用合成内存镜像。原版和设备包的布局、重复 ID、拆分、TCB、权限、锁、备份、错误提示和退出码仍待差分。未开启生产命令、交互修复或真实账号文件写入。
