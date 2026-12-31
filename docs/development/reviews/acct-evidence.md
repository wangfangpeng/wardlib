# AC-11 宿主交付清单

本页把[开发计划](../libacct-plan.md)的批次对应到可复查的文件。按[宿主验证记录](acct-host.md)复现构建与运行结果。下表最后一列列举仍需独立取证的内容，完整判据见开发计划和[兼容规格](../../design/libacct/compatibility.md)。HOST 自检不能授予阶段二准入、正式验收或 CMP-05 批准。

## 按批次核对

| 批次 | 实现或候选输入 | 测试入口 | 技术说明 | 仍需外部取证 |
| --- | --- | --- | --- | --- |
| AC-00 | [候选头](../../../tests/acct/contract/ward/acct.h) · [元数据](../../../cmake/pkgconfig/libacct.pc.in) · [域](../../../src/libacct/domain.c) | [原型](../../../tests/acct/contract.c) · [契约核对](../../../tests/acct/pre03.py) · [调用者](../../../tests/acct/pre03_consumer.c) · [编号](../../../tests/acct/pre03_binding.c) · [能力](../../../tests/acct/platform.c) · [元数据](../../../tests/acct/metadata.cmake) | [PRE-03](acct-pre03.md) · [平台](acct-platform.md) · [框架](../../design/libacct/framework.md) | 自研 C 库逐架构编译、链接、运行及 AT-14 子项 |
| AC-01 | [记录](../../../src/libacct/records.c) · [引用](../../../src/libacct/verify.c) · [身份](../../../src/libacct/identity.c) · [诊断](../../../src/libacct/diagnose.c) · [预检](../../../src/libacct/preflight.c) | [容量边界](../../../tests/acct/pre04_capacity.c) · [域分配](../../../tests/acct/pre04_budget.c) · [计数钩子](../../../tests/acct/pre04_alloc.h) · [记录](../../../tests/acct/records.c) · [身份](../../../tests/acct/identity.c) · [诊断](../../../tests/acct/diagnose.c) · [预检](../../../tests/acct/preflight.c) · [模糊](../../../tests/acct/fuzz/files.c) | [代次](acct-pre02.md) · [PRE-04](acct-pre04.md) · [诊断](acct-diagnose.md) · [预检](acct-preflight.md) · [模糊](acct-fuzz.md) | 存量映射、受信初始版本、迁移权限与目标容量 |
| AC-02 | [存储](../../../src/libacct/storage.c) · [双根绑定](../../../src/libacct/archive_peer.c) · [跨卷迁移](../../../src/libacct/archive_cross.c) | [目录](../../../tests/acct/storage.c) · [双根验证](../../../tests/acct/archive_peer.c) · [双根重启](../../../tests/acct/archive_peer_restart.c) · [跨卷验证](../../../tests/acct/archive_cross.c) · [跨卷重启](../../../tests/acct/archive_cross_restart.c) · [故障](../../../tests/acct/storage_faults.c) · [注入条件](../../../tests/acct/storage_faults.cmake) | [存储实测](acct-transaction.md) | 签署挂载组合、全局互斥、故障后的同步及补偿 |
| AC-03 | [决定](../../../src/libacct/transaction.c) · [日志](../../../src/libacct/journal.c) · [账号快照](../../../src/libacct/archive.c) · [编码](../../../src/libacct/archive_codec.c) | [事务](../../../tests/acct/transaction.c) · [日志](../../../tests/acct/journal.c) · [故障](../../../tests/acct/faults.cmake) · [恢复模型](../../../tests/acct/recovery.py) · [账号恢复](../../../tests/acct/archive.c) · [跨进程命令](../../../tests/acct/archive_dispatch.c) · [恢复时再次中断](../../../tests/acct/archive_restart.c) | [持久恢复](../../design/libacct/transaction.md) · [文件实测](acct-transaction.md) · [联合验证](acct-integration.md) | TST-05 真实掉电与重启、跨挂载恢复及回执 |
| AC-04 | [配置](../../../src/libacct/defaults.c) · [用户默认值](../../../src/libacct/user_defaults.c) · [策略](../../../src/libacct/policy.c) | [配置](../../../tests/acct/defaults.c) · [用户默认值](../../../tests/acct/user_defaults.c) · [策略](../../../tests/acct/policy.c) · [配置模糊](../../../tests/acct/fuzz/defaults.c) · [默认值往返](../../../tests/acct/fuzz/user_defaults.c) | [配置](acct-defaults.md) · [用户默认值](acct-user-defaults.md) · [策略](acct-policy.md) | 设备配置、通道编码与长度、期限默认值和信任来源 |
| AC-05 | [凭据适配](../../../src/libacct/credential.c) · [分类](../../../src/libacct/inventory.c) | [合成适配](../../../tests/acct/credential.c) · [分类](../../../tests/acct/inventory.c) | [预检](acct-preflight.md) · [操作](../../design/libacct/operations.md) | TST-06 自研 C 库双向互通和历史格式迁移 |
| AC-06 | [状态机](../../../src/libacct/failure.c) · [账本](../../../src/libacct/ledger.c) · [归档索引](../../../src/libacct/archive_book.c) · [持久计数](../../../src/libacct/archive_ledger.c) | [状态机](../../../tests/acct/failure.c) · [账本](../../../tests/acct/ledger.c) · [计数联动](../../../tests/acct/archive_ledger.c) · [中断](../../../tests/acct/archive_restart.c) | [锁定](acct-failure.md) · [账本](acct-ledger.md) | B4 计数域、计时基准、重启上限和 AT-04 联测 |
| AC-07 | [镜像](../../../src/libacct/image.c) · [域事务](../../../src/libacct/domain.c) · [批次](../../../src/libacct/batch.c) · [锁定复核](../../../src/libacct/batch_failure.c) | [镜像](../../../tests/acct/image.c) · [域](../../../tests/acct/domain.c) · [批次](../../../tests/acct/batch.c) · [归档批次](../../../tests/acct/archive_batch.c) · [双人批次重启](../../../tests/acct/archive_batch_restart.c) | [业务](../../design/libacct/operations.md) · [域写入](acct-writer.md) · [原子批次](acct-chpasswd.md) | 跨域冲突、变更与历史同提交、通知重试及断电重放 |
| AC-08 | [执行端](../../../src/libacct/executor.c) | [元数据协议](../../../tests/acct/executor.c) | [边界](acct-executor.md) | B2 联签、设备进程与身份边界、辅助程序适用子项 |
| AC-09 | [家目录](../../../src/libacct/home.c) · [目录计划](../../../src/libacct/home_plan.c) · [事务衔接](../../../src/libacct/home_gate.c) · [建号任务](../../../src/libacct/archive_home.c) · [标记管理](../../../src/libacct/archive_admin.c) · [授权导入](../../../src/libacct/archive_import.c) · [目录选取](../../../src/libacct/archive_path.c) · [目录证据](../../../src/libacct/archive_seal.c) · [交付](../../../src/libacct/archive_delivery.c) · [解限事务](../../../src/libacct/archive_release.c) · [迁移与移除](../../../src/libacct/archive_lifecycle.c) · [隔离回收](../../../src/libacct/archive_retire.c) · [旧代补偿](../../../src/libacct/archive_compensate.c) · [模板准备](../../../src/libacct/home_stage.c) · [语法](../../../src/libacct/command.c) · [调度](../../../src/libacct/dispatch.c) · [期限显示](../../../src/libacct/age_display.c) · [批量](../../../src/libacct/chpasswd.c) · [定向状态](../../../src/libacct/failcmd.c) · [持久状态](../../../src/libacct/archive_failcmd.c) | [家目录](../../../tests/acct/home.c) · [原版家目录观察](../../../tests/acct/home_observations.tsv) · [重复配置观察](../../../tests/acct/home_overrides.tsv) · [配置向量](../../../tests/acct/home_override_vectors.inc) · [父目录观察](../../../tests/acct/home_parents.tsv) · [父目录向量](../../../tests/acct/home_parent_vectors.inc) · [目录计划](../../../tests/acct/home_plan.c) · [事务衔接](../../../tests/acct/home_gate.c) · [标记管理](../../../tests/acct/archive_admin.c) · [管理操作回放](../../../tests/acct/archive_admin_vectors.c) · [授权导入](../../../tests/acct/archive_import.c) · [导入回放](../../../tests/acct/archive_import_vectors.c) · [目录边界](../../../tests/acct/archive_path.c) · [目录回放](../../../tests/acct/archive_path_vectors.c) · [内层字段](../../../tests/acct/dir_fields.tsv) · [组目录参数](../../../tests/acct/group_paths.inc) · [原版字段](../../../tests/acct/adm_fields.tsv) · [任务](../../../tests/acct/archive_home.c) · [目录中断](../../../tests/acct/archive_home_restart.c) · [创建回放](../../../tests/acct/archive_home_vectors.c) · [解限](../../../tests/acct/archive_release.c) · [解限重启](../../../tests/acct/archive_release_restart.c) · [目录生命周期](../../../tests/acct/archive_lifecycle.c) · [迁移回放](../../../tests/acct/archive_lifecycle_vectors.c) · [迁移与移除重启](../../../tests/acct/archive_lifecycle_restart.c) · [回收校验](../../../tests/acct/archive_retire.c) · [回收中断](../../../tests/acct/archive_retire_restart.c) · [空树补偿](../../../tests/acct/archive_compensate.c) · [补偿中断](../../../tests/acct/archive_compensate_restart.c) · [迁移参数](../../../tests/acct/home_lifecycle.inc) · [选项参数](../../../tests/acct/option_observations.inc) · [命令向量](../../../tests/acct/home_vectors.inc) · [模板复制](../../../tests/acct/home_stage.c) · [准备故障](../../../tests/acct/home_stage_faults.c) · [注入条件](../../../tests/acct/home_stage_faults.cmake) · [语法](../../../tests/acct/command.c) · [调度](../../../tests/acct/dispatch.c) · [期限显示](../../../tests/acct/age_display.c) · [日期原版](../../../tests/acct/age_observations.tsv) · [日期向量](../../../tests/acct/age_vectors.inc) · [批量](../../../tests/acct/chpasswd.c) · [定向状态](../../../tests/acct/failcmd.c) · [持久状态](../../../tests/acct/archive_failcmd.c) · [组回放](../../../tests/acct/groups.c) · [向量](../../../tests/acct/group_vectors.inc) · [路径](../../../tests/acct/group_paths.tsv) · [数字组名](../../../tests/acct/group_numeric.tsv) · [改名](../../../tests/acct/group_rename.tsv) · [号段](../../../tests/acct/group_ranges.tsv) · [系统组](../../../tests/acct/group_sysgid.tsv) · [成员列表](../../../tests/acct/group_lists.tsv) · [组合修改](../../../tests/acct/group_combined.tsv) · [帮助参数](../../../tests/acct/group_help.tsv) · [建组与改号](../../../tests/acct/group_edits.tsv) · [重复选项](../../../tests/acct/group_keys.tsv) · [回放](../../../tests/acct/group_edit_vectors.inc) | [家目录](acct-home.md) · [命令](acct-command.md) · [Linux 组命令](acct-shadow-groups.md) · [期限显示](acct-age-display.md) · [非 PAM 批量](acct-chpasswd.md) | P0-2、FL01/02 差分，双目录、模板、补偿与 AT-21 |
| AC-10 | [排序](../../../src/libacct/sort.c) · [受限调度](../../../src/libacct/dispatch.c) · [帮助与诊断](../../../src/libacct/usage.c) · [选项限制](../../../src/libacct/option_policy.c) · [组命令结果](../../../src/libacct/group_cli.c) | [排序](../../../tests/acct/sort.c) · [帮助](../../../tests/acct/usage.c) · [命令映射](../../../tests/acct/command_scope.py) · [选项限制](../../../tests/acct/option_policy.c) · [限制回放](../../../tests/acct/option_policy_vectors.c) · [组命令结果](../../../tests/acct/group_cli.c) | [排序](acct-sort.md) · [命令范围](acct-command-scope.md) | P1 差分、排序与修复、完整 faillock、gshadow 构建组合 |
| AC-11 | [命令](../../design/libacct/commands.tsv) · [配置](../../design/libacct/settings.tsv) · [准入](../templates/libacct-entry.csv) | [规格](../../../tests/acct/catalog.py) · [清单](../../../tests/acct/evidence.py) | [设计索引](../../design/libacct/README.md) · [宿主复现](acct-host.md) · [产品化差距](acct-product-gap.md) · [后续任务](../libacct-product-backlog.md) | Linux 原版、候选与设备三方差分，板上 TST-05/06、AT-16 原始记录、人工复审与签署 |

## 登记时点

[准入登记表](../templates/libacct-entry.csv)是状态来源。下表只列必须能定位的项目和时点。首版关闭 IPMI 不免除 B5.2 存量处置，保留两条认证路径仍需 B2 联签。

| 类别 | 登记时点 | 条目 |
| --- | --- | --- |
| 准入 | 阶段二前 | A B1 B3.1 B3.2 B4.1 B4.2 B5.1 B5.2 B7.1 LIBC |
| 准入 | 阶段一中期应签且欠签阻断阶段二 | B2 |
| 后置 | 非PAM命令联调前 | CLI |
| 后置 | AT-16正式采样前 | B1+B7 |
| 后置 | 相应模块前 | B5.3 |
| 条件 | 选用IPMI时 | B6 |
| 后置 | 第三层开工前 | B7.2 |

[产品输入表](../templates/libacct-input.md)记录本轮已选的三项 A 方案和待填内容。它与准入登记表分开维护，决策日期不填入团队签署日期。

## 复核方法

在仓库根目录以 Python 3.9 或更高版本运行。脚本只读本地文件，不加载设备数据、不运行外部程序、不写登记表。

```sh
python3 -B tests/acct/evidence.py
python3 -B tests/acct/evidence.py --list
```

- 按计划核对批次，检查上表的实现、测试和技术说明链接，核对当前 C 源、Python 检查脚本和账号层复核文档是否有对应入口。链接存在只能证明文件可定位。
- 将框架中的接口与候选头、编译探针逐个比对，包含返回类型、参数顺序、指针层数及 const。此处不验证二进制布局、链接、导出或设备 ABI。
- 复用规格和命令范围检查，分别列出已映射、条件式、未映射与拒绝结果。映射不能代替原版命令执行结果。
- 逐项检查登记时点、责任、材料及状态。待签、待验、待补、保留两支和首版关闭均不计作签署。已签或已验类状态必须列出适用版本、签署人、有效日期和证据。脚本不核实签署资格或证据真伪。`--list` 仅显示编号、时点、状态和资料完整性，不输出签署人或证据正文。
- 返回零只说明清单结构与引用一致。即使所有登记都有完整资料，仍需按责任分工人工复核。缺少设备实证不得结项。
