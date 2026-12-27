# 迁移预检与历史归属的 HOST 验证

[迁移预检](../../../src/libacct/preflight.h)面向单独固定的合成候选表，仅供受信迁移审查端调用。依据 [SRS §3.2.1、§3.2.3.1](../../requirements_specification.md) 与[框架设计](../../design/libacct/framework.md)核对现有身份和历史归属。预检不激活镜像，不产生写入或授权。

## 归属与权限

1. [账号域](../../../src/libacct/domain.c)核对只读视图、迁移授权、实际与有效身份、当前会话、期限、域和代次，复验活动镜像并复制独立身份检查点。普通管理员没有迁移权限。完成预检后再次核验原视图及授权。复验失败时不交付统计与定位结果。
2. [预检实现](../../../src/libacct/preflight.c)验证候选四表并建立临时索引。临时索引只用于确定候选的名称和 UID。历史清单中每个名称都须由受信源提供独立的归属证据，包含域、稳定账号标识和账号代次。清单按名称匹配，允许表与清单顺序不同。清单、活动检查点、候选身份和历史行必须吻合。同名同 UID 重建时无法沿用原账号的历史。
3. 清单失信、缺项、多项、重名、空行、错列和超限均阻断。已验证清单明确无历史且候选也无记录时可以接受空历史。不能将丢失的清单按零条处理。若来源没有能独立核实的历史归属，仍须受控迁移核验，不能据候选顺序或现有姓名补造证据。

## 组成员一致性

按 [AG-01 方案 A](../../architecture_decisions.md)，启用 gshadow 时按组核对成员集合。仅顺序不同不阻断。集合不一致时阻断，向授权迁移审查端报告结构问题和位置，保持候选与活动镜像不变。不得自动合并成员、删除成员或用一表覆盖另一表。核实旧快照并受控修正后需重新预检。详见[原版对照及 19 项差异](acct-shadow-groups.md)。

[预检回归](../../../tests/acct/preflight.c)从原版向量重建 27 组不一致的候选成员集合，包括原版成功但 HOST 拒绝的 8 组。全部在 gshadow 成员字段报告 `AC_MEMBER_MISMATCH`。另测同人数不同成员、双向缺项、分片求并、未知用户与排列变化。两个问题只有一个或零个报告槽时，返回 `ACCT_LIMIT`，不交付片段。报告生成后若复验发现权限撤回，返回 `ACCT_DENIED`。两者均清空报告内容并保留阻断。具体错误区分见[多问题诊断](acct-diagnose.md)。

## 分类与输出

| 情形 | 结果 |
| --- | --- |
| 候选 shadow | 汇总空值、禁止、标记、可识别、未支持和损坏记录。空值、未支持和损坏均阻断，并按允许容量给出行号 |
| 有效历史记录 | 每个清单目标对应一行，报告总行数和条目数。每行上限 32 项，单项上限 128 字节 |
| 已识别但服务不支持 | 汇总至 `unsupported_entries`，设置 `blocked` |
| 未知方法 | 在 `unsupported_entries` 中另计 `unknown_entries` 子集，设置 `blocked`。未知方法只做外层格式检查，无法证明其内部编码有效 |
| 历史行损坏或归属不符 | 返回格式错误或冲突，保留阻断状态。可定位时给出首个失败行，失败行不贡献条目统计 |
| 无效入参 | 四表、历史输入及清单内名称的非空长度必须有对应缓冲区。gshadow、split 和 manifest_known 仅接受 0/1。无效参数返回 INVALID，不计入记录错误，容量为 0 时同样保持空报告和阻断 |
| 容量不足 | 结构问题、shadow 阻断行及历史失败行共用调用者的定位容量。超限返回 LIMIT，清空整个报告并保持阻断 |

[历史分类器](../../../src/libacct/inventory.c)将只读汇总与严格读写分离。只读结果没有原文、凭据、名称或借用指针。严格读写仍拒绝未识别的方法、损坏项和标记项。`ACCT_OK` 表明预检过程完成，调用方还需检查 `blocked`。没有阻断项也不等同于获准迁移。

## 实测

[预检测试](../../../tests/acct/preflight.c)包括缺失归属、域和代次变化、错误账号、同 UID 新名称、同名新 UID、重排、删除重建、旧快照、过期与执行中撤权，另测容量恰好与不足及错误输出清空。[分类测试](../../../tests/acct/inventory.c)覆盖已识别但被禁用的方法、未知方法、损坏项混合、超限和严格读写拒绝。

独立 Apple Clang 21.0.0 严格 Release、ASan、UBSan、clang-tidy、cppcheck 和源码门禁均通过。llvm-cov 单文件统计如下。

| 模块 | 行覆盖 | 分支覆盖 |
| --- | --- | --- |
| preflight.c | 119/120 | 105/112 |
| inventory.c | 224/228 | 257/281 |

从仓库根目录复测 HOST 关联模块。此次 10 项 CTest 全部通过。

```sh
b=build/acct-preflight-local/model
cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DWARD_ACCT_MODEL=ON -DBUILD_TESTING=ON \
  -DCMAKE_BUILD_TYPE=Release -DWARD_DEV06_PREVIEW=ON
cmake --build "$b" --parallel 4 --target acct_inventory acct_preflight acct_image acct_domain \
  acct_credential acct_batch acct_chpasswd acct_dispatch acct_failcmd acct_transaction
ctest --test-dir "$b" -R '^acct\.(inventory|preflight|image|domain|credential|batch|chpasswd|dispatch|failcmd|transaction)$' --output-on-failure
```

待验证设备受信清单来源、身份检查点持久化、正式授权服务、目标密码库能力、存量数据迁移流程和回退。未访问真实账号库或凭据，未做设备验收。
