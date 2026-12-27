# 从功能需求到开发批次

[账号层宿主验证](./reviews/acct-host.md)分列 AC-00～11 的实施范围与未验部分，具体用例追溯见[专项矩阵](../design/libacct/compatibility.md)。

[PRE-02](./reviews/acct-pre02.md) 关联 FR-A-04/06/14 与 AT-08 中的身份绑定和版本复核。入口为 `tests/acct/identity.c`。仅覆盖合成元数据，正式验收另测。

[第二层兼容矩阵](../design/libacct/compatibility.md)逐项关联 FR-A-01～16、AC01～15、FL01～05 与命令编号，见[批次和验收表](./libacct-plan.md)。阶段一追加 [K01～03](./reviews/compat-k.md)、[Q03](./reviews/compat-q03.md)、[Q09](./reviews/compat-q09.md) 的隔离复测。

[阶段一收尾](./reviews/phase1-close.md)对应 TST-01～04、AT-11／12／17～19／22 的宿主子项。AT-16 和产品交付另验。

[DEV-09 阶段一宿主集成](./reviews/dev-09.md) 关联 AT-05、11、12、16～19、22。各项仍须按目标环境和签署状态分别判定。

[DEV-08 兼容预览](./reviews/dev-08.md) 关联 FR-W-12～14、K01～03、Q01～09，验证入口为 `tests/dev08/`。

[DEV-07 评分与生成](./reviews/dev-07.md) 关联 FR-W-09、10、V13、V14、AT-18，验证入口为 `tests/dev07/`。

[DEV-06 原生检查](./reviews/dev-06.md) 关联 FR-W-04～08、16，验证入口为 `tests/dev06/`。

[DEV-05 词库与编译工具](./reviews/dev-05.md) 关联 FR-W-01～03、11、15，验证入口为 `tests/dev05/`。

[DEV-04 字符与基础规则](./reviews/dev-04.md) 关联 FR-W-05、07、08、16，验证入口为 `tests/dev04/`。

[DEV-03 原生策略与快照](./reviews/dev-03.md) 关联 FR-W-05、11、15、16，验证入口为 `tests/dev03/`。

基线 `86d1f8f`。按[规格清单](../design/specifications.md)逐项分配 58 项 FR，其中 P0 为 44 项，P1 为 12 项，P2 为 2 项。查阅[开发计划](./plan.md)确定前置条件，其他约束和专项判据沿用规格清单末尾的 219 项索引。

**当前 58 项均未完成功能验收。** DEV-00 仅验证工程能力，FR-B-04 只检查配置输入。已试做的公共层见 [DEV-01 实测](./reviews/dev-01.md)和 [DEV-02 实测](./reviews/dev-02.md)。原生引擎进度按本页各批记录核对。阶段一在 DEV-09 汇总复测。交付时将目录细化为实际文件，补上测试名称、构建组合、提交和报告链接，按实现、宿主验证、目标验收分别记录。适配层所需的评分和生成内部能力随 FR-W-13 按 P0，独立原生接口 FR-W-09、10 保持 P1。

## 公共层

| 需求 | 规格 | 优先级 | 阶段 | DEV 批次 | 候选实现与宿主用例（按批次加 `dev01.` 或 `dev02.` 前缀） | 验收入口 |
| --- | --- | --- | --- | --- | --- | --- |
| FR-C-01 | 清零 | P0 | 一 | 01 | `src/common/memory.c` · wipe、before_free、wipe_failure | AT-17、AT-18、TST-03 |
| FR-C-02 | 等时比较 | P0 | 一 | 01 | `src/common/memory.c` · compare、threads | AT-19、AT-09、TST-03 |
| FR-C-03 | 有界操作 | P0 | 一 | 01、02 | `src/common/error.c`、`bounds.c` · errors、threads、bounds、endian、source.*。`file.c`、`names.c`、`publish.c`、`random.c`、`entropy.c`、`audit.c` · files、events、parallel、faults、source.* | AT-19、AT-12、TST-03 |

## 口令引擎及适配

| 需求 | 规格 | 优先级 | 阶段 | DEV 批次 | 主责路径（拟） | 验收入口 |
| --- | --- | --- | --- | --- | --- | --- |
| FR-W-01 | 格式与索引 | P0 | 一 | 05 | `src/wardlib/` | AT-12、AT-11、TST-02 |
| FR-W-02 | 词库编译 | P0 | 一 | 05 | `src/tools/` | AT-11、AT-22、TST-04 |
| FR-W-03 | 多库查询 | P0 | 一 | 05 | `src/wardlib/` | AT-12、TST-01 |
| FR-W-04 | 词典判定 | P0 | 一 | 06 | `src/wardlib/` | AT-11、AT-16、TST-04 |
| FR-W-05 | 结构与策略 | P0 | 一 | 03、06 | `src/wardlib/` | AT-11、TST-01 |
| FR-W-06 | 用户上下文 | P0 | 一 | 06 | `src/wardlib/` | AT-11、AT-06、TST-01 |
| FR-W-07 | 字符模型 | P0 | 一 | 04 | `src/wardlib/` | AT-11、TST-04 |
| FR-W-08 | 结构化反馈 | P0 | 一 | 03、06 | `src/wardlib/` | AT-11、AT-02、TST-01 |
| FR-W-09 | 原生评分 | P1 | 一 | 07 | `src/wardlib/` | AT-18、TST-01 |
| FR-W-10 | 原生生成 | P1 | 一 | 07 | `src/wardlib/` | AT-18、TST-08 |
| FR-W-11 | 原生句柄 | P0 | 一 | 03、05 | `src/wardlib/` | AT-12、AT-16、TST-03 |
| FR-W-12 | CrackLib 三函数 | P0 | 一 | 08 | `src/wardlib/compat/` | AT-22、AT-11、TST-02 |
| FR-W-13 | pwquality 九函数 | P0 | 一 | 07、08 | `src/wardlib/compat/` | AT-11、AT-18、AT-05、TST-02 |
| FR-W-14 | 检查工具 | P1 | 一 | 08 | `src/tools/` | AT-17、AT-22、TST-02 |
| FR-W-15 | 发布和重载 | P0 | 一 | 02、05 | `src/common/publish.c` · dev02.files、dev02.faults。词库重载见 dev05.load 和 dev05.fallback | AT-12、TST-03 |
| FR-W-16 | 输入与资源 | P0 | 一 | 03、04、07 | `src/wardlib/` | AT-11、AT-12、AT-20、AT-21、TST-04 |

## 构建与交付

| 需求 | 规格 | 优先级 | 阶段 | DEV 批次 | 主责路径（拟） | 验收入口 |
| --- | --- | --- | --- | --- | --- | --- |
| FR-B-01 | 安装布局 | P0 | 一～三 | 08、09 | `include/` | AT-05、AT-19、AT-20、TST-07 |
| FR-B-02 | 链接兼容 | P0 | 一～三 | 08、09 | `cmake/` | AT-05、AT-14、AT-19、TST-07 |
| FR-B-03 | 探测 | P0 | 一～三 | 08、09 | `cmake/pkgconfig/` | AT-05、AT-19、TST-07 |
| FR-B-04 | 组合 | P0 | 一～三 | 00、08、09 | `cmake/` | AT-05、AT-04、AT-19、TST-10 |

## 账号内核及工具

| 需求 | 规格 | 优先级 | 阶段 | DEV 批次 | 主责路径（拟） | 验收入口 |
| --- | --- | --- | --- | --- | --- | --- |
| FR-A-01 | 单一写者 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-14、AT-01、TST-07 |
| FR-A-02 | 互斥与恢复 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-01、AT-08、TST-05 |
| FR-A-03 | 单文件原语 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-01、TST-05 |
| FR-A-04 | 开机复验 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-15、AT-01、TST-05 |
| FR-A-05 | 口令格式 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-09、AT-16、AT-14、TST-06 |
| FR-A-06 | 登录升级 | P1 | 二、三 | 待详设 | `src/libacct/` | AT-08、AT-09、TST-06 |
| FR-A-07 | 失败锁定 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-04、AT-08、TST-05 |
| FR-A-08 | 历史 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-06、AT-07、AT-08、TST-01 |
| FR-A-09 | 生命周期 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-06、AT-08、AT-21、TST-01 |
| FR-A-10 | 联动事件 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-01、AT-08、AT-13、TST-05 |
| FR-A-11 | 核心命令 | P0 | 二、三 | 待详设 | `src/tools/` | AT-07、AT-20、AT-21、TST-02 |
| FR-A-12 | 运维命令 | P1 | 二、三 | 待详设 | `src/tools/` | AT-04、AT-21、TST-02 |
| FR-A-13 | 按需工具 | P2 | 按选项 | 待详设 | `src/tools/` | AT-05、AT-21、TST-10 |
| FR-A-14 | 跨文件提交 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-01、AT-06、AT-08、TST-05 |
| FR-A-15 | 迁移和批量 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-07、AT-09、AT-21、TST-02 |
| FR-A-16 | 授权查询与清除 | P0 | 二、三 | 待详设 | `src/libacct/` | AT-04、AT-02、TST-09 |

## PAM 及模块

| 需求 | 规格 | 优先级 | 阶段 | DEV 批次 | 主责路径（拟） | 验收入口 |
| --- | --- | --- | --- | --- | --- | --- |
| FR-P-01 | 应用接口 | P0 | 三 | 待详设 | `src/wardpam/` | AT-20、AT-02、TST-07 |
| FR-P-02 | 辅助库 | P0 | 三 | 待详设 | `src/wardpam/` | AT-20、TST-07 |
| FR-P-03 | 模块 SPI | P0 | 三 | 待详设 | `src/wardpam/` | AT-20、AT-10、TST-07 |
| FR-P-04 | 服务解释器 | P0 | 三 | 待详设 | `src/wardpam/` | AT-03、AT-20、TST-09 |
| FR-P-05 | 加载路径 | P0 | 三 | 待详设 | `src/wardpam/` | AT-10、AT-05、TST-09 |
| FR-P-06 | 内置核心 | P0 | 三 | 待详设 | `src/wardpam/` | AT-20、AT-04、AT-06、TST-02 |
| FR-P-07 | 内置扩展 | P1 | 三 | 待详设 | `src/wardpam/` | AT-20、AT-05、TST-10 |
| FR-P-08 | 离线检查 | P0 | 三 | 待详设 | `src/wardpam/` | AT-03、AT-10、AT-20、TST-04 |
| FR-P-09 | 失败延时 | P0 | 三 | 待详设 | `src/wardpam/` | AT-04、TST-09 |
| FR-P-10 | 审计 | P0 | 三 | 待详设 | `src/wardpam/` | AT-04、AT-06、AT-17、TST-09 |
| FR-P-11 | 两阶段改密 | P0 | 三 | 待详设 | `src/wardpam/` | AT-06、AT-08、AT-02、TST-01 |
| FR-P-12 | 受信来源 | P0 | 三 | 待详设 | `src/wardpam/` | AT-10、AT-20、TST-09 |

## 可选 IPMI

| 需求 | 规格 | 优先级 | 阶段 | DEV 批次 | 主责路径（拟） | 验收入口 |
| --- | --- | --- | --- | --- | --- | --- |
| FR-I-01 | 开关 | P1 | 三·可选 | 待详设 | `src/ipmicred/` | AT-05、AT-13、TST-10 |
| FR-I-02 | 范围 | P1 | 三·可选 | 待详设 | `src/ipmicred/` | AT-13、TST-10 |
| FR-I-03 | 受保护存储 | P1 | 三·可选 | 待详设 | `src/ipmicred/` | AT-13、AT-01、TST-10 |
| FR-I-04 | 改密同步 | P1 | 三·可选 | 待详设 | `src/ipmicred/` | AT-07、AT-13、AT-21、TST-10 |
| FR-I-05 | 记录状态 | P1 | 三·可选 | 待详设 | `src/ipmicred/` | AT-13、AT-21、TST-10 |
| FR-I-06 | 受权服务 | P1 | 三·可选 | 待详设 | `src/ipmicred/` | AT-13、AT-04、TST-10 |
| FR-I-07 | 服务对接建议 | P2 | 三·可选 | 待详设 | `src/ipmicred/` | AT-13、TST-10 |
