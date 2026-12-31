# PRE-05　阶段二命令与配置证据台账

[产品化清单](../libacct-product-backlog.md)　·　[专项评审](acct-product-gap.md)　·　[命令与配置规格](../../design/libacct/compatibility.md)

依据 [R1](../../architecture_decisions.md) 登记首发 standard 的全部 139 项及 core 的取舍。按原版观测、HOST 夹具、候选进程、设备镜像分列。仅在对应构建与场景下解释已有数据。候选和设备两列均待验，已知兼容差异仍按 CMP-05 逐项评审。

## 1. 命令

[逐项台账](../../../tests/acct/pre05_commands.tsv)由[校验与展开程序](../../../tests/acct/pre05.py)对照[命令基线](../../design/libacct/commands.tsv)核实。shadow 4.14.3 的 38 个命令中，阶段二取 11 个，合计 11 行基础行为和 123 行选项。Linux-PAM 1.5.3 的 `faillock` 单列。

| 范围 | standard | core |
| --- | ---: | --- |
| 8 个 shadow 核心工具 | 112 行 | 112 行 |
| gpasswd、pwck、grpck | 22 行 | 22 行核对未开放 |
| FL01、FL02 定向查询与人工清除 | 2 项 | 2 项 |
| FL03～05 全域与配置 | 3 项 | 3 项核对未开放 |

启用某一命令不代表所有选项均允许。按各行身份、构建条件和产品约束分别验证正负路径。`ENABLE_GSHADOW` 单独取值，不能从命令档位推导。

**2027-01-01 宿主源文件复核。** 工作区 `useradd` 增加期限覆盖解析，旧模型仍仅处理号段覆盖。已复测命令、分派、组、期限、建号和目录相关的 10 项模型用例，并核对 [30 条配置样本](../../../tests/acct_cli/age_keys_4143.tsv)。重新生成 139 行后仅 `host_source` 变为 `static-acf332232fa88db3`。上游指纹、编号和候选、设备、原始流对照列均保持原状。

**建号模板配置复核。** 增加 `USRSKEL` 显示与原行保留后重测共享模型，核对 [Linux 样例](acct-workspace-linux.md)。139 行重生成仅更新 `host_source` 为 `static-5c47048a6a25dc4d`，未改变原版和设备核对状态。

**重点抽查。** 以下退出码来自已留存的合成观测。原版与 HOST 对齐的字段和待补内容分别记录。

| 项目 | 当前证据 | 正式补测 |
| --- | --- | --- |
| [groupadd -f](acct-shadow-groups.md) | 同名组样本 f01 退出 0 且已采集字段不变。新组遇显式编号占用，f03 重选 1003，窄区间 f08 重选 1001，耗尽 f20 退出 4 | 新增、同名、越权和系统组分别核对退出、完整标准流、备份与锁 |
| [groupdel -f](acct-command-scope.md) | 原版主组引用和目标缺失分别退出 0、6。HOST 受限路径两例均为 2，差异待评审 | 核对主组引用约束与诊断顺序，提交逐项差异记录 |
| [useradd -D](acct-user-defaults.md) | HOST 可查询并构造编辑候选，缺原版与实际文件写回对照 | 默认配置来源、重复编辑、失败后原文件、并发和备份 |
| [chage -P 与 -R](../../../tests/acct/option_observations.tsv) | 两个主例均为 0，缺目录时分别为 15、3。成功路径记录的锁副作用不同 | 补齐前缀与切根的真实进程、身份、配置、锁、标准流和外层不变 |
| [FL01 与 FL02](../../../tests/acct/failcmd.c) | HOST 定向读与清除有断言，Linux-PAM 命令与设备仍待验 | 授权和拒绝、临时与持久两种模式、叠加管理禁用、跨重启计数及审计 |

**原版证据缺口。** 18 组既有观测共 657 条，包含 52 对选项样本。每条只计一个主验证项，组合参数不向其他编号重复计数。group_errors、adm_fields 和 dir_fields 分别有 29、18、19 条补充记录，均回挂原样本。[组命令记录](acct-shadow-groups.md)中 n01 复现 m19，w03、w04、w13、w14 分别复核 f31、f33、f22、f23。657 是采样记录数，复现同一功能的样本按各自来源保留。原 94 例关闭 shadowgrp 的重跑不再另计。SINGLE 表示在启用构建中缺 gshadow 文件。下表按主项归集，零与非零指上游进程退出码，同一行可能涉及不同构建和夹具。

| 批次 | 编号 | 两类退出均有 | 仅零 | 仅非零 | 均缺 |
| --- | ---: | ---: | ---: | ---: | ---: |
| AC-09b 组 | 26 | 22 | 4 | 0 | 0 |
| AC-09c 账号 | 66 | 25 | 5 | 5 | 31 |
| AC-09d 期限、批处理、FL01/02 | 22 | 6 | 2 | 0 | 14 |
| AC-10a 运维 | 22 | 6 | 0 | 0 | 16 |
| AC-10b FL03～05 | 3 | 0 | 0 | 0 | 3 |
| 合计 | 139 | 59 | 11 | 5 | **64** |

69 项缺零退出样本，75 项缺非零退出样本。原版观测分别有 85 条缺标准输出长度、73 条缺标准错误长度。长度和摘要只作定位，全部 139 项均待逐场景比对标准流原文。先补无样本项，再按版本和特性、身份、夹具、分支核实缺项。不能从 268 条 shadow 最低向量数直接减去既有观测总数，也不能据此计算兼容通过率。

用 `--list` 查看 7 个重点编号，`--probes` 按上述维度展开样本出处及补充字段。`--fingerprints` 输出对照输入和 HOST 源码指纹，变化时先复核关联场景再重新生成。指纹只用于识别已审阅的文件集合，构建实物仍需另记版本和选项。

## 2. login.defs

[79 行配置台账](../../../tests/acct/pre05_settings.tsv)从[设计清单](../../design/libacct/settings.tsv)保留 67 个 XML 片段名、条件和手册引用。[驱动](../../../tests/acct/pre05_settings.py)计算引用命令与两个档位的交集，[C 探针](../../../tests/acct/pre05_settings.c)用内存输入调用 [HOST 解析器](../../../src/libacct/defaults.c)。

| 手册适用范围 | 读值、来源和行号一致 | 明确返回不支持 | 小计 |
| --- | ---: | ---: | ---: |
| core 和 standard 都有引用 | 19 | 14 | 33 |
| 仅 standard 引用 | 0 | 1 | 1 |
| 阶段二手册未引用 | 0 | 45 | 45 |
| 合计 | 19 | 60 | 79 |

每个不支持的键都置于合法首行之后。探针要求 `AC_DEF_UNSUPPORTED`、错误来源和第二行定位正确，确认首行未作为部分结果返回。扩展 `SM3_CRYPT_ROUNDS` 与别名 `TCB_SYMLINK` 在上游 79 键之外。驱动另检查缺行、重复、条件或来源漂移、越级标记通过及探针输出不全等 12 个反例。

**优先补证的 15 个键。** 6 个 SUB_UID/SUB_GID 键和 3 个 TCB 键按功能开关取证。`MAIL_DIR`、`MAIL_FILE`、`LASTLOG_UID_MAX`、`USERDEL_CMD` 对应邮箱、登录记录与删除钩子。`NONEXISTENT` 仅涉及 P1 的 pwck。`MD5_CRYPT_ENAB` 按既定旧格式约束核定，不能据手册引用放开新写。先在固定版本及特性组合下逐命令核对读取与副作用，再形成实现或裁剪结论。手册引用和解析器读值均不能证明原版命令实读。

## 3. 复验与交接

macOS arm64、Release + DEV-08 首轮 431 项通过，含账号层 282 项。配置探针另在静态检查、ASan 和 UBSan 组合复验。修订配置来源的身份标注、无效分支和非数字退出码校验后，命令核对拒绝 37 条变异。两份台账重新生成后逐字节一致，复跑相关 4 项通过。独立审核在 DEV-02 Debug、standard 下以 ASan 和 UBSan 各复跑重点项 11/11，终版各复测 4/4。开发与审核一致同意进入 PRE-06。

在仓库根目录按[宿主构建说明](acct-host.md)准备构建，所有输入均为合成夹具或既有观测。

```sh
python3 -B tests/acct/pre05.py --render | cmp - tests/acct/pre05_commands.tsv
python3 -B tests/acct/pre05.py --probes
python3 -B tests/acct/pre05_settings.py --render | cmp - tests/acct/pre05_settings.tsv
cmake --build build/acfull-release --parallel 4
ctest --test-dir build/acfull-release -R 'pre05|acct[.]evidence$' --no-tests=error --output-on-failure
```
