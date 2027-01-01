# PRE-05　阶段二命令与配置证据台账

[产品化清单](../libacct-product-backlog.md)　·　[专项评审](acct-product-gap.md)　·　[命令与配置规格](../../design/libacct/compatibility.md)

依据 [R1](../../architecture_decisions.md) 登记首发 standard 的全部 139 项及 core 的取舍。原版观测、HOST 夹具、候选进程、设备镜像分列。**截至 2027-01-01，139 个编号均有原版观测，122 个同时有零和非零退出。** [工作区候选验证](acct-workspace-coverage.md)单独记录。139 项正式候选、设备和原始双流对照列仍待验，已知兼容差异仍按 CMP-05 逐项评审。

[R17 预览覆盖](acct-option-pairs.md)将每条原版记录关联到 7 张回放表之一。711 条有独立预览执行，10 条复用相同参数的执行，82 条缺少等价执行条件。运行 `python3 -B tests/acct_cli/pair_inventory.py --tsv` 可逐条核对。全部 139 个编号都有原版观察，121 个编号在上述范围有独立预览执行。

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

**改名顺序复核。** 预览在写入逻辑表时遵循[原版改名次序](acct-order-oracle.md)，旧模型仍走原实现顺序。150 个宿主输入只有 `image.c` 和 `image.h` 改变。复核 `--fingerprints` 后重生成 139 行，逐字节对照确认仅 `host_source` 更新到 `static-bf4787f0dbb1d4ab`。原版源数据、脚本和 789 条观察均未变，正式验收字段未回填。

**建号模板配置复核。** 增加 `USRSKEL` 显示与原行保留后重测共享模型，核对 [Linux 样例](acct-workspace-linux.md)。139 行重生成仅更新 `host_source` 为 `static-5c47048a6a25dc4d`，未改变原版和设备核对状态。

**重点抽查。** 以下退出码来自已留存的合成观测。原版与 HOST 对齐的字段和待补内容分别记录。

| 项目 | 当前证据 | 正式补测 |
| --- | --- | --- |
| [groupadd -f](acct-shadow-groups.md) | 同名组样本 f01 退出 0 且已采集字段不变。新组遇显式编号占用，f03 重选 1003，窄区间 f08 重选 1001，耗尽 f20 退出 4 | 新增、同名、越权和系统组分别核对退出、完整标准流、备份与锁 |
| [groupdel -f](acct-command-scope.md) | 原版主组引用和目标缺失分别退出 0、6。HOST 受限路径两例均为 2，差异待评审 | 核对主组引用约束与诊断顺序，提交逐项差异记录 |
| [useradd -D](acct-user-defaults.md) | 上游查询退出 0、输出 134 字节。与指定 UID 同用退出 2，五种默认值编辑的新样例均观察到默认文件变化。另有[独立 24 例对照](acct-workspace-linux.md) | 默认配置来源、重复编辑、失败后原文件、并发和备份 |
| [chage -P 与 -R](../../../tests/acct/option_observations.tsv) | 两个主例均为 0，缺目录时分别为 15、3。成功路径记录的锁副作用不同 | 补齐前缀与切根的真实进程、身份、配置、锁、标准流和外层不变 |
| [FL01 与 FL02](../../../tests/acct/failcmd.c) | 原版在空合成记录上查询与清除均退出 0，未知账号均退出 1。不能从零长度文件推出非空计数已清除 | 授权和拒绝、临时与持久两种模式、叠加管理禁用、跨重启计数及审计 |

**原版记录的计数方式。** 18 组既有观测共 657 条，包含 52 对选项样本。每条只计一个主验证项，组合参数不向其他编号重复计数。group_errors、adm_fields 和 dir_fields 分别有 29、18、19 条补充记录，均回挂原样本。[组命令记录](acct-shadow-groups.md)中 n01 复现 m19，w03、w04、w13、w14 分别复核 f31、f33、f22、f23。657 是采样记录数，复现同一功能的样本按各自来源保留。原 94 例关闭 shadowgrp 的重跑不再另计。SINGLE 表示在启用构建中缺 gshadow 文件。这 657 条原先关联 75 个编号，59 项同时有零和非零退出、11 项仅零、5 项仅非零，另 64 项尚无样本。

**新增的原版观测。** 对原先没有样本的 64 个编号，在隔离 Linux 客体上按[实测方案](acct-pre05-oracles.md)补入 132 条。[shadow 4.14.3](../../../tests/acct/pre05_shadow.tsv)覆盖其中 59 项，119 条观察有 65 条零退出、54 条非零退出。[Linux-PAM 1.5.3](../../../tests/acct/pre05_pam.tsv)覆盖 FL01～05，13 条观察有 7 条零退出、6 条非零退出，见[独立运行记录](acct-pre05-pam.md)。两个项目各两次冷启动得到一致记录，重复启动不另计。两份[上游环境记录](../templates/a3-environments.csv)已更新，4 份设备行及负责人列保持原状。

- 新行以来源、编号和探针代号定位，只依据实际退出码划分 `positive` 和 `negative`。例如 `chage.01/rollover` 的 2023-02-29 虽然不是有效日历日期，原版仍退出 0，计入零退出。`chage.01/invalid` 退出 2，计入非零退出。帮助的长短拼写可以都返回 0。
- 每条新行保留上游可执行文件、stdout、stderr 的 SHA-256 以及两条流各自的字节数。空流也保留摘要。[五项文件变化](../../../tests/acct_cli/oracle_shadow_effects.tsv)按相同编号和探针与 119 条 shadow 观察一一对应。位值 1、2、4、8、16 依次表示 passwd、shadow、group、gshadow、default/useradd 内容有差异，39 条至少一项变化。掩码不说明具体字段是否正确，也不覆盖锁、权限、备份、临时文件或目录。
- 补入 132 条时，`--probes` 的前 657 条观察和表头保持原状，当时 SHA-256 为 `5eb9dd91770e604503862bfbb9c3d33eff33e3ea774bbc13e9b3eeefaafdd874`。新增 132 行的 `test` 留作 `-`，避免把上游观察误记为 HOST 测试。命令台账仅原先空缺的 64 行更新上游构建、身份、两类退出和两条流的证据类型。

**R16 复核。** [14 个非零退出](acct-branch-pairs.md)补齐 8 个编号的另一类退出。新观察保留在独立文件。另将历史日志的 94 + 20 条[组命令双流](../../../tests/acct/group_streams.tsv)按来源、探针和退出关联回原样本，没有新增采样。[复核程序](../../../tests/acct_cli/group_streams.py)检查流长和摘要。原 657 条顺序不变，补全字段后连表头 SHA-256 为 `aa0988f4a240562ddf0c03fb41bc4437b13522991f0e825cfca363960a783c13`。共享模型的 HOST 指纹按当前源文件实算为 `static-bf4787f0dbb1d4ab`。

下表按主验证项合并全部 803 条，同一行可能涉及不同构建和夹具。

| 批次 | 编号 | 两类退出均有 | 仅零 | 仅非零 | 均缺 |
| --- | ---: | ---: | ---: | ---: | ---: |
| AC-09b 组 | 26 | 23 | 3 | 0 | 0 |
| AC-09c 账号 | 66 | 58 | 2 | 6 | 0 |
| AC-09d 期限、批处理、FL01/02 | 22 | 20 | 2 | 0 | 0 |
| AC-10a 运维 | 22 | 18 | 3 | 1 | 0 |
| AC-10b FL03～05 | 3 | 3 | 0 | 0 | 0 |
| 合计 | 139 | 122 | 10 | 7 | **0** |

**仍缺一类退出的 17 项。** 编号按工具名及两位后缀列出。优先复测确有相应行为的场景，帮助、交互及条件编译项应按真实入口确认分支适用性。

| 缺项 | 编号 |
| --- | --- |
| 缺零退出 7 项 | gpasswd.00、useradd.26/27、userdel.06、usermod.00/24/25 |
| 缺非零退出 10 项 | chage.03、chpasswd.03、gpasswd.03、groupadd.03、groupdel.02、groupmod.03、grpck.01、pwck.02、useradd.11、userdel.02 |

10 个仅有零退出的编号均为帮助。7 个仅有非零退出的编号包括无终端的 gpasswd、未指定变更动作的 usermod，以及 5 个需要 SELinux 构建的选项。保留实测范围，未用无关参数制造相反分支。

803 条均有标准输出和标准错误长度，其中分别有 338 条和 334 条带 SHA-256。长度和摘要仅供定位和复核，全部 139 项均待逐场景比对标准流原文。不能从 268 条 shadow 最低向量数直接减去已有观测总数，也不能据此计算兼容通过率。

用 `--list` 查看 7 个重点编号，`--probes` 展开样本出处及补充字段。`--fingerprints` 分别输出原对照输入、HOST 源码、组命令双流、上游运行脚本与文件变化表、三份新增观测表的指纹。补齐 64 个编号时，两份上游环境更新改变了原对照输入指纹，当时 HOST 指纹保持不变。改名顺序的后续变更单独记录在上方。变化时先核对原版构建、实际执行记录与各关联场景，指纹本身不证明运行或签署。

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

本次补录后，命令检查拒绝 82 个变异，涉及新旧来源交叉、样本或字段复用、运行身份、退出码、二进制及双流摘要、空流判据、文件变化配对和台账越级标记。两份台账重新生成后逐字节一致。既有 Release 构建下的 11 项关联测试通过。

在仓库根目录按[宿主构建说明](acct-host.md)准备构建，所有输入均为合成夹具或既有观测。

```sh
python3 -B tests/acct/pre05.py --render | cmp - tests/acct/pre05_commands.tsv
python3 -B tests/acct/pre05.py --probes
python3 -B tests/acct/pre05_settings.py --render | cmp - tests/acct/pre05_settings.tsv
cmake --build build/acfull-release --parallel 4
ctest --test-dir build/acfull-release \
  -R 'acct\.(catalog|command_scope|pre05|entry|evidence|admission|intake|platform_matrix)' \
  --no-tests=error --output-on-failure
```
