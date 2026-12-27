# AC-09 / AC-10 命令范围核对

按[开发计划](../libacct-plan.md)核对 [shadow 4.14.3 命令清单](../../design/libacct/commands.tsv)与 HOST 私有适配器。11 个命令共 134 行，含 11 行基础形式和 123 行选项。**103 行选项有受限功能入口，含 45 行常规选项、10 行受信创建选项、10 行帮助、6 行默认值适配器、4 行目录任务、4 行管理操作、5 行授权导入及 19 行目录选择。另有 10 行按策略拒绝、10 行在当前构建裁剪，未归类 0 行。已对照 Linux 上的三条组命令、useradd 家目录行为和 chage 只读日期，另有覆盖全部 11 个命令的 52 项原版选项观察。完整 CLI 与设备差分待验。** 其余 128 行属于其他阶段、条件式 lastlog、可选工具或范围外命令。Linux-PAM 的 faillock 另计。

编号按命令名拼接，例如 `useradd` 的 03 对应 `useradd.03`。一行内的长、短拼写只计一次。同名选项的不同条件分别计算。基础行只表示命令和位置参数的要求。

<!-- command-scope:start -->
| 命令 | 基础行 .00 | 常规选项编号 | 受信创建 | 帮助 | 默认值适配器 | 目录任务 | 管理操作 | 授权导入 | 目录选择 | 策略拒绝 | 条件裁剪 | 有功能入口 | 待处理 | 选项总数 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| useradd | 须受信配置 | 03、04、06、07、09、10、23、24 | 02、13、14、16、17、20、25 | 11 | 05、28、29、30、31、32 | 12、15 | 无 | 19 | 21、22 | 01、18 | 08、26、27 | 27 | 0 | 32 |
| usermod | 须加选项 | 01、03、04、05、06、07、08、09、14、17、18 | 无 | 无 | 无 | 11 | 10、19 | 13 | 15、16 | 02、12 | 20、21、22、23、24、25 | 17 | 0 | 25 |
| userdel | 可用受限形式 | 无 | 无 | 02 | 无 | 03 | 无 | 无 | 04、05 | 01 | 06 | 4 | 0 | 6 |
| groupadd | 须受信配置 | 02、10 | 01、04、07 | 03 | 无 | 无 | 无 | 06 | 08、09 | 05 | 无 | 9 | 0 | 10 |
| groupmod | 须加选项 | 01、02、04、09 | 无 | 03 | 无 | 无 | 无 | 06 | 07、08 | 05 | 无 | 8 | 0 | 9 |
| groupdel | 可用受限形式 | 无 | 无 | 02 | 无 | 无 | 无 | 无 | 03、04 | 01 | 无 | 3 | 0 | 4 |
| chage | 须加选项 | 01、02、04、05、06、07、08、11 | 无 | 03 | 无 | 无 | 无 | 无 | 09、10 | 无 | 无 | 11 | 0 | 11 |
| chpasswd | 可用受限形式 | 01、07 | 无 | 03 | 无 | 无 | 无 | 02 | 05、06 | 04 | 无 | 6 | 0 | 7 |
| gpasswd | 须加选项 | 01、02、07、08 | 无 | 03 | 无 | 无 | 05、06 | 无 | 04 | 无 | 无 | 8 | 0 | 8 |
| pwck | 须加选项 | 03、04、06 | 无 | 02 | 无 | 无 | 无 | 无 | 05 | 01 | 无 | 5 | 0 | 6 |
| grpck | 须加选项 | 02、04、05 | 无 | 01 | 无 | 无 | 无 | 无 | 03 | 无 | 无 | 5 | 0 | 5 |
| 合计 | 11 行 | 45 | 10 | 10 | 6 | 4 | 4 | 5 | 19 | 10 | 10 | 103 | 0 | 123 |
<!-- command-scope:end -->

## 已接入的受限路径

- [通用解析器](../../../src/libacct/command.c)按命令精确匹配选项，带值的长选项可用等号或后续参数，短选项可紧跟值。执行入口允许不同键的 `-K` 和重复的 `groupmod -a/--append`，其他重复选项和未知选项拒绝。短标志组合仅支持 `chage -il`、`chage -li` 和 `groupmod -aU`，最后一种须另带非空成员列表。[调度器](../../../src/libacct/dispatch.c)另查入口和动作范围，未建模的必要副作用阻断整批。表内计数不承诺任意参数组合可执行。
- [英文帮助](../../../src/libacct/usage.c)按 12 个工具名提供独立的 `-h` 或 `--help`。调度器和批量入口都先识别帮助，不读账号、不取权、不执行变更。通用入口仅 `groupmod` 在没有目标时允许一个追加标志加一个帮助标志，顺序不限。另有[组命令专用入口](acct-shadow-groups.md#ag-04-与-ag-08-的组命令专用入口)支持原版 t14、t15 两种带目标帮助，保留独立输出、错误和退出码。需要值的选项会消费其后的参数，`--` 之后停止扫描，值中的帮助拼写不触发帮助。冻结清单仅 10 个命令列有帮助。额外的 `usermod` 与 `faillock` 帮助不占清单行，`usermod.11` 对应 `--move-home`，不计入帮助。
- 无受信配置时，`useradd` 要求显式数字 UID 和主 GID，`groupadd` 要求显式数字 GID。绑定模式可保留待分配的 UID 或 GID、默认主组及 `useradd/usermod -g` 指定的组名。执行端须按受信创建配置与写快照解析，普通新账号的最短期限、最长期限和预警天数也由配置提供。`useradd`、`usermod` 的 `-c`、`-d`、`-s` 分别设置合成 passwd 备注、家目录与 shell 字段。两个路径只做词法检查。`userdel`、`groupdel` 仅接收目标名。通用调度不执行目录操作。授权归档域的创建命令统一经[目录任务入口](acct-home.md#归档域创建与安装)，保留独立帮助。
- `useradd.12/.15` 对应 `-k/--skel` 和 `-m/--create-home`。由 `ac_archive_useradd` 选择合成目录及模板，写入账号与持久任务，独立授权处理安装。只在可信目录绑定成立时启用。普通解析接口继续拒绝两项。
- `usermod.11` 的 `-m/--move-home` 和 `userdel.03` 的 `-r/--remove` 通过[独立入口](acct-home.md#同卷迁移与移除)受理。在已授权的同卷夹具中验证对象、迁移、隔离、账号和解限决定。[跨卷迁移](acct-home.md#跨卷迁移与源树回收)须另获第二根授权。没有明确移除授权的普通删除仅改表。
- 受信配置下 `useradd -b` 仅构造家目录字段。与 `-d` 同用时两条路径都要有效，只采用 `-d` 的完整路径，顺序不限。见[父目录与选项复核](acct-home.md)。`-M` 明确不创建目录，若配置要求创建且未指定 `-M`，普通账号创建拒绝执行。`-N` 与 `-U` 互斥，后者也不能和 `-g` 同用。`-U` 或开启 `USERGROUPS_ENAB` 且未指定 `-g/-N` 时，必须另获建组权限，先创建同名组。`groupadd` 和 `useradd` 的 `-r` 使用系统编号范围。系统账号不写默认期限，并拒绝 `-e/-f`。
- `groupadd.01` 的 `-f/--force` 要求创建权限，以及与号段对应的独立许可。普通组可组合 `-g`、`-U` 和受限 `-K`。系统组 `-r -f` 仅可组合 `-g`、`-U`，许可默认关闭。显式号、同名组和重选结果均须在本次受管区间内。同名唯一组成功时不变更，仅新组写入成员。见[回执与边界](acct-command.md)。
- `useradd.13` 与 `groupadd.04` 的 `-K` 只允许收窄普通 UID 或 GID 号段，`useradd.14` 的 `-l` 只取消本次可选的登录记录初始化。两项分别需要受信创建档明示许可，详见[创建约束](acct-command.md)。仍不支持任意覆盖配置项。
- [默认值适配器](../../../src/libacct/user_defaults.c)独立接受 `useradd -D` 或 `--defaults`，单独使用时查询默认值，配合 `-b/-e/-f/-g/-s` 时生成候选内容。此处可按名称或编号在同代组索引选主组。适配器不落盘。`useradd.28` 与创建模式的 `useradd.02` 分开统计。候选内容不能替代调用方的授权及事务检查。
- `usermod`、`groupmod` 须提供已映射的变更。`groupmod -a/--append` 以非空 `-U` 追加成员，替换与追加分别授权。仅 `groupmod` 和 `groupadd`（含普通、系统及强制创建）的单份 `-U` 在调度层允许去重及忽略空项。原始字段不超过 64，非空字符串须保留至少一人。组合行为不增加选项 ID。附加组按名称列表指定，`-G` 整体替换，`usermod -a` 和 `-r` 须配合非空 `-G` 且互斥。涉及拆分组或受保护记录时仍受限制。`gpasswd.01/.02` 对应 `-a/--add`、`-d/--delete`，两项互斥且不能与 `-A/-M` 混用。管理员列表依赖 gshadow。变更实现见[内存表](../../../src/libacct/image.c)。清空及限制组口令由下述专用入口处理。交互编辑另列。
- `chage` 支持六项日期或天数变更及 `-l` 读取。`-i` 限列出时使用，单独指定会拒绝。授权查询返回结构化天数与[日期显示](acct-age-display.md)，可选 ISO 格式或固定英文月份。66 项原版回放覆盖 max 的显示门限、组合标志及 ISO 选项顺序，不增加选项行。
- `pwck` 和 `grpck` 的 `-r` 只读检查分别可加 `-q/--quiet` 和 `-S/--silence-warnings`。独立格式化器仅过滤成功状态下的独立警告，记录错误、截断及调用失败仍可见。拒绝访问或未找到目标时不披露位置。
- `pwck.06` 和 `grpck.04` 的 [`-s/--sort`](acct-sort.md) 是独立写请求。仅接受该选项，不带值、其他选项或位置参数。分别按 UID 或 GID 升序重排选中主表和已启用的保护表。实际存在拆分组时拒绝。调用方须取得对应工具的排序授权并通过事务提交，未开放自选路径或交互修复。
- [非 PAM chpasswd](../../../src/libacct/chpasswd.c) 使用独立的合成批量输入，至少一行、最多 16 行。无选项时沿用受信配置。`-c` 仅允许与既定策略一致的 SM3、SHA256 或 SHA512，SM3 是项目扩展。`-s` 仅适用 SHA256 或 SHA512 且必须与既定轮数相同。`-m` 按策略拒绝。`-e` 另走授权导入。带目录的 `-e` 另经[目录选择](#目录选择)。
- [faillock 的独立清单](../../design/libacct/compatibility.md)中，FL01 定向 `--user NAME` 查询和 FL02 定向加 `--reset` 已经接入[受限适配器](../../../src/libacct/failcmd.c)。FL03 无参数、FL04 无目标重置、FL05 自选目录与配置在核心入口拒绝。完整工具的这些功能仍待开发和验收。

## 目录选择

[目录入口](../../../src/libacct/archive_path.h)面向已授权的离线夹具。监控器先固定内外两个根、子目录与挂载身份，单独批准访问模式、命令、每个参数值、目标、配置与账号代次。执行器只操作已打开的内层归档。`--root` 和 `--prefix` 分开授权，切换其中一个须重新批准。argv 中的路径仅与授权值比对，不传给文件系统调用。宿主不执行进程切根。

- 先按工具与参数个数识别目录选项，保留其他选项和值的配对。需要值的选项会消费紧随其后的参数，`--` 终止扫描。重复和冲突的目录选择直接拒绝。目录绑定、身份、角色、代次及命令授权失败不能冒充缺目录。已证明缺目录的调用无操作号，也不会改用外层账号。
- 两种视图下的合成账号均来自内层。普通用户与组分别以 2000 起编，自动分配按内层号段。`useradd` 本次验证使用 `-N -g base -u 2004 -M`，将可信日期同新账号一起写入。`chpasswd` 仅回放一行已获授权的 `-e` 合成标记。`pwck` 与 `grpck` 只读检查仍须管理权限。
- 主例与缺目录反例共 38 条，退出值及输出流是否为空逐项比对。按[原版字段记录](../../../tests/acct/dir_fields.tsv)复核主例四表变化。原版独立启动两次，工具版本与[补充对照](#补充的原版对照)相同。`marked`、`blocked`、`imported` 和 `dated` 同管理操作，`min-3` 表示最短期限为三天，`set` 表示备注已写入，`members-inner` 表示成员中有 inner。只统计相关合成行。

| 工具 | 切根 ID | 前缀 ID | 本次验证的内层结果 | 缺目录退出码（切根 / 前缀） |
| --- | --- | --- | --- | --- |
| chage | 09 | 10 | 最短期限改为 3，改密日不变 | 3 / 15 |
| chpasswd | 05 | 06 | 合成导入并更新改密日 | 3 / 1 |
| gpasswd | 04 | 无 | `-Q` 下把 inner 加入 aux，group 与 gshadow 成员一致。`-R` 仍是限制操作 | 3 / 无 |
| groupadd | 08 | 09 | 建 team，GID 2004 | 3 / 10 |
| groupdel | 03 | 04 | 删除没有主组引用的 aux | 3 / 6 |
| groupmod | 07 | 08 | aux 改名为 team，保留 GID 2002 | 3 / 6 |
| grpck | 03 | 无 | 只读核对内层组表 | 3 / 无 |
| pwck | 05 | 无 | 只读核对内层账号表 | 3 / 无 |
| useradd | 21 | 22 | 建 extra，UID 2004，主 GID 2000，不创建家目录 | 3 / 6 |
| userdel | 04 | 05 | 删除 inner，保留 base 组 | 3 / 6 |
| usermod | 15 | 16 | 只改 inner 备注 | 3 / 6 |

[集成回放](../../../tests/acct/archive_path_vectors.c)另外纳入[组命令 20 项](acct-shadow-groups.md#另测两套目录)。路径操作的早期中断、回执和并发锁见[事务记录](acct-integration.md#目录选择与中断恢复)。这里没有仿真原版锁文件、备份名、子 ID 文件联动、逐字输出或真实的进程根与 NSS 环境。实际制镜、设备 CLI、目标挂载与身份仍须按 LIBC-DIR-01、PROC-01 和 CMP-05 取证。

## 管理操作

[标记管理](../../../src/libacct/archive_admin.h)只接受监控器给出的动作授权和隔离归档。按域、提交与配置代次、目标名称和 UID 或 GID、会话与期限核验。用户另外绑定稳定身份。每项需通过工具与动作掩码检查，不能通过普通编辑或清除失败计数获得授权。命令互斥项在发号前拒绝。

| 选项 ID | 动作 | 对照及限制 |
| --- | --- | --- |
| usermod.10 | `-L/--lock` | 在合成用户的受保护字段加标记。原内容、历史和期限保留 |
| usermod.19 | `-U/--unlock` | 仅移除已获授权的标记，不放开空值，不清管理禁用及失败状态 |
| gpasswd.05 | `-r/--remove-password` | 在具备 gshadow 的组上清空受保护字段，不动成员和管理员 |
| gpasswd.06 | `-R/--restrict` | 在同样条件下改为禁止标记。这里的 `-R` 不表示切根 |

[原版管理字段对照](../../../tests/acct/adm_fields.tsv)取自与 104 项观察相同的工具、输入及配置，原版再独立启动两次，核对 9 个管理选项各两条的退出码、文件变化、标准流长度和合成字段分类。只列非 root 且非 base 的相关行。`marked` 和 `unmarked` 区分有无禁止前缀，`blocked` 表示只有禁止标记，`empty` 表示空，`imported` 是合成导入标记，`dated` 表示写入了非空日期。数字 ID 取自合成夹具，不记录输入值。

[回放程序](../../../tests/acct/archive_admin_vectors.c)逐项核对上述四项的主例与互斥例，另查中断恢复及失败状态隔离。仅支持合成标记。账号能否登录仍须独立核对所有限制，不能用这里的结果代替设备认证结论。

## 合成导入

[内部导入入口](../../../src/libacct/archive_import.h)验证授权到表变更之间的行为。原版和 HOST 都只使用合成夹具，观察字段归类见[原版记录](../../../tests/acct/adm_fields.tsv)。HOST 的 `@marker` 是固定的测试槽名称，只能写入不可登录的合成标记。没有接入系统账号、真实哈希或设备提供方。

| 选项 ID | 主用例预期 | 反例 |
| --- | --- | --- |
| useradd.19 | `-p` 与 `-N -g base -M`，分配 UID 1001、主组 1000，用户和保护行在同一决定创建 | `--password` 缺值 |
| usermod.13 | `-p` 替换既有用户保护字段并设置改密日，身份保持不变 | `--password` 缺值 |
| groupadd.06 | `-p` 分配 GID 1003 并建立受保护组行 | `--password` 缺值 |
| groupmod.06 | `-p` 修改 GID 1002 的保护行，保留管理员和成员 | `--password` 缺值 |
| chpasswd.02 | `-e` 以受信目标列表执行整批导入，按实际修改量通知 | `--encrypted` 与 `-c` 互斥 |

测试监控器按申请的动作、域、代次、授权主体、服务、会话、期限、目标和格式能力发放策略。`chpasswd` 输入使用独立有界缓冲，按行核对，返回后清零。新建只接受受控自动分配及已覆盖的无目录副作用形式。已有用户的凭据代次随实际替换前进，历史按稳定身份保留。

[重开测试](../../../tests/acct/archive_import_vectors.c)另将两名用户放在同一批次，按同一决定核实两张表、身份、历史、失败状态、通知与审计。原文长度和强度无法从导入值判断，接口提供静态提示。审计将跳过原值核验、无法核验原文及使用历史例外分别计数。没有历史例外时不能为需要例外的行导入。设备适用性见[差异记录](../compatibility.md#受限授权导入)。

## 选项限制

[专用预检](../../../src/libacct/option_policy.h)只读命令字节段，无账号域、文件或回调。它分别报告策略拒绝和当前配置未提供的功能，附首个命中 ID、参数位置、原因及给调用端的失败码 2。缺少必需值等词法错误还要标明格式问题。未命中不表示接受，必须交由相应解析器核实整条命令。不能剥掉受限选项继续执行。

| 处理 | 选项 ID | 原版与本次 HOST 对照 |
| --- | --- | --- |
| 名称规则 | useradd.01、usermod.02、pwck.01 | 原版主例接受 `--badname`。统一执行项目名称规则，检查命令也不允许关闭 |
| 编号唯一 | useradd.18、usermod.12、groupadd.05、groupmod.05 | 原版主例接受 `-o`。按稳定身份约束，不授予复用编号能力，即便给定值恰未占用 |
| 删除约束 | userdel.01、groupdel.01 | 原版主例接受 `-f`。拒绝跳过账号和主组引用约束，目标不存在也不先查询。`groupadd -f` 是另一选项 |
| 生成方法 | chpasswd.04 | 原版 `-m` 接受空输入。按 FR-A-15 禁止选择该生成方法，不推断原版生成结果 |
| 标签 | useradd.26/.27、usermod.24/.25、userdel.06 | 未启用 SELinux 的原版 10 条均返回 2。HOST 不具备标签服务，不接受后忽略。四条缺值命令同时给出格式错误 |
| 子 ID | useradd.08、usermod.20～23 | 原版默认启用时 5 条主例成功。禁用后同样的 10 条输入均返回 2。HOST 不具备对应文件和委派后端 |

[逐项回放](../../../tests/acct/option_policy_vectors.c)区分 40 个主例与对照输入，并对其余 64 条检查没有误报受限 ID。这里的非零码是项目拒绝约定。原版可能先查询账号、校验成员或执行操作，两边的退出值和语义不得混用。详见[差异记录](../compatibility.md#选项预检与条件开关)。

## 自检与空白项

[离线脚本](../../../tests/acct/command_scope.py)使用 Python 3.9 标准库。默认校验命令枚举与名字顺序、已登记的 case_id、长短拼写、是否带值、条件和本页表格。它还逐项核对[数字组名](../../../tests/acct/group_numeric.tsv)、[改名](../../../tests/acct/group_rename.tsv)与[强制创建号段](../../../tests/acct/group_ranges.tsv)的原版采集和 C 回放参数。它读取常规及默认值选项表、独立批量解析分支，并分模式比对英文帮助中的选项和参数标记。另核对 15 条组帮助输入、29 条错误流元数据与初始组向量或路径观察的对应关系。源码结构或支持范围变化时需要重新评审。可在仓库根目录重复统计。

```sh
python3 -B tests/acct/command_scope.py
python3 -B tests/acct/command_scope.py --list
python3 -B tests/acct/command_scope.py --probes
python3 -B tests/acct/command_scope.py --table
python3 -B tests/acct/command_scope.py --comparisons
```

`--probes` 逐项显示基线 52 个 ID 的当前处理入口及两个原版退出码。`primary_changes` 和 `primary_home` 也取自原版。受限 HOST 结果与有意保留的差异在各组回放中另验。静态检查逐字节核实[两组命令输入](../../../tests/acct/option_observations.inc)与原始观测的对应关系，防止只更新表格。

逐行输出中，HOST_OPTION 表示常规选项，HOST_CREATION 仅适用于受信创建配置，HOST_HELP 表示帮助入口，HOST_DEFAULTS 表示默认值适配器，HOST_HOME 表示限定目录任务，HOST_ADMIN 表示独立授权的管理操作，HOST_IMPORT 表示授权导入，HOST_PATH 表示授权目录选择。HOST_REFUSED 表示策略拒绝，HOST_DISABLED 表示当前配置裁剪，NOT_MAPPED 表示待处理。后面三类不计入功能入口。HOST_BASE 表示受限基础形式可用，HOST_BOUND 表示只有带受信配置的绑定模式允许省略编号，NEEDS_OPTIONS 表示另需选项。HOST_RESTRICTED 和 CORE_REJECT 分别表示 faillock 定向路径与核心拒绝项。未映射和拒绝均不计作兼容通过。[帮助与诊断用例](../../../tests/acct/usage.c)覆盖 12 个工具、非终止字节段、混合参数、越界长度、全类记录错误和静默下的失败状态。授权、事务和结果由[命令解析](../../../tests/acct/command.c)、[调度](../../../tests/acct/dispatch.c)、[批量处理](../../../tests/acct/chpasswd.c)及[失败状态](../../../tests/acct/failcmd.c)的合成 C 用例分别验证。

另将基线 `d8d873e` 的 52 个未映射 ID 与 C 负例逐项比对，校验所属入口、长短拼写与是否带值。`groupmod.01` 的选项表写有 GID，正文却描述配合 `-U` 追加成员。[Linux 实测](acct-shadow-groups.md)证实该标志不带值。清单保留原文，校验器只为这一行按原文和实测分别核对。负例验证普通入口的限制，专用入口另外核对。

## 基线 52 项的核对结果

按冻结清单的长选项逐行分类，每项只计一次。其中 32 项接入专用功能，10 项按策略拒绝，10 项按当前构建裁剪。普通入口保留拒绝验证。

| 范围 | 行数 | HOST 结果和设备待验项 |
| --- | ---: | --- |
| 切根或路径前缀 | 19 | [目录选择](#目录选择)已按两种模式授权并验证内外归档。设备切根、进程身份和真实 CLI 另验 |
| 家目录、模板、迁移和移除 | 4 | [家目录](acct-home.md)四项已接入受限 HOST 持久路径和重启回放。同卷与跨卷、隔离内容回收均有独立验证。设备验证另列 |
| 子 ID 和 SELinux | 10 | 已有两种原版子 ID 构建与关闭 SELinux 的对照。设备开关、后端与标签服务另验 |
| 名称例外、重复 ID、强制删除 | 9 | 已逐项明确拒绝，保持主组引用完整、稳定身份唯一。兼容差异单列 CMP-05 |
| 凭据导入、方法、组口令及管理锁 | 10 | `chpasswd -m` 已按策略拒绝。用户及组标记 4 项已接入归档。5 项导入验证合成标记、历史与审计，实际提供方另验 |

所有适用 ID 仍需按目标构建逐项核对原版退出码、输出、错误提示、权限、条件开关、默认值和文件副作用。还需验证目标平台路径、设备目录与失败补偿、真实 CLI 入口和实际凭据提供方。此表不产生 CMP-05 差异批准或设备准入结论。

## 补充的原版对照

按 `d8d873e` 尚未映射的 52 个 ID 固定[104 条观察](../../../tests/acct/option_observations.tsv)，每个 ID 仅有 `primary` 和 `alternate` 各一条。两种标签区分主用例和另一个场景，未预设通过或拒绝结论。[A3](../templates/a3-environments.csv) 中无 PAM、启用 shadowgrp、禁用 SELinux 和 NLS 的原版，运行在 Linux arm64 内存客体中。所有命令由客体 UID 0 调用，C 语言环境、UTC、标准输入重定向、无交互。两次冷启动的全部输出元数据一致。原版和自研程序分开构建、运行。

- 外层账号 `outer` 与内层账号 `inner` 分别使用 1000、2000 作为 UID 和主 GID，所在主组均为 `base`。另有组 `aux`，编号分别加二。每项重置临时目录、四表和本地子 ID 文件。`outer`、`target` 两列只记录内容有变化的表、创建的备份名和锁文件。`lock` 表示出现 `.pwd.lock`，未记录持锁时长。`home` 只记录受观察的创建、样板文件、移动与移除结果。标准输出与错误列记录字节数。
- 带值的导入选项只使用不可登录的合成占位符，表中用 `@marker` 表示。输入也只标明对应的合成行或空流。`chpasswd -m` 主例使用空流，只能证明原版接受该参数，未执行弱算法。产品禁止新生成弱格式。表中没有凭据内容。
- 原版主用例 47 条退出 0，五条 SELinux 选项因构建未启用而退出 2。另组 52 条全部非零，所查两层文件均未变化。19 个目录选项的主例均返回 0 且外层未变，目标目录缺失时全部失败。`--root` 在缺失目录时统一返回 3，`--prefix` 随命令返回 1、6、10 或 15。缺失目录用例允许至多 30 秒，未把计时器终止作为工具退出码。
- 自检固定摘要、命令与选项拼写、成对覆盖、出口及内外层关系。另核验[迁移与移除的 18 条对照](acct-home.md#迁移与移除的原版对照)。这些观察只覆盖选择的参数、文件和输出长度，不代表逐字节 CLI、真实挂载、权限、语言或产品验收通过。

[子 ID 关闭对照](../../../tests/acct/subid_disabled.tsv)只在以上原版配置增加 `--disable-subordinate-ids`，仍启用 shadowgrp、关闭 SELinux。两次独立启动的 10 项记录逐项一致。脚本要求其 ID、场景和命令与默认构建相同，标准输出为空、标准错误非空，退出 2，未观察到两层文件或家目录变化。该结果只代表本组参数和构建组合。

## 52 项逐项对照

每对结果左侧为主例，右侧为对照输入。[原版输入与观测](../../../tests/acct/option_observations.tsv)记录 104 次执行的命令和结果。HOST 一栏给出相应 C 回放要求的结果，数字为命令适配器给出的状态。家目录交付分步进行，“完成”须通过交付检查和解限，“格式拒绝”须返回 `ACCT_FORMAT` 且不建号。这些场景没有换算为命令退出码。`--comparisons` 生成下表，不执行 C 测试。不带参数运行脚本时核对文档和生成结果。测试执行记录见[联合验证](acct-integration.md)。

32 个适用选项的主例均完成，对照输入均被拒绝。策略拒绝的 10 项和子 ID 的 5 项主例在原版默认构建中均成功。关闭子 ID 后该组 10 条原版输入均退出 2。SELinux 未启用时原版和候选均拒绝五项。拒绝码相同也须核对原因，不表示政策与原版相同。

<!-- option-comparisons:start -->
| 选项 ID | 选项 | 原版主例 / 对照 | HOST 主例 / 对照 | 断言出处 |
| --- | --- | ---: | ---: | --- |
| chage.09 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| chage.10 | `-P, --prefix PREFIX_DIR` | 0 / 15 | 0 / 15 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| chpasswd.02 | `-e, --encrypted` | 0 / 2 | 0 / 2 | [授权导入](../../../tests/acct/archive_import_vectors.c) |
| chpasswd.04 | `-m, --md5` | 0 / 2 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| chpasswd.05 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| chpasswd.06 | `-P, --prefix PREFIX_DIR` | 0 / 1 | 0 / 1 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| gpasswd.04 | `-Q, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| gpasswd.05 | `-r, --remove-password` | 0 / 2 | 0 / 2 | [标记管理](../../../tests/acct/archive_admin_vectors.c) |
| gpasswd.06 | `-R, --restrict` | 0 / 2 | 0 / 2 | [标记管理](../../../tests/acct/archive_admin_vectors.c) |
| groupadd.05 | `-o, --non-unique` | 0 / 2 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| groupadd.06 | `-p, --password PASSWORD` | 0 / 2 | 0 / 2 | [授权导入](../../../tests/acct/archive_import_vectors.c) |
| groupadd.08 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| groupadd.09 | `-P, --prefix PREFIX_DIR` | 0 / 10 | 0 / 10 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| groupdel.01 | `-f, --force` | 0 / 6 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| groupdel.03 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| groupdel.04 | `-P, --prefix PREFIX_DIR` | 0 / 6 | 0 / 6 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| groupmod.05 | `-o, --non-unique` | 0 / 2 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| groupmod.06 | `-p, --password PASSWORD` | 0 / 2 | 0 / 2 | [授权导入](../../../tests/acct/archive_import_vectors.c) |
| groupmod.07 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| groupmod.08 | `-P, --prefix PREFIX_DIR` | 0 / 6 | 0 / 6 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| grpck.03 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| pwck.01 | `--badname` | 0 / 1 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| pwck.05 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| useradd.01 | `--badname` | 0 / 9 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| useradd.08 | `-F, --add-subids-for-system` | 0 / 9 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| useradd.12 | `-k, --skel SKEL_DIR` | 0 / 2 | 完成 / 格式拒绝 | [目录任务](../../../tests/acct/archive_lifecycle_vectors.c) |
| useradd.15 | `-m, --create-home` | 0 / 2 | 完成 / 格式拒绝 | [目录任务](../../../tests/acct/archive_lifecycle_vectors.c) |
| useradd.18 | `-o, --non-unique` | 0 / 2 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| useradd.19 | `-p, --password PASSWORD` | 0 / 2 | 0 / 2 | [授权导入](../../../tests/acct/archive_import_vectors.c) |
| useradd.21 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| useradd.22 | `-P, --prefix PREFIX_DIR` | 0 / 6 | 0 / 6 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| useradd.26 | `-Z, --selinux-user SEUSER` | 2 / 2 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| useradd.27 | `--selinux-range SERANGE` | 2 / 2 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| userdel.01 | `-f, --force` | 0 / 6 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| userdel.03 | `-r, --remove` | 0 / 6 | 完成 / 6 | [目录任务](../../../tests/acct/archive_lifecycle_vectors.c) |
| userdel.04 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| userdel.05 | `-P, --prefix PREFIX_DIR` | 0 / 6 | 0 / 6 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| userdel.06 | `-Z, --selinux-user` | 2 / 2 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| usermod.02 | `-b, --badname` | 0 / 6 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| usermod.10 | `-L, --lock` | 0 / 2 | 0 / 2 | [标记管理](../../../tests/acct/archive_admin_vectors.c) |
| usermod.11 | `-m, --move-home` | 0 / 2 | 完成 / 2 | [目录任务](../../../tests/acct/archive_lifecycle_vectors.c) |
| usermod.12 | `-o, --non-unique` | 0 / 2 | 2 / 2 | [策略拒绝](../../../tests/acct/option_policy_vectors.c) |
| usermod.13 | `-p, --password PASSWORD` | 0 / 2 | 0 / 2 | [授权导入](../../../tests/acct/archive_import_vectors.c) |
| usermod.15 | `-R, --root CHROOT_DIR` | 0 / 3 | 0 / 3 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| usermod.16 | `-P, --prefix PREFIX_DIR` | 0 / 6 | 0 / 6 | [目录选择](../../../tests/acct/archive_path_vectors.c) |
| usermod.19 | `-U, --unlock` | 0 / 2 | 0 / 2 | [标记管理](../../../tests/acct/archive_admin_vectors.c) |
| usermod.20 | `-v, --add-subuids FIRST-LAST` | 0 / 3 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| usermod.21 | `-V, --del-subuids FIRST-LAST` | 0 / 3 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| usermod.22 | `-w, --add-subgids FIRST-LAST` | 0 / 3 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| usermod.23 | `-W, --del-subgids FIRST-LAST` | 0 / 3 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| usermod.24 | `-Z, --selinux-user SEUSER` | 2 / 2 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
| usermod.25 | `--selinux-range SERANGE` | 2 / 2 | 2 / 2 | [配置裁剪](../../../tests/acct/option_policy_vectors.c) |
<!-- option-comparisons:end -->
