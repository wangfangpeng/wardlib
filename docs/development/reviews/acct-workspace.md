# libacct 隔离工作区交付记录

2027-01-01 · [26 项交付与验收差距](acct-workspace-closeout.md) · [产品化任务](../libacct-product-backlog.md) · [设计](../../design/libacct/framework.md) · [证据登记](acct-evidence.md) · [准入表](../templates/libacct-entry.csv)

## 交付边界

按持续开发安排，在 HOST 构建树交付能链接的候选库、命令、操作号和崩溃恢复测试。`WARD_ACCT_PREVIEW` 默认关闭，与早期 `WARD_ACCT_MODEL` 的夹具域独立。模型与候选的同名函数有不同签名。不得混用两种头文件、对象、归档或测试结论。候选不安装，不注册为系统命令，不处理宿主机账号，不能承担系统认证。对照 [SRS](../../requirements_specification.md) 和 [E06](acct-e06.md) 另验正式准入。

**本轮覆盖**　standard 开启 gshadow 时，[139 项固定矩阵](acct-workspace-coverage.md)中 56 项受限账号写入、5 项配置写回、11 项只读、3 项保持原值、1 项定向清除、1 项全域清除、10 项帮助。其余含 47 项一般拒绝、4 项缺参和 1 项空输入。专项测试另覆盖明确指定的候选文件、七条命令的前缀和目录交付。矩阵保留原来的错误前缀样本，不用额外正例替换。不同项的工作量和限制不同，不能据此计算完成百分比。见 [Linux 对照记录](acct-workspace-linux.md)。

## 从源码复现

在仓库根目录执行。每种配置使用新的构建目录，避免跨构建遗留文件。需要 C11 编译器、CMake、CTest、Python 3.9 以上及 pkg-config。命令始终使用带路径的程序名，不修改 PATH。仅在自己新建且为空的 0700 目录使用合成数据。

```sh
build=build/workspace-standard
cmake -S . -B "$build" -DWARD_ACCT_PREVIEW=ON -DCLI_PROFILE=standard \
  -DENABLE_GSHADOW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$build" --parallel 4
ctest --test-dir "$build" -L workspace --output-on-failure
bin="$build/acct/bin"
work=$(mktemp -d "$PWD/$build/demo.XXXXXXXX")
"$bin/acct-init" --workspace "$work"
"$bin/groupadd" --workspace "$work" -g 3301 orchard
"$bin/useradd" --workspace "$work" -g orchard -u 3401 blue
"$bin/acct-preflight" --workspace "$work"
"$bin/acct-fsck" --workspace "$work"
"$bin/acct-events" --workspace "$work"
```

`acct-events` 输出首个未确认事件的 32 位小写十六进制操作号、提交代次、表掩码和变动数。接收端先依据原号去重并落库，成功后执行 `acct-events --workspace DIR --ack ID`。错号和重复的旧号都不能消费下一条消息。`acct-op --workspace DIR ID` 查普通命令，`--legacy ID` 查 `4cf2109` 的旧授权，`--v2 ID` 查 `28e5e2d` 的普通回执。`--failure ID`、`--failure-all ID` 和 `--import ID` 选择独立授权范围。`OLD` 表示原操作未写业务变更，`NEW` 表示提交，`RESERVED` 表示保留。返回未知或中断时保留原号，检查恢复后再查，不能换号盲重发。`acct-fsck` 会执行恢复，不是只读探针。

### 从受限公开接口读取实际状态

仓库含 [C99 示例](../../../examples/libacct-status.c)。下面两种链接方式都只读取当前目录中的公开聚合。演示前先运行上面的初始化和建号命令。路径应指向本次构建生成的库。

```sh
stage="$PWD/$build/acct"
cc -std=c99 -Wall -Wextra -Werror -I"$stage/include" examples/libacct-status.c \
  "$stage/lib/libacct.a" -pthread -o "$stage/demo-static"
cc -std=c11 -Wall -Wextra -Werror -I"$stage/include" examples/libacct-status.c \
  -L"$stage/lib" -lacct -Wl,-rpath,"$stage/lib" -o "$stage/demo-shared"
(cd "$work" && "$stage/demo-static" && "$stage/demo-shared")
```

在本次默认演示中，空工作区不能读取。初始化后得到代次 1、一个账号和一个组。建组及建号后，四种 C99/C11 与静动态组合均得到 `epoch=7 accounts=2 group_rows=2`。代次取自本轮操作序列，调用方不可假设每次命令只增长一。

## 接口与数据

- [公开头](../../../include/ward/acct.h) 保留 PRE-03 的 19 个签名，另有 `acct_workspace_status`。外部 C99/C11 客户端可直接借用已初始化私有目录描述符读取聚合。域配置、授权、请求和失败事件由受信执行端铸造。普通消费者无权自行构造。未冻结 ABI，静态内部对象不构成额外承诺。
- 当前进程的调用线程拥有域、视图与计划。关闭前释放子对象，写入消费计划。每次独立打开目录并使用非阻塞共享或排他锁，重新检查目录身份、所有者、文件类型、权限、链接数、标记和代次。只读请求遇到未恢复的提交决定会拒绝读取。竞争可能返回忙或同代冲突。
- 固定工作区包括 `passwd`、`shadow`、`group`、可选 `gshadow`、同代备份及私有元数据。初始化只生成禁止登录的合成 root。一个工作区绑定目录设备号、inode、随机域号和 gshadow 形态。不能把复制目录当作可用备份。文件变更仅由协作写者进行。禁止向系统目录导入、创建特权位或在真实账号文件上演练。
- [分行组表](../../../src/libacct/api_groups.c) 依据 `MAX_MEMBERS_PER_GROUP` 配置按成员顺序分行，0 或未设保持单行，1～64 在实际更改组表时生效。只合并相邻同名同号、前缀一致且无重复成员的规范分行，`gshadow` 保留一个逻辑行。组表及同代备份为相同物理布局，`group_rows` 返回物理行数。元数据在分行时使用 v3 记录宽度，未分行的 v2 状态可继续读写。变更配置不会触发重排。候选复验、回执写入及恢复使用已提交宽度。另见[字节边界](../../../tests/acct_cli/group_pages.c)、[进程检查](../../../tests/acct_cli/split_groups.py)与[中断恢复](../../../tests/acct_cli/split_restart.c)，两种保护表配置各验证 11 处中断及一项待装文件损坏。
- 既有稳定身份与历史按所有者绑定。普通业务最多 16 步，每表 64 行，每表 128 KiB。最多 1,024 个普通回执、64 个计数回执、64 个通知接收者。命令固定一个模拟接收者，普通回执保留至少一天。未确认的事件占用槽位。状态帧上限 1 MiB，显式小端编码，长度或校验失败时拒绝服务。内部校验仅检测偶发损坏，尚无面向可信外部基准的防回滚或认证机制。
- [提交协议](../../../src/libacct/api_disk.c) 先写入并同步暂存文件，再发布决定，决策前重验主表、备份和状态。已发布的决定先同步目录，再校验全部新旧文件并逐一替换。确认提交代次和回执后移除决定。决定前终止保留旧代，决定后只可完成原操作。初始化中断、主备同时损坏或未知文件状态不得自动推测修复。
- [落盘错误](../../../tests/acct_cli/io_faults.c) 在独立测试对象替换写入、同步和重命名调用。候选库和命令没有运行时注入开关。回执或决定文件替换报 `EIO` 时返回 `ACCT_UNKNOWN`，即使当时无法确定替换是否已经生效。业务提交沿用原号恢复查询。若发号尚未取得结果，须保留原请求、授权范围和身份。投递确认重复使用原接收者与事件号。不得将未确认写入直接当作未提交。
- [计数](../../../src/libacct/api_failure.c) 在同一状态文件内按独立事件号结算，standard 分开验证列举、定向清除和全域清除。`faillock --reset` 的单独权限绑定当次完整计数表，受理后若有变化或未结事件即拒绝。有效清除只写一次元数据，代次和通知各增加一次，保留管理锁、原账号表与历史。没有可清除的记录时回执为 OLD。core 不提供域管理。`faillock` 和 `acct-status` 共同复核工作区内固定配置，逻辑选择器仅接受 `/etc/ward/faillock`（可带末尾斜线）和 `/etc/security/faillock.conf`。配置只校验与合成策略的一致性，不能授予权限。见[授权与重启回归](../../../tests/acct_cli/all_failures.c)及[命令检查](../../../tests/acct_cli/fail_admin.py)。CLI 使用单次合成启动与宿主时钟。临时模式的重启行为用受信时钟样本驱动。设备的临时目录、持久分区、失时上限及真实启动次序待验。
- [核验](../../../src/libacct/api_secret.c) 只向已绑定的受信提供方传入一项。拒绝禁用、无效及能力缺失情形，回调前后复核当前代次和授权。终态由调用方另行裁决。[编码导入](../../../src/libacct/api_import.c) 限首次写入、无历史、无管理标记的合成非 root 行。每项必须有独立授权和审计。内置命令没有批准例外或真实提供方，拒绝导入。只有[回调测试](../../../tests/acct_cli/provider.c)使用脚本化结论。没有据此确认强度、证明算法互通或批准迁移。
- [家目录](../../../src/libacct/api_home.c) 只处理私有根下的合成普通账号。预建同设备、本人所有且权限 0700 的 `home`、`etc` 与选中模板。目标限定 `/home/单个名称`，模板限定 `/etc/单个名称`。[复制器](../../../src/libacct/api_tree.c) 支持 64 项、8 层、总计 1 MiB 的目录和普通文件，禁止链接、跨挂载、特殊文件与占用已有目标。新目录默认 0700，显式 HOME_MODE 优先于 UMASK，要求属主可读写执行，拒绝其他写权限和特殊位。子项保留允许的模式与内容，属主仍为运行夹具的用户。决定记录绑定稳定身份、父目录及树摘要。重放不覆盖发生碰撞的目录，决定前已有可信准备记录的非空副本以 inode 命名隔离，无准备记录的残留须人工核实。
- [托管目录](../../../src/libacct/api_managed.c) 从首次交付开始记录身份序号、原操作号、树信息、路径与根 inode。仅允许 `usermod -m -d /home/新名称 用户` 对未变化的托管树做同卷移动。`userdel -r 用户` 将同一目录移到工作区根下的 `.acct.retired.操作号`，保留内容，不清除历史，不递归删除。普通改字段或删账号解除绑定并保留原目录，重用同名或 UID 不取得旧树。V1 和 V2 留下的旧目录没有托管证明，重放旧决定也不自动授予托管权。
- [只读清单](../../../tests/acct_cli/inventory.py) 用 `acct-fsck --workspace DIR --homes` 复核托管和隔离树。正常时标准输出为代次及 active、retired、unmatched 计数。存在无法确认的对象时返回 2，摘要改走标准错误。打不开或需要先恢复时返回 1。不打印路径、不修复、不创建回执。不带 `--homes` 的常规检查仍会执行恢复。
- [创建期限](../../../tests/acct_cli/age_keys.py) 支持普通 `useradd` 在单次调用中使用 `-K` 或 `--key` 覆盖 `PASS_MIN_DAYS`、`PASS_MAX_DAYS` 和 `PASS_WARN_AGE`。按本次全部覆盖值验证最短及最长天数。0 为显式值，三项均以 -1 表示清空。`-K` 期限支持带正号、八进制及十六进制整数，每次校验后同键取末值。系统建号及只读 `-D` 只校验，不应用期限。配置文件解析和原有重复键限制不变。未变更既有账号或配置文件。与原版的差异按[逐项对照](../../../tests/acct_cli/age_keys_4143.tsv)登记。
- [系统组独立授权](../../../src/libacct/api_force.c) 仅供私有执行端。普通命令继续拒绝 `groupadd -r -f`。受信监控端需要单独绑定域、服务、会话、授权号和 995～999 内的有效子区间，校验保留号与探测、行数预算。在写入前用快照重新选号。同名成功不留写回执。见[56 项向量与撤权测试](../../../tests/acct_cli/system_force.c)。
- [本人期限查询](../../../src/libacct/api_self.c) 仅在私有受信执行器接受 `chage -l` 及日期显示选项。监控端提供当前稳定身份，查询前后复核域、账号代次、UID、会话和有效授权。只返回本人六个期限字段，不授予管理视图。另测[撤权、改名与同名重建](../../../tests/acct_cli/self_age.c)。
- [登录记录例外](../../../tests/acct_cli/no_log.c) 的 `useradd -l` 和 `--no-log-init` 需要另行授权，绑定工作区、会话、服务和授权号。仅限显式 `default/useradd` 且不创建邮箱的普通建号。限制同时适用于计划与配置复验。普通命令和指定前缀不能选用。合成目录不会写宿主登录记录。
- [组命令诊断](../../../tests/acct_cli/group_diagnostics.py) 对照 12 条组合、21 条普通错误和 8 条路径限制。普通组命令仅在同代配置与授权复核后显示已校验的请求参数，保留第三方名称、指定前缀、受限入口及非法输入的通用诊断。21 条中退出码与原版相同 20 条，错误输出逐字相同 12 条。选项组合按已决范围接受 3 条，其余 9 条拒绝并核对工作区未变。
- [普通成员命令](../../../src/libacct/cli/parse.c) 在校验目标组与构建限制后，按同代账号索引核对 `gpasswd -a/-d/-M/-A` 的成员。未知账号返回 3，不发号、不创建取消回执。一般入口的 `-a` 和 `-d` 确认提交后才输出成员和组名。空列表仍可清空。已知用户与组之间的业务冲突保留计划环节复验。
- [成员委托](../../../src/libacct/api_delegate.c) 只在 standard 且有 gshadow 时启用。受信监控端指定一次操作的域、代次、组、成员及管理员身份，只接受 `gpasswd -a` 或 `-d`。普通用户不能通过参数自授管理员资格。复核当前管理员名单，成员变更须与保护表同步。见[委托测试](../../../tests/acct_cli/delegate.c)。
- [投递](../../../src/libacct/api_delivery.c) 只在已提交后向指定接收者调用一次受信回调，期间释放存储锁。回调须将本地效果与去重标记一起持久化，成功后发送端按原事件确认。恢复时可能再次投递同一事件。[两接收者测试](../../../tests/acct_cli/delivery.c)以创建独立目录表示一次本地效果，键包含域、操作号、提交代次和接收者。覆盖模拟容量不足、错域、授权撤销、接收端落盘前后及确认阶段三个中断点。该夹具没有接入真实业务后端。
- [建号默认值](../../../src/libacct/user_defaults.c) 查询显示 `USRSKEL`，缺键或空值显示 `/usr/etc/skel`。[CLI 显式编辑](../../../tests/acct_cli/secondary.py)时，若原九键齐全、没有未知项、缺少此键且确认私有域内第二模板不存在，则补写 `USRSKEL=/usr/etc/skel`。同值编辑仅在九键源文件已有末尾换行时适用。保留既有行和注释。只有该规范行且已核实第二模板缺失时才允许按单模板建家。空值、自定义值、目录存在或状态无法确认时均拒绝，即使另给 `-k`。仅建账号元数据可使用 `-M`。
- [用法与诊断](acct-cli-observations.md) 将参数错误的原因与帮助分开核对。非导入 `chpasswd` 在有效工作区、已验证选项和零字节 EOF 下无操作成功。缺少分隔符的行只报行号。组口令交互与明文批量设置仍未提供。
- [只读检查](../../../tests/acct_cli/read_checks.py) 在 standard 下允许 `pwck` 和 `grpck` 无参数核对本域。显式候选仍限 `-r` 和固定文件组合。按首错提供已知表、行、列及错误种类，隐藏原记录。活动主表损坏时只在元数据、同代备份、其他表和配置可核验、授权和错误位置重复确认后返回 2。无损坏修复或自动替换权限。
- [配置](../../../src/libacct/api_settings.c) 在快照和提交时复核 `login.defs`、`default/useradd`、目录及组索引。建号可使用配置的号段、期限和主组。显式配置文件下创建账号须禁用当前没有提供方的邮箱与登录记录副作用。变更只作用于后续建号，不改变既有账号的失败计数策略。
- [逐键回归](../../../tests/acct_cli/settings.py) 把读取、只校验、取值生效、拒绝和允许编辑分列在 [92 项清单](acct-workspace-settings.csv)。原版 79 个配置键中 16 个影响本次目标行为，3 个只校验、60 个当前拒绝。额外核对一个产品扩展、一个别名、一个未知键样例和十项用户默认配置。
- [配置写回](../../../src/libacct/api_config_io.c) 须预建 0700 的 `default`，源与备份需同属主、0600、单链接，最多 65,535 字节。允许修改 HOME、EXPIRE、INACTIVE、GROUP、SHELL。保留无关行和注释。真实变更先交付前版 `useradd-`，再交付 `useradd` 和新状态，表掩码为 32，原账号表与同代备份保持原 inode。[同值补行](acct-pre05-r17.md)属于文件变更。最终字节完全相同则不轮换备份。非协作写入可能使恢复停在原决定，须保留现场。
- [交互期限](../../../src/libacct/cli/interactive.c) 支持 `chage NAME` 的六项输入。空行沿用当前值，输入不完整或并发变更时不会用旧答案覆盖现值。
- [前缀](../../../tests/acct_cli/prefix.py) 用 `--workspace OUTER -P /image`、`--prefix /image` 或 `--prefix=/image` 指向预建且独立初始化的 `OUTER/image/etc`。只支持 groupadd、groupmod、groupdel、useradd、usermod、userdel、chage。外层也须为有效工作区。仅固定值可选中内层。`groupadd` 前置单段相对名、后接一个合法新组名的情形返回 3，不访问该路径。前缀下不交付家目录，无真实切根或宿主账号操作。
- [候选表检查](../../../tests/acct_cli/candidate.py) 在 standard 接受 `pwck -r candidate/passwd candidate/shadow` 或 `grpck -r candidate/group candidate/gshadow`。关闭 gshadow 时仅传 candidate/group。目录 0700，主表 0644，保护表 0600。只在工作区内读取本人所有的常规单链接文件，与另一对活动表做交叉核对。格式问题只报表名、行、字段与检查编号，静默选项不隐藏错误。不会分配操作号、修复、排序或导入候选文件。
- [联合预检](../../../tests/acct_cli/preflight.py) 以 `acct-preflight --workspace DIR --candidate` 同时读取同一工作区 `candidate/` 下的 passwd、shadow、group 及启用时的 gshadow。只允许这组文件，目录和模式要求同上。使用当前域的身份映射、历史与配置，不接受外来身份或历史。输出前[重验目录、文件和代次](../../../tests/acct_cli/preflight_files.c)，并检查[回调期间的变更、授权和有效期](../../../tests/acct_cli/candidate_recheck.c)。预检不导入数据。语法错误退出 2，无法取得一致盘点时退出 1 且不输出计数。成功盘点输出以 `source=candidate` 开头的聚合结果，存在阻断项或不支持的历史格式时仍退出 1。省略 `--candidate` 时只盘点当前工作区。
- [状态查询](../../../src/libacct/cli/status.c) 用 `acct-status --workspace DIR NAME` 按 UTC 日、合成类别、管理限制及失败计数显示生命周期。预检命令将 SM3 和 SHA-512 作为拟议迁移格式，不能据此认定平台提供方已支持。
- [管道测试](../../../tests/acct_cli/channel.c) 在两个普通进程间调用[非阻塞适配](../../../src/libacct/api_channel.c)和已有执行端模型。检查真实管道、文件描述符约束、单调时限、短读、提前关闭、尾随内容、重放及撤权。只传固定合成标记，没有安装特权辅助程序或启用服务代验。

## 回归记录

2027-01-01，Darwin arm64，Apple Clang 21.0.0，CMake/CTest 4.5.1，Python 3.9.6。复用已有开发环境。各目录的测试有重叠，分别记录。使用 `ctest --test-dir BUILD --output-on-failure`，仅候选时加 `-L workspace`。静态单独构建须同时关闭 `ENABLE_PAM_DLOPEN`。

| 构建 | 命令与表 | 实测范围 |
| --- | --- | --- |
| 默认关闭 | core，gshadow 关 | 43/43，包含拒绝错误组合与无安装检查 |
| 候选、模型和 DEV08 同启 | standard，gshadow 开 | 498/498，含 57 个候选测试组，保留既有阶段一与账号模型回归 |
| 候选单开，静态及动态 | standard，gshadow 开 | 100/100，含 57 个候选测试组及 43 个工程检查 |
| ASan，仅静态 | core，gshadow 关 | 候选测试组 41/41 |
| UBSan，仅动态 | standard，gshadow 关 | 候选测试组 43/43 |
| TSan，静态和动态 | core，gshadow 开 | 候选测试组 41/41 |

R17 在 R16 的组命令、组双流、期限显示、退出分支和第二模板基础上，加入家目录、账号选项和[全量关联](acct-option-pairs.md)三组。各档位按适用范围启用。使用四种档位组合重建并生成 4 × 139 行矩阵，standard 开启 gshadow 时通过 10 组重点复测，其余三种组合各通过 9 组。clang-tidy 和 cppcheck 对本轮所选命令、家目录、受托组、配置和管理对象通过。全树静态构建仍有既有测试夹具告警，涉及 `tests/acct/api.c` 与 `image.h`，未作为全树通过。

[Linux 客体](acct-workspace-linux.md)以同一份 186 个输入文件清单复验。每轮重新为 146 个样例创建工作区，退出、双流、适用的文件变化集合或计数状态变化与 HOST 预览一致。两轮使用同一组命令，不重复计数。与上游的差异分列在 [R15 逐项记录](acct-pre05-deltas.csv)、[R16 退出分支](acct-branch-pairs.md)和 [R17 变更](acct-pre05-r17.md)。

首轮 TSan 的系统号段测试在 90 秒超时。为带检测器的多进程测试单独设置 300 秒上限，保留进程数及原有断言，重跑通过。

[并发用例](../../../tests/acct_cli/parallel.c) 在同一代次准备 16 个独立计划，实测一个提交，随后 1,024 次读取一致。该结果不能替代设备性能测试。[容量用例](../../../tests/acct_cli/capacity.c) 用私有夹具预填 1,023 张在期预留，再通过实际接口走第 1,024 槽、容量耗尽、64 个接收者、到期与回收。没有把预填写成 1,023 次业务提交。

[进程中断](../../../tests/acct_cli/restart.c) 在两种 gshadow 配置各测 13 个普通中断、2 个坏记录及 8 个空树交付场景。另有[计数中断](../../../tests/acct/api_fail_restart.c)覆盖 18 组退出与双重恢复。只在专用测试对象启用中断钩子。测试不切断设备供电。Linux 使用隔离内存客体里的 GCC 12.2.0 和 glibc 2.36，复用 shadow 4.14.3 原始记录。目标 glibc 2.34 及自研平台尚未实测。

[受管目录回放](../../../tests/acct_cli/managed.c) 覆盖移动与隔离操作在决定前、决定后、安装前后的中断、二次重放、冲突与元数据损坏。[容量专项](../../../tests/acct_cli/retention.py) 同时保留 63 个活动用户目录与 64 个隔离目录。第 65 次隔离拒绝，原账号、树与已隔离内容不变，仍能移动现有受管目录。同一工作区以 64 个身份联合预检，主表倒序后分别填至 131071、131072、131073 字节，再回到 131072 字节。超限或增加第 65 个身份均拒绝，核对主表、备份与回执的 inode 及内容不变。

[配置中断](../../../tests/acct_cli/configuration.c) 在两种 gshadow 配置各覆盖十个中断位置、四处损坏与六类计划条件。按原操作号重开时验证两次恢复、通知、前版备份和主表 inode。旧格式兼容同时覆盖 V1 决定与 PREPARED、已交付和未交付目录。未封存的暂存文件没有可复核依据，恢复会保留现场并停止，不会擅自删除。

[异常写入](../../../tests/acct_cli/io_faults.c)在两种保护表配置下各测 21 个业务提交、8 个发号和 8 个确认场景，共 74 例。包括短写、零进展、部分写后空间不足、系统调用中断、只读文件系统、文件与目录同步失败，以及重命名生效前后报告相同错误。逐案两次重开，核对代次、主表和备份、回执、通知及重复确认。该测试不模拟设备断电或底层介质损坏。

[通知生命周期](../../../tests/acct_cli/delivery.c)按 15 个请求核对建组、建删账号、首次合成导入、改名、进出组、锁定、解锁和同名重建。13 个事件按原号重投，接收方逐一核对已有标记，未重复执行业务操作。主组删除冲突和重复锁定不产生新事件。收件方在独立工作区运行，未绑定真实服务。

[反例清单](acct-workspace-rejections.csv)按 139 个编号核对，standard 每种构建检查 139 次拒绝，core 每种检查 117 次拒绝和 22 次工具缺席。另行检查预验拒绝与计划阶段业务冲突的副作用。正向观测和反例不能合并计算兼容率。

## 原版命令回放

[R15 的 64 项明细](acct-pre05-pairs.csv)给出各编号的样例、所比字段和差异原因。R17 已消除[历史 55 条逐例差异](acct-pre05-deltas.csv)中的一条，剩余 54 条分属 40 个编号。[复算方法](acct-pre05-r17.md)保留两个版本的证据。原版观测包括 [119 次 shadow 回放](acct-shadow-pairs.md)和 [13 次 faillock 回放](acct-pam-pairs.md)。另测[组分片](acct-split-oracle.md)、[改名次序](acct-order-oracle.md)及[目录操作的流摘要](acct-home-streams.md)。[目录失败回归](../../../tests/acct_cli/home_diagnostics.py)区分父目录缺失或不可用、模板缺失和目标占用。单层准备失败须确认取消和代次，受限多层父路径在授权视图中只读复验、未发号即拒绝，均返回 12。详见[家目录 88 条](acct-home-pairs.md)。其他失败保留通用提示，不披露路径。

## 后续验收

独立核实每一项准入证据。保留 B2 的两条路径和 IPMI 关闭决定。不依据 HOST 合成时钟、表容量和默认权限代填设备参数。目标自研 C 库、NSS 与系统锁、生产策略和凭据提供方、特权辅助程序、真实家目录及其补偿、持久存储完整性、硬件掉电、时延与差异签署分别跟踪。
