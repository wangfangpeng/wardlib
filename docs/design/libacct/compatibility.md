# libacct 功能与兼容规格 v0.1

依据 [SRS v1.7 §3.2、§4、§8、§9](../../requirements_specification.md) 和[已选 01～07](../../architecture_decisions.md)。初版定义验收对象。后续已在[隔离 Linux](../../development/reviews/acct-shadow-groups.md)运行三条原版组命令，设备及完整差分待验。对照 [shadow 4.14.3 发布页](https://github.com/shadow-maint/shadow/releases/tag/4.14.3)与[固定版本的公开手册目录](https://github.com/shadow-maint/shadow/tree/eae0b027962c6a6013ff693eeb6db86d81c6f4f6/man)。按 IP-01 只取英文 man 输入和配置说明，逐文件核对 Git 对象标识，不读取实现。覆盖范围为此目录公开说明的接口，编译结果、未列选项与发行版补丁须在隔离 Linux 和目标镜像补查。

## 盘点与判定

- [命令矩阵](commands.tsv)有 34 篇命令手册、38 个入口、262 行。每条 `.00` 是命令、位置参数和默认行为，另 224 行按选项组或模式编号。短名与长名分别验证，编号固定，后续只追加。`condition` 仅标记选项条目的显式构建条件、特殊来源和 `-D` 上下文。破折号表示未提取到条目条件，段落级别的 PAM、TCB、子 ID、SELinux 等仍须查构建。形参用助记词表示，方括号和必选性以对应手册及实测为准。
- [配置矩阵](settings.tsv)有 67 份配置片段、79 个键。列出类型、配置片段的直接构建条件与各命令手册引入的配置组，含同组键。引用不证明每种构建实际读取。其余 12 篇为下文数据或 C 库接口。两表均以同一提交的原文链接溯源。
- P0-2 覆盖阶段二 8 个核心工具，P0-3 覆盖阶段三 3 个 PAM 工具。另有非 shadow 的 P0 运维入口。P1 标准组合含 4 个 shadow 工具及完整 faillock，其中 P1-2 的 gpasswd 在阶段二按非 PAM 路径交付，lastlog 受登录记录开关约束。P2 共 10 个入口，逐项选配。OUT 13 个仅盘点，上线前按 CMP-04 核实调用清单。配置档不能自动豁免差异。
- 每个纳入入口的每一行至少有正、负两个向量。基线模式测默认、缺失或多余操作数。选项测有效值与缺值、越界、未知值、冲突或越权，布尔项测组合、重复和拒绝。另测帮助、未知选项、空输入、非交互、取消、语言、目标已存在或消失。选项被裁剪时应有明确诊断。帮助、用法错误与只读查询均不得变更业务状态。
- 证据键为 `case_id × 来源版本和构建特性 × 调用身份 × 夹具 × 预期分支`。两端使用独立的一次性合成镜像，在 C locale 固定时区、日期、默认值、文件初态、TTY 与输入。比较退出或信号、标准输出和错误逐字节、提示与交互次序、文件增删和字段、属主权限、备份、目录及日志。仅归一化明确登记的变动字段，如时间、临时路径、PID 和 TTY 的受控映射，映射须保持对象间关系。随机盐和结果由平台在合成夹具内验格式、参数与验证结果，不要求两次生成逐字相同。非 C 语言按批准译表核验消息编号、插值、交互顺序及原始输出。受保护值仅在隔离进程核对结果，不导出原文、哈希或敏感参数。设备组合另测真实语言与脚本。未知值标待测，绝不由通用退出码代填。
- 先建立原版结果，再由测试独立复核差异、列影响及替代路径，按 CMP-05 由产品负责人在正式验收前逐项批准。安全增强同样登记。[AG-01 已选 A](../../architecture_decisions.md)，启用 gshadow 时要求两表成员一致，旧数据不一致须阻断迁入并报告。仍须按设备构建复核，未授予验收例外。阶段二工具的无 PAM 构建和阶段三标准构建各保留一份结果。

## 命令行为

以下每行与同名矩阵条目联合使用。列出的数字来自对应手册的退出段，0 一般为成功。未列表示需查原版，不能解释为任意非零均可。

| 入口和操作数 | 成功路径与副作用 | 关键反例和退出码 |
| --- | --- | --- |
| useradd LOGIN 或 -D | UID、主组与附加组、同名组、系统号段、注释、期限、登录程序、受保护记录及默认锁标记。按开关核对家目录、模板、邮箱、登录记录、子 ID、标签和前后脚本。-D 单独列默认值，带参数时只更改默认配置 | -m/-M、-U/-N、-k 缺 -m、-o 缺 -u，缺组、重名和目录失败。0/1/2/3/4/6/9/10/12/14 |
| userdel LOGIN | 清理账号、成员与可删除私组，-r 另查家目录与邮箱。检查活动会话、强制选项、异主残留、外部文件留存和钩子 | 账号缺失、在线、主组仍在用及不可删目录。0/1/2/6/8/10/12 |
| usermod LOGIN | 改名、UID、主组、更换附加组或 -a/-r 联合 -G、家目录与 -m 搬移、锁标志、期限、子 ID 增删、标签。核对 UID 变更后的目录和邮箱归属 | -m 缺 -d、互斥锁操作、活动进程、旧名称引用、目录跨卷。手册选项表未列 -h，实测补齐 |
| groupadd GROUP | 普通或系统 GID、初始成员、组口令、可选 gshadow。-f 测同名成功与指定 GID 冲突时重选 | -o 缺 -g、重名、重复号、成员不存在。0/2/3/4/9/10 |
| groupmod GROUP | 改名、GID、主组引用、密码、-U 替换或 -a 追加成员，核查同组文件归属边界 | 手册将 -a 的形参标作 GID。原版 m01～05、m21～22 证实 -a 无值，与 -U 联用追加。0/2/3/4/6/9/10/11/12/13 |
| groupdel GROUP | 删组及对应保护记录。单测 -f 与主组冲突，产品不允许产生悬空必需引用 | 组不存在、仍被用作主组、写失败。0/2/6/8/10 |
| chage LOGIN | 无字段时交互，-l 只读列出，-i 核对 ISO 日期。逐项核对 shadow 第 3～8 字段、绝对日、清空、0、-1 和闰日 | 本人查询与越权修改、缺 shadow、非法日期。0/1/2/15 |
| chpasswd 标准输入 | 每行用户名和新值，区分下表模式，检查行号、空行、缺分隔符、最后一行无换行及三人批次第二项失败 | -e/-c 互斥，-s 与算法关系、-m 及不支持方法、重复用户、超限和中断均单测 |
| passwd [LOGIN] | 交互和 -k 走 PAM。-l/-u/-d/-e/-n/-x/-w/-i 直接写并审计。-S 输出用户名、状态、上次改密日、最短、最长、提醒、宽限七字段，-a 与 -S 联测。-q 静默和 -r 仓库另测 | -d 保留账号，核验空口令许可与 FR-I-05 的 B6 撤销或拒绝分支，失败不写。-S 不改账号、历史、锁定或代次，无变更审计，查询审计单独配置。0/1/2/3/4/5/6 |
| login [USER] [ENV…] | PAM 会话、终端、环境、工作目录、登录程序、首次 utmp 及启用的其他记录 | -f 预认证需用户名，-f/-h/-r 限 root，-r 与 -h/-f 分支分开，-p 保留环境仍须过滤。拒绝、过期和会话中断检查清理 |
| su [USER] [ARGS…] | 目标默认 root，登录环境、保留环境、指定程序或命令，PAM 会话和子进程结果传递 | -- 后在用户名前仍识别单个 -。子进程原值、信号加 128、强制终止 255。自身帮助 0、系统或认证错误 1，手册列 126 未找到、127 不可执行，需实测 |
| gpasswd GROUP | 非 PAM。交互组口令、增删成员、替换成员和管理员，-r 清空、-R 限制，切根是 -Q | 非管理员、重复成员、互斥项与 -A/-M 组合，gshadow 关闭时验证受限行为 |
| pwck / grpck [主文件 [保护文件]] | 结构、唯一性、用户组引用、排序、交互修复。只读与静默分测，任何修复经唯一写者 | 损坏、锁忙、读写失败。pwck 0～6，grpck 0～5 |
| lastlog | 按用户名、号段、天数筛选，区分未登录，设置与清除单列 | 超大稀疏 UID、缺记录、越权写。与 pam_lastlog 模块分验 |

### useradd 家目录对照

按 [AH-04 方案 A](../../architecture_decisions.md)，建号时先校验两个配置来源。HOME、SKEL 在 useradd 默认文件中重复，或 CREATE_HOME、UMASK、HOME_MODE 在 login.defs 中重复，均须报告来源、键和两个行号并停止。相同值、显式覆盖或不创建目录也适用。原版接受的 [c01～16](../../../tests/acct/home_overrides.tsv) 逐项登记为迁移差异。配置整理后独立检查目录和模板。

[AH-01、AH-02 均选 A](../../architecture_decisions.md)。要求创建时，遇目标存在或模板缺失，提交前拒绝，退出 12，账号和目标保持原状。与[原版观测](../../development/reviews/acct-home.md)比较，h14、h15、h24～26 核对占用，h12、h21、h22 核对模板缺失。h13 原版采用末项，HOST 在读取配置时已因重复 SKEL 拒绝，单列 AH-04。h26 退出码相同但原版写入了账号行，仍是差异。h23 的模板存在且为空，允许准备。其余场景按 [AH-03](../../development/compatibility.md) 实测。按操作号区分拒绝、已提交待补偿和未知，不得直接依据退出码重发请求。

### 跨入口契约

| 分支 | 产品判据 |
| --- | --- |
| 路径 | 所有列有 -P 的命令验证前缀，-R 仅按各自意义解析。chage、chpasswd、passwd 按 AT-21 对照双目录。-P 不切根、账号文件在目标，PAM 认证用宿主配置，不作 NIS/LDAP 校验。--root 只接受绝对目录，--prefix 无 SELinux 支持。-R 切根并使用目标配置。验证配置来源、挂载、权限和写集合。无回退宿主写入。拒绝原版允许的路径须登记 |
| 批量 | 标准 PAM 默认逐人，第二人失败仍执行第三人并汇总非零。阶段二非 PAM 默认、阶段二和三显式 -c SHA512/SHA256 或扩展 SM3 逐项检查全部通道、质量与历史，重复目标或任一失败整批不写。增强检查与扩展单列差异 |
| 导入 | chpasswd -e、useradd/usermod -p 限授权和支持格式，无法判断原文时明示且审计。要求明文、历史不可验又无获批例外、启用 IPMI 的受管对象均拒绝。批次整批拒绝。与上线前存量原样迁移分别验收。groupadd/groupmod -p 为预计算组口令，限授权管理员、受支持格式与可用组保护后端，拒绝弱格式新写、明文推断和部分更新。与原版分歧逐项登记 |
| 受限行为 | MD5、DES、NONE 等禁止新生成，配置或参数不能降级。非唯一 ID、名称例外、强制删除、外部钩子、仓库选择、标签和子 ID 先核实镜像能力与安全约束，不能满足时拒绝并登记。禁止静默忽略。passwd --stdin、util-linux login 专有参数、su -w/-P、其他补丁按来源另建 CMP-04 项 |
| D02 | 独立对照 [Linux-PAM 1.5.3 faillock](https://github.com/linux-pam/linux-pam/blob/v1.5.3/modules/pam_faillock/faillock.8.xml)。core 仅授权 `--user NAME` 查询和加 `--reset` 定向清除。临时、持久、永久失败锁均覆盖，保留其他限制。完整工具另测全体查询、全体重置、`--dir` 与 `--conf`，受同域配置和授权约束。比较显示列、错误、退出和审计，磁盘记录为本项目新格式 |

### 可选和范围外

- P2 的 chfn/chsh 分测本人和管理者更新 GECOS 各项、可用 shell 与权限。expiry 测检查、强制更新。vipw/vigr 以副本编辑，取消不写，提交时重验。newgrp/sg 测切换组、登录环境、命令与退出，sg 的 -c 可省略。newusers 用七字段输入，分别记录新增、覆盖、目录、失败范围与 PAM 差别。newuidmap/newgidmap 验 PID 或描述符形式、映射三元组、区间越界和委派来源。仅在选配并核实对应能力后承诺。
- OUT 包括 chgpasswd 组批量口令、faillog 旧统计、getsubids 从属号查询、groupmems 成员管理、groups 和 id 查询、logoutd 定时退出、nologin 拒绝登录、pwconv/pwunconv 与 grpconv/grpunconv 四个转换入口、sulogin 维护登录。不能用 faillog 替代 D02，也不能用 sulogin 代替独立维护流程。

## 文件、配置与 C 接口

| 公开文档 | 对照内容 |
| --- | --- |
| [passwd(5)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/passwd.5.xml)、[shadow(5)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/shadow.5.xml)、[gshadow(5)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/gshadow.5.xml) | 7、9、4 字段，另按 SRS 校验 group 四字段。验证空字段、保留位、锁标记、失效日期、组管理员与成员、交叉引用和 NSS 稳态一致 |
| [shadow(3)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/shadow.3.xml) | getspnam/getspent、setspent/endspent、fgetspent/sgetspent/putspent 与 lckpwdf/ulckpwdf 对照 C 库职责。按 LIBC-NSS 补重入接口的未命中、权限、缓冲不足与并发。libacct 不导出同名替身 |
| [login.defs(5)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/login.defs.5.xml) | 逐键覆盖缺省、显式、重复、非法、越界与构建条件。UID/GID 与系统号段、私组、拆分组、模板权限、家目录和邮箱按命令比对。有效期默认仅作用于创建，既存账号独立。核对 /etc/default/useradd、命令行和 -K 覆盖。SM3_CRYPT_ROUNDS 属产品扩展 |
| subuid(5)、subgid(5) | 名称或数字标识、起始号、数量和多区间，分别核实文件或外部委派后端，避免与本地 UID 混用 |
| faillog(5)、limits(5)、login.access(5)、porttime(5)、suauth(5) | 旧失败日志、资源限制、来源、时段、切换身份规则做迁移识别。逐个查是否被启用，禁止当作同名 PAM 策略自动转换 |

**补查项。** 按 SRS §4.2 必须支持 UID/GID 的 MIN/MAX、SYS_UID_MIN/MAX、PASS_MAX_DAYS、PASS_MIN_DAYS、PASS_WARN_AGE、ENCRYPT_METHOD 含 SM3、SHA_CRYPT_MIN/MAX_ROUNDS、SM3_CRYPT_ROUNDS、UMASK、CREATE_HOME、USERGROUPS_ENAB。未知 login.defs 字段忽略并告警。/etc/default/useradd 单列 -D 可改的 HOME、EXPIRE、INACTIVE、GROUP、SHELL 和另读的 GROUPS、SKEL、LOG_INIT、CREATE_MAIL_SPOOL。login.defs(5) 为无 PAM login 另列 LASTLOG_UID_MAX，TCB_SYMLINK 和 TCB_SYMLINKS 拼写须核实。groupadd/groupmod 的 -U 说明提到未独立列出的 -N，无 PAM 原版 f13、m29、m39 均以 2 拒绝 -N。其他构建仍须复验。

## 项目专项验收矩阵

下表也使用 case_id 作为证据键。命令差分以外的项目行为用状态与授权断言验收。项目专有的恢复日志、身份与失败记录不与上游逐字节比较。

| case_id | 范围 | 通过和拒绝判据 | 证据 |
| --- | --- | --- | --- |
| AC01 | FR-A-01 四表 | 唯一写者与 NSS 稳态一致，多文件版本不一致不可作安全判断 | AT-01/14 |
| AC02 | FR-A-02 互斥 | 线程与进程共用固定锁序，15 秒超时无部分更新，遗留事务先恢复 | AT-01/08 |
| AC03 | FR-A-03 替换 | 在写入和文件或目录同步各点中断，标记前不动旧目标和备份 | AT-01 |
| AC04 | FR-A-04 acct-fsck | 开机和运行期复验，破坏结构、引用、root 或代次时阻断，独立维护复验后开放 | AT-01/15 |
| AC05 | FR-A-05 C 库 | 新旧格式、默认与显式参数双向互通，平台错误不计失败，不降级 | AT-09/16 |
| AC06 | FR-A-06 重哈希 | 默认关，成功后只推进凭据代次与值，旧请求不得覆盖新记录 | AT-08/09 |
| AC07 | FR-A-07 计数 | 测窗口等号、时钟跳变、连续重启、重放和持久与临时模式切换 | AT-04/08 |
| AC08 | FR-A-08 历史 | 默认五次，裁剪与写入同决定。路径冲突、写失败不得部分生效 | AT-06/07 |
| AC09 | FR-A-09 期限 | 六态与各原因逐日验证，管理和失败锁单独清除 | AT-08/21 |
| AC10 | FR-A-10 联动 | 建、删、改名、锁、解锁、改密、受管组进出分别触发。必需数据同事务，提交后按操作号和序号去重重试，未提交不投递，通知不可替代持久化，与外部脚本钩子分别验收 | AT-01/08/13 |
| AC11 | FR-A-11 核心 | 命令矩阵 P0-2 和 P0-3 全部适用行，分别留证 | AT-07/20/21 |
| AC12 | FR-A-12 运维 | P1-2、P1 与 FL03～05，含关闭与按条件启用记录 | AT-04/21 |
| AC13 | FR-A-13 选配 | P2 全部入口对照镜像，选配才验行为，裁剪验未暴露 | AT-05/21 |
| AC14 | FR-A-14 事务 | 阶段二写锁内重验授权、身份、代次、状态和通道。跨文件与跨挂载中断按唯一决定恢复，回执丢失不重复执行 | AT-01/06/08 |
| AC15 | FR-A-15 预检与导入 | 迁移工具调用只读 acct_preflight，按空、禁用、锁、支持、不支持、损坏分类。仅汇总与受限索引，平台不可用阻断切换且不归责用户。批处理与导入分支按上表 | AT-07/09/21 |
| FL01 | FR-A-16 P0-2 faillock --user NAME | 授权读取，未授权拒绝，比较显示列与有效锁态，均不改计数 | AT-04 |
| FL02 | FR-A-16 P0-2 定向加 --reset | 核实身份、授权与审计，清失败锁但保留管理禁用和其他限制。越权不写 | AT-02/04 |
| FL03 | FR-A-12 P1 无参数 | 有权才可列所有记录，验证空集及多身份 | AT-04 |
| FL04 | FR-A-12 P1 --reset 无目标 | 全域授权单独核验，权限不足不得变更任何记录 | AT-04 |
| FL05 | FR-A-12 P1 --dir DIR 与 --conf FILE | 按 [选项说明](https://github.com/linux-pam/linux-pam/blob/v1.5.3/modules/pam_faillock/faillock.8.xml#L48-L75) 分别测默认或显式配置文件，目录按命令行、配置、上游 /var/run/faillock 的优先级对照。合法同域与冲突位置分验，拒绝绕开域配置，差异单列 | AT-04 |

core 拒绝无参数、全域 --reset、--dir 和 --conf，四种情况均不写。--conf 在上游选项说明中列出，摘要未列，需核实发行包。产品的临时和持久默认目录按 FR-A-07，默认路径差异单列。FL01～05 采用 Linux-PAM 1.5.3 命令行为和本项目有效锁态双判据，覆盖未锁、临界、限时、永久、管理锁叠加、重启、损坏与不可写夹具，分别跑持久和临时模式。A3 登记入口，B4 确认授权矩阵、记录访问、显示和审计。配置向量沿用 FL01～05 的各自 case_id，`/etc/security/faillock.conf` 按 §4.2、§4.3 测读写与保留未知项，至少覆盖 dir、deny、fail_interval、unlock_time、even_deny_root、root_unlock_time 及扩展 lock_persist 的缺省、覆盖、冲突和越界。新格式只比语义与恢复。

完整关联见[规格索引](../specifications.md)的 FR-A-01～16。所有接口最终按 TST-02、05、06、09 和适用 AT 验收。
