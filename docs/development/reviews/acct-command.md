# AC-09 / AC-10 离线命令解析与执行记录

本次实现[私有命令接口](../../../src/libacct/command.h)和[解析器](../../../src/libacct/command.c)。输入为带长度的合成参数序列，输出为有序的 `ac_change` 或类型化的只读、失败锁清除请求。没有命令行程序、特权切换、账号访问、凭据输入或文件操作。解析成功不能代替执行端授权。

| 入口 | 目前支持的子集 |
| --- | --- |
| useradd、usermod、userdel | UID、主组、附加组设置与增删、GECOS、家目录和 shell 字段、失效日期、宽限期、改名和删除。受信创建档另支持基目录、系统号段、禁止建家目录及私组策略 |
| groupadd、groupmod、groupdel | 数字 GID、替换成员、改名、删除。受信创建档可分配普通或系统 GID |
| chage | 第 3～8 列、UTC 整日及 1970～9999 年的 ISO 日期、受支持字段的清空哨兵、只读列出、ISO 及固定英文显示 |
| gpasswd | 替换成员和管理员列表，允许显式空列表。支持单成员增删，拒绝与替换混用及有歧义的拆分组。交互组口令分支留后续 |
| pwck、grpck | 全表只读检查、静默请求、单独授权的成对排序。均不接受外部路径 |
| faillock | 仅指定用户查询及定向清除。两个操作在此 HOST 档均要求管理员角色。服务端仍须重验操作范围、实际身份、账号代次和锁态。无参数、全域重置和外部路径拒绝 |

长短选项逐项对应[命令清单](../../design/libacct/commands.tsv)，当前计数与未映射行见[范围核对](acct-command-scope.md)。独立路径包括 [useradd -D 默认值](acct-user-defaults.md)、[批量更新](acct-chpasswd.md)和 Linux-PAM 的定向 faillock。12 个入口支持单独的帮助请求，不需要授权，也不提交操作。帮助识别器与命令选项表共享参数规则，到 `--` 停止识别。以 `-h` 或 `--help` 作注释值时正常提交编辑。静态清单核对不等同于原版运行差分。参数总数上限 40 个，合计 65535 字节。同一选项重复指定（不同键的 `-K` 除外）、多个目标、列表重复项、非法日期、NUL 和整数溢出拒绝。发生错误时输出清空。请求借用输入切片并持有转换日期的字节数组，批次处理完之前输入与输出均须固定地址。

## 受信创建与收回

`ac_cmd_parse` 的显式编号模式保持独立。`ac_cmd_parse_bound` 另输出待解引用，未解析的 ID 占位值无法直接写入。调度器只在受信端传入有效的 `ac_creation_policy` 时使用绑定模式。配置按值复制，须绑定操作者授权编号。交付操作号后取同代写快照，按[号段和保留规则](acct-defaults.md)选择 ID。准备与提交阶段重验授权和域版本。正式设备还须验证外部目录、NSS 占用及配置持久代次。

- `-K KEY=VALUE` 仅在 `allow_narrow=1` 且普通号段上下界均来自受信 `login.defs` 快照（`AC_DEF_LOGIN`）时生效。`useradd` 只接受 `UID_MIN` 和 `UID_MAX`，`groupadd` 只接受 `GID_MIN` 和 `GID_MAX`。每个键至多一次，可分两项、顺序不限。拒绝 `-r`、列表、前导零、无效区间、超出原配置或平台上限的值和与显式编号冲突的请求。仅修改本次配置副本，来源记为 `AC_DEF_COMMAND`。保留号、同名私组独立号段、探测预算和域内检查照常生效。
- `useradd -l` 要求 `allow_no_log_init=1` 和独立默认值快照。它只取消 `LOG_INIT` 请求的可选登录记录初始化，不影响操作审计、邮箱、家目录、授权或其他副作用限制。无此选项时若要求登录记录初始化则仍然拒绝。两个许可都默认为关，改变许可须更新授权编号。
- 已知的权限掩码、配置来源和创建目录要求在交付编号前核对，失败不占槽。组解析、文件中才可确定的副作用及其他依赖当前索引的操作在交付后核对，拒绝后按原编号取消。默认组不得隐式选用 GID 0，文件中 `GROUP=root` 或 `GROUP=0` 均不能代替显式选择。HOST 字段检查已拒绝基目录尾部多余的分隔符。
- 主组允许名称或十进制 GID。数字名与同号 GID 指向不同组时拒绝。缺省主组须显式提供或按已确认的私组策略创建。附加组仅支持本地名称。
- 配置可以另选已发布的 useradd 默认值快照。`user_source` 与 `login.source` 分开编号，受同一授权约束。给出默认值快照时不接受另一份 `default_group`。在第一次回调前复制原始字节，交付后只用本域同代的组索引重读。缺失来源、混用两档、需要邮箱或登录记录初始化等未建模副作用均拒绝。`-D` 的编辑候选不能当成已发布快照。
- 显式主组、附加组、家目录、程序、失效和宽限选项优先于文件缺省。空列表及日期清空选项也算显式覆盖。附加组缺省中的 GID 经当前索引反查为名称。系统账号跳过文件中的期限缺省。所有新增变更再次核对整批许可。
- 普通新用户写入最短、最长和提醒天数，受同一变更掩码约束。系统账号使用独立号段，不填默认期限，拒绝同时传入失效和宽限选项。`CREATE_HOME=yes` 时须有不创建的适用条件，否则拒绝。基目录与显式家目录互斥，前者拼接账号名。路径检查只验证字段，不访问目录或执行程序。
- `-U` 或适用的 `USERGROUPS_ENAB` 在同一混合事务中先建组再建用户。任一方失败都不可见。`userdel` 启用同名组回收时，须有唯一同名主组，且没有其他主组使用者、成员或管理员。联删仍需组删除授权。任何未获授权的隐式变更均拒绝整批。

## 实测

[单元测试](../../../tests/acct/command.c)使用 Apple Clang 21.0.0 严格构建、ASan 和 UBSan 分别通过，clang-tidy、cppcheck 和源码检查通过。最初 26 对选项的 `command.c` 行覆盖 302/305，分支覆盖 260/276。新增注释和单成员操作后以[合并覆盖报告](acct-host.md)为准。另在临时合成镜像中依次解析 8 个变更请求，按序完成 22 个修改并在每步调用 `ac_image_check`。该联测覆盖内存数据变换，未检验事务提交或掉电恢复。

从仓库根目录独立复测。

```sh
mkdir -p build/acct-command-local
cc -std=c11 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -Wvla -O2 -Isrc/libacct -Itests/harness -Isrc/common -Isrc/wardlib \
  src/libacct/command.c src/libacct/records.c src/libacct/verify.c tests/acct/command.c \
  -o build/acct-command-local/release
build/acct-command-local/release
```

## 受信执行与回执

[执行接口](../../../src/libacct/dispatch.h)将已校验请求接入[进程内账号域](../../../src/libacct/domain.h)。[实现](../../../src/libacct/dispatch.c)先复制目标和变更值，防止回调改变原始参数后替换目标。受信档独立指定可写命令与可写变更种类，两项都需允许。任一项需要尚未建模的副作用即拒绝整批，不能仅更新其中的账号表。档由受信调用者提供，不能从命令选项生成。按首轮审查建议，入口先拒绝越界位和非编辑工具位，另设静态位宽约束。常规编辑须有合法非空变更集。排序操作另有独立许可，限定检查工具和单个表对。仅 chage 的只读查询允许检查角色。

- 编辑须先发行操作编号并交付，再取快照、准备和一次性提交。交付失败或确认未使用时按原绑定查询、取消。提交出现 I/O 歧义时只查原编号，不自动重试或取消。只有 OLD、NEW 可作为最终回执。未决返回 UNKNOWN 并保留已发行编号和原始原因。若在本次准备前发现编号已被错误消费，保留实际回执并报冲突。
- pwck、grpck 要求管理员。只读检查成功后返回全表摘要。[排序](acct-sort.md)通过独立授权、交付和写事务按 UID 或 GID 排列配对记录。chage -l 只允许管理员或真实 UID 与有效 UID 都匹配的本人，返回第 3～8 列 UTC 整日，未设为 -1，并给出[日期文本](acct-age-display.md)。修改期限时按稳定身份验证最终六列，禁止写入本模式无法表示的日期。
- faillock 仅向[定向适配器](../../../src/libacct/failcmd.h)交付受限请求。回调必须按域、代次、目标、操作重新验权，负责幂等与审计。只允许查询返回有效状态，清除成功后须重新查询。本人查询未在此管理员路径开通，最终授权矩阵待 B4。

[执行测试](../../../tests/acct/dispatch.c)在合成镜像上顺序提交 8 个入口，核对首尾账号和组数、代次 1 至 9、参数冻结、同号回执与整批回滚。另测过期、会话变化、交付失败、取消失败、受保护名称、编号被提前消费及四线程同号竞争。独立严格编译、ASan、UBSan、TSan、clang-tidy、cppcheck 和源码检查通过。Release 重复 30 轮，均只有一次交付和一次提交。初版 `dispatch.c` 的 llvm-cov 行覆盖 183/195，分支覆盖 135/150。新增路径以[宿主验证](acct-host.md)为准。模型没有触碰设备数据或验证掉电恢复。

```sh
b=build/acct-dispatch-local/model
cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DWARD_ACCT_MODEL=ON -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$b" --parallel 4 --target acct_command acct_dispatch acct_failcmd
ctest --test-dir "$b" -R '^acct\.(command|dispatch|failcmd)$' --output-on-failure
```

命令路径仍需联接完整默认值、策略和持久事务。目录与模板实际操作、邮箱、登录记录、账号进程、锁定标记、凭据导入、交互修复、未支持选项及完整 faillock 尚待实现。正式验收须对照固定版本和设备包的权限、输出、退出码及文件副作用，详见[专项矩阵](../../design/libacct/compatibility.md)。
