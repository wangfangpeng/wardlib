# AC-09 · useradd -D 的 HOST 默认值模型

[接口](../../../src/libacct/user_defaults.h)及[实现](../../../src/libacct/user_defaults.c)覆盖[选项表](../../design/libacct/commands.tsv)中的 useradd.05、useradd.28～32。参照 shadow 4.14.3 的 useradd(8) 选项与修改默认值小节、login.defs(5) 的 UMASK 和 HOME_MODE 条目及[兼容规格](../../design/libacct/compatibility.md)中的文件与配置清单。仅接收受信调用者提供的合成快照和字节切片，不打开路径，不从进程环境或账号服务补齐信息。

[创建流程](acct-command.md)可接收另行发布的不可变默认值快照。读取与编辑接口本身只返回数据或候选，不执行发布、目录创建、邮箱或日志初始化。受信执行端需在重新发布时更换来源版本和授权编号。

## 配置来源

| 字段 | 缺省与含义 | 可用选项 |
| --- | --- | --- |
| GROUP | 1000 是手册中普通默认组的候选。显式名称或编号必须能由同代索引唯一解释，按组名修改后写入十进制 GID | -g、--gid |
| GROUPS | 空列表。非空时逐项解析逗号分隔的本地名称或编号，拒绝空项、空白及解析后重复的编号 | 只读 |
| HOME | /home，作为新家目录的基目录 | -b、--base-dir |
| INACTIVE | -1，或 0 至 INT64_MAX 的十进制天数 | -f、--inactive |
| EXPIRE | 空，或 1970 至 9999 年的有效公历 YYYY-MM-DD | -e、--expiredate |
| SHELL | 空，或绝对路径 | -s、--shell |
| SKEL | /etc/skel | 只读 |
| CREATE_MAIL_SPOOL | yes 或 no。缺键时强制由受信部署档提供选择，缺少依据返回 MISSING | 只读 |
| LOG_INIT | yes，可显式配置 no | 只读 |

[login.defs 模型](acct-defaults.md)另行提供 UMASK、HOME_MODE。未设 UMASK 时取 022，未设 HOME_MODE 时取 0777 与 UMASK 按位取反的交集。两者保留原始来源行，只出现在类型化快照中。默认文件里出现同名扩展键时计入告警，不能覆盖它们。返回两个配置源的编号。已知键记录起始行号，缺省为零，重复已知键返回两处行号。未知扩展只统计数量及首行。建号配置中的 HOME、SKEL 若重复，`previous` 记录首次定义，`line` 记录第一次重复。同值、第三次定义以及另传 `-M` 或覆盖选项不改变当前诊断。建号按 [AH-04 已选方案 A](../compatibility.md) 拒绝，消歧后重新预检。

## 命令与改写

- `ac_user_defaults_read` 返回借用值视图，生命周期受输入快照约束。显式 GROUP 与 GROUPS 需要已通过 `ac_index_files` 校验的组索引。默认候选 1000 不构成组存在证明，是否启用私组和最终组选择仍由创建路径决定。
- 解析 GROUP、GROUPS 和 `-D -g` 时，除文件索引本身的完整性检查外，还要核实选中组名与 GID 双向唯一。配置解析完成后，创建端会按 GID 查回组名。遇到同号异名、同名异号或数字键与另一组名称冲突时返回 `AC_DEF_CONFLICT`，避免行序改变查询结果。全数字组名仅在等于自身 GID 的规范十进制拼写时可被解析。相同名称和 GID 的合法分片仍对应同一映射。是否允许修改分片组由写入端另行校验。
- `ac_user_defaults_command` 接收含命令名的参数。单独 `-D` 或 `--defaults` 按表中顺序输出九个已知键，隐藏注释与未知键。搭配表内五种选项生成候选配置，仅修改选中的值。支持短选项附值、长选项等号及分离参数。拒绝重复、缩写、位置参数和创建模式的其他选项。
- 配置采用 KEY=value，允许等号两侧水平空白、整行注释和空白隔开的行尾注释。保留原有未知键、注释、缩进和 CRLF。完整末行缺 LF 时，改写补 LF。缺少的选中键按固定顺序追加。拒绝 NUL、孤立 CR、控制字符、重复已知键、歧义数字及无效日期。路径沿用 `ac_account_path` 的词法规则，配置值还拒绝空白及井号，避免改变行结构。
- 文件、参数总长和候选各限 65535 字节。先全量解析、校验并计算输出所需长度，再向独立缓冲区写入。结果仅含有效字节数，无尾部 NUL。失败清空结果并保留目标缓冲区原样。错误位置按一开始计数，不包含配置值或命令实参。

## 验证和边界

[合成测试](../../../tests/acct/user_defaults.c)核查九个字段、配置来源、闰日与世纪边界、组名和 GID 冲突、最大 GID、别名重复、少一字节与精确容量、未知键保留、同值重放及多项改写失败不写。先核实正式索引拒绝同号异名，再构造独立的组索引，分别按正序和逆序核对名称、编号、主组、附加组、显示及编辑。另测合法分片、纯数字组名、数字开头的非数字名称、64 个不同组及第 65 项超限。

Apple Clang 21.0.0 严格 Release、ASan、UBSan、clang-tidy、cppcheck 与源码检查通过。llvm-cov 仅统计 user_defaults.c，覆盖 415/415 行、412/412 分支。HOST 的 records、defaults、user_defaults、command、dispatch、command_scope 及四项相关源码检查共 10 项通过。

```sh
b=build/acct-user_defaults-local
mkdir -p "$b"
cc -std=c11 -O2 -Wall -Wextra -Wconversion -Werror -Wstrict-prototypes -Wmissing-prototypes \
  -Isrc/libacct -Itests/harness src/libacct/user_defaults.c src/libacct/defaults.c \
  src/libacct/records.c src/libacct/verify.c tests/acct/user_defaults.c -o "$b/release"
"$b/release"
```

显示顺序、注释语法、路径限制、数字组名、缺省档、错误分类和退出码待按 AT-21 与原版及设备包差分。创建流程只读已发布的快照，编辑结果仍为待发布候选。实际执行须按 SEC-PRIV-01 验证管理员，独立核对配置来源、代次、路径绑定、组索引与强制策略，受控提交并记录审计。未访问真实账号或配置，未执行任何设备操作。
