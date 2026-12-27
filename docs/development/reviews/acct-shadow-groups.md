# AC-09 组命令的 Linux 原版对照

2026-12-27，以 `10669ff` 为开发起点。按 [A3](../templates/a3-environments.csv) 分开记录上游、HOST 与设备。仅对照 [shadow 4.14.3](https://github.com/shadow-maint/shadow/releases/tag/4.14.3) 无 PAM 版本中的 `groupadd`、`groupmod`、`groupdel`。选项 ID 以[冻结手册清单](../../design/libacct/commands.tsv)为准。未复制上游实现及其测试。

## 判据与结果

原版以退出 0 为接受，HOST 以受限调度返回 `ACCT_OK` 为接受，包括独立帮助。退出码与库错误码各自记录。C 回放验证 HOST 返回值、组名、GID、主组引用、成员与管理员集合，以及拒绝后的原始状态。成员顺序和边界由[内存表用例](../../../tests/acct/image.c)另测。

| 入口 | 样例 | 双方接受 | 双方拒绝 | 仅原版接受 | 仅 HOST 接受 |
| --- | ---: | ---: | ---: | ---: | ---: |
| groupadd | 41 | 28 | 6 | 7 | 0 |
| groupmod | 45 | 19 | 12 | 14 | 0 |
| groupdel | 8 | 3 | 3 | 2 | 0 |
| 合计 | 94 | 50 | 21 | 23 | 0 |

**不可把 71 次接受或拒绝一致计作兼容通过。** 双方接受的 50 项中，19 项的 gshadow 成员集合不同。原版有伴随表且退出 0 的 69 项中共 27 项出现成员集合不一致，其中 8 项 HOST 拒绝。19 与 23 互不重叠。剩余样例仍须查输出、诊断、文件系统、身份权限和设备发行版，不能据此宣布通过。

## 原版观察

- 手册 `groupmod.01` 写作 `-a, --append GID`。m01～03、m37 证实标志不带值，`-U` 选项提供列表，先后顺序均有效。m04、m05、m21、m22 带值形式退出 2。m19 的 42 被当作组名，退出 6。f13、m29、m39 的 `-N` 均退出 2。
- m09 跳过已在组里的 alice，加入 bob。m17 只给已有成员，原版留下备份和锁文件。m11 从 `cara,alice` 变为 `cara,alice,dan,bob`，gshadow 仍为 `alice,cara`。m14 同步了改名，保留管理员 dan，但伴随表没有新成员 bob。m12、m30、m31 表明普通替换和清空也可能留下旧成员集合。
- 同名 `groupadd -f` 的 f01、f05、f11、f15、f16、f23、f27、f28、f31、f35、f36 均退出 0，采集字段未变。f16、f28 包含不存在的成员。新组遇到同样问题时 f17、f29 退出 10。新组指定已用 1002 时 f03、f18 改用 1003，f08、f32、f34 在窄区间改用 1001，f20 耗尽退出 4。无 `-f` 时 f06 占号退出 4，f07 同名退出 9。
- g02 改主组编号后，四个账号的主组引用随之变更。d03 删除在用主组退出 8，d04 强删成功后留下四个无对应组的引用。
- 逐例比对临时目录首层文件增删、内容和 uid/gid/mode，含隐藏文件。原版 63 项留下空的 `.pwd.lock`，58 项出现 `group-`，27 项出现 `gshadow-`，1 项出现 `passwd-`。21 个失败中 f17、f20、f29、m08、m36 只留下空锁文件，另 16 项未发现变化。不能由空锁文件推断锁仍被持有。未跟踪瞬时文件、系统调用及目录外日志。

## CMP-05 待验差异

2026-12-27 产品负责人对首行 [AG-01 选择 A](../../architecture_decisions.md)。启用 gshadow 时同步两表成员集合，旧数据集合不一致时阻断迁入并报告。已登记 [CMP-05](../compatibility.md)，设备复核和逐项终审待办。其他差异未获批准。

| 样例 | 可见差异与影响 | 当前处理与替代 |
| --- | --- | --- |
| m01、02、03、09、11、12、14、16、23、30、31、37、38、40 和 f10、14、18、30、34 | 原版的 group 与 gshadow 成员不一致，读取不同表的调用者可能得到不同结果 | HOST 在已启用伴随表时同一事务同步成员集合，保留管理员和保护字段。追加保留各表原顺序。迁入前发现集合不一致时阻断、报告位置并核查快照，不自动改写。m15、f09、f26、d07 模拟无伴随表，不创建该表 |
| m06、07、27、28 和 g01 | 空操作或缺少成员参数仍可能改号、改名或产生备份 | 明确给出变更，追加须提供非空 `-U`。单独 `-U ''` 仍允许清空。m17 的 HOST 普通编辑产生新代次与审计，已存在成员不重复写入 |
| m10、18、20、24、32、33 和 f19 | 重复成员、重复选项或空项可被忽略，m24 使用最后一份列表 | HOST 拒绝含歧义的输入。调用者先去重并提交一份完整列表。已有成员与本次输入重叠不算输入重复 |
| m25、26 | 原版接受短选项组合和混合帮助请求 | 使用 `-a -U bob`，独立调用 `--help` |
| f22、23、31、33 | 系统组强制创建或收窄后目标越界仍可能成功 | 系统组单独使用 `-r`。普通组确保同名组和显式编号在有效区间内，或省略显式编号让受信配置分配 |
| f24、g03、g10 和 d04、05 | 重复 GID 或强制删除可能破坏唯一性及主组引用 | 选择独立编号，先迁移所有主组引用，再常规删除 |
| m19 与所有失败样例 | 库状态不能直接用作进程退出码。纯数字目标由 HOST 预先拒绝。失败时文件副作用也不同 | 改用明确的组名。正式适配器另验退出码、标准输出、标准错误、锁及备份，不把内存事务等同于落盘 |

f17、f29 和 m08、m36 的原版均以 10 拒绝未知成员。HOST 的创建请求在候选索引核验时返回 `ACCT_FORMAT`，追加请求在成员选择时返回 `ACCT_NOT_FOUND`。正式 CLI 应按操作和失败原因区分，不能把所有 `ACCT_FORMAT` 都映射为 10。f19 的重复输入也返回 `ACCT_FORMAT`，原版却接受。

## 关闭伴随表的独立构建

第二次从同一发布包构建，唯一的配置开关变化是把 `--enable-shadowgrp` 改为 `--disable-shadowgrp`。三条工具的二进制摘要均变化。所有临时夹具均不提供 gshadow 文件，其余初始条件及 94 组参数沿用上表。`audit_plain.py` 确认所有用例均未产生 gshadow 或其备份。排除这两个文件后，两次原版的退出码、标准流和其余采集字段逐例相同。`acct.groups` 以另一套关闭 gshadow 的域再次检查相同的输入和结果，不重复统计样例。这里没有验证在关闭支持时如何迁移仍含有效 gshadow 的设备。

## 另测两套目录

[20 条独立路径观察](../../../tests/acct/group_paths.tsv)不计入上述 94 项。`paths.guest` 每次重建虚拟机内的两套临时目录。外层仅有普通用户 outer，GID 区间为 1000～1010。内层 `/work/view` 仅有普通用户 inner，区间 2000～2010。两套目录均有 root、base 和 aux。下表中的 p 代表 `--prefix`，r 代表 `--root`。

| 样例 | 原版结果 |
| --- | --- |
| p01～02、r01～02 | 普通分配与已用 GID 重选均选内层 2003 |
| p03、p09、r03、r09 | 内层 aux 改名为 extra，GID 保持 2002。长选项等号形式同样生效 |
| p04～05、r04～05 | 追加 inner 成功，只更新内层 group 的成员。外层用户 outer 在内层不存在，退出 10 |
| p06～07、r06～07 | 删除内层 aux 成功。删除主组 base 退出 8 |
| p08、r08 | 两种方式均拒绝相对路径，退出 3 |
| p10、r10 | 缺失目标目录时，删除 aux 分别退出 6 和 3 |

12 次成功，8 次拒绝。两套快照中外层文件均未变化。内层仅 r01～06、r09 的结束快照出现 `.pwd.lock`，不能从 p 系列未留此文件推断未加锁。`audit_paths.py` 核对采集原件，`command_scope.py` 按 6 个冻结 ID 和 12 种拼写核对归档。另以 `replay_paths.py` 将相同 20 组参数传给两种 HOST 内存配置。全部在操作号分配前返回 `ACCT_UNSUPPORTED`，原始账号索引不变。校验器的 170 次变异检查均检出改动。这六项仍未映射，待 CLI 准入后，再验证目录句柄、身份、实际挂载、切根和并发锁。

## 复现与范围

在同一工作区的 `work/libacct/shadow-linux/` 使用 `Boot.swift`、`pack.py` 和 `init.guest` 生成独立的内存虚拟机。Apple Virtualization，4 核、3 GiB、无网卡、无共享目录或持久盘，控制台仅回传输出。原版与候选在两次不同的启动中运行，候选启动包排除上游归档和工具。宿主与目标设备账号均未作为输入。

1. 原版启动使用 [Alpine v3.22 ARM64 netboot](https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/netboot/) 的 6.12.115-0-virt 内核和 [Debian bookworm ARM64](https://deb.debian.org/debian/dists/bookworm/main/binary-arm64/) 用户空间。`deps.py` 按 Packages.xz 的 SHA-256 验证 87 个包，索引摘要与下载的 InRelease 一致。未独立验证签名。GCC 12.2.0、Make 4.3、glibc 2.36、libcrypt 4.4.33、libbsd 0.11.7。glibc 2.34 对标基线和设备 C 库仍需另验。
2. `run.guest` 在虚拟机内解包原版，使用下列开关和默认编译链接参数构建。`cases.guest` 为每次命令新挂载一个 tmpfs 作为 guest 的 `/etc`，使用 files NSS、C、UTC、guest uid/gid 0 和合成锁定占位字段。前四个普通账号为 alice、bob、cara、dan，主组 base 为 1000，aux 为 1002，初始成员 alice，管理员 dan。默认区间 1000～1010，禁止自动分片。REVERSE 为双表异序，EMPTY 为空，SINGLE 表示没有伴随文件，NARROW 为 1000～1002，FULL 只有 1002。SINGLE 不代表编译关闭 shadowgrp。
3. `parse.py` 解码退出值、标准流及快照，`audit.py` 复核 94 组采集。首次 88 组复采除隐藏锁文件补录外一致。重启全新虚拟机回放 94 例，解码结果与 `case3.json` 逐字节一致。原始日志、工具归档、包锁与构建脚本留工作区。仓库只保存[合成向量和观察](../../../tests/acct/group_vectors.inc)及[回放测试](../../../tests/acct/groups.c)。候选另用 `host.guest` 在上述 Linux 用户空间独立编译并运行 groups、dispatch、image、command、usage，5 项通过。测试显式设置系统 GID 区间为 100～999。
4. 向量字段依次为编号、夹具、原版退出码、HOST 预期库状态、原版 base/aux/extra 的 GID（0 表示该组合成记录不存在）、aux 和 extra 在两表的成员简写、辅助文件和逐项参数。a～d 对应上述四人，L/P/G/S 分别表示空锁文件和 passwd/group/gshadow 备份。C 回放只检查成员集合，原版序列另由向量保留。没有用上游输出替代产品验收。

```sh
./configure --prefix=/usr --sysconfdir=/etc --without-libpam --disable-nls \
  --without-selinux --without-audit --without-acl --without-attr \
  --without-nscd --without-sssd --disable-logind --enable-shadowgrp
make -j4
```

在仓库根目录重放已冻结的合成向量。无需运行原版工具或管理员权限。

```sh
cmake -S . -B build/acct-replay -DWARD_ACCT_MODEL=ON
cmake --build build/acct-replay --target acct_groups
ctest --test-dir build/acct-replay -R '^acct\.groups$' --output-on-failure
```

| 输入或证据 | SHA-256 |
| --- | --- |
| shadow-4.14.3.tar.xz | `6969279236fe3152768573a38c9f83cb9ca109851a5a990aec1fc672ac2cfcd2` |
| vmlinuz-virt | `ebf299aa6829b15166008db24b076ac0a8b3e778c72ed66be488742aaf05d741` |
| assets/package-lock.json | `6aa51f56f1d168a7ed2d327bb9aed2d388db735435b91808375121805151f88a` |
| results/plain1.json | `dcca861199045a47a116e2ef775beb426dc76a96b330088d8f5e4cd5331f1ad2` |
| results/paths1.json | `bcced1aecbd3b124e8f94eac74fc846992aef7c7df2b12a4736dee6d6ef35b7a` |
| results/case3.json | `262cfea525300a89b437b4e36b22e8ae8d782370f89b842a1df8a3d94b1c50d4` |
