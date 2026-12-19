# 《需求分析说明书 v1.1》审查报告

- **审查对象**：[requirements_specification.md](./requirements_specification.md)（审查时版本为 v1.1，以下行号均对应 v1.1；全部问题已在 v1.2 中修复）
- **审查依据**：你在本次对话中提出的全部需求和约束
- **审查日期**：2026-12-19

---

## 一、结论

文档的总体方向符合你的需求：三件套都覆盖到了，`wardlib` 命名、纯 C、BMC 场景、SM3、`dlopen` 也都写进去了。但**目前还不能作为定稿交给 C 库团队或进入设计**，主要有以下问题：

| 严重程度 | 数量 | 含义 |
| :--- | :--- | :--- |
| 🔴 严重 | 5 | 会直接导致跨团队返工、迁移失败或计划无法执行，必须在定稿前修复 |
| 🟠 重要 | 8 | 影响迁移兼容性或安全基线，建议本轮修复 |
| 🟡 一般 | 7 | 文档质量问题：可验证性、可追溯性、优先级 |

---

## 二、需求符合性核对

| # | 你提出的需求 | 文档覆盖情况 | 结论 |
| :--- | :--- | :--- | :--- |
| 1 | 自研替代 PAM + shadow + cracklib | 三层架构分别对应三者 | ✅ 符合 |
| 2 | cracklib 替代品命名为 `wardlib` | 已采用 | ✅ 符合 |
| 3 | 面向自研嵌入式 OS，兼容 Linux 代码迁移 | 有迁移清单，但**没有定义兼容级别**（源码级还是二进制级），且文档前后矛盾 | ⚠️ 部分符合（见 S1） |
| 4 | 原来是 C 的，继续用 C | 全部用 C99/C11 | ✅ 符合 |
| 5 | 列出并明确说明所有依赖的底层 C 库接口 | 第 5 章已列出，但**漏掉几类关键接口**，而且混入了不归 C 库负责的内核/文件系统要求 | ⚠️ 部分符合（见 S2） |
| 6 | BMC 大型设备，资源充足，`/etc` 可写 | 已校准；但 32 MB+ 词库的指标需要按实际 Flash 再确认 | ✅ 基本符合（见 m1） |
| 7 | 需要（SM3 / `dlopen`） | 两者都设为 P0 | ✅ 符合（你的“需要”同时回答了 SM3 和 `dlopen` 两个问题，见 m6，请确认理解无误） |
| 8 | 第 2/3 层命名暂不确定 | 用暂定名，列入待确认 | ✅ 符合 |

---

## 三、🔴 严重问题（必须修复）

### S1. 没有定义“Linux 迁移兼容”到哪一级，文档前后矛盾
- **位置**：`L63`（v1.1） 写的是“兼容 C **ABI**”；`L173`（v1.1） 写的却是第三方模块“**重新针对自研 OS 编译后**”加载，这是源码级兼容。
- **影响**：两种兼容级别的工作量差一个数量级，C 库团队要做的事也不同：
  - **源码级（API）兼容**：头文件、函数签名、宏和常量的语义一致，重新编译即可。
  - **二进制级（ABI）兼容**：在 Linux 上已编译好的程序或 `.so` 直接拿来运行，还需要：SONAME 一致（`libpam.so.0`、`libpam_misc.so.0`、`libcrack.so.2`、`libpwquality.so.1`）；ELF 符号版本一致（如 Linux-PAM 的 `LIBPAM_1.0`、`LIBPAM_EXTENSION_1.0`）；`struct pam_conv`、`struct pam_message` 等结构体布局一致；`PAM_*` 返回码和 item 编号的数值一致。C 库的动态链接器也必须支持 glibc 风格的符号版本（`GLIBC_2.x`）。
- **建议**：新增一节“兼容级别定义”，按对象逐项写明级别。推荐默认是：**API 源码级全兼容，常量和结构体布局按 ABI 级对齐**（成本低，又能为将来的二进制兼容留余地）。是否要求二进制级兼容，需要你来决定。

### S2. 第 5 章 libc 依赖清单有遗漏，范围也划错了
你明确要求把 C 库依赖“列出并明确说明”，所以这一章是交给其他团队的契约，必须完整。现在的问题有三个：

**(a) 漏掉的关键接口类别**

| 漏项类别 | 接口 | 用到的地方 |
| :--- | :--- | :--- |
| 进程控制 | `fork`、`execve`/`execv`、`waitpid`、`_exit`、`setsid`、`getpid`、`getppid`、`kill`、`alarm`、`pipe`、`dup2`、`chdir` | `su`/`login` 启动用户 shell；登录超时；PAM 调用特权辅助程序（见 S3） |
| 控制终端 | `ioctl(TIOCSCTTY)`、`vhangup`、`ttyname_r`（已列出） | `login` 获取控制终端，修改 tty 属主和权限 |
| 目录遍历与家目录 | `opendir`、`readdir`、`closedir`、`fdopendir`、`nftw`、`mkdir`、`rmdir`、`symlink`、`readlink`、`utimensat`/`futimens` | `useradd -m` 复制 `/etc/skel`；`userdel -r` 删除家目录 |
| 模式匹配 | `fnmatch`、`glob` | `pam_succeed_if` 的匹配规则；`pam_limits` 读取 `/etc/security/limits.d/*.conf` |
| SUID 安全 | `secure_getenv`、`getauxval(AT_SECURE)`、`prctl(PR_SET_NO_NEW_PRIVS)` | `passwd`/`su`/`chage` 等 SUID 程序防环境变量注入 |
| 缓冲区规格 | `sysconf(_SC_GETPW_R_SIZE_MAX / _SC_GETGR_R_SIZE_MAX / _SC_NGROUPS_MAX)` | `_r` 系列接口分配缓冲区 |
| 字符与编码 | `<ctype.h>` 全集、`setlocale`、`mbrtowc`/`mbrlen`（UTF-8） | `wardlib` 判断字符类别；中文或非 ASCII 口令的长度计算（见 M7） |
| 基线声明 | `malloc`/`calloc`/`realloc`/`free`、`strtol`/`strtoul`（含 `errno` 溢出语义）等 ISO C 标准库 | 应在 5.1 节写明“默认要求 ISO C99 标准库完整可用” |

**(b) `crypt_r` 不一定归 C 库团队负责**
从 glibc 2.38 起，`libcrypt` 已从 glibc 中移除，主流发行版改用独立的 **libxcrypt**（`libcrypt.so.1/.2`）。文档 `L210`（v1.1） 默认把它算作 C 库的职责。必须先确认：`libcrypt`（包括 SM3-crypt）由 C 库团队提供，还是由本项目自研，还是作为第四个替代对象另外立项。

**(c) 内核和文件系统的要求混进了 libc 清单**
`L223`（v1.1） 中“`fsync(dir_fd)` 真正落盘”和“`rename` 原子替换”，以及 `mmap` 共享页，都是**内核和文件系统**的行为保证，C 库只是做系统调用转发。如果原样交给 C 库团队，责任会落空。
- **建议**：把第 5 章拆成 **5A 对自研 C 库的接口依赖** 和 **5B 对 OS 内核/文件系统的行为依赖**（掉电语义、`rename` 原子性、`flock`/`fcntl` 锁、`/dev/urandom`、`getrandom` 系统调用等），分别交给对应团队。每条依赖加编号，如 `LIBC-xxx`、`KERN-xxx`，便于跟踪验收（见 m3）。

### S3. 缺少权限模型，非 root 服务无法完成口令认证
- **位置**：全文都没有写；v1.0 的“最小权限原则”在 v1.1 中被删掉了。
- **问题**：`/etc/shadow` 权限是 `0600`/`0640`。BMC 上的 Web/Redfish 等服务如果以**非 root 用户**运行，调用 `pam_authenticate` 时根本读不到 shadow。Linux-PAM 是靠 SUID 辅助程序 `unix_chkpwd` 解决这个问题的，文档里没有对应设计。
- **建议**：新增“权限模型”需求，内容包括：
  1. 需要 SUID/特权的二进制清单（`passwd`、`su`、`chage`、`gpasswd`、`newgrp` 和口令校验辅助程序），以及每个程序的权限边界；
  2. 非 root 调用方的认证路径：SUID 辅助程序，或本地特权守护进程（Unix Socket + `SO_PEERCRED`），二选一；
  3. SUID 程序的环境清理和降权要求（对应 S2 中补充的 C 库接口）。

### S4. IPMI RMCP+ 与“口令只存不可逆哈希”冲突，目前只是一个待确认项
- **位置**：`L38`（v1.1） 承诺“IPMI 认证服务”平滑迁移；`L327`（v1.1） 只把它列为“如适用”的待确认项。
- **问题**：IPMI 2.0 RMCP+ 的 RAKP 认证需要服务端拿到**口令原文或可逆密文**，`/etc/shadow` 里的单向哈希满足不了。在 BMC 上这是核心场景。例如 OpenBMC 的做法是增加专门的 PAM 模块，在改密时另存一份加密口令（请按你们实际的 BMC 软件栈核实）。
- **建议**：升级为正式需求条目，明确三点：是否支持 IPMI；可逆口令的存储位置和加密密钥的保护方式；改密时两份凭据如何保持一致（在 PAM `password` 栈中同步写入）。

### S5. 分阶段计划的依赖顺序反了
- **位置**：[L311-L316](./requirements_specification.md#L311-L316)，以及 `FR-A-06`（v1.1）
- **问题**：阶段二要交付 `passwd`、`login`、`su`，这三个程序都依赖 PAM（FR-A-06 规定 `passwd` 默认走 PAM 改密栈），但 PAM 要到阶段三才交付。阶段二无法独立验收。
- **建议**：二选一。
  - (a) 阶段二先在开源 Linux-PAM 上联调，阶段三再切换到自研 PAM；
  - (b) 调整拆分：阶段二只交付 `libacct` 和不依赖 PAM 的工具（`useradd`、`usermod`、`chpasswd` 等），`passwd`、`login`、`su` 移到阶段三。

---

## 四、🟠 重要问题（建议本轮修复）

### M1. “统一策略配置”只写了目标，没有落地，与 1.2 节的承诺矛盾
- `L37`（v1.1） 宣称要消除“策略配置散落多处”，但全文没有定义统一的策略来源，也没有写多个来源之间的优先级。
- [4.2 节](./requirements_specification.md#L177-L180) 漏掉了被替代组件原有的配置和数据文件，迁移时会出问题：
  - **配置文件**：`/etc/security/pwquality.conf`、`faillock.conf`、`pwhistory.conf`、`limits.conf`、`limits.d/`、`pam_env.conf`，以及 `/etc/environment`、`/etc/default/useradd`、`/etc/skel/`；
  - **数据文件**：`/etc/security/opasswd`（历史口令）、faillock 计数文件、cracklib 的默认词库路径（`GetDefaultCracklibDict()` 的返回值）。
- **建议**：增加一张“配置/数据文件兼容矩阵”，每个文件标明“兼容读取 / 兼容读写 / 新格式替代 + 迁移工具”，再定义统一策略的优先级，例如 PAM 模块参数 > 统一策略文件 > 编译期默认值。另外提醒一点：如果 BMC 上的用户管理服务会**直接改写** PAM 配置中的参数（类似 OpenBMC phosphor-user-manager 修改 `deny=`、`minlen=` 的做法），这些文件的格式必须保持读写兼容。

### M2. 链接名、库拆分和构建探测的兼容性没写
- `misc_conv` 在 Linux 中属于单独的 **`libpam_misc.so.0`**，不在 `libpam` 里；`FR-P-01`（v1.1） 把它算进了 `libpam`。迁移代码用 `-lpam_misc` 链接会失败。
- `wardlib` 提供了 `<crack.h>` 兼容层，但没有规定提供 `libcrack.so` 链接名；用 `-lcrack` / `-lpwquality` 的旧代码会找不到库。
- 缺少 `pkg-config` 文件（`pam.pc`、`pam_misc.pc`、`pwquality.pc`）、头文件安装路径（`/usr/include/security/`）和 autoconf 探测兼容（如 `AC_CHECK_LIB(pam, pam_start)`）的要求。
- **建议**：新增“构建与链接兼容”需求。

### M3. PAM 配置语法、模块参数和模块覆盖面有缺口
- **配置语法**：`FR-P-03`（v1.1） 漏了两个常用语法：行首 **`-` 前缀**（模块不存在时静默跳过）和 **`@include`**。
- **模块参数**：内置模块只说兼容模块名，没说兼容参数。至少要兼容以下常用参数：
  - `pam_unix`：`nullok`、`try_first_pass`、`use_authtok`、`sha512`、`rounds=`、`remember=`
  - `pam_faillock`：`deny=`、`unlock_time=`、`even_deny_root`
  - `pam_pwquality`：`minlen=`、`dcredit=`、`retry=`、`enforce_for_root`
- **模块覆盖**：迁移过来的 `/etc/pam.d` 可能引用未内置的模块，如 `pam_securetty`（串口 root 登录控制）、`pam_access`（来源 IP 限制）、`pam_mkhomedir`（LDAP 用户首次登录建家目录）、`pam_lastlog`、`pam_loginuid`、`pam_umask`、`pam_exec`、`pam_shells`、`pam_tally2`。由于配置异常时按 Fail-Closed 处理，**引用了缺失模块可能导致管理员被锁在门外**。需要明确：哪些模块要支持，哪些可以忽略，遇到未知模块怎么处理。
- **SPI 接口**：建议补充第三方模块常用的 `pam_info`、`pam_error`、`pam_vsyslog`、`pam_vprompt`、`pam_get_authtok_verify`，以及 `pam_modutil_*` 系列，并列出 `PAM_*` item 的完整清单。

### M4. 失败锁定的计时方式和持久化相互矛盾
- `L281`（v1.1） 要求用 `CLOCK_MONOTONIC` 计时以防止改系统时间绕过锁定。但单调时钟在**重启后归零**，用户也可以通过重启 BMC 来绕过锁定。Linux faillock 的计数文件默认存放在 `/var/run`（tmpfs），重启后也会丢失。
- **建议**：明确锁定状态在重启后是否保留。如果保留，需要定义持久化存储和计时方案（例如：实时时钟加持久化记录，并检测时间回拨）。同时写明失败记录和历史口令的存储位置与格式。

### M5. SM3-crypt 和哈希迁移的细节不全
- 没有指定新口令的**默认算法**（SM3 还是 SHA-512）。
- 没有规定 SM3 的格式（前缀、盐长度、默认轮数）。可参考 openEuler 社区在 libxcrypt 中实现的 SM3 crypt 格式，**需核实后采纳**。
- 没有覆盖 `login.defs` 中 `ENCRYPT_METHOD SM3`、`chpasswd -c SM3` 等配置项的扩展。
- 没有写**存量 `$6$` 哈希的升级策略**，例如用户下次登录成功时自动重新哈希，或者下次改密时再升级。
- 没有说明哈希轮数与认证耗时之间如何平衡（[6.1 节](./requirements_specification.md#L268-L275) 没有单独给出认证耗时指标）。

### M6. 掉电保护没有考虑 BMC 的实际文件系统
- BMC 的 `/etc` 往往是 overlayfs，底层是 JFFS2/UBIFS。`fsync(dir)` 和 `rename` 在这些文件系统上的掉电行为必须实测，不能只靠 POSIX 语义推定。
- `FR-A-02`（v1.1） 只写了“检测到损坏时恢复”，但没定义怎么判定损坏（格式校验？校验和？），也没定义由谁、在什么时候执行恢复（例如开机自检服务）。
- **建议**：把目标文件系统列为前提条件，补充损坏判定规则和开机恢复流程。

### M7. 字符编码、国际化和提示文本的兼容性没写
- 没有说明口令是否允许 UTF-8 或非 ASCII 字符，也没说明“长度”按字节还是按字符计算。文档既然要引入中文拼音词库，就要考虑中文用户的输入。
- 去掉 `gettext` 之后，WebUI 和 CLI 的中文提示怎么实现，没有写。
- `FascistCheck()` 返回的英文提示文本可能被上层程序**按字符串匹配**，需要明确是否逐字一致。`<pwquality.h>` 兼容层的 0–100 评分是否与原版数值一致，也要说明。

### M8. 缺少“不在本项目范围内”的声明
需要写明哪些东西不由本项目负责，以及由谁负责：`sudo`、util-linux 中的 `login`/`su`（不少发行版的这两个程序来自 util-linux，不是 shadow）、NSS 模块（`libnss_*`）、`sssd`、`nscd`、`libcrypt`（见 S2-b）、cracklib 的 Python 绑定。

---

## 五、🟡 一般问题（文档质量）

| # | 问题 | 位置 | 建议 |
| :--- | :--- | :--- | :--- |
| m1 | **表述模糊，无法验证**：“常见”“可配置”“满足等保 2.0”“BMC 安全基线”等说法没有量化；“CRC32/SHA256”没有二选一；评分和熵值算法、“热重载”机制没有定义；“≤10 ms”没有指定参考硬件；“32 MB+ 词库”对常见 BMC（SPI Flash 多为 32/64 MB）偏大 | [L117-L122](./requirements_specification.md#L117-L122)、[L272-L274](./requirements_specification.md#L272-L274) | 增加一张“默认策略参数表”（如 minlen=8、minclass=3、deny=5、unlock_time=300、remember=5）；指定参考平台（如 AST2600）；按实际 Flash 大小调整词库指标 |
| m2 | **优先级过多集中在 P0**：几乎所有条目都是 P0；FR-A-05 本身标 P0，内容里却混有 P1/P2；FR-W-06 评分标 P0 不太合理 | 第 3 章 | 采用 MoSCoW 分级；把 FR-A-05 拆成三个独立条目 |
| m3 | **缺少可追溯性**：非功能需求和 libc 依赖没有编号；没有“用户需求 → SRS → 测试用例”的追踪矩阵 | 第 5、6、7 章 | 增加 `NFR-xx`、`LIBC-xx`、`KERN-xx` 编号，并附追踪矩阵 |
| m4 | **测试覆盖不全**：v1.0 有的性能验收项在 v1.1 中丢了；没有与原开源实现的**差分测试**（同样输入、比较输出）；没有 SM3 标准测试向量（GB/T 32905-2016）；没有 C 库接口的一致性测试 | [第 7 章](./requirements_specification.md#L294-L302) | 补充这四类测试 |
| m5 | **缺少自研合规要求**：既然是“自研替代”，应规定洁净室开发、禁止复制原项目代码（cracklib 为 LGPL，Linux-PAM 为 BSD/GPL 双许可，shadow 为 BSD），并做开源代码扫描；词库数据的来源和许可也要说明 | 全文 | 新增“知识产权与开源合规”章节 |
| m6 | **把未经你确认的假设写成了需求**：“等保 2.0”“≥16 并发”“历史口令默认 5 次”是我补充的；你的“需要”被理解为同时适用于 SM3 和 `dlopen` | `L120`（v1.1）、`L273`（v1.1）、`L136`（v1.1） | 增加“假设与约束”章节，逐条标注“待确认” |
| m7 | **静态链接与 `dlopen` 冲突**：如果应用静态链接了 `libpam.a`，再用 `dlopen` 加载第三方模块，模块回调的 `pam_*` 符号会解析不到，或者出现两份 libpam 实例 | `L107`（v1.1） | 明确规定：启用第三方模块时，必须使用 `libpam.so.0` 动态库 |

---

## 六、修订建议（v1.2）

建议按下面的顺序修订：
1. **先由你决定 4 件事**：S1 兼容级别、S2-b `libcrypt` 由谁负责、S4 是否支持 IPMI、M4 锁定状态重启后是否保留。
2. **重写第 5 章**：拆成 5A（C 库）和 5B（内核/文件系统），补齐漏掉的接口并加编号。这一章可以单独导出交给 C 库团队。
3. **新增章节**：兼容级别定义、权限模型、配置/数据文件兼容矩阵、构建与链接兼容、范围外声明、假设与约束、开源合规。
4. **调整阶段计划**（S5），补充默认参数表和测试项（m1、m4）。
