# 《软件需求分析说明书 v1.5》复审报告

- **审查对象**：[docs/requirements_specification.md](./requirements_specification.md)（审查基线为 v1.5 `a7d09bc`，以下行号均对应 v1.5；报告中全部 16 项问题已在 v1.6 中修复）
- **同步基线**：已从 `origin/main` 拉取 `f851d11..a7d09bc`（含 `v1.4` 修订、[docs/srs_v1.2_technical_review.md](./srs_v1.2_technical_review.md) 及 `v1.5` 三项上游版本固定）
- **审查日期**：2026-12-19

---

## 一、总体结论

相比 v1.2/v1.3，**v1.5 的工程完备度有显著跃升**：已系统吸纳 v1.2 独立技术评审的全部 19 项意见，固定了 `Linux-PAM 1.5.3`、`shadow 4.14.3`、`CrackLib 2.9.11` 三项上游基准，并补齐了 `AT-01～22` 回归与对照验收场景。

但经全量 809 行交叉核对，**v1.5 在多轮迭代后仍遗留 5 项严重/阻断问题、6 项重要问题和 5 项一般建议**（其中包括 1 处可能导致国密 `$sm3$` 实现不互通的技术性误写、1 处跨挂载点事务死结以及 C 库契约漏同步问题）。**建议修复这 5 项严重问题与 6 项重要问题出 v1.6 冻结稿后再正式签署并下发 C 库团队。**

| 严重程度 | 数量 | 说明 |
| :--- | :--- | :--- |
| 🔴 严重 / 阻断 | 5 | 存在条款自相矛盾、技术规范误写或跨团队契约缺口，直接影响实现互通与项目启动 |
| 🟠 重要 | 6 | 影响上游差分测试（AT-20～22）通过率、迁移编译兼容性或安全边界 |
| 🟡 一般建议 | 5 | 文档自包含性、目录同步与工程细节打磨 |

---

## 二、🔴 严重 / 阻断问题（冻结前必须修复）

### R1. 多文件事务边界、备份顺序与存储目录挂载布局直接矛盾
- **涉及位置**：`FR-A-03`（v1.5 L307）、`FR-A-07`（v1.5 L311）、[3.2.1 节](./requirements_specification.md#L321-L333)、`KERN-01`（v1.5 L630）、`KERN-05`（v1.5 L634）
- **问题拆解（3 处冲突）**：
  1. **跨挂载点死结**：`3.2.1 节 L325`（v1.5 L325） 要求建/删账号将 `/etc/passwd`、`/etc/shadow`、`/etc/group`、`/etc/security/opasswd`、`/etc/ward/ipmi_cred` 与**持久锁定（`/var/lib/ward/faillock/`）**纳入同一提交点，同时 `L332`（v1.5 L332） 规定“**跨挂载点无法满足此契约的组合不得启用**”。但 `KERN-05`（v1.5 L634） 又把 `/var/lib` 描述为独立持久化分区——在 BMC 设备上 `/etc`（常为 overlayfs/配置区）与 `/var/lib` 极常分属不同挂载点，按现有条款会导致默认开启的 `lock_persist=yes` 与建/删账号**自相矛盾、无法启用**。
  2. **`FR-A-03` 覆盖旧备份的顺序破坏 `3.2.1` 恢复语义**：`FR-A-03`（v1.5 L307） 仍沿用 v1.2 的单文件写法（“先保存备份 `/etc/shadow-` → 再 `rename()`”）。如果在多文件事务尚未到达持久提交点之前就覆盖了 `/etc/shadow-` 并发生掉电，旧代次备份已被破坏，违反 `3.2.1`“提交点生效前恢复完整旧状态”的要求。
  3. **多目录落盘遗漏**：参与同一事务的文件分布在 `/etc`、`/etc/security`、`/etc/ward`（及 `/var/lib/ward/faillock`）多个目录，POSIX 不存在跨目录原子 `rename`，`KERN-01`（v1.5 L630） 须明确要求对**所有参与目录及提交日志所在目录**均满足 `fsync(dir_fd)` 落盘保证。
- **修复建议**：
  - 将 `FR-A-03` 改写为隶属于 `3.2.1` 的子机制（先完整写入新文件与提交日志并落盘，到达提交点后再按幂等步骤更新目标路径，并保留代次可校验的旧备份，禁止在提交点前覆写唯一旧备份）；
  - 针对 `/etc` 与 `/var/lib/ward/faillock` 的挂载关系二选一写死：① 将持久锁定目录默认放到 `/etc` 同挂载点下（如 `/etc/ward/faillock/`）并要求同挂载点；或 ② 明确采用“提交日志落盘 + 开机幂等重放/回滚”协议，使该契约可安全跨越 `/etc` 与 `/var/lib` 两个持久挂载点。

### R2. `LIBC-CRYPT-02` 中 openEuler `$sm3$` 算法结构误写为 `sha512crypt`（高危互通缺陷）
- **涉及位置**：`LIBC-CRYPT-02`（v1.5 L558）
- **问题**：原文写明“格式与 openEuler libxcrypt 保持一致……**算法结构参照 sha512crypt**”。
- **技术事实**：SM3 的输出摘要为 **256 位（32 字节，压缩块 64 字节）**，与 SHA-256 同构而非 SHA-512（64 字节摘要、128 字节块）。openEuler `libxcrypt` 的 `$sm3$`（`sm3crypt`）实际采用的是 **`sha256crypt` 的算法构造与 32 字节置换表**，最终 base64 密文长度为 **43 字符**（例如 `$sm3$<16字节盐>$<43字符密文>`），而非 `sha512crypt` 的 86 字符。
- **风险**：5.2 节是要正式发给自研 C 库团队的契约。若 C 库团队按“参照 `sha512crypt`”实现，生成的 `$sm3$` 密文将与 openEuler 生态完全不互通，导致 `TST-06` 返工。
- **修复建议**：立即修正为“**算法结构参照 `sha256crypt`（256 位 / 32 字节摘要，43 字符编码，轮数默认 5000，范围 1000–999999999），具体字节置换与编码细节以 openEuler `libxcrypt` 冻结版本的双向测试向量为准**”。

### R3. C 库 NSS 接口契约只修了 `<pwd.h>`，漏改 `<shadow.h>` 与 `<grp.h>`
- **涉及位置**：`LIBC-NSS-01`（v1.5 L546）、`LIBC-NSS-02`（v1.5 L547）、`LIBC-NSS-04`（v1.5 L549）
- **问题**：
  1. v1.4 响应 H09，将 `LIBC-NSS-01`（`<pwd.h>`）精确拆成了“按名/ID 并发查询（未命中返回 0 + NULL，缓冲不足返回 `ERANGE`）”“共享枚举 `getpwent_r`（需串行，结束返回 `ENOENT` + NULL）”和“流式 `fgetpwent_r`”三组语义；
  2. **但紧邻的 `LIBC-NSS-02`（`<shadow.h>`）和 `LIBC-NSS-04`（`<grp.h>`）漏改了**——完全未说明 `getspnam_r`/`getspent_r`/`fgetspent_r` 和 `getgrnam_r`/`getgrent_r`/`fgetgrent_r` 的未命中返回值、枚举结束 `ENOENT`、缓冲不足 `ERANGE` 及共享枚举串行化要求；
  3. **`LIBC-NSS-02` 漏了关键权限错误语义**：非 root 且无 `shadow` 组权限的进程调用 `getspnam_r` 时，C 库必须返回 **`EACCES`**（不能返回 `0` + `NULL`，否则上层会把权限不足误判为用户不存在）；
  4. `LIBC-NSS-04` 漏列迁移代码常用的非可重入接口 `getgrnam`、`getgrgid`（`LIBC-NSS-01` 和 `02` 都列了 `getpwnam`/`getspnam`）。
- **修复建议**：将 `LIBC-NSS-02` 和 `LIBC-NSS-04` 按与 `LIBC-NSS-01` 同等的粒度补全，并写明 `getspnam_r` 权限不足返回 `EACCES`。

### R4. 四重口令长度上限未收口，且 `chpasswd` 标准构建路径与 `AT-21` 差分存在矛盾
- **涉及位置**：`FR-W-16`（v1.5 L283）、`3.1.1`（v1.5 L293）、[3.2.3](./requirements_specification.md#L351-L357)、`4.4`（v1.5 L513）、`NFR-SEC-01`（v1.5 L660）
- **问题**：
  1. **四重长度上限互相打架**：文档同时存在 `maxlen=128 字符`（UTF-8 中文 128 字符最高可达 384–512 字节）、`pam_unix` 辅助路径 / `PAM_MAX_RESP_SIZE` 的 **512 字节**、全局硬上限 **4096 字节** 以及 IPMI 的 **20 字节**。若管理员把 `maxlen` 配大（如 200 字符含多字节 UTF-8），原生 `wardlib` 允许通过（<4096 字节），但进入 PAM 对话层（`PAM_MAX_RESP_SIZE=512` 字节）或 `ward_chkpwd` 时却会被拒绝！必须明确各入口有效字节上限的包含关系（例如 PAM 路径下总字节上限固定为 `PAM_MAX_RESP_SIZE` 即 512 字节，超出直接拒绝而非截断，且 `ward-pam-check` 对超限策略配置发出告警）。
  2. **`chpasswd` 最终标准构建的行为未写透**：[3.2.3](./requirements_specification.md#L351-L355) 分别描述了“非 PAM 构建”和“启用 PAM 构建”，但未明确**首版标准构建（启用 PAM）中 `chpasswd` 同时支持两条路径的切换条件**：在 shadow 4.14.3 启用 PAM 构建中，默认走 PAM（逐用户处理），但**显式传 `-c` 或 `-e` 时会自动绕过 PAM 走本地直接写入**；而且上游 4.14.3 绕过 PAM 时**并不执行** `wardlib`/历史口令检查。本产品要求 `-c` 模式仍执行 `wardlib` 和历史策略，属于**刻意改变上游行为的产品增强**，必须明确写进首版标准构建契约并提前在 `CMP-05` 登记为批准差异，否则 `AT-21` 差分验收必挂。

### R5. 第 11 章待确认项重复打架，且复审门禁将独立可开工的 `wardlib` 卡死
- **涉及位置**：`文档状态`（v1.5 L26）、`FR-W-13`（v1.5 L280）、[第 9 章](./requirements_specification.md#L759-L760)、[第 11 章](./requirements_specification.md#L790-L809)
- **问题**：
  1. **内部重复与自相矛盾**：
     - 第 11 章第 6 项和第 9 项重复（都是非 root 代验与执行路径/IPC）；
     - 第 12 项还在问“是否将 `FR-W-13` 九个接口升为 P0”，但正文 `FR-W-13`（v1.5 L280） 与 `CMP-04`（v1.5 L222） 已经写成了 **P0**；
     - 第 4 项称 `libpwquality 1.4.x` 补丁版本待定，但 `3.1.1 L291`（v1.5 L291） 已按 `1.4.5` 细化了 GECOS 规则；
     - 第 3 项（`ASM-02` 默认算法待确认）与 `4.4 节`（v1.5 L511） 仍并存，建议产品侧尽早一锤定音。
  2. **过度耦合阻塞阶段一启动**：`L809 复审出口`（v1.5 L809） 要求第 6、8～12 项（包含 PAM 基准栈、设备实际包清单、OS 维护通道等阶段二/三事项）全部有结论才可冻结 SRS，且 `L760`（v1.5 L760） 要求阶段零全部完成才能启动阶段一。这会导致**与 PAM/shadow/IPMI/掉电事务完全解耦的第 1 层 `wardlib`** 白白等待跨团队流程而无法启动研发。
- **修复建议**：合并去重第 11 章，将冻结门禁拆为两级——**SRS 总体冻结 + 阶段一放行门禁**（只需定完 `wardlib`、`libpwquality` 版本、基础 C 库接口），以及 **阶段二/阶段三前置门禁**（账号事务、非 root IPC、PAM 基准栈、SM3 互通），允许阶段一研发与阶段二/三跨团队对齐并行推进。

---

## 三、🟠 重要问题（建议本轮一并修复）

### M1. CrackLib 2.9.11 对照遗漏 `dictpath == NULL` 与当前用户上下文语义
- **涉及位置**：`FR-W-12`（v1.5 L279）、`3.1.2 节`（v1.5 L298）
- **问题**：
  1. CrackLib 2.9.11 中，调用 `FascistCheck(pw, NULL)` 或 `FascistCheckUser(pw, NULL, ...)` 时，**`dictpath == NULL` 表示自动使用默认词库路径（`GetDefaultCracklibDict()`）**；但 `3.1.2` 只写了“显式路径无法解析时须报告词库错误”，漏写了 `NULL` 的合法回退语义。
  2. 上游 `FascistCheck(pw, dictpath)` 内部还会通过 `getpwuid(getuid())` 获取当前调用进程用户的用户名和 GECOS 执行检查（而 `FascistCheckUser` 改为使用显式传入的 `user`/`gecos`）。若不写明，实现时易遗漏 `FascistCheck` 的隐式用户检查，导致 `AT-22` 差分失败。

### M2. Linux-PAM 1.5.3 迁移必需的底层头文件/宏与 `pam_start_confdir` 沙箱边界缺失
- **涉及位置**：`FR-P-01`（v1.5 L369）、`FR-P-03`（v1.5 L371）、`FR-P-12`（v1.5 L380）、`FR-B-01`（v1.5 L445）
- **问题**：
  1. 迁移 `sshd`、`sudo` 及第三方 `pam_*.so` 时高频依赖 `<security/_pam_types.h>` 与 `<security/_pam_macros.h>`，以及完整的 30+ 个 `PAM_*` 返回码宏、对话/改密/凭证标志宏（`PAM_SILENT`、`PAM_CHANGE_EXPIRED_AUTHTOK`、`PAM_DISALLOW_NULL_AUTHTOK`、`PAM_ESTABLISH_CRED` 等）和 `PAM_MAX_NUM_MSG` / `PAM_MAX_MSG_SIZE` / `PAM_MAX_RESP_SIZE`。应在 `FR-P-01`/`FR-P-03` 明确涵盖。
  2. `FR-P-03` 漏列第三方与特权模块常用的 `pam_modutil_read`/`write`、`pam_modutil_drop_priv`/`regain_priv`、`pam_modutil_sanitize_helper_fds`（需明确支持或记入差异）。
  3. `FR-P-12`（v1.5 L380） 限制 `pam_start_confdir` 仅允许批准的配置根，须明确**仅对 SUID / 特权服务生效**；普通非特权进程（如单元/差分测试使用临时沙箱目录）调用 `pam_start_confdir` 须允许，避免自断测试路径。

### M3. `shadow 4.14.3` 的工具分类、管理参数与预计算哈希入口存在 4 处缺口
- **涉及位置**：`FR-A-11`（v1.5 L315）、`FR-A-12`（v1.5 L316）、[3.2.3](./requirements_specification.md#L351-L357)、[第 9 章](./requirements_specification.md#L761-L762)
- **问题**：
  1. **`gpasswd` 错分到“依赖 PAM 的 CLI 工具”**：`L762`（v1.5 L762） 把 `gpasswd` 归入阶段三“依赖 PAM 的 CLI”，但 `shadow 4.14.3` 的 `gpasswd` 并不调用 PAM（只管理 `/etc/group` 与 `/etc/gshadow`），应归入阶段二不依赖 PAM 的 CLI。
  2. **`passwd` 非交互管理参数遗漏**：`FR-A-11` 仅说明 `passwd` 交互改密走 PAM，未覆盖 BMC 脚本高频使用的管理选项（`-l` 锁定、`-u` 解锁、`-d` 清空口令、`-e` 立即过期、`-S` 查询状态、`-n/-x/-w/-i` 设置有效期），这些选项在 shadow 4.14.3 中直接修改 `/etc/shadow`（应走 `libacct`）而非 PAM 改密栈；此外 **`passwd --stdin` 并非 shadow 4.14.3 上游选项**（属 RHEL/Fedora 补丁），若迁移脚本需要须显式记为设备发行版扩展。
  3. **`useradd -p` / `usermod -p` 绕过缺口**：`3.2.3` 对 `chpasswd -e` 做了严格约束，但 `useradd -p <hash>` 和 `usermod -p <hash>` 同样接收预计算哈希且可操作 `ipmi` 组用户，却未纳入同一合规/IPMI 约束规则，形成安全绕过口子。
  4. **`login` / `su` 上游来源分歧**：现代多数 Linux 发行版（含 openEuler / RHEL / Debian 12+）的 `login` 与 `su` 来自 `util-linux` 而非 `shadow`。建议在 `FR-A-11` 明确以 `shadow 4.14.3` 为基线，同时在阶段零核查目标迁移脚本是否使用了 `util-linux` 特有选项（如 `su -w` / `su -P`）。

### M4. 5.2 节对自研 C 库团队诉求的 3 处落地盲区
- **涉及位置**：`LIBC-PROC-01`（v1.5 L583）、`LIBC-TIME-01`（v1.5 L599）、`LIBC-IPC-01`（v1.5 L605）
- **问题**：
  1. **`closefrom` 实现风险**：`closefrom()` 是 **glibc 2.34 才新加入**的接口。许多按 glibc 2.34 演进的自研 C 库可能尚未补齐它。建议在 `LIBC-PROC-01` 注明：优先级可降为 P1（或标明若暂缺，允许本套件通过遍历 `/proc/self/fd` 或 `sysconf(_SC_OPEN_MAX)` 兜底），避免单个非核心函数卡住 C 库联调。
  2. **`LIBC-IPC-01` 条件依赖缺少决策时限**：标为“P0（选用时）”，但若 BMC 业务团队迟迟不确定是否需要非 root 代验任意用户，C 库团队无法判断是否需要开发/验收 `SO_PEERCRED` 和 `accept4`。须给出明确决策截止点（最晚阶段一中期前冻结）。
  3. **密码库早期启动依赖约束缺失**：`CRYPTO-04`（v1.5 L623） 规定了无循环依赖，但未强调**早期启动可用性**——若 `libcrypt.so.1` 动态链接公司密码算法库，该算法库必须位于早期启动可见的基础库路径（或由 `libcrypt` 静态链接 SM3 对象），否则早起维护/恢复阶段无法认证。

### M5. `3.3.2` 改密时序缺少“自助改密 / root 改密 / 过期强制改密”三场景权限与规则矩阵
- **涉及位置**：[3.3.2 节](./requirements_specification.md#L396-L403)、`FR-P-06`（v1.5 L374）
- **问题**：BMC 改密存在三种典型场景：① 普通用户自助改密；② `root`/授权管理员重置他人密码；③ 密码过期用户登录时触发 `PAM_CHANGE_EXPIRED_AUTHTOK`。三者在“是否校验旧口令、是否受 `PASS_MIN_DAYS` 限制、是否受 `enforce_for_root` 约束、是否查历史口令”上行为完全不同，建议在 `3.3.2` 补一张 3 行对照表，避免 `sshd` 过期改密和 Web 管理员重置出现行为偏差。

### M6. IPMI 密钥轮换掉电原子性与“后入 `ipmi` 组”通道隔离未写明
- **涉及位置**：`FR-I-03`（v1.5 L427）、`FR-I-05`（v1.5 L429）、`FR-I-06`（v1.5 L430）
- **问题**：
  1. `FR-I-06` 提到密钥轮换期间的代次一致性，但未定义**轮换写入中途掉电如何原子恢复**（应明确纳入 `3.2.1` 同类原子提交与双代次过渡机制）。
  2. `FR-I-05` 规定用户新加入 `ipmi` 组后凭据为“未登记”，建议补一句明确隔离要求：**在重新设置合规口令前，仅 IPMI over LAN 拒绝该用户，不得影响其 SSH / Web / 串口正常登录**。

---

## 四、🟡 一般与文档可维护性建议（5 项）

| 编号 | 位置 | 问题描述与建议 |
| :--- | :--- | :--- |
| **m1** | `2.4 节 L211`（v1.5 L211）、`3.1.1 L291`（v1.5 L291） | 正文已实际按 `libpwquality 1.4.5` 写死了 GECOS 规则，建议在 2.4 节直接锁定为 **`libpwquality 1.4.5`**（与 Linux-PAM 1.5.3 / shadow 4.14.3 / CrackLib 2.9.11 对齐，同时清理第 11 章第 4 项半吊子状态）。 |
| **m2** | [第 8.1 节](./requirements_specification.md#L714-L734)、[第 11 章](./requirements_specification.md#L801-L809) | 正文直接把外部评审报告的临时编号（`B01～B05`、`H01～H10`、`M01～M04`）当作主标题和门禁条件，导致未读过 `srs_v1.2_technical_review.md` 的跨团队读者难以直接理解。建议正式冻结稿中改为以正式条款号与 `AT-*` 为主，历史评审号仅保留在追溯列中。 |
| **m3** | `FR-A-15`（v1.5 L319）、[3.2.3 节](./requirements_specification.md#L347-L357) | `3.2.3` 将“上线前存量镜像迁移预检”和“日常运维 `chpasswd` 批量改密”混在同一小节，建议拆分为两个独立条款，便于归属测试与交付边界。 |
| **m4** | [5.3 节](./requirements_specification.md#L616-L624) | 确认公司密码算法库接口时，建议一并确认 SM4-GCM / AES-GCM 及 HMAC-SM3 的单接口调用方式是否已就绪，并把 `CRYPTO-04` 早期启动库路径约束（见 M4-3）补入该表。 |
| **m5** | [README.md](../README.md) | 仓库已新增 [docs/srs_v1.2_technical_review.md](./srs_v1.2_technical_review.md)，`README.md` 文档目录漏列该文件，建议下一提交一并补全。 |

---

## 五、收敛到 v1.6 冻结稿的建议步骤

1. **优先立刻修掉 R1～R5（特别是 R2 `$sm3$` 算法结构误写与 R3 `<shadow.h>`/`<grp.h>` 契约漏改）**，确保发给自研 C 库团队的 5.2 节零技术误差；
2. **顺手补齐 M1～M6 与 m1～m5**，将 `libpwquality` 锁定至 `1.4.5`，修正 `gpasswd` 阶段归属并补全 `useradd -p`/`usermod -p`、CrackLib `NULL` 路径及 PAM 改密三场景表；
3. **拆开门禁（R5）**：SRS 升级至 **v1.6** 后，即可在**不等待全部阶段二/三板卡与业务细节拍板的前提下**，同步启动：① 向自研 C 库团队正式发出 5.2 节接口单；② 启动 **阶段一 `wardlib`** 的概要设计与工程骨架搭建。
