# 软件需求分析说明书（SRS）
## 嵌入式认证与账号安全套件（替代 Linux-PAM + shadow + cracklib）

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | v1.6（冻结候选稿，基于 v1.5 · `a7d09bc`） |
| **编制日期** | 2026-12-19 |
| **组件命名** | 第 1 层 `wardlib`（已定名）；第 2 层 `libacct`、第 3 层 `ward-pam`、套件总称均为**暂定代号**，最终命名待定 |
| **目标平台** | 面向 BMC 等大型嵌入式设备的自研嵌入式操作系统（Flash/RAM 资源充足，`/etc` 可写） |
| **底层 C 库** | 自研 C 库，符合 POSIX，**以 glibc 2.34 为兼容基线** |
| **开发语言** | 纯 C 语言（C99 / C11） |
| **替代目标** | `cracklib`（并吸收 `libpwquality` 核心能力）、`shadow`（`shadow-utils`）、`Linux-PAM` |
| **上游对标版本** | Linux-PAM **1.5.3**、shadow **4.14.3**、CrackLib **2.9.11**、libpwquality **1.4.5**。四项版本均已确定，构建与差异验收见 2.4 节 |

### 修订记录

| 版本 | 日期 | 变更说明 |
| :--- | :--- | :--- |
| v1.0 | 2026-12-19 | 初稿：确立纯 C 三层共享内核架构与 Linux 迁移兼容的总体需求 |
| v1.1 | 2026-12-19 | 明确 BMC 场景；SM3、`dlopen` 升为 P0；新增对 C 库的接口依赖章节 |
| v1.2 | 2026-12-19 | 按审查报告修复全部 20 个问题，并写入已确定的决策：<br>1. 兼容级别定为**源码接口级 + 接口功能级**（2.4 节）；<br>2. 自研 C 库**以 glibc 2.34 为兼容基线**，`libcrypt`（含 `$sm3$` 扩展）**由 C 库团队提供和长期维护**（5.2 节）；<br>3. 新增对**公司现有密码算法库**的外部依赖（5.3 节）；<br>4. IPMI 凭据作为**可选特性，默认关闭**（3.4 节）；<br>5. 失败锁定可选“重启后保持 / 不保持”，**默认保持**（FR-A-07）；<br>6. 新增：范围外声明、权限模型、假设与约束、构建与链接兼容、配置文件兼容矩阵、默认策略参数、内核/文件系统依赖、开源合规、需求追踪矩阵；<br>7. 调整分阶段计划的依赖顺序；所有需求统一编号，优先级重新分级。 |
| v1.3 | 2026-12-19 | 全面重构第 1 章引言：新增**多角色阅读引导**、**项目背景与自研动因**以及按五大维度系统梳理的**原始需求陈述（U1–U12）**，与第 10 章需求追踪矩阵建立端到端闭环。 |
| v1.4 | 2026-12-19 | 在 v1.3 的 U1–U12 基础上纳入 v1.2 独立技术评审的 19 项建议。修订权限、事务、PAM、锁定和发布要求，新增 AT-01～19。第 11 章列出尚待确认的取值与方案。 |
| v1.5 | 2026-12-19 | 确定三项上游版本，细化 PAM 配置及模块语义、账号工具的构建模式与路径选项、CrackLib 接口与词库迁移。新增 AT-20～22 版本对照场景，保留 AT-01～19 的评审编号。 |
| v1.6 | 2026-12-19 | 吸收 v1.5 复审报告的全部 16 项建议：<br>1. 修正 `LIBC-CRYPT-02`：openEuler `$sm3$` 算法结构改为参照 **`sha256crypt`**（256 位 / 32 字节 / 43 字符）；<br>2. 补齐 `LIBC-NSS-02/04`（`<shadow.h>`/`<grp.h>`）语义拆分与 `EACCES` 权限错误，明确 `closefrom` 兜底与密码库早期启动路径约束；<br>3. 消除 `FR-A-03` / `3.2.1` / `FR-A-07` / `KERN-05` 的跨挂载点与备份顺序冲突；<br>4. 收口四重口令长度上限、明确标准构建 `chpasswd` 路径、补全 `passwd` 管理参数与 `useradd -p`/`usermod -p` 约束，将 `gpasswd` 归回阶段二；<br>5. 补全 CrackLib `dictpath == NULL` 与当前用户检查语义、PAM 底层头文件/宏与改密三场景表、IPMI 密钥轮换原子性与通道隔离；<br>6. 锁定 `libpwquality 1.4.5`，去重第 11 章并将门禁拆分为“阶段一 `wardlib` 独立放行”与“阶段二/三前置门禁”。 |

> **文档状态**　本文为冻结候选稿。第 11 章按两级门禁管理待定项：完成**门禁 A**即可正式下发 C 库接口清单并启动阶段一 `wardlib` 研发，无需等待全部阶段二/三板卡与业务细节拍板；验收用例尚未执行。

### 优先级定义

| 级别 | 含义 |
| :--- | :--- |
| **P0（必须）** | 首个正式版本必须交付，缺失则不能发布 |
| **P1（应该）** | 首个正式版本应当交付；如有延期，需评审同意 |
| **P2（可以）** | 可选或后续版本交付，通过编译开关或配置启用 |

---

## 1. 引言

### 1.1 编写目的与阅读引导
本《软件需求分析说明书》（SRS）面向公司**自研嵌入式操作系统**的身份认证与本地账号安全底座建设项目，旨在全面、清晰地界定替代传统 Linux 开源三件套（**`Linux-PAM` + `shadow` + `cracklib`**）的自研纯 C 软件套件的原始业务诉求、架构分层、功能边界、Linux 迁移兼容性契约、跨团队外部依赖以及验收标准。

本文档经评审签署后，作为后续**概要设计、跨团队接口签署（自研 C 库 / 密码算法库 / OS 内核）、洁净室编码开发与集成验收**的基准。不同角色可按以下路径快速定位重点章节：

| 目标读者 | 建议重点阅读章节 | 核心关注点 |
| :--- | :--- | :--- |
| **项目负责人 / 产品与架构评审** | 第 1、2、4、9、10、11 章 | 原始需求闭环、三层重构决策、迁移范围、分阶段交付节奏与待决策事项 |
| **本套件研发团队（C 工程师）** | 第 2、3、4、6、7 章 | 分层架构、权限模型、功能细则、配置文件与构建兼容、非功能指标、洁净室规范 |
| **自研 C 库（libc）团队** | **1.3 节（U5/U6）与 5.2 节** | glibc 2.34 兼容基线、`libcrypt` 长期维护与 `$sm3$` 扩展约束、`LIBC-*` 接口清单及 `LIBC-ACK-01~04` |
| **公司密码算法库团队** | **5.3 节** | `CRYPTO-01~05`（SM3 / SM4 / HMAC 算法能力、工程复用要求与待补充文档） |
| **OS 内核与文件系统团队** | **5.4 节、6.3 节** | `KERN-01~08`（`fsync`/`rename` 掉电语义、文件锁、随机数、挂载约束与开机自检挂接） |
| **测试与安全合规团队** | 第 4、6、7、8、10 章 | Linux 迁移验证清单、安全与可靠性指标、开源相似度扫描、10 类验收测试与需求追踪 |

---

### 1.2 项目背景与自研动因
在传统 Linux 系统中，本地用户的身份认证、账号口令管理与弱口令拦截主要由 **`Linux-PAM`**（认证框架）、**`shadow` / `shadow-utils`**（账号与口令文件管理工具集）以及 **`cracklib`**（弱口令字典检查引擎，现代发行版常在其上叠加 `libpwquality`）协同完成。

面向公司**用于 BMC 等大型嵌入式设备的自研嵌入式操作系统**，直接沿用上述开源三件套面临三类突出挑战：
1. **自主可控与开源合规风险**：三款组件分别采用 LGPL-2.1、BSD/GPL 双许可及 BSD-3-Clause 等开源协议，构建自主可控操作系统底座需要对认证与账号安全核心组件实施洁净室自研替代。
2. **历史架构割裂与维护成本高**：传统三件套源于 1990 年代的分段拼装，存在明显的职责重叠与套娃——`shadow` 工具与 `pam_unix` 各自实现一套 `/etc/shadow` 读写与锁逻辑；口令策略散落在 `/etc/login.defs`、`/etc/pam.d/*`、`/etc/security/pwquality.conf` 与字典文件四处；现代发行版更是形成 `pam_pwquality → libpwquality → cracklib` 三层嵌套，维护与安全审计负担重。
3. **BMC 场景安全与可靠性诉求未原生覆盖**：服务器 BMC 需 7×24 小时高并发运行，既面临国密 SM3 合规、多通道认证（SSH / Web-Redfish / 串口 / 第三方 LDAP-RADIUS 插件 / 可选 IPMI）与可配置防爆破锁定等安全诉求，又要求在意外掉电或 Watchdog 硬件复位场景下保证账号数据库零损坏、不发生设备“变砖”无法登录的事故。

与此同时，大量原本运行在 Linux 上的服务软件、第三方认证插件和运维脚本需要向自研嵌入式操作系统平滑迁移。因此，本项目既要实现**核心代码 100% 自主研发与架构重塑**，又必须守住**面向 Linux 迁移代码的兼容性底线**。

---

### 1.3 原始需求系统化描述
本节将项目立项与前期方案讨论中明确的全部**原始需求**按五个维度系统化归纳为 **`U1` ~ `U12`**，作为整份说明书的源头输入（每一条均可在第 10 章《需求追踪矩阵》中追踪到对应的详细规格与验证项）。

#### 1.3.1 替代目标与架构重塑（U1–U2）
- **U1（三件套自研替代）**：面向自研嵌入式操作系统，自研替代开源软件 **`Linux-PAM`、`shadow`、`cracklib`**，完整承接本地口令强度检测、本地账号/口令生命周期管理与可插拔认证调度能力（并同步吸收现代 Linux 中 `libpwquality` 对 `cracklib` 的上层策略能力）。
- **U2（命名确立与分层重组）**：明确将替代 `cracklib` 的底层口令安全引擎命名为 **`wardlib`**；不采用机械 1:1 复刻三款开源软件历史割裂结构的做法，而是按职责**重新分层组合**（内部共享安全内核消除重复实现，外部保持标准接口兼容）。第 2、3 层及套件整体正式名称暂待后续评审锁定。

#### 1.3.2 目标平台与运行环境（U7）
- **U7（BMC 大型嵌入式设备特征）**：目标运行载体为服务器 **BMC 等大型嵌入式管理控制器**。与传统极简 MCU/微嵌入式设备不同，目标平台 **Flash 与 RAM 资源充足**（支持完整词库、完善审计与扩展模块），且 **`/etc` 目录为可写文件系统**（非只读根文件系统，可直接沿用 Linux 标准 `/etc` 路径，同时须保障掉电与异常复位时的原子写入和自愈能力）。

#### 1.3.3 迁移兼容性与语言约束（U3–U4）
- **U3（Linux 迁移兼容级别）**：必须保障原运行在 Linux 上的应用程序、第三方认证模块及运维脚本能够平滑迁移到自研嵌入式操作系统。兼容级别明确为**源码接口级兼容 + 接口功能级兼容**（头文件、函数原型、常量、调用语义与 CLI 行为兼容，代码重新编译后即可一致运行），**暂不要求** Linux 上已编译好的二进制可执行文件或动态库直接迁移运行。
- **U4（纯 C 语言技术栈）**：被替代的三款开源软件均采用 C 语言实现，自研替代套件**保持纯 C 语言开发**（C99/C11），确保与自研 OS 内核、自研 C 库、交叉编译工具链及现有 C 生态无缝衔接，不引入其他语言运行时。

#### 1.3.4 底层 C 库协同与既有资产复用（U5–U6、U10）
- **U5（底层自研 C 库基线与显式接口诉求）**：套件运行在公司自研的、符合 POSIX 标准且**以 glibc 2.34 为兼容基线**的 C 库之上。所有被本套件依赖的底层 C 库接口，必须在本文档中逐项列出并明确语义与兼容性要求，作为可直接传递给自研 C 库团队的接口需求清单。
- **U6（`libcrypt` 归属与长期维护约束）**：按 glibc 2.34 的组件边界，口令哈希库 `libcrypt`（`<crypt.h>`、`crypt`/`crypt_r` 及国密扩展）由**自研 C 库团队提供并承担后续长期维护**；须将该约束显式写入对 C 库团队的诉求章节，确保未来 C 库演进升级兼容基线时不会遗忘或移除该能力。
- **U10（复用公司现有密码算法库）**：公司已具备现成的密码算法库可供复用，本项目与关联组件应直接复用既有密码算法实现，避免重复研发基础密码算法，并将该依赖明确纳入外部依赖章节。

#### 1.3.5 核心安全特性与可选边界（U8–U9、U11–U12）
- **U8（国密 SM3 口令哈希）**：必须支持国密 **SM3** 口令哈希算法（`$sm3$`），满足国产化与安全基线要求。
- **U9（动态加载第三方 PAM 模块）**：PAM 认证框架必须支持通过 **`dlopen`** 动态加载第三方认证模块（`pam_*.so`），满足远端身份源（如 LDAP/AD/RADIUS 等）及业务自定义认证插件的迁移与扩展需求。
- **U11（IPMI 凭据可选且默认关闭）**：针对 BMC 场景下 IPMI 2.0 RMCP+ 协议需要可逆口令存储的特殊性及固有协议安全风险，IPMI 凭据配套支持作为**可选特性并默认关闭**，仅在产品按需显式开启时启用。
- **U12（失败锁定双模式可配）**：防暴力破解锁定机制必须同时支持**“设备重启后保持锁定”**与**“设备重启后不保持锁定”**两种可选配置，且**默认配置为“保持锁定”**，兼顾高安全合规场景与特殊运维需求。

---

### 1.4 总体替代策略
基于上述原始需求（`U1`–`U12`），本项目确定采用**“对内重新分层融合，对外按 Linux 接口兼容”**的总体实施策略：
1. **对内融合去重**：抽取公共安全基线（`common`），建立三层递进内核——第 1 层 `wardlib`（统一口令强度与词库引擎，消灭 `cracklib`/`libpwquality` 套娃）、第 2 层 `libacct`（唯一操作账号与凭据文件的掉电安全事务内核，消灭 `shadow`/`pam_unix` 重复实现）、第 3 层 `ward-pam`（内置核心模块直接复用下两层，同时以 `dlopen` 兼容第三方模块）。
2. **对外严格兼容**：在头文件、链接名、函数语义、配置文件与 CLI 行为上严格对齐 Linux 生态，确保 `OpenSSH sshd`、Web/Redfish 后端、`sudo`、第三方 PAM 插件及运维脚本按源码级与功能级平滑迁移。
3. **跨团队职责解耦**：明确划清本套件与自研 C 库（含 `libcrypt`）、公司密码算法库、OS 内核/文件系统以及上层业务服务（含 IPMI 服务进程）的边界，以编号化契约推进并行开发与联调。

### 1.5 范围外声明
以下内容**不属于**本项目的交付范围，由括号内的责任方负责：

| 范围外对象 | 说明 / 责任方 |
| :--- | :--- |
| `libcrypt`（`<crypt.h>`、`crypt_r`，含 SM3-crypt） | 由**自研 C 库团队**提供和维护（见 5.2 节）；本项目是使用方 |
| SM3 / SM4 / SHA 等密码算法实现 | 复用**公司现有密码算法库**（见 5.3 节） |
| `sudo`、OpenSSH、Web/Redfish 服务、IPMI 服务进程（`ipmid`/`netipmid` 等） | 各自的业务或移植团队负责；本项目只提供 PAM 接口和凭据能力 |
| NSS 远端账号模块（`libnss_ldap` / `libnss_sss` 等）、`sssd`、`nscd` | 由 C 库团队或相关移植团队负责；本项目只负责本地账号的读写 |
| util-linux 中的其他账号工具（如 `chsh`、`chfn` 的 util-linux 版本、`runuser`） | 不在本期范围（可参考 FR-A-13 的 P2 清单） |
| cracklib 的 Python 绑定、`libpwquality` 的 Python 绑定 | 不提供（项目统一使用 C 语言） |
| 旧 CrackLib 二进制词库（`.pwd/.pwi/.hwm`）的直接读取 | 不兼容；用 `ward-pack` 从明文词表重新生成 |

### 1.6 术语与缩略语

| 术语 | 定义 |
| :--- | :--- |
| **BMC** | Baseboard Management Controller，服务器基板管理控制器 |
| **PAM** | Pluggable Authentication Modules，可插拔认证模块框架 |
| **SPI** | PAM 框架面向模块的插件接口（`pam_sm_*`） |
| **NSS** | Name Service Switch，C 库查询用户、组数据库的机制 |
| **GECOS** | `/etc/passwd` 第 5 字段，存放用户全名或备注 |
| **Mangle** | 弱口令变形还原规则（大小写、反转、Leet 替换、首尾剥离等） |
| **`.wdict`** | `wardlib` 定义的单文件只读二进制词库格式 |
| **IPMI / RMCP+ / RAKP** | 服务器带外管理协议 / 其 LAN 会话协议 / 其挑战—应答认证过程（RAKP 需要可逆口令） |
| **洁净室开发** | 只依据公开规范和接口文档独立实现，不参考、不复制被替代软件的源代码 |

---

## 2. 总体架构与约束

### 2.1 分层架构

```mermaid
flowchart TD
    MIG["Linux 迁移程序与 BMC 服务 (sshd / Web-Redfish / sudo / 运维脚本)"]
    IPMID["IPMI 服务进程 (范围外, 可选对接)"]
    EXT_PAM["第三方 PAM 模块 (pam_ldap / pam_radius 等 .so)"]
    API["兼容头文件与库 (pam_appl.h / pam_modules.h / pam_misc.h / crack.h / pwquality.h)"]
    CLI["兼容 CLI 工具集 (passwd / chpasswd / useradd / usermod / chage / login / su 等)"]
    L3["第 3 层: ward-pam (libpam + libpam_misc + 内置模块 + dlopen 第三方模块)"]
    IPMIC["可选: IPMI 凭据模块 (默认关闭)"]
    L2["第 2 层: libacct (账号与凭据事务内核, 统一写入 passwd / shadow / group)"]
    L1["第 1 层: wardlib (口令安全引擎, 替代 cracklib 并吸收 libpwquality)"]
    COM["common (安全清零 / 恒定时间比较 / 原子写 / 审计回调)"]
    LIBC["自研 C 库 (glibc 2.34 兼容, 含 libcrypt 与 SM3-crypt)"]
    CRYPTO["公司密码算法库 (SM3 / SM4 / HMAC 等)"]
    KERN["OS 内核与文件系统"]

    MIG --> API
    MIG --> CLI
    EXT_PAM --> L3
    API --> L3
    API --> L1
    CLI --> L2
    CLI --> L3
    L3 --> L2
    L3 --> L1
    L3 --> IPMIC
    IPMID --> L2
    IPMID --> IPMIC
    IPMIC --> L2
    IPMIC --> CRYPTO
    L2 --> L1
    L1 --> COM
    L2 --> COM
    L3 --> COM
    COM --> LIBC
    L2 --> LIBC
    L3 --> LIBC
    LIBC --> CRYPTO
    LIBC --> KERN
```

### 2.2 模块划分与交付形态
源码层面共享 `common` 和下层内核；构建层面可拆分为独立的交付组件，分阶段验收：

| 层次 | 模块（暂定名） | 替代对象 | 职责边界 | 交付物 |
| :--- | :--- | :--- | :--- | :--- |
| 公共层 | `common` | 内部库 | 安全清零、恒定时间比较、安全字符串、统一错误码、原子写、审计回调 | 内部静态库 |
| 第 1 层 | `wardlib` | `cracklib`（并覆盖 `libpwquality` 核心能力） | 词库、弱口令与变形检测、策略、评分、口令生成、`<crack.h>` / `<pwquality.h>` 兼容层 | `libward`、`libcrack`、`libpwquality` 兼容库、`ward-pack`、`ward-check` |
| 第 2 层 | `libacct` + CLI | `shadow` | 账号文件唯一读写入口、掉电原子写、调用 `libcrypt` 计算哈希、生命周期、失败锁定、历史口令、CLI 工具 | `libacct`、CLI 工具集、口令校验辅助程序 |
| 第 3 层 | `ward-pam` | `Linux-PAM` | PAM 应用接口与模块 SPI、配置解析、内置模块、`dlopen` 加载第三方模块、审计 | `libpam.so.0`、`libpam_misc.so.0`、头文件、内置模块 |
| 可选 | IPMI 凭据模块 | OpenBMC `pam-ipmi` 类功能 | IPMI 用户可逆凭据的加密存储与同步（默认关闭） | 编译开关控制 |

### 2.3 运行环境约束

| 编号 | 约束 |
| :--- | :--- |
| **CON-01** | 运行于 BMC 等大型嵌入式系统；Flash 与 RAM 资源充足；`/etc` 为可写文件系统。账号文件路径保留编译期配置宏（仅用于测试沙箱）。 |
| **CON-02** | 只使用 C99 / C11 编写，不引入 C++、Rust、Python 等运行时依赖；宿主机工具（如 `ward-pack`）同样用 C 编写。 |
| **CON-03** | **只允许使用 glibc 2.34 已有的 C 库接口**（接口上限）。例如：不得使用 glibc 2.36 才引入的 `arc4random`、glibc 2.38 才引入的 `strlcpy`/`strlcat`；不得依赖 glibc 2.35 才内置的 `C.UTF-8` 区域设置。 |
| **CON-04** | 不强制依赖 `gettext`、`SELinux`、`libaudit`、`libdb`、`libeconf` 等发行版依赖。 |
| **CON-05** | 支持 ARM32、ARM64、RISC-V、x86_64 交叉编译；同时提供静态库和动态库。**启用第三方 PAM 模块时，应用必须链接动态库 `libpam.so.0`**，不得静态链接 `libpam.a`，以免模块回调 `pam_*` 函数时找不到符号或出现两份 libpam 实例。 |

### 2.4 兼容级别定义（已确定）

| 编号 | 需求 | 优先级 |
| :--- | :--- | :--- |
| **CMP-01** | **源码接口级兼容**：头文件名和安装路径、函数原型、类型名、宏和常量名、结构体成员名，与 Linux 上对应软件一致。迁移代码**不改源码**即可在自研 OS 上编译通过。 | P0 |
| **CMP-02** | **接口功能级兼容**：在相同输入和配置下，接口的返回值、错误码、副作用（文件内容、日志事件）和调用时序语义与 Linux 原实现一致。CLI 工具的参数、退出码和标准输出格式一致。按 2.4.1 节逐项验收，只有事先获批的差异可按例外预期通过。 | P0 |
| **CMP-03** | **不要求二进制级兼容**：不要求 Linux 上已编译的程序或 `.so` 直接运行，不要求 SONAME 版本、ELF 符号版本、结构体内存布局逐字节一致。**建议**公共常量的数值（如 `PAM_SUCCESS`、`PAM_PROMPT_ECHO_OFF`、各 `PAM_*` item 编号）与 Linux 保持一致，方便排查问题和移植调试工具。 | P0 |

下表规定上游功能参照。四项指定版本均已固定。发布链接指向上游标签，短提交号供核对。对标版本约束接口行为，不要求把上游实现编入产品。

| 兼容对象 | 参照版本与上游标签 | 验收范围 |
| :--- | :--- | :--- |
| PAM 框架和模块 | [Linux-PAM 1.5.3 · v1.5.3](https://github.com/linux-pam/linux-pam/releases/tag/v1.5.3) · `bf07335` | 应用 API、模块 SPI、配置调度、列入范围的上游模块及 `faillock` 工具。见 3.3 节、AT-20 |
| 账号工具 | [shadow 4.14.3 · 4.14.3](https://github.com/shadow-maint/shadow/releases/tag/4.14.3) · `eae0b02` | shadow-utils 的命令选项、退出码、输出、账号文件和会话副作用。见 3.2 节、AT-21 |
| `<crack.h>` 和兼容 CLI | [CrackLib 2.9.11 · v2.9.11](https://github.com/cracklib/cracklib/releases/tag/v2.9.11) · `4cf5125` | FR-W-12 的三项接口及 FR-W-14 的兼容模式，见 AT-22 |
| `<pwquality.h>`、`pam_pwquality` | [libpwquality 1.4.5 · libpwquality-1.4.5](https://github.com/libpwquality/libpwquality/releases/tag/libpwquality-1.4.5) | FR-W-13、3.1.1 节及策略语义单独验收，不随 CrackLib 或 PAM 版本推定，见 AT-11 |
| `<crypt.h>` | glibc 2.34 的 libcrypt 接口与公司扩展 | 由 C 库团队提供。SM3-crypt 另按 LIBC-CRYPT-02 验证 |

#### 2.4.1 兼容范围与发布组合

**CMP-04（P0）**　阶段零为四项基准分别登记上游标签、完整提交号或发行包校验值、架构、工具链、编译选项、依赖、配置、语言环境、词库及合成样本编号。逐项记录实际调用者、头文件、符号、模块参数、命令来源及测试。概要设计阶段冻结构建组合与其余待定依赖，四项已定版本的变更须修订本表并重跑受影响用例。

对照记录分为**上游原版**和**设备发行版**两组。带发行版补丁或不同来源的同名命令须另记来源、包修订、补丁和差异。例如设备的 `login` 或 `su` 来自 util-linux 时，增加迁移样本，不能代替 shadow 4.14.3。产品扩展（如 `sm3`、`lock_persist` 和 `.wdict`）单独验证。上游没有对应项时记录扩展边界。涉及已有行为的变化按 CMP-05 处理。

| 构建 | 必备能力 | 放行条件 |
| :--- | :--- | :--- |
| 首版标准构建 | 全部 P0，含两套口令兼容入口、动态 PAM 模块、核心 CLI 和两种锁定模式。IPMI 编译及运行开关默认关 | MIG-01～07 全部通过。P1 延期须事先评审，列明受影响场景，不能删减 P0 |
| 产品裁剪构建 | 按批准的开关清单构建，列出省略能力和受影响调用方 | 逐项验证保留能力及关闭行为。缺失 P0 时只认可其裁剪范围，不能替代标准构建验收 |
| 特性验证构建 | 对单独启用的功能验证完整依赖和开关组合 | IPMI 交付时须另测编译开且运行关、两者均开及启用后关闭。延期时标记未交付并附批准记录 |

**CMP-05（P0）**　测试前在《兼容差异说明》中按构建登记差异编号、参照结果、产品预期、受影响调用方、原因、风险、批准人和回归用例。未经批准的差异或缺失能力判失败。随机盐按格式、随机性来源和互通结果核验，时间戳按事件顺序和约定误差核验，沙箱根路径可归一化。错误码、授权结果、调用顺序和文件状态不得一并忽略。

### 2.5 权限模型

| 编号 | 需求 | 优先级 |
| :--- | :--- | :--- |
| **SEC-PRIV-01** | 仅允许 `passwd`、`su`、`chage`（普通用户仅查本人）、`gpasswd`、`newgrp`（若纳入）、`ward_chkpwd` 依职责使用 SUID root。启动时禁用 core，按白名单重建环境，子进程仅继承明确允许的变量和描述符，完成特权步骤后尽早降权。`secure_getenv` 仅用于受限读取。`useradd`、`usermod` 等只允许 root 执行，不设 SUID。 | P0 |
| **SEC-PRIV-02** | 支持受信服务以 `shadow` 组权限只读 `0640 root:shadow` 的凭据文件，以及 `ward_chkpwd` 经管道仅校验真实调用者本人。禁止通过命令行或环境传递口令。校验权限不授予写入权。非 root 服务代用户操作须使用经授权的特权执行路径，具体部署见第 11 章。 | P0 |
| **SEC-PRIV-03** | 内置模块和 CLI 写账号文件前，必须确认有效用户为 root；文件属主和权限必须保持：`passwd`/`group` 为 `0644`，`shadow`/`gshadow` 为 `0640` 或 `0600`，可逆凭据库为 `0600`。 | P0 |
| **SEC-PRIV-04** | 执行端必须独立核实进程身份、业务操作者及其授权、目标账号、操作和请求所属的会话。认证请求的目标名不能充当已验证操作者。执行端以有效 UID 0 通过 `libacct` 写入，拒绝未授权、身份不明及越权请求。 | P0 |

#### 2.5.1 调用者与操作权限

| 调用主体 | 校验与改密授权 | 持久化、反馈与失败处理 |
| :--- | :--- | :--- |
| 普通本地用户 | 辅助程序仅校验本人。通过 `passwd` 完成本人旧凭据验证和新口令检查，禁止代改、重置和直接修改计数 | 特权入口处理历史与记账。调用者只获得本人操作结果 |
| 获准的非 root Web/Redfish 服务 | 仅在批准的服务范围内发起目标登录。本人改密须绑定已验证身份或受限的过期改密会话，重新核验操作权限。服务身份本身不授予管理重置权 | 由特权执行端负责校验后的记账、历史、改密和可选重哈希。未认证阶段统一返回失败，禁止透露账号存在性 |
| 经授权的管理进程 | 按管理授权执行指定目标的重置、锁定和解锁。与本人改密分开授权和审计 | `libacct` 按策略更新关联状态。审计保留操作者、目标和结果，不返回凭据 |

若采用本地守护进程，须按 LIBC-IPC-01 核验对端，约束允许的调用者和操作，校验会话与请求绑定。不可用时拒绝依赖该路径的操作并审计，禁止改用扩大文件权限的方式继续。若产品不需要非 root 代验任意用户，须在签署前同步调整 MIG-02 和相应发布组合。

**SEC-PRIV-05（P0）**　Web 的结构化改密反馈使用独立、带版本的应用扩展。仅向获授权的当前会话交付稳定原因码、可公开的规则参数和本地化消息。结果由调用者持有，限当次请求使用，释放时清理。不得向应用暴露 PAM 模块私有数据、口令项、历史记录或内部匹配词。标准 PAM 返回码保持不变。

### 2.6 假设与约束（需在评审中确认）

| 编号 | 假设 | 状态 |
| :--- | :--- | :--- |
| **ASM-01** | 合规基线参照**等保 2.0** 的身份鉴别要求（口令复杂度、定期更换、失败处理、审计） | 待确认 |
| **ASM-02** | 新口令默认使用 **SM3-crypt（`$sm3$`）** 哈希，可配置为 SHA-512 | 待确认 |
| **ASM-03** | 并发基线：≥16 个线程同时调用认证接口 | 待确认 |
| **ASM-04** | 参考硬件：ASPEED AST2600 级别的 BMC 芯片（双核 Cortex-A7，1.2 GHz） | 待确认 |
| **ASM-05** | `/etc` 所在文件系统类型（ext4 / UBIFS / JFFS2 / overlayfs 叠加等）由 OS 团队给出，掉电测试以此为准 | 待确认 |
| **ASM-06** | 第 4.4 节的默认策略参数为建议值，由产品侧最终确认 | 待确认 |

---

## 3. 功能需求

### 3.1 第 1 层：口令安全引擎 `wardlib`

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-W-01** | `.wdict` 词库格式 | 单文件二进制格式。文件头包含：Magic 标识、格式版本、固定的小端字节序、词条数、索引偏移、**CRC32 校验值**（用于发现损坏；防篡改依靠文件权限和系统完整性保护）。数据部分采用排序加前缀压缩（或紧凑 Trie），支持二分查找和前缀查找。加载时如果校验失败或结构越界，必须拒绝加载并返回明确的错误码，不得崩溃。 | P0 |
| **FR-W-02** | 词库编译工具 `ward-pack` | 把明文词表（每行一个词，UTF-8 编码）去重、归一化、过滤过短词条后生成 `.wdict`。支持合并多个输入文件；输出构建报告（词条数、文件大小、被过滤的条数）。宿主机和设备端都能运行。 | P0 |
| **FR-W-03** | 词库加载与多词库叠加 | 默认用 `mmap` 只读映射，`mmap` 失败时回退为 `read` 读入内存。一个上下文可同时加载多个词库（系统通用词库 + 厂商弱口令黑名单 + 管理员自定义词库），任一词库命中即视为命中。重新加载的方式：应用调用 `ward_reload()` 或重新创建上下文，不做后台自动监视。 | P0 |
| **FR-W-04** | 字典与变形检测 | 依次检查以下变形，每一项都可以单独开关：① 原样匹配；② 大小写归一；③ 整体反转；④ 去掉首尾的数字和符号；⑤ Leet 字符还原（`0→o`、`1→i/l`、`3→e`、`4→a`、`5→s`、`7→t`、`@→a`、`$→s`）；⑥ 常见英文词尾还原（`s`、`es`、`ed`、`ing`）；⑦ 子串检测：口令中出现长度 ≥ N（默认 4）的词库词即判定为弱口令。默认全部开启。 | P0 |
| **FR-W-05** | 结构与策略检测 | 可配置的参数（名称和语义与 `pwquality.conf` 对齐）：`minlen`、`maxlen`（新增）、`minclass`、`dcredit`/`ucredit`/`lcredit`/`ocredit`、`maxrepeat`、`maxclassrepeat`、`maxsequence`（字母、数字、键盘行序列，包括 `qwerty`、`asdf`、`!@#$`）、回文检测、`dictcheck`、`usercheck`、`gecoscheck`、`badwords`、`difok`。默认值见 4.4 节。 | P0 |
| **FR-W-06** | 上下文检测 | 支持传入用户名、GECOS、旧口令和禁用词。原生入口在对应检查开启时，口令不得包含用户名或 GECOS 中长度 ≥3 的词（包括反转形式）；新旧口令的差异字符数不少于 `difok`；新口令不得只是旧口令的大小写变化或循环移位。 | P0 |
| **FR-W-07** | 字符编码 | 设置新口令及执行强度检查时按 **UTF-8** 处理，由 `wardlib` **自行解码 UTF-8**，不依赖 C 库的区域设置。长度按**字符数**计算（可配置为按字节数）。非 ASCII 字符归入“其他字符”类别。非法 UTF-8 序列一律拒绝，返回专用错误码。 | P0 |
| **FR-W-08** | 结构化检查结果 | `ward_check()` 返回：是否通过、拒绝原因枚举（每种失败规则一个固定码）、可读提示文本、触发规则的参数值。提示文本提供**英文（默认）和简体中文**两套内置文本表，按上下文参数选择，不依赖 `gettext`。 | P0 |
| **FR-W-09** | 强度评分 | 输出 0–100 分及估算熵值（比特，标明模型和适用范围，不能当作已测安全强度）。固定算法版本、词库、上下文和策略，结果须可重复。设计冻结成对测试向量，仅改善一项评分因素且其余因素不退化时分数不得降低。跨配置不比较单调性。 | P1 |
| **FR-W-10** | 随机口令生成 | `ward_generate()` 使用 `getrandom`。先检查长度、字符集和策略是否明显互斥。按设计公布的最大尝试次数终止，区分不可满足、随机源故障和尝试耗尽。成功输出必须通过同一配置快照的 `ward_check()`，失败不返回部分结果。 | P1 |
| **FR-W-11** | 原生 C API | 使用显式上下文句柄 `ward_ctx_t *`，无全局可变状态，可重入、线程安全。 | P0 |
| **FR-W-12** | `<crack.h>` 兼容 | 对标 CrackLib 2.9.11，提供 `FascistCheck()`、`FascistCheckUser()`、`GetDefaultCracklibDict()`。检查通过返回 NULL，拒绝返回可读诊断，固定 `LC_ALL=C` 时英文提示逐字核对。`dictpath == NULL` 时自动使用 `GetDefaultCracklibDict()`。`FascistCheck()` 按上游行为通过当前进程 UID（`getpwuid_r(getuid(), ...)`）获取用户名与 GECOS 参与检查；`FascistCheckUser()` 使用显式传入参数。调用方不释放返回的只读文本，需留存时在下次调用前复制；返回后不得指向失效缓冲区，并发调用不得相互污染。默认词库位置可编译配置，映射见 3.1.2 节。 | P0 |
| **FR-W-13** | `<pwquality.h>` 兼容 | 首版 P0 子集为 `pwquality_default_settings`、`pwquality_free_settings`、`pwquality_read_config`、`pwquality_set_option`、`pwquality_set_int_value`、`pwquality_get_int_value`、`pwquality_check`、`pwquality_generate`、`pwquality_strerror`，并读取 `/etc/security/pwquality.conf`。**错误码与 libpwquality 一致**；评分数值差异须按 CMP-05 批准。兼容入口所需的评分和生成能力随本子集交付，独立原生扩展仍按 FR-W-09/10 的 P1 管理。 | P0 |
| **FR-W-14** | 命令行工具 `ward-check` | 标准输入逐行读取，默认仅输出行号和检查结果。显式选择 `cracklib-check` 兼容模式后才允许在标准输出使用 `口令: OK` 或 `口令: 原因`。帮助文本须提示输出敏感性，不得复制到诊断、审计和自动测试报告。 | P1 |
| **FR-W-15** | 发布与重载 | 每个词库声明必需或可选，未标注时按必需处理。以新文件发布，不得截断或原位修改已映射文件。首次加载必需词库失败时返回不可用，禁止报告通过。首次缺少可选库时须显式报告缺失。重载先验证整组再一次切换，任一待载文件失败则保留旧组并告警。在途检查使用原快照，最后一个使用者退出后释放。允许并发检查，重载串行，销毁前调用者须停止新请求并等待在途调用结束。 | P0 |
| **FR-W-16** | 输入与资源边界 | 原生字符长度按 Unicode 码点计，字节模式另选。拒绝非法 UTF-8 及带长度输入中的内嵌 NUL，禁止截断。归一化只用于检测副本。存量认证按原始字节和实际凭据格式校验，不补做新口令复杂度筛选。**各入口字节上限须严格收口**：① 原生 `wardlib` 硬上限 4096 字节（新口令受策略 `maxlen` 约束）；② PAM 对话与 `ward_chkpwd` 路径硬上限为 `PAM_MAX_RESP_SIZE`（**512 字节**，多字节 UTF-8 超过 512 字节直接拒绝，禁止静默截断，且 `ward-pam-check` 对可能突破 512 字节的 `maxlen` 配置输出告警）；③ IPMI 组用户改密上限 **20 字节**可打印 ASCII。词库格式须规定单词字节上限、索引边界及变形候选总数上限，资源耗尽独立报错，不能按未命中处理。 | P0 |

#### 3.1.1 规则适用范围

| 入口 | 默认值与错误优先级 |
| :--- | :--- |
| 原生 API | 按 4.3、4.4 节执行。先报输入或必需资源错误，再按长度、字符类别、结构、用户上下文、历史差异、词库顺序给出首项原因。同类按规则清单顺序。关闭 `usercheck` 或 `gecoscheck` 即禁用对应规则。GECOS 开启时原生阈值为 3 个码点（含） |
| `<crack.h>` | 按 CrackLib 2.9.11 的对应词表、变形范围、拒绝次序及英文原文验证。原生新增规则不得隐式改变兼容结果 |
| `<pwquality.h>` 与 `pam_pwquality` | 按 libpwquality 1.4.5 验证正 credit 的长度抵扣、负 credit 的最低数量、错误优先级和缺省开关（GECOS 默认关闭，开启后只处理超过 3 个字符的词）。显式产品配置与兼容缺省值分开测试 |

需要旧凭据的操作若未提供旧口令须拒绝。获准的管理重置或初始设置无旧口令时，跳过 `difok` 等依赖原文的比较并审计原因，仍执行适用的历史与其他检查。兼容库按冻结接口处理缺省参数。对照 [pwquality.conf(5)](https://manpages.debian.org/bookworm/libpwquality-common/pwquality.conf.5.en.html) 和 [Linux-PAM 1.5.3 的 pam_unix(8)](https://github.com/linux-pam/linux-pam/blob/v1.5.3/modules/pam_unix/pam_unix.8.xml)，该版本辅助程序路径与 `PAM_MAX_RESP_SIZE` 的上限为 512 字节，上游对超出部分采取忽略处理；本产品按 FR-W-16 统一在 PAM 路径对超过 512 字节的输入直接拒绝（禁止截断），须按 CMP-05 登记差异并验证 511、512、513 字节及多字节 UTF-8 跨越 512 字节边界的行为。

#### 3.1.2 CrackLib 2.9.11 对照与词库迁移

- 以同一份有授权的明文词表分别生成上游词库与 `.wdict`。记录词表摘要、生成参数、过滤统计及有效词条差异。比较相同用户名、GECOS、当前进程 UID（`FascistCheck`）、输入、语言环境下的结果。原生增强规则另测。
- 按 [FascistCheck(3)](https://github.com/cracklib/cracklib/blob/v2.9.11/src/doc/FascistCheck.3) 区分 `dictpath == NULL`、旧词库路径前缀与实际文件：`dictpath == NULL` 等价于使用 `GetDefaultCracklibDict()`；迁移清单须将旧前缀映射到目标 `.wdict`；默认查询返回可交给检查接口使用的目标路径；非 `NULL` 显式路径无法解析时须报告词库错误，不能静默改用其他词库或返回通过。路径变化按 CMP-05 登记，不承诺读取旧二进制文件。
- [cracklib-check(8)](https://github.com/cracklib/cracklib/blob/v2.9.11/src/doc/cracklib-check.8) 的兼容输出只在显式兼容模式测试，核对逐行顺序、分隔符、换行、提示及退出码。使用合成输入即时比较，报告只保留编号及结果。

### 3.2 第 2 层：账号与凭据事务内核 `libacct` 及 CLI 工具

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-A-01** | 统一写入入口 | `/etc/passwd`、`/etc/shadow`、`/etc/group`、`/etc/gshadow`（可选）的增、删、改操作，只能通过 `libacct` 完成。本套件内的 CLI 工具和内置 PAM 模块不得自行改写这些文件。读取既可以用 `libacct`，也可以用 C 库的 NSS 接口，两者结果必须一致。 | P0 |
| **FR-A-02** | 并发互斥 | 写操作前调用 C 库的 `lckpwdf()` 获取全局锁（`/etc/.pwd.lock`），与使用 `lckpwdf()` 的迁移程序互斥。获取锁超时（15 秒，与 glibc 一致）则返回明确错误。进程异常退出时锁自动释放。另须协调同进程线程。嵌套时依次获取进程内写互斥、全局账号锁、按稳定键排序的状态锁，逆序释放。锁内禁止调用外部回调。超时无部分写入。 | P0 |
| **FR-A-03** | 受保护单文件写入原语 | 隶属于 3.2.1 节跨文件事务的底层单文件落盘原语：在目标同目录下创建临时文件（`O_CREAT \| O_EXCL \| O_NOFOLLOW \| O_CLOEXEC`）→ 设置属主和权限 → 写入完整内容 → `fsync(文件)` → 到达 3.2.1 节提交点后再依次执行 `rename()` 原子替换与 `fsync(目录)`。**禁止在提交点生效前覆写唯一旧备份**；兼容备份文件（`/etc/passwd-`、`/etc/shadow-`、`/etc/group-`）按代次在受控提交后同步更新。写入过程中屏蔽 `SIGINT`、`SIGTERM`、`SIGHUP`、`SIGTSTP` 信号。 | P0 |
| **FR-A-04** | 损坏检测与开机恢复 | 多用户服务启动前运行 `acct-fsck`。`acct_verify()` 检查核心文件非空、passwd/shadow/group 分别为 7/9/4 个字段、数值和必需 root 记录、用户名唯一性及按配置约定的跨文件引用与提交代次。按 3.2.1 节恢复并复验，无法证明一致时按 6.3 节受控恢复。 | P0 |
| **FR-A-05** | 口令哈希 | 调用 C 库 `libcrypt` 的 `crypt_r()` 计算和校验哈希（不自行实现算法）。新口令支持的算法：`SM3`（`$sm3$`，建议默认，见 ASM-02）、`SHA512`（`$6$`）、`SHA256`（`$5$`）。可以校验存量的 `$1$`（MD5）和 DES 哈希，但禁止用它们生成新哈希。哈希轮数可配置（`SHA_CRYPT_MIN_ROUNDS` / `SHA_CRYPT_MAX_ROUNDS`，以及新增的 `SM3_CRYPT_ROUNDS`）。由于 glibc 2.34 不提供 `crypt_gensalt*`，**盐串由 `libacct` 用 `getrandom` 自行生成**（16 个 `[./0-9A-Za-z]` 字符）。哈希比较必须使用恒定时间比较。 | P0 |
| **FR-A-06** | 登录重哈希 | `rehash_on_login` 默认 no。启用后仅在整次认证和账号检查通过、无需强制改密时触发。写锁内重新核对稳定身份、凭据代次和锁定状态。已变化则丢弃本次更新并重新判定访问资格，禁止覆盖新状态。升级不改上次改密日、不新增历史。可选升级写入失败须审计，若原记录仍有效且完整可继续登录，一致性不明则拒绝。 | P1 |
| **FR-A-07** | 失败锁定 | 按 3.2.2 节统一处理 PAM、IPMI 与管理操作。记录身份、失败事件时间及来源、连续次数、首末失败时间和解锁条件。`lock_persist=yes` 为默认，持久目录默认 `/etc/ward/faillock/`（与 `/etc` 同挂载点；若平台配置部署至 `/var/lib/ward/faillock/` 等独立持久挂载点，须通过 3.2.1 节的幂等提交日志保障跨挂载点崩溃一致，严禁部署于内存文件系统），重启保留。`lock_persist=no` 模式使用 `/run/ward/faillock/`，进程重启不清零，设备重启清零。 | P0 |
| **FR-A-08** | 历史口令 | 保存每个用户最近 N 次口令的哈希（默认 N=5）。存储格式**兼容 Linux 的 `/etc/security/opasswd`**（可读写），供历史口令模块检查口令是否重复使用。 | P0 |
| **FR-A-09** | 账号生命周期 | 完整实现 `/etc/shadow` 第 3–8 字段的语义：上次改密日期、最短和最长使用天数、到期提醒天数、过期宽限期、账号失效日期。支持首次登录强制改密（上次改密日期为 0）和锁定标记（哈希前加 `!`）。对外提供查询接口，返回：正常 / 即将过期 / 必须改密 / 已过期 / 已失效 / 已锁定。 | P0 |
| **FR-A-10** | 账号联动钩子 | 用户新建、删除、改名、锁定或解锁、改密、加入或退出受管组时产生事件。必需数据纳入同一事务，提交后才向已注册钩子投递带操作编号的通知。接收端按编号去重，投递失败可重试，不能以通知替代持久化。 | P0 |
| **FR-A-11** | 核心 CLI 工具（P0） | `useradd`、`userdel`、`usermod`、`groupadd`、`groupdel`、`groupmod`、`chpasswd`、`chage`、`passwd`、`login`、`su`。以 shadow 4.14.3 为准核对参数、输出、退出码和文件副作用（阶段零须核查目标迁移脚本是否使用了 `util-linux` 的 `login`/`su` 特有选项如 `su -w`/`-P`，如有差异按 CMP-04/05 登记）。`useradd -m` 复制 `/etc/skel`，`userdel -r` 删除家目录；`useradd -p` 与 `usermod -p` 的预计算哈希导入适用 3.2.3.2 节同等约束。`chpasswd` 按 3.2.3.2 节区分模式。`passwd` 交互改密走 PAM `password` 流程，非交互管理参数（`-l`/`-u`/`-d`/`-e`/`-S`/`-n`/`-x`/`-w`/`-i`）直接经 `libacct` 更新并审计；`--stdin` 非 shadow 4.14.3 上游选项，若迁移脚本需要须按 CMP-04 登记为设备发行版扩展。 | P0 |
| **FR-A-12** | 运维 CLI 工具（P1） | `gpasswd`（不依赖 PAM，归阶段二交付）、`pwck`、`grpck`、`faillock`（Linux-PAM 1.5.3，查询和清除锁定）、`lastlog`（shadow 4.14.3，若启用登录记录）。 | P1 |
| **FR-A-13** | 可选 CLI 工具（P2） | `chfn`、`chsh`、`expiry`、`vipw`/`vigr`、`newgrp`/`sg`、`newusers`、`newuidmap`/`newgidmap`。通过编译开关启用。 | P2 |
| **FR-A-14** | 跨文件提交与恢复 | 以业务操作为提交单位，关联记录满足 3.2.1 节的可见性、持久化和恢复约束。 | P0 |
| **FR-A-15** | 存量迁移预检与批量/预哈希更新 | 上线前存量凭据预检按 3.2.3.1 节执行，禁止把平台能力缺失归责于用户；`chpasswd` 批量改密及 `chpasswd -e` / `useradd -p` / `usermod -p` 预计算哈希导入按 3.2.3.2 节验收。 | P0 |

#### 3.2.1 提交点与恢复判定

| 操作 | 必须共同生效的状态（仅含启用且实际受影响的记录） | 独立副作用 |
| :--- | :--- | :--- |
| 建立、删除账号 | passwd、shadow、组及 gshadow、历史、持久锁定和可选凭据。重建同名账号不得继承旧身份状态 | 家目录创建或删除须有完成标记。失败时隔离残留并报告待补偿，禁止把旧目录自动交给新身份 |
| 改名、组变更 | 各账号文件中的身份引用，历史、锁定和 IPMI 归属或撤销记录 | 提交后通知服务更新缓存，通知失败可重放 |
| 改密、管理重置 | shadow 哈希与日期、历史记录、已登记的 IPMI 凭据及需要同步变化的账号标记 | 外部系统通知或第三方模块副作用单列结果 |
| 管理锁定、解锁及失败记账 | 仅改目标锁定类别，同时更新适用访问判定。临时计数按 FR-A-07 处理 | 审计事件关联同一操作编号，重试不重复计数 |

1. **提交前**。在锁保护下形成一致的旧状态和可验证的新状态（各目标新文件写入临时文件并 `fsync`）。在持久提交日志目录写入并 `fsync` 足以判别操作、参与文件、新旧代次和目标路径的恢复证据；此时禁止覆写唯一旧备份。仅凭单文件格式或备份时间不得决定提交结果。
2. **提交点**。操作的持久提交标记落盘并 `fsync` 生效前恢复旧状态，生效后按幂等步骤完成全部目标文件 `rename`、对所有参与目录执行 `fsync(dir_fd)` 并更新代次备份。必须能在重启时判定提交标记并取得对应完整数据；全部必需数据与目录项可持久恢复后才允许确认成功。确认丢失时可按操作编号查询，禁止盲目重复改密或记账。
3. **可见性与挂载边界**。`libacct` 读取同一操作的完整快照。独立 NSS 调用只承诺各自文件完整，跨调用不保证同代；依赖多文件的安全决定须经一致性读取或重验，未决期间等待或明确失败。提交日志与所有受管持久目录（如 `/etc`、`/etc/security`、`/etc/ward` 以及跨挂载点部署的 `/var/lib/ward`）均须位于满足 KERN-01/02 的持久文件系统上，并通过上述幂等重放/回滚协议保证跨目录及跨持久挂载点崩溃一致；禁止把任何持久参与文件部署于 `tmpfs` 等易失挂载点。协作锁不能覆盖不配合的外部写入者。
4. **恢复**。开机 `acct-fsck` 按提交证据重做（提交标记已生效）或回退（提交标记未生效），重复执行及在恢复中再次断电结果不变。不得单独恢复旧 shadow 使已撤销的凭据生效。磁盘满、只读或同步失败时禁止报告未持久化的成功。证据冲突或同代副本不可用转入 NFR-REL-03。

#### 3.2.2 失败锁定状态与时间

以下为复审候选规则，具体窗口和时钟退化策略见第 11 章。按稳定本地身份和账号代次共享计数。`deny`、`fail_interval`、`unlock_time`、root 例外和持久模式在同一计数域中必须一致。服务解析后的配置冲突须在部署时拒绝，不能由最后一次请求覆盖。

| 事件 | 结果与边界 |
| :--- | :--- |
| 认证前检查 | 先区分账号失效、管理禁用、口令标记锁定与失败锁定。`preauth` 只查不记。`even_deny_root` 只影响失败锁定，启用后按 `root_unlock_time` 或通用时长处理 |
| 凭据错误 | 由最终结果的指定处理者向 `libacct` 记一次，按请求编号去重并串行更新。取最近一次有效成功后、窗口 `(t−fail_interval, t]` 内的失败事件。阈值 N 为正时第 N 次即锁定，锁定期间拒绝且不顺延。永久锁定值不适用自动解锁，不支持的特殊参数值须诊断 |
| 成功、解锁 | `authsucc` 或指定的 account 阶段只清一次未锁定账号的连续失败。锁定到期时刻起或经授权手工解锁后清除相应失败状态。解锁不解除其他禁用条件。平台错误、未知格式和取消不计为错误口令 |
| 时钟异常 | 同次启动用单调时间计算间隔。持久模式跨重启读取可信时间与持久时间记录。时间未同步、回拨或异常前跳时，保持已有锁定并告警，不因跳变解锁。同次启动已有单调截止时间时继续使用该值。跨重启且无法推算剩余时间时，从首次发现异常起按单调时间等待一个完整配置周期，期间重复异常不重置起点。永久锁定只可人工解除。无可信时间连续重启时由受控恢复处理 |
| 状态损坏、写失败 | 无法可靠判定或完成必要记账时拒绝受影响认证并审计，不能当作无失败。模式切换须经授权、迁移现有有效状态并审计，失败保留原模式。切入临时模式后仅在下一次设备重启清零 |

#### 3.2.3 存量迁移预检与批量/预哈希更新

##### 3.2.3.1 存量镜像迁移预检
迁移预检只输出按类别汇总的数量及受限的处置清单，禁止导出凭据。区分空字段、禁止口令登录、手工锁定、受支持、未支持（如设备可能存在的 `$y$`）和损坏。空字段须有明确许可，禁止自动放宽。锁定与禁用保留原状态。可验证的旧格式仅用于存量校验或受控迁移，禁止用于新凭据生成。未支持或损坏的记录须阻止该账号切换，安排授权重置或补充兼容验证，不得假定登录重哈希能解决。

##### 3.2.3.2 `chpasswd` 批量改密与预计算哈希导入
**首版标准构建**的 `chpasswd` 按启用 PAM 编译：默认（未传 `-c` 且未传 `-e`）走 PAM 逐用户处理；显式传入 `-c` 或 `-e` 时按 shadow 4.14.3 机制绕过 PAM 走本地直接写入路径。阶段二的无 PAM 构建只交付非 PAM 路径。

| 入口模式 | 校验与原子范围（对标 shadow 4.14.3） |
| :--- | :--- |
| 非 PAM 构建默认路径、或标准构建显式 `-c SHA512/SHA256` 与产品扩展 `-c SM3` | 不经过 PAM。先完整验证每一项并执行 `wardlib`、历史及已启用的 IPMI 策略，按批提交。有重复目标、无效用户或任一失败则整批不写，返回非零并定位失败行。**说明**：上游 shadow 4.14.3 绕过 PAM 时不执行口令强度与历史检查，本项属于产品安全增强，须按 CMP-05 登记批准差异后再跑 AT-21 |
| 预计算哈希导入（`chpasswd -e`、`useradd -p`、`usermod -p`） | `chpasswd -e` 与 `-c` 互斥。只允许经授权且哈希格式受支持的导入，不能验证明文强度时须明示并审计。当前策略要求明文校验、无法核验历史且未批准迁移例外、或目标用户属于受管 IPMI 组（启用 IPMI 时）均拒绝该操作（批次模式拒绝整批），禁止让旧 IPMI 凭据继续生效于已完成改密的账号 |
| 标准构建（启用 PAM），未传 `-c` 且未传 `-e` | 按 [shadow 4.14.3 chpasswd(8)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/chpasswd.8.xml) 使用 PAM，逐用户处理，单项失败后继续，存在失败时汇总返回非零。阶段三验证该路径，不得用阶段二的无 PAM 整批行为代替 |

明文改密时，即使不经过 PAM 也须复用已启用的 IPMI 检查与同步逻辑，缺少该能力时拒绝相关改密。改密成功只保存一次旧记录并按策略更新改密日期。存量原样迁移保留经验证的历史及日期。不得将重试自动视为第二次成功。精确退出码和诊断按 4.14.3 的对应构建冻结。强度检查、重复目标处理、禁用弱算法或明文写入等策略若改变上游结果，按 CMP-05 登记。

#### 3.2.4 shadow 4.14.3 路径与会话行为

- [chage(1)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/chage.1.xml)、[chpasswd(8)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/chpasswd.8.xml) 和 [passwd(1)](https://github.com/shadow-maint/shadow/blob/4.14.3/man/passwd.1.xml) 的 `-P/--prefix` 须与 `-R/--root` 分开验收。前者面向目标目录下的账号文件，不切换进程根目录。上游手册注明此时 PAM 认证使用宿主配置，不校验 NIS/LDAP 用户和组。后者使用切换后的根目录及配置，按来源包核对权限、错误处理和写入位置。
- 在隔离测试系统中使用两套合成数据，逐项核对读取的配置与实际更新的文件。禁止因目标目录或授权错误转写其他位置。产品限制特权调用者指定路径时，须明确拒绝并记录差异。
- 对启用登录记录的构建，按 4.14.3 验证首次登录更新 utmp 的行为，并区分 shadow 的 `lastlog` 命令和 Linux-PAM 的 `pam_lastlog` 模块。

### 3.3 第 3 层：嵌入式 PAM 框架 `ward-pam`

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-P-01** | 应用接口（`libpam`） | 头文件 `<security/pam_appl.h>` 及被包含的 `<security/_pam_types.h>`、`<security/_pam_macros.h>`。接口：`pam_start`、`pam_start_confdir`、`pam_end`、`pam_authenticate`、`pam_setcred`、`pam_acct_mgmt`、`pam_open_session`、`pam_close_session`、`pam_chauthtok`、`pam_set_item`、`pam_get_item`、`pam_putenv`、`pam_getenv`、`pam_getenvlist`、`pam_strerror`、`pam_fail_delay`。完整提供 Linux-PAM 1.5.3 标准 `PAM_*` 返回码、调用标志宏（`PAM_SILENT`、`PAM_DISALLOW_NULL_AUTHTOK`、`PAM_CHANGE_EXPIRED_AUTHTOK`、`PAM_ESTABLISH_CRED`、`PAM_DELETE_CRED`、`PAM_REINITIALIZE_CRED`、`PAM_REFRESH_CRED` 等）、消息尺寸宏（`PAM_MAX_NUM_MSG`、`PAM_MAX_MSG_SIZE`、`PAM_MAX_RESP_SIZE=512`）及全部标准 item：`PAM_SERVICE`、`PAM_USER`、`PAM_USER_PROMPT`、`PAM_TTY`、`PAM_RUSER`、`PAM_RHOST`、`PAM_CONV`、`PAM_AUTHTOK`、`PAM_OLDAUTHTOK`、`PAM_FAIL_DELAY`、`PAM_XDISPLAY`、`PAM_XAUTHDATA`、`PAM_AUTHTOK_TYPE`。 | P0 |
| **FR-P-02** | 辅助库（`libpam_misc`） | 按 Linux 的做法单独提供 `libpam_misc`（链接参数 `-lpam_misc`），头文件 `<security/pam_misc.h>`。接口：`misc_conv`（终端对话函数，输入口令时关闭回显，被信号中断后恢复终端状态）、`pam_misc_paste_env`、`pam_misc_drop_env`、`pam_misc_setenv`。 | P0 |
| **FR-P-03** | 模块 SPI | 头文件 `<security/pam_modules.h>`、`<security/pam_ext.h>`、`<security/pam_modutil.h>`。支持 6 个服务入口：`pam_sm_authenticate`、`pam_sm_setcred`、`pam_sm_acct_mgmt`、`pam_sm_open_session`、`pam_sm_close_session`、`pam_sm_chauthtok` 及 `PAM_PRELIM_CHECK`/`PAM_UPDATE_AUTHTOK` 标志。辅助接口：`pam_get_user`、`pam_get_authtok`、`pam_get_authtok_noverify`、`pam_get_authtok_verify`、`pam_set_data`、`pam_get_data`、`pam_prompt`、`pam_vprompt`、`pam_info`、`pam_error`、`pam_syslog`、`pam_vsyslog`，以及常用 `pam_modutil_*`（`getpwnam`、`getpwuid`、`getgrnam`、`getspnam`、`user_in_group_nam_nam`、`getlogin`、`read`、`write`、`drop_priv`、`regain_priv`、`sanitize_helper_fds`）。 | P0 |
| **FR-P-04** | 配置语法 | 按 3.3.3 节查找服务配置，所有适用目录均无对应服务时再查找 `other`。支持：4 类管理组；`required`、`requisite`、`sufficient`、`optional`、`include`、`substack`；`[值=动作 ...]` 细粒度控制；行首 **`-`**（仅抑制模块缺失的加载日志，控制规则仍执行）；**`@include`**；行尾 `\` 续行；`#` 注释；模块参数中的 `[...]` 方括号转义。可选读取旧式的 `/etc/pam.conf`（P2）。 | P0 |
| **FR-P-05** | 模块加载 | 内置模块静态注册。裸模块名优先匹配内置项。绝对路径仅在受信目录且与已登记的内置路径完全匹配时使用内置项，其他绝对路径必须按原路径验证，不得仅按文件名替换。第三方模块默认启用 `dlopen`，默认受信目录为 `/lib/security` 和 `/usr/lib/security`。加载前按 FR-P-12 验证。 | P0 |
| **FR-P-06** | 内置核心模块（P0） | 模块名与 Linux 一致，**常用参数兼容**：<br>• `pam_unix`（直接调用 `libacct`）：`nullok`、`nullresetok`、`try_first_pass`、`use_first_pass`、`use_authtok`、`shadow`、`sha512`、`sha256`、`sm3`、`rounds=`、`remember=`、`minlen=`、`obscure`、`nodelay`、`audit`、`debug`；<br>• `pam_pwquality` 和 `pam_cracklib`（直接调用 `wardlib`）：`retry=`、`enforce_for_root`、`local_users_only`、`authtok_type=`，以及 FR-W-05 列出的全部策略参数；<br>• `pam_faillock`（直接调用 `libacct`）：`conf=`、`preauth`、`authfail`、`authsucc`、`deny=`、`unlock_time=`、`fail_interval=`、`even_deny_root`、`root_unlock_time=`、`silent`、`audit`，以及新增的 `lock_persist=`；<br>• `pam_pwhistory`：`conf=`、`file=`、`remember=`、`enforce_for_root`、`use_authtok`；<br>• 基础模块：`pam_deny`、`pam_permit`、`pam_rootok`、`pam_nologin`、`pam_env`、`pam_limits`、`pam_wheel`、`pam_succeed_if`、`pam_securetty`、`pam_shells`、`pam_umask`。 | P0 |
| **FR-P-07** | 内置扩展模块（P1） | `pam_access`（按来源地址和用户限制登录）、`pam_mkhomedir`（远端账号首次登录时创建家目录）、`pam_lastlog`（仅显式启用的旧配置）、`pam_loginuid`、`pam_exec`、`pam_listfile`、`pam_time`、`pam_motd`、`pam_keyinit`（若内核支持）。 | P1 |
| **FR-P-08** | 错误和离线检查 | 缺失或拒绝加载须产生模块错误，再按 3.3.1 节执行控制规则。禁止自动把 `pam_tally2` 当作 `pam_faillock`。离线工具 `ward-pam-check` 递归检查配置，标明文件、行号、参数、缺失依赖和处置建议。旧计数迁移须给出参数对应、计数转换及不可迁移项，未批准前禁止部署。 | P0 |
| **FR-P-09** | 失败延时 | 每次失败由指定入口统一结算，候选默认请求 2 秒。同一请求内取所有有效延时请求的最大值，随机范围为该值的 50%～150%。辅助程序独立使用时承担延时，嵌套时计入已等待时间，禁止逐模块累加。先完成记账，再由框架等待或调用应用延时回调一次。`nodelay` 只取消相应模块的请求。 | P0 |
| **FR-P-10** | 审计事件 | 以下事件写入 `syslog`（`LOG_AUTHPRIV`）并回调已注册的钩子：登录成功或失败、改密成功或失败、口令被历史记录或强度检查拒绝、账号锁定和解锁、`su` 切换用户、会话开始和结束。事件内容包括：时间、服务、用户、远端地址或终端、结果码、原因码。**任何日志都不得包含口令明文或哈希。** | P0 |
| **FR-P-11** | 改密与口令项生命周期 | 区分预检与更新，内部凭据由 `libacct` 统一提交，禁止在预检阶段写入口令、历史或可选凭据。 | P0 |
| **FR-P-12** | 受信配置与加载 | SUID 与特权入口仅允许批准的配置根，包含 `pam_start_confdir` 与全部 include 文件；普通非特权调用（如沙箱单元测试与差分测试）允许通过 `pam_start_confdir` 指定隔离目录。检查目录祖先、最终对象、链接解析结果、模块及其递归依赖的可信来源：特权上下文下须由 root 控制且组和其他用户不可写。加载的对象须与已核验对象一致，无法确认时拒绝加载。 | P0 |

#### 3.3.1 栈结果与离线检查

按 [Linux-PAM 1.5.3 配置语法](https://github.com/linux-pam/linux-pam/blob/v1.5.3/doc/man/pam.conf-syntax.xml) 确定参照语义。先产生模块结果，再执行动作，最后汇总整栈。缺失模块所在行带 `-` 时保留相同的控制动作。不能因记录了告警就跳过整个规则。

| 控制项 | 模块失败时 | 成功与边界 |
| :--- | :--- | :--- |
| required | 记住失败并继续 | 后续成功不能覆盖既有必需失败 |
| requisite | 一般失败立即结束当前栈 | 既有失败按参照顺序保留 |
| sufficient | 默认忽略该项失败，继续执行 | 无既有必需失败时成功可提前结束 |
| optional | 一般失败忽略 | 仅有可选项时按参照栈结果测试，无有效成功不得放行 |
| 细粒度表达式、子栈 | 按返回码映射动作，覆盖 `ignore`、`bad`、`die`、`done`、`reset` 及数字跳转 | 子栈内的提前终止和跳转不得越出子栈，父栈跳转将整个子栈计为一项 |

配置语法错误、无可用策略或信任检查整体失败时拒绝服务。离线检查不调用 `dlopen`，不执行模块初始化。只读受信元数据，区分“不支持”和“静态不可判定”，后者须补运行验证。循环包含立即报错。建议上限为包含深度 32 层、每服务展开后 1 MiB，边界内按规则解析，超过即拒绝并定位。离线与运行时共用解析、路径解析和策略合并规则。

#### 3.3.2 改密时序

1. `PAM_PRELIM_CHECK` 只检查身份、授权、旧凭据和更新条件。不得假定已有新口令。按控制动作确定本轮结果，整轮失败或要求重试时不得提交。
2. `PAM_UPDATE_AUTHTOK` 由指定的首个取密模块通过对话取得并确认新口令。后续 `use_authtok` 模块仅使用已有口令，缺失即失败。强度、历史和可选 IPMI 限制须在提交前完成，缺少必经检查的产品栈不得发布。
3. 内置更新模块只提交一次。取消或提交前失败不改变凭据。独立第三方后置模块失败时保留标准栈返回值，同时通过受限操作查询和审计标明本地是否已提交、外部失败阶段及补偿责任，禁止无条件重放。
4. 应用不可读取或设置 `PAM_AUTHTOK` 和 `PAM_OLDAUTHTOK`，仅相关服务模块按阶段访问。返回应用前清除口令项，取消、异常和结束时清理副本与私有数据。结构化应用反馈按 SEC-PRIV-05 处理。

三类典型改密场景的规则边界如下（对标 Linux-PAM 1.5.3 与 libpwquality 1.4.5）：

| 改密场景 | 旧口令校验 | `PASS_MIN_DAYS` 检查 | 强度与历史口令检查 |
| :--- | :--- | :--- | :--- |
| 普通用户自助改密 | 必须通过旧口令校验（除非存在获许可的空口令策略） | 强制执行，未满最短天数拒绝 | 强制执行（含 `difok`、词库与历史检查） |
| root / 授权管理员重置他人密码 | 免校验目标旧口令 | 默认跳过 | 仅在启用 `enforce_for_root` 时强制强度与历史检查；无旧口令原文时跳过 `difok` 并审计原因 |
| 密码过期强制改密（`PAM_CHANGE_EXPIRED_AUTHTOK`） | 必须校验旧口令（或承接刚完成的认证凭据） | 过期状态允许立即更新，不因 `PASS_MIN_DAYS` 死锁 | 强制执行；成功后清除首次强制改密标记并更新上次改密日期 |

接口依据见 Linux-PAM 1.5.3 的 [pam_sm_chauthtok(3)](https://github.com/linux-pam/linux-pam/blob/v1.5.3/doc/man/pam_sm_chauthtok.3.xml)、[pam_set_item(3)](https://github.com/linux-pam/linux-pam/blob/v1.5.3/doc/man/pam_set_item.3.xml) 和 [pam_fail_delay(3)](https://github.com/linux-pam/linux-pam/blob/v1.5.3/doc/man/pam_fail_delay.3.xml)。

#### 3.3.3 Linux-PAM 1.5.3 模块与配置边界

| 事项 | 兼容要求与适用条件 |
| :--- | :--- |
| [服务配置](https://github.com/linux-pam/linux-pam/blob/v1.5.3/doc/man/pam.conf.5.xml) | `/etc/pam.d` 的同名文件优先于启用的厂商服务目录（如 `/usr/lib/pam.d`），同名文件不拼接。文件存在但不可读或不可信时不得当作缺失回退。模块各自的厂商配置目录另行记录 |
| [pam_pwhistory](https://github.com/linux-pam/linux-pam/blob/v1.5.3/modules/pam_pwhistory/pam_pwhistory.8.xml) | `conf=` 选择策略配置，`file=` 选择历史数据文件，模块参数覆盖配置值。更换历史位置后仍适用 FR-A-08/14 的锁、权限和恢复要求。对同一账号域使用冲突的历史位置须在部署前报告 |
| [pam_limits](https://github.com/linux-pam/linux-pam/blob/v1.5.3/modules/pam_limits/pam_limits.8.xml) | 默认配置缺失本身不导致会话失败。启用厂商目录时，本地主文件优先，本地同名分片覆盖厂商分片，剩余分片跨目录按文件名排序。显式 `conf=`、权限错误和语法错误各自核对，不按默认文件缺失处理 |
| [pam_faillock](https://github.com/linux-pam/linux-pam/blob/v1.5.3/modules/pam_faillock/pam_faillock.8.xml)、`pam_env`、`pam_shells` | 启用厂商目录时，按各模块手册分别验证本地覆盖和缺省回退。`pam_shells` 的 `shells.d` 对照以同时启用 libeconf 和厂商目录为条件。记录 `pam_env` 是否启用 libeconf，CON-04 保持不变 |
| `pam_modutil_getlogin`、`pam_unix` | 前者按 libc 的 `getlogin()` 行为验证，不自行推断 utmp。后者分别检查空口令缺省拒绝、`nullok` 和 `nullresetok` 的差别。`nullresetok` 仅在要求重置时允许空口令，仍受应用和整栈约束 |
| 模块归属 | [上游在 1.5.0 已移除](https://github.com/linux-pam/linux-pam/releases/tag/v1.5.0) `pam_cracklib`、`pam_tally` 和 `pam_tally2`。保留 FR-P-06 的 `pam_cracklib` 作为本项目旧配置兼容项，另测其约定参数。旧计数模块按 FR-P-08 迁移。`pam_pwquality` 归 libpwquality。1.5.3 的 `pam_lastlog` 已弃用且默认不构建，按启用情况单测 |

依据 [1.5.3 发布说明](https://github.com/linux-pam/linux-pam/releases/tag/v1.5.3) 记录厂商目录、libeconf、utmp 或 logind 等构建条件。仅对纳入交付的模块要求功能对应。配置引用未交付模块时须由迁移工具报告，不得假定所有上游可选模块均已安装。

### 3.4 可选特性：IPMI 凭据支持（默认关闭）

> [!NOTE]
> IPMI 2.0 RMCP+ 的 RAKP 认证需要可逆口令，与 `/etc/shadow` 只存单向哈希的方式冲突，并且协议本身存在无法修补的缺陷（CVE-2013-4786）。因此本特性**默认关闭**，由产品按目标客户的需要通过编译开关和运行时配置开启。IPMI 服务进程本身不在本项目范围内。

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-I-01** | 开关 | 编译开关 `ENABLE_IPMI_CRED`（默认关闭）。编译时开启后，还需要运行时配置 `ipmi_cred = yes` 才会生效（默认 `no`）。 | P1 |
| **FR-I-02** | 适用范围 | 只对指定组（默认 `ipmi`）的成员生效；不在该组的用户不保存可逆凭据。 | P1 |
| **FR-I-03** | 凭据保护 | 独立存储于 `/etc/ward/ipmi_cred`，权限 `0600 root:root`。公司密码库提供带完整性认证的加密，默认 SM4，可选 AES-128/256，按 CRYPTO-02/03 执行。关联稳定身份、记录版本和密钥代次。主密钥优先用硬件保护，文件方案须明确授权、权限 0600 并告警，禁止密钥出错时自动切换。校验失败不释放明文。**密钥轮换须纳入 3.2.1 节原子提交协议**，采用新旧密钥双代次过渡，任一步掉电后可完整恢复为旧代次或新代次。 | P1 |
| **FR-I-04** | 改密同步 | 提供内置 PAM 模块（暂定名 `pam_ipmi_cred`，`password` 管理组），完成两件事：① 改密前检查：IPMI 组用户的口令不得超过 **20 字节**，且只能使用可打印 ASCII 字符；② 更新阶段在本地提交前准备受保护记录，与 shadow、历史同一次提交。可选提供与 OpenBMC 一致的模块名映射：`pam_ipmicheck`、`pam_ipmisave`。 | P1 |
| **FR-I-05** | 凭据状态 | 入组、重新入组或无可信记录时为未登记，重新设置符合要求的凭据后才可用；**处于“未登记”状态时仅拒绝 IPMI over LAN 认证，不得影响该用户正常的 SSH / Web / 串口登录**。锁定期间拒绝查询。退组、删除时撤销并清除，改名保持稳定身份绑定，同名重建不得继承。关闭时立即拒绝查询并按批准方案清理存量，重开不得自动恢复已撤销记录。密钥丢失、代次不符或记录损坏时标为不可用并告警。 | P1 |
| **FR-I-06** | 对 IPMI 服务开放的接口 | 提供 C 接口供 IPMI 服务调用：查询某用户的可逆凭据（仅授权的 root 服务可调用，校验服务身份和目标范围，用完必须安全清零）、上报认证成功或失败（计入 FR-A-07 的统一失败计数）、查询锁定状态。查询、报送和状态访问均须审计且不得输出密钥或凭据。轮换和恢复期间仅接受完整、已认证且未撤销的有效代次。 | P1 |
| **FR-I-07** | 对 IPMI 服务的建议（不在本项目范围内） | 写入对接文档：建议 IPMI 服务只启用 IPMI 2.0，禁用 Cipher Suite 0 和 IPMI 1.5 的认证方式，禁用匿名和空用户。 | P2 |

### 3.5 公共安全基础 `common`

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-C-01** | 安全清零 | `ward_memzero()` 调用 C 库的 `explicit_bzero`。所有存放口令明文、可逆凭据、中间哈希的缓冲区，用完立即清零，错误分支也不例外。 | P0 |
| **FR-C-02** | 恒定时间比较 | `ward_ct_memcmp()`，用于哈希和凭据比较。 | P0 |
| **FR-C-03** | 安全编码 | 禁止使用 `gets`、`strcpy`、`strcat`、`sprintf`、`strtok`；所有缓冲区操作都要显式指定长度；所有函数通过返回值报告错误，统一使用错误码。 | P0 |

### 3.6 构建与链接兼容

| 编号 | 需求描述 | 优先级 |
| :--- | :--- | :--- |
| **FR-B-01** | 头文件安装路径与 Linux 一致：`/usr/include/security/pam_*.h`、`/usr/include/security/_pam_types.h`、`/usr/include/security/_pam_macros.h`、`/usr/include/crack.h`、`/usr/include/pwquality.h`。 | P0 |
| **FR-B-02** | 提供与 Linux 同名的链接名，使迁移代码原有的链接参数不用修改：`-lpam`、`-lpam_misc`、`-lcrack`、`-lpwquality`。`libcrack` 和 `libpwquality` 是 `wardlib` 的兼容封装库（也可以做成指向 `libward` 的链接）。`-lcrypt` 由 C 库团队提供（见 LIBC-CRYPT-01）。 | P0 |
| **FR-B-03** | 提供 `pkg-config` 文件：`pam.pc`、`pam_misc.pc`、`pwquality.pc`、`libward.pc`、`libacct.pc`。确保常见的 autoconf、CMake 探测写法（如 `AC_CHECK_LIB(pam, pam_start)`、`AC_CHECK_LIB(crack, FascistCheck)`、`find_package(PAM)`）能够通过。 | P0 |
| **FR-B-04** | 编译开关：`ENABLE_CRACKLIB_COMPAT`、`ENABLE_PWQUALITY_COMPAT`、`ENABLE_PAM_DLOPEN`（默认开）、`ENABLE_IPMI_CRED`（默认关）、`ENABLE_GSHADOW`、`CLI_PROFILE=core \| standard \| full`。标准构建开启两套兼容库与动态模块，采用 core 或包含全部核心项的更高配置。任何裁剪必须随附 CMP-04 清单。 | P0 |

---

## 4. Linux 迁移兼容范围

### 4.1 迁移验证对象

| 编号 | 迁移对象 | 验证内容 |
| :--- | :--- | :--- |
| **MIG-01** | OpenSSH `sshd`（启用 PAM 编译） | 口令登录、口令过期后强制改密、失败锁定、会话建立、非 root 用户权限分离 |
| **MIG-02** | Web/Redfish 后端 | 按 2.5.1 节分别验证 root 和非 root 调用、本人改密、拒绝越权、特权执行端故障和受限结构化反馈。以 AT-02 为准 |
| **MIG-03** | 调用 `<crack.h>`、`<pwquality.h>` 的业务代码 | FR-W-12/13 的首版接口必须用真实样例不改源码编译、链接并运行。按 CMP-05 比较各入口结果 |
| **MIG-04** | 第三方 PAM 模块（如 `pam_ldap`、`pam_radius_auth`） | 重新编译后能被 `dlopen` 加载，认证流程正常 |
| **MIG-05** | `login`、`su`、`sudo` | 串口控制台登录、切换用户、`sudo` 的 PAM 认证 |
| **MIG-06** | 运维和安装脚本 | 以 shadow 4.14.3 为准覆盖 FR-A-11 的命令及参数、退出码、文件状态、批次失败与目标目录选择。`faillock` 启用时对标 Linux-PAM 1.5.3 |
| **MIG-07** | 迁移前检查 | 离线检查 PAM 配置、参数、依赖和静态不可判定项，另按 FR-A-15 盘点存量凭据状态。迁移前解决阻断项并验证恢复方案 |

### 4.2 配置与数据文件兼容矩阵

| 文件 | 兼容方式 | 说明 |
| :--- | :--- | :--- |
| `/etc/passwd`、`/etc/shadow`、`/etc/group` | **格式兼容读写** | 标准冒号分隔格式。稳定状态下本地记录与 NSS 一致，事务可见性见 3.2.1 节，凭据可验证范围见 3.2.3 节 |
| `/etc/gshadow` | 兼容读写（P1） | 由 `ENABLE_GSHADOW` 控制 |
| `/etc/pam.d/*`、已启用的厂商服务目录 | **兼容读取** | 语法见 FR-P-04；不支持的模块和参数按 FR-P-08 处理 |
| `/etc/login.defs` | 兼容读取（核心字段） | `UID_MIN`/`UID_MAX`、`GID_MIN`/`GID_MAX`、`SYS_UID_MIN`/`SYS_UID_MAX`、`PASS_MAX_DAYS`、`PASS_MIN_DAYS`、`PASS_WARN_AGE`、`ENCRYPT_METHOD`（新增取值 `SM3`）、`SHA_CRYPT_MIN_ROUNDS`/`SHA_CRYPT_MAX_ROUNDS`、新增的 `SM3_CRYPT_ROUNDS`、`UMASK`、`CREATE_HOME`、`USERGROUPS_ENAB`；不认识的字段忽略并告警 |
| `/etc/default/useradd`、`/etc/skel/` | 兼容读取 | `useradd` 的默认值和家目录模板 |
| `/etc/security/pwquality.conf`（含 `pwquality.conf.d/`） | **兼容读写** | `wardlib` 的策略来源之一（见 4.3 节）。读写兼容是为了让 BMC 用户管理服务能够直接修改策略参数 |
| `/etc/security/faillock.conf` | **兼容读写** | 新增 `lock_persist` 字段 |
| `/etc/security/pwhistory.conf` | 兼容读取 | 可由 `pam_pwhistory conf=` 指定配置路径，见 3.3.3 节 |
| `/etc/security/opasswd` | **兼容读写** | 默认历史口令存储（FR-A-08），可由 `pam_pwhistory file=` 指定受控路径 |
| `/etc/security/limits.conf`、`limits.d/*.conf` | 兼容读取 | `pam_limits` 的主文件及分片按 3.3.3 节选择 |
| `/etc/security/pam_env.conf`、`/etc/environment` | 兼容读取 | `pam_env` |
| `/etc/security/access.conf`、`/etc/securetty`、`/etc/shells` | 兼容读取 | 对应的内置模块 |
| faillock 记录文件 | **新格式** | 目录由 `lock_persist` 决定（FR-A-07）；`faillock` 工具兼容 Linux 的查询和清除用法 |
| cracklib 默认词库 | **新格式** | 用 `ward-pack` 从原明文词表生成 `.wdict`；`GetDefaultCracklibDict()` 返回新路径 |
| IPMI 可逆凭据库 | **新格式**（可选特性） | 不兼容 OpenBMC 的 `/etc/ipmi_pass`；如有需要，另行提供一次性迁移工具（P2） |

### 4.3 统一策略来源与优先级
口令策略只由 `wardlib` 和 `libacct` 解释执行。同一参数按以下顺序取值。服务级覆盖仅限可按服务调整的参数，共享锁定参数须按 3.2.2 节校验一致性。

1. PAM 配置中的模块参数（如 `pam_pwquality.so minlen=12`）；
2. `/etc/security/*.conf`（`pwquality.conf`、`faillock.conf`、`pwhistory.conf`）；
3. `/etc/login.defs`（只用于口令有效期和哈希算法相关的字段）；
4. 各入口的缺省值（兼容入口按 3.1.1 节，原生入口按 4.4 节）。

先按 3.3.3 节确定上游模块各自的配置路径，再解析具体参数。解析 pwquality 配置时，先按文件名 ASCII 升序读取 `pwquality.conf.d/*.conf`，再读 `pwquality.conf`，后读的同名参数覆盖先读值。独立 CLI 不读取无关 PAM 服务参数。

`ward-pam-check --effective <服务名>` 可以输出某个服务最终生效的全部策略参数及其来源，便于排查。

### 4.4 默认策略参数（建议值，产品可配）

下表为原生入口及产品策略候选值。`lock_persist=yes` 已由 U12 确定。支持 SM3 是 U8 的硬要求，默认算法仍按 ASM-02 确认。选择产品策略时须显式生成对应配置。

| 参数 | 默认值 | 参数 | 默认值 |
| :--- | :--- | :--- | :--- |
| `minlen` | 8 | `deny` | 5 |
| `minclass` | 3 | `unlock_time` | 300 秒 |
| `maxrepeat` | 3 | `fail_interval` | 900 秒 |
| `maxsequence` | 4 | `even_deny_root` | 关 |
| `difok` | 3 | `lock_persist` | **yes** |
| `dictcheck` / `usercheck` | 开 / 开 | `remember` | 5 |
| `enforce_for_root` | 开 | `PASS_MAX_DAYS` | 90 |
| `ENCRYPT_METHOD` | `SM3` | `PASS_MIN_DAYS` | 0 |
| `SM3_CRYPT_ROUNDS` / `SHA_CRYPT_MIN_ROUNDS` | 5000 / 5000 | `PASS_WARN_AGE` | 7 |
| `maxlen` | 128 字符 | 失败延时 | 2 秒 |

---

## 5. 外部依赖与跨团队诉求

> [!IMPORTANT]
> 复审通过后，5.2 节交给**自研 C 库团队**，5.3 节交给**密码算法库团队**，5.4 节交给 **OS 内核/文件系统团队**，作为跨团队的接口契约和联调验收清单。每条依赖都有编号，便于跟踪。

### 5.1 依赖总览

| 依赖方 | 提供内容 | 本套件中的使用者 | 章节 |
| :--- | :--- | :--- | :--- |
| 自研 C 库（glibc 2.34 兼容） | POSIX/GNU 接口、NSS、`libcrypt`（含 SM3-crypt）、动态加载、线程 | 全部模块 | 5.2 |
| 公司密码算法库（复用现有） | SM3、SM4、HMAC 等算法 | 可选 IPMI 凭据模块（直接使用）；C 库的 SM3-crypt（建议复用） | 5.3 |
| OS 内核与文件系统 | 掉电语义、原子重命名、锁、随机数、内存文件系统、硬件密钥存储 | `libacct`、`wardlib`、IPMI 凭据模块 | 5.4 |

### 5.2 对自研 C 库团队的诉求

#### 5.2.1 基线与长期维护约束（请 C 库团队长期遵守）

| 编号 | 约束 | 优先级 |
| :--- | :--- | :--- |
| **LIBC-BASE-01** | **兼容基线**：自研 C 库以 **glibc 2.34** 为兼容基线。本套件只使用 glibc 2.34 已有的接口（见 CON-03），本节所列接口的语义均以 glibc 2.34 为准。 | P0 |
| **LIBC-BASE-02** | **libcrypt 的提供与长期维护**：`<crypt.h>` 和 `libcrypt`（包括 5.2.3 节的 SM3-crypt 扩展）**由 C 库团队负责提供和长期维护**。<br>⚠️ 提醒：上游 glibc 从 **2.38** 起默认不再构建 libcrypt，转由独立的 libxcrypt 提供。**今后如果 C 库把兼容基线升级到 glibc 2.38 或更高，仍须继续提供 `libcrypt`**（自行维护，或提供与 libxcrypt 源码兼容的实现），不得随上游一起移除；接口或哈希格式如有变更，须提前通知本项目并评审。 | P0 |
| **LIBC-BASE-03** | **链接兼容**。按 [glibc 2.34 发布说明](https://sourceware.org/pipermail/libc-announce/2021/000032.html) 区分并入 libc 的 libpthread、libdl、libutil、libanl 和项目实际链接需求。保留 `-lpthread`、`-ldl`、`-lutil`、`-lrt`，按迁移清单核对 `-lanl`。逐符号验证解析结果，不能仅检查空库存在。`libcrypt.so.1` 保持独立，保留 `-lcrypt`。 | P0 |
| **LIBC-BASE-04** | **ISO C 标准库**：完整提供 C99/C11 标准库（`stdio`、`stdlib`、`string`、`ctype`、`errno`、`stdint`、`inttypes`、`limits`、`stdarg`、`stdbool`）。其中 `strtol`、`strtoul`、`strtoll`、`strtoull` 在溢出时设置 `errno = ERANGE`；`ctype` 系列在 `C` 区域设置下的行为与 glibc 一致。 | P0 |
| **LIBC-BASE-05** | **特性宏**：支持 `_GNU_SOURCE`、`_DEFAULT_SOURCE`、`_POSIX_C_SOURCE=200809L`、`_XOPEN_SOURCE=700`，且在各种宏组合下接口可见性与 glibc 2.34 一致。特别是 `strerror_r`：定义 `_GNU_SOURCE` 时为返回 `char *` 的 GNU 版本，否则为返回 `int` 的 XSI 版本。 | P0 |

#### 5.2.2 账号与组数据库（NSS）

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-NSS-01** | `<pwd.h>` | `getpwnam_r`、`getpwuid_r`、`getpwent_r`、`setpwent`、`endpwent`、`fgetpwent_r`、`putpwent`（以及非可重入的 `getpwnam`、`getpwuid`，供迁移程序使用） | 按名/ID 查询可并发，未命中返回 0 且结果为 NULL，缓冲不足返回 ERANGE。`getpwent_r` 使用共享枚举位置，调用者串行化整段枚举，结束返回 ENOENT 且结果为 NULL。`fgetpwent_r` 以传入流为准，独立流分开验收，同一流协调访问 | P0 |
| **LIBC-NSS-02** | `<shadow.h>` | `getspnam_r`、`getspent_r`、`setspent`、`endspent`、`fgetspent_r`、`sgetspent_r`、`putspent`（以及 `getspnam`） | 完整解析 9 个字段，空数字字段解析为 -1，`putspent` 格式与 glibc 一致。按名查询 `getspnam_r` 可并发：未命中返回 0 且结果为 NULL，缓冲不足返回 `ERANGE`，**调用方无读取权限返回 `EACCES`（不得返回未命中）**；`getspent_r` 使用共享枚举位置须串行化，结束返回 `ENOENT` 且结果为 NULL；`fgetspent_r` 按传入流读取；`sgetspent_r` 遇非法行返回非零且结果为 NULL | P0 |
| **LIBC-NSS-03** | `<shadow.h>` | `lckpwdf`、`ulckpwdf` | 锁文件固定为 `/etc/.pwd.lock`，使用 `fcntl` 写锁，超时 15 秒，进程退出时自动释放，与 glibc 行为一致 | P0 |
| **LIBC-NSS-04** | `<grp.h>` | `getgrnam_r`、`getgrgid_r`、`getgrent_r`、`setgrent`、`endgrent`、`fgetgrent_r`、`putgrent`、`getgrouplist`、`initgroups`、`setgroups`（以及非可重入的 `getgrnam`、`getgrgid`，供迁移程序使用） | 按名/ID 查询 `getgrnam_r`/`getgrgid_r` 可并发，未命中返回 0 且结果为 NULL，缓冲不足返回 `ERANGE`；`getgrent_r` 使用共享枚举位置须串行化，结束返回 `ENOENT` 且结果为 NULL；`fgetgrent_r` 按传入流读取；`initgroups` 和 `getgrouplist` 能完整收集用户的全部附加组 | P0 |
| **LIBC-NSS-05** | `<gshadow.h>` | `getsgnam_r`、`fgetsgent_r`、`sgetsgent_r`、`putsgent` | 启用 gshadow 时需要 | P1 |
| **LIBC-NSS-06** | `/etc/nsswitch.conf` | NSS 后端动态加载（`libnss_*.so.2`） | `files` 后端内置在 C 库中（与 glibc 2.34 一致）；支持按配置加载外部后端（如 LDAP），以支持 BMC 的远端域账号 | P1 |

#### 5.2.3 口令哈希（`libcrypt`）

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-CRYPT-01** | `<crypt.h>` | `crypt`、`crypt_r`（`struct crypt_data`） | 独立库 `libcrypt.so.1`（链接参数 `-lcrypt`）。`crypt_r` 线程安全。支持 `$1$`（MD5，仅用于校验存量哈希）、`$5$`（SHA-256）、`$6$`（SHA-512，含 `rounds=`），以及传统 DES。输出格式和失败时的返回语义与 glibc 2.34 一致。 | P0 |
| **LIBC-CRYPT-02** | `<crypt.h>` | `crypt`、`crypt_r` 的 **SM3-crypt 扩展** | 在 `crypt`/`crypt_r` 中增加 SM3 口令哈希。**格式与 openEuler `libxcrypt` 保持一致**：`$sm3$[rounds=N$]<盐>$<哈希>`，盐为最多 16 个 `[./0-9A-Za-z]` 字符，默认 5000 轮（轮数范围 1000–999999999）；**算法结构参照 `sha256crypt`（SM3 输出为 256 位 / 32 字节摘要、43 字符 base64 编码，与 `sha256crypt` 同构，而非 `sha512crypt`）**。SM3 底层原语**建议复用公司密码算法库**（见 CRYPTO-01），字节置换与编码细节以 openEuler `libxcrypt` 冻结版本的双向测试向量为准。 | P0 |
| **LIBC-CRYPT-03** | `<crypt.h>` | `crypt_gensalt*`、`crypt_checksalt`、`crypt_preferred_method` | **不要求提供**（glibc 2.34 本身没有这些接口，由 `libacct` 自行生成盐串）。如果 C 库将来提供，须与 libxcrypt 的语义一致。 | P2 |

#### 5.2.4 动态加载

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-DL-01** | `<dlfcn.h>` | `dlopen`、`dlsym`、`dlclose`、`dlerror` | 位于 `libc.so.6` 中（按 glibc 2.34 的做法），保留 `-ldl` 链接名；支持 `RTLD_NOW`、`RTLD_LAZY`、`RTLD_LOCAL`、`RTLD_GLOBAL`；`dlerror` 按线程保存错误信息；被加载的模块能解析到主程序已加载的 `libpam.so.0` 中的符号（标准 ELF 符号查找规则）；模块自身的依赖库能自动加载 | P0 |

#### 5.2.5 文件、目录与内存映射

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-FILE-01** | `<fcntl.h>`、`<unistd.h>` | `open`、`openat`、`read`、`write`、`close`、`lseek`、`fsync`、`fdatasync`、`fcntl`（`F_GETFD`、`F_SETFD`、`F_GETFL`、`F_SETFL`、`F_SETLK`、`F_SETLKW`、`F_GETLK`） | 支持 `O_NOFOLLOW`、`O_CLOEXEC`、`O_CREAT`、`O_EXCL`、`O_DIRECTORY`、`O_NOCTTY`；目录也能打开并 `fsync` | P0 |
| **LIBC-FILE-02** | `<stdio.h>`、`<unistd.h>` | `rename`、`renameat`、`unlink`、`unlinkat`、`link`、`linkat` | 系统调用语义透传（原子性由 KERN-02 保证） | P0 |
| **LIBC-FILE-03** | `<sys/stat.h>`、`<unistd.h>` | `stat`、`lstat`、`fstat`、`fstatat`、`chmod`、`fchmod`、`fchmodat`、`chown`、`lchown`、`fchown`、`fchownat`、`umask`、`access`、`faccessat` | 支持 `AT_SYMLINK_NOFOLLOW`、`AT_FDCWD` | P0 |
| **LIBC-FILE-04** | `<stdlib.h>` | `mkstemp`、`mkostemp` | 创建的文件权限为 `0600` | P0 |
| **LIBC-FILE-05** | `<sys/file.h>` | `flock` | 用于失败记录、历史口令等状态文件的并发锁 | P1 |
| **LIBC-FILE-06** | `<sys/mman.h>` | `mmap`、`munmap`、`madvise` | 支持 `PROT_READ` + `MAP_SHARED` 只读映射 | P0 |
| **LIBC-DIR-01** | `<dirent.h>`、`<ftw.h>`、`<unistd.h>`、`<sys/stat.h>` | `opendir`、`fdopendir`、`readdir`、`closedir`、`dirfd`、`nftw`（支持 `FTW_PHYS`、`FTW_DEPTH`）、`mkdir`、`mkdirat`、`rmdir`、`symlink`、`symlinkat`、`readlink`、`readlinkat`、`utimensat`、`futimens` | `useradd -m` 复制家目录模板、`userdel -r` 删除家目录、`pam_mkhomedir` 创建家目录 | P0 |

#### 5.2.6 进程、终端与身份

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-PROC-01** | `<unistd.h>`、`<sys/wait.h>`、`<signal.h>` | `fork`、`execve`、`execv`、`execvp`、`waitpid`、`_exit`、`exit`、`setsid`、`getpid`、`getppid`、`kill`、`alarm`、`pipe`、`pipe2`、`dup2`、`chdir`、`fchdir`、`chroot`（P0）；`closefrom`（P1 推荐） | `su`、`login` 启动用户 shell；登录超时；PAM 调用口令校验辅助程序；`pam_exec`。为 shadow 4.14.3 的 `--root` 模式提供 `chroot`，`--prefix` 不调用该接口。`closefrom` 为 glibc 2.34 新增接口，若自研 C 库早期版本暂缺，允许本套件通过遍历 `/proc/self/fd` 或 `sysconf(_SC_OPEN_MAX)` 兜底 | P0（`closefrom` 为 P1） |
| **LIBC-TTY-01** | `<termios.h>`、`<unistd.h>`、`<sys/ioctl.h>` | `tcgetattr`、`tcsetattr`、`tcflush`、`isatty`、`ttyname_r`、`ioctl(TIOCSCTTY)`、`vhangup`、`getlogin`、`getlogin_r` | 输入口令时关闭回显；`login` 获取控制终端。为 `pam_modutil_getlogin` 提供 `getlogin()`，覆盖无控制终端和多线程调用时的结果处理 | P0 |
| **LIBC-ID-01** | `<unistd.h>` | `getuid`、`geteuid`、`getgid`、`getegid`、`setuid`、`seteuid`、`setreuid`、`setresuid`、`getresuid`、`setgid`、`setegid`、`setregid`、`setresgid`、`getresgid`、`getgroups` | 实际、有效、保存的用户 ID 语义符合 POSIX 和 Linux | P0 |
| **LIBC-SEC-01** | `<stdlib.h>`、`<sys/auxv.h>`、`<sys/prctl.h>` | `secure_getenv`、`getauxval(AT_SECURE)`、`prctl`（`PR_SET_DUMPABLE`、`PR_SET_NO_NEW_PRIVS`） | SUID 程序的环境变量防护与禁止生成 core 文件 | P0 |
| **LIBC-ENV-01** | `<stdlib.h>` | `getenv`、`setenv`、`unsetenv`、`putenv`、`clearenv` | 切换用户时清理环境变量 | P0 |
| **LIBC-SIG-01** | `<signal.h>` | `sigaction`、`sigprocmask`、`sigemptyset`、`sigfillset`、`sigaddset`、`sigdelset`、`raise` | 写文件期间屏蔽信号；读口令被中断后恢复终端状态 | P0 |

#### 5.2.7 随机数、字符串、匹配、日志、时间、线程及其他

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-RAND-01** | `<sys/random.h>` | `getrandom` | 用于生成盐串和随机口令；默认使用阻塞语义（随机源初始化完成前阻塞），不要用 `GRND_NONBLOCK` 退化为不安全的随机数 | P0 |
| **LIBC-STR-01** | `<string.h>`、`<strings.h>`、`<stdio.h>` | `explicit_bzero`、`strnlen`、`strndup`、`strtok_r`、`strerror_r`、`strsignal`、`memchr`、`memmem`、`strcasecmp`、`strncasecmp`、`snprintf`、`vsnprintf`、`asprintf`、`getline`、`getdelim`、`fdopen`、`fileno` | `explicit_bzero` 不能被编译器优化掉；`getline`/`getdelim` 能读取任意长度的行 | P0 |
| **LIBC-MATCH-01** | `<fnmatch.h>`、`<glob.h>` | `fnmatch`、`glob`、`globfree` | `pam_succeed_if` 的匹配规则；读取 `limits.d/*.conf`、`pwquality.conf.d/*.conf` | P0 |
| **LIBC-LOG-01** | `<syslog.h>` | `openlog`、`syslog`、`vsyslog`、`closelog`、`setlogmask` | 支持 `LOG_AUTH`、`LOG_AUTHPRIV` 设施 | P0 |
| **LIBC-RES-01** | `<sys/resource.h>` | `getrlimit`、`setrlimit`、`prlimit`、`getpriority`、`setpriority` | `pam_limits` | P0 |
| **LIBC-TIME-01** | `<time.h>` | `time`、`clock_gettime`（`CLOCK_REALTIME`、`CLOCK_MONOTONIC`、`CLOCK_BOOTTIME`）、`nanosleep`、`gmtime_r`、`localtime_r`、`mktime`、`strftime`、`tzset` | 口令有效期按天计算、审计时间戳、失败锁定计时。冻结 ARM32 时间与文件偏移位宽。采用 glibc 2.34 的 64 位时间方案时联用 `_TIME_BITS=64` 和 `_FILE_OFFSET_BITS=64`。持久时间须注明纪元、单位、字节序、固定宽度和溢出处理，不得直接写出本机结构体。 | P0 |
| **LIBC-THR-01** | `<pthread.h>` | `pthread_mutex_*`、`pthread_rwlock_*`、`pthread_once`、`pthread_key_create`、`pthread_getspecific`、`pthread_setspecific`、`pthread_atfork` | 位于 `libc.so.6` 中，保留 `-lpthread` 链接名；支持多线程服务并发认证 | P0 |
| **LIBC-OPT-01** | `<getopt.h>` | `getopt`、`getopt_long` | CLI 工具的长参数 | P0 |
| **LIBC-SYS-01** | `<unistd.h>` | `sysconf`（`_SC_GETPW_R_SIZE_MAX`、`_SC_GETGR_R_SIZE_MAX`、`_SC_NGROUPS_MAX`、`_SC_PAGESIZE`、`_SC_OPEN_MAX`）、`gethostname` | 为 `_r` 系列接口分配缓冲区 | P0 |
| **LIBC-UTMP-01** | `<utmpx.h>`、`<utmp.h>` | `setutxent`、`getutxent`、`getutxline`、`pututxline`、`endutxent`、`updwtmpx` | 启用登录记录时验证 shadow 4.14.3 首次登录的 utmp 更新。`lastlog` 及可选 `pam_lastlog` 的记录格式和时间范围单独核对 | P1 |
| **LIBC-NET-01** | `<arpa/inet.h>`、`<netdb.h>` | `inet_pton`、`inet_ntop`、`getaddrinfo`、`freeaddrinfo`、`getnameinfo` | `pam_access` 按来源地址匹配 | P1 |
| **LIBC-IPC-01** | `<sys/socket.h>`、`<sys/un.h>`、`<unistd.h>` | `socket`、`bind`、`listen`、`accept4`、`connect`、`getsockopt`、`send`、`recv`、`shutdown`、`close` | 采用本地守护进程时，支持 AF_UNIX、SO_PEERCRED 或经评审的等效身份机制，覆盖请求限长、断连、超时和凭据验证。是否选用须在阶段一中期（门禁 B 前）锁定以便 C 库团队排期；若选其他路径，签署前补齐对应接口 | P0（选用时） |

#### 5.2.8 需与 C 库团队书面确认的事项

| 编号 | 事项 |
| :--- | :--- |
| **LIBC-ACK-01** | 确认 LIBC-BASE-02（长期提供 libcrypt）的责任人，以及将来升级兼容基线时的通知流程 |
| **LIBC-ACK-02** | 确认 SM3-crypt 的交付时间点（本项目阶段二开始前需要可用，见第 9 章）和测试样例来源 |
| **LIBC-ACK-03** | 确认 NSS 外部后端（LIBC-NSS-06）是否支持，以及计划时间 |
| **LIBC-ACK-04** | 提供 5.2 节全部接口的实现状态表（已支持 / 部分支持 / 计划中），作为联调的入口条件。同时提供逐架构的时间与偏移 ABI、NSS 查询/枚举行为及特权 IPC 选型的探针测试计划。 |

### 5.3 对公司密码算法库的依赖（复用现有库）

| 编号 | 能力 | 使用方 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **CRYPTO-01** | SM3 杂凑（GB/T 32905-2016） | 自研 C 库 `libcrypt` 的 SM3-crypt（LIBC-CRYPT-02，建议复用） | 支持流式计算（init / update / final）；可重入；通过国标测试向量 | P0 |
| **CRYPTO-02** | SM4、可选 AES-128/256 | IPMI 凭据库 | 必须同时提供机密性与完整性认证。优先用经评审的认证加密接口，禁止单独用 CBC 保护记录。按所选模式约束随机数或唯一值，重启和轮换后仍满足要求。记录验证通过前禁止交付明文。 | P1 |
| **CRYPTO-03** | HMAC-SM3（可选 HMAC-SHA256） | IPMI 凭据模块的密钥派生 | 标准 HMAC 构造。密钥派生与记录完整性校验分别验收。 | P1 |
| **CRYPTO-04** | 工程与早期启动要求 | 全部使用方 | 提供 C 接口和头文件；线程安全，无全局可变状态；同时提供静态库和动态库；支持 CON-05 列出的全部 CPU 架构；自身只依赖 glibc 2.34 范围内的 C 库接口；`libcrypt.so.1` 依赖该库时不得形成循环依赖；**若 `libcrypt.so.1` 采用动态链接，该算法库须部署在早期启动/维护阶段可见的基础库路径（或由 `libcrypt` 静态链入 SM3 对象）**，确保早期登录与 `acct-fsck` 恢复通道可用 | P0 |
| **CRYPTO-05** | 信息补充 | — | 待补充：库名称、版本、接口文档、授权方式、维护团队 | — |

### 5.4 对 OS 内核与文件系统的依赖

| 编号 | 依赖 | 使用方 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **KERN-01** | 文件和全部参与目录的 `fsync` 真正落盘 | `libacct` | 在所有参与事务的持久目录（`/etc`、`/etc/security`、`/etc/ward`、提交日志目录，以及跨挂载点部署时的 `/var/lib/ward`）所在文件系统上，`fsync(文件)` 返回后数据已经持久化，`fsync(目录)` 返回后新建与重命名目录项已经持久化。如果是 overlayfs，须对底层可写层同样成立 | P0 |
| **KERN-02** | `rename` 原子替换 | `libacct` | 同一文件系统内重命名时，掉电后要么是旧文件、要么是新文件，不会出现空文件或半个文件 | P0 |
| **KERN-03** | 文件锁 | `libacct` | `fcntl` 记录锁和 `flock` 在进程退出（包括被 `SIGKILL` 杀死）时自动释放 | P0 |
| **KERN-04** | 随机数源 | `libacct`、`wardlib` | 提供 `getrandom` 系统调用；启动早期随机源能尽快完成初始化（建议使用硬件随机数发生器） | P0 |
| **KERN-05** | 文件系统布局与挂载 | 全部模块 | `/run` 为内存文件系统（`lock_persist=no` 时使用）；`/etc` 与持久状态目录（默认 `/etc/ward/faillock/`，若配置为 `/var/lib/ward/faillock/` 则 `/var/lib` 亦须为满足 KERN-01/02 的持久挂载点，严禁挂载为内存文件系统）；存放 SUID 程序的分区不能用 `nosuid` 挂载 | P0 |
| **KERN-06** | 可信时间与失效通知 | `libacct` | 持久模式须提供 RTC 或授时可信状态与异常通知，或批准 3.2.2 节的保守退化流程并具备受控恢复。记录启动未授时、回拨和前跳的判定方法。 | P0 |
| **KERN-07** | 硬件安全密钥存储 | IPMI 凭据模块 | 提供访问 OTP、TPM 或安全启动密钥区的接口，用于保存主密钥；不提供时仅可使用经批准的 FR-I-03 文件方案，否则不得启用该特性 | P1 |
| **KERN-08** | 启动流程挂接 | `acct-fsck` | 在多用户服务启动前运行 `acct-fsck` 自检（FR-A-04）。恢复未通过前禁止启动受影响服务。平台须能识别本地控制台来源，并提供独立于损坏账号库与 PAM 配置的授权维护路径。 | P0 |

---

## 6. 非功能需求

### 6.1 性能与资源（参考平台见 ASM-04）

| 编号 | 指标 | 目标 |
| :--- | :--- | :--- |
| **NFR-PERF-01** | 单次原生口令检查，4 MB 词库，全部变形检测开启 | ≤ 10 ms，计时范围含规则检查、查词和生成检查结果 |
| **NFR-PERF-02** | 单次口令哈希校验，SM3 与 SHA-512 各测 5000 轮 | ≤ 50 ms，不含交互、失败延时及重哈希。若未达标须评审性能和安全影响，禁止仅为达标下调轮数 |
| **NFR-PERF-03** | 并发正确性与性能 | 候选 16 个并发线程，无数据竞争、串扰、丢失更新或死锁。分别记录各线程数下的吞吐和延时，按目标板核数确定吞吐验收值 |
| **NFR-RES-01** | 词库大小 | 默认发布词库 ≤ 4 MB；最大支持 32 MB（多个词库合计） |
| **NFR-RES-02** | 内存 | 正常路径 mmap 共享只读词库。每次检查新增的临时堆峰值 ≤ 64 KB。常驻上下文、共享映射、读入回退、重载重叠期和线程栈分别报告，不得以预分配隐去总量 |
| **NFR-REL-01** | 长时间运行 | 连续 100 万次认证和改密调用，无内存泄漏、无文件描述符泄漏 |

**测量口径（待 ASM-03/04 确认）**　记录板卡、核数、频率及调频策略、固件、编译器及选项、样本与词库版本。输入含命中、未命中、最长允许输入和多字节边界。将首次加载与冷缓存单列。建议预热 100 次后每组至少采样 1000 次，重复 3 轮，每轮单线程热缓存 P95 均须达标。按 1、2、4、8、16 线程分别报告 P50、P95、P99、最大值、每秒完成数、峰值内存和错误数。端到端认证另测含延时路径。正式取值须在测试前签署。

### 6.2 安全

| 编号 | 需求 |
| :--- | :--- |
| **NFR-SEC-01** | 对外部输入（口令、`.wdict`、`/etc/shadow`、`/etc/pam.d`、`/etc/security/*.conf`、可逆凭据库）做严格边界检查：按 FR-W-16 执行分层字节上限（原生硬上限 4096 字节、新口令受 `maxlen` 约束、PAM/辅助路径硬上限 `PAM_MAX_RESP_SIZE` 即 512 字节、IPMI 20 字节），超限直接拒绝禁止截断；畸形输入不得导致越界访问、整数溢出、空指针解引用或无限循环 |
| **NFR-SEC-02** | 日志、错误信息、core 文件中不得出现口令明文或可逆凭据；SUID 程序禁止生成 core 文件。默认 CLI 输出、标准错误、审计回调及测试产物一律脱敏，显式兼容标准输出的例外仅适用 FR-W-14。 |
| **NFR-SEC-03** | 创建或替换文件时防止符号链接攻击（`O_NOFOLLOW`、`O_EXCL`、`fchown`、`fchmod`） |
| **NFR-SEC-04** | 按 FR-P-05/12 核验特权配置和第三方模块的完整信任范围，包括依赖库及实际加载对象 |
| **NFR-SEC-05** | 认证失败统一延时；失败锁定按 FR-A-07 执行 |
| **NFR-SEC-06** | 目标程序和库的编译检查使用 `-Wall -Wextra -Werror -Wconversion -fstack-protector-strong -D_FORTIFY_SOURCE=2`，启用适配的优化级别。动态可执行文件编译用 `-fPIE`、链接用 `-pie`，共享库使用 `-fPIC`，二者链接时启用 `-Wl,-z,relro,-z,now`。静态归档不传可执行链接选项，被共享库复用的对象须满足 PIC。宿主工具按宿主平台独立配置和检查，差异须记录 |

### 6.3 可靠性

| 编号 | 需求 |
| :--- | :--- |
| **NFR-REL-02** | 所有账号事务及持久失败记录须满足 3.2.1 节提交点规则。任一步掉电、复位或进程中止后，恢复所得整组数据与持久提交决定一致。确认成功不得回退。复验通过后才可启动正常服务，临时计数按 FR-A-07 处理 |
| **NFR-REL-03** | 账号主备无法恢复或 PAM 配置不可用时拒绝受影响的正常访问，进入独立的受控维护流程。物理本地串口须经平台鉴别并独立验证维护者身份，远程转接不能自动视为本地。禁止无凭据 root 登录。仅开放限时修复权限，记录启动原因、身份、修复操作和退出结果。修复后重新检查账号与 PAM 配置，撤销维护授权后恢复服务。无法验证维护者时保持限制并转交设备维护流程 |

### 6.4 可维护性

| 编号 | 需求 |
| :--- | :--- |
| **NFR-MNT-01** | 统一用 CMake 构建，支持交叉编译和第 3.6 节的编译开关 |
| **NFR-MNT-02** | 公开头文件与内部实现分离；每个公开接口都有文档注释；错误码集中定义 |
| **NFR-MNT-03** | 随版本发布《兼容差异说明》，列出与 Linux 原实现的全部差异（CMP-02） |

---

## 7. 知识产权与开源合规

| 编号 | 需求 |
| :--- | :--- |
| **IP-01** | **洁净室开发**：只依据公开标准、手册页、接口文档和黑盒行为观察来实现，**禁止复制或改写**被替代软件的源代码（cracklib 为 LGPL-2.1，Linux-PAM 为 BSD/GPL 双许可，shadow 为 BSD-3-Clause）。头文件中的接口声明（函数原型、常量名）为实现兼容所必需，须独立编写。 |
| **IP-02** | 每个版本发布前做开源代码相似度扫描，报告归档。 |
| **IP-03** | 词库数据须记录来源和许可证（英文字典、拼音词表、公开弱口令表等），确认可以随商业固件分发后才能使用。 |
| **IP-04** | 允许运行原开源项目的测试用例和差分测试作为黑盒验证手段，但测试代码不得并入交付源码。 |

---

## 8. 测试与验收

| 编号 | 类别 | 验收标准 |
| :--- | :--- | :--- |
| **TST-01** | 单元测试 | 核心模块的语句和分支覆盖率 ≥ 85%；覆盖全部变形规则、哈希算法、生命周期状态、失败锁定的两种模式、PAM 控制标志组合 |
| **TST-02** | 差分测试 | 按 2.4 节固定的版本和 CMP-04/05 记录对照环境、输入编号和预期，逐项核对返回值、时序、日志、文件状态、CLI 输出及退出码。仅允许预先批准的差异。新增差异须阻断本次验收 |
| **TST-03** | 动态检测与静态分析 | ASan、UBSan、LSan、TSan 全部通过；clang-tidy、cppcheck 无高危告警 |
| **TST-04** | 模糊测试 | 对 `.wdict`、口令检查入口、`shadow`/`passwd`/`group` 解析、`pam.d` 解析、`*.conf` 解析、可逆凭据库解析做持续模糊测试，无崩溃、无内存耗尽 |
| **TST-05** | 掉电与故障注入 | 在 ASM-05 确定的文件系统上覆盖每个写入、同步、提交、应答及恢复点。分别执行真实掉电、看门狗复位与进程终止，按场景至少 1000 次，按故障类型分列并事先确认分配，进程终止不能替代掉电。另测磁盘满、只读与并发。按 NFR-REL-02/03 核对完整状态及最终访问结果 |
| **TST-06** | 算法与互通 | 密码库团队提交 SM3 国标向量结果。C 库团队冻结 openEuler 与 libcrypt 版本，验证 `$sm3$` 双向互通、默认与显式参数、错误返回，以及 `$5$`、`$6$` 对照样例。套件验证支持范围、错误分类和升级策略。只报告合成样例编号和判定 |
| **TST-07** | C 库接口一致性 | 按 5.2 节逐项编译、静动态链接及运行探针，涵盖宏、内联接口、特性宏组合和线程语义。对产物再扫描外部符号，不得超出 CON-03 的接口范围，明确区分公司扩展与上游接口 |
| **TST-08** | 性能与资源 | 在参考平台上实测，满足 6.1 节全部指标 |
| **TST-09** | 迁移验收 | 按 CMP-04 逐构建登记。标准构建必须通过 MIG-01～07。裁剪包不适用项须附审批及关闭行为的验证 |
| **TST-10** | 可选特性 | 默认关闭且从未启用时不生成凭据文件。交付 IPMI 时另验编译开但运行关、运行开启、关闭后重开、凭据撤销、密钥故障、改密和失败计数联动、20 字节及可打印 ASCII 限制 |

### 8.1 关键专项回归场景

下表规定核心专项验收场景（追溯列保留对应条款及历史评审编号以便审计）。执行时记录构建组合、平台、样本编号、前置条件、预期、实测、批准的差异、责任人和证据位置。宿主机验证与目标 OS 结果分栏。未启用或待确认场景不得标为通过。

| 场景 | 对应条款（历史评审追溯） | 操作与通过条件 | 测试组 |
| :--- | :--- | :--- | :--- |
| AT-01 | FR-A-03/14、3.2.1、NFR-REL-02（B01） | 分别在改名、改密、组变更各持久化步骤（含同挂载点与跨持久挂载点）和应答前后中断，恢复时再次中断。重启后全体关联记录、备份代次和可登录身份均符合提交点 | TST-05 |
| AT-02 | SEC-PRIV-02～05、MIG-02（B02） | 各主体分别尝试本人、代验、重置和越权操作。授权路径只记一次，越权及执行端失效时拒绝。应用取不到内部凭据项 | TST-09 |
| AT-03 | FR-P-04/08、3.3.1（B03） | 缺失 required 后接成功项，带与不带短横线均失败，仅加载日志有别。缺失 sufficient 后接成功 required 可成功。先前 required 失败不可覆盖。子栈提前退出后父栈继续 | TST-02、09 |
| AT-04 | FR-A-07、FR-P-09、KERN-06（B04） | 两入口并发验证 N−1、N、N+1 次、窗口及到期前后各 1 秒。覆盖成功、解锁、两种模式、时钟跳变、重启未授时及只读目录。核对每步计数、结果、审计及一次延时 | TST-01、05 |
| AT-05 | CMP-04/05、FR-W-13、FR-B-04（B05） | 各组合真实编译、链接并执行样本，检查关闭行为。引入未批准的返回码差异时测试必须失败 | TST-02、09、10 |
| AT-06 | FR-P-11、3.3.2（H01） | 覆盖普通自助、root 重置与过期强制改密三场景，记录预检失败、取消、后置失败和历史写失败的调用次序、返回值、提交结果与历史条数。提交前失败不改凭据，提交后失败可定位 | TST-01、02 |
| AT-07 | FR-A-11/15、3.2.3.2、FR-I-04（H02） | 三人批次第二项无效，非 PAM 模式全不写，PAM 模式中第一和第三项各自成功、第二项失败且汇总非零。重试、重复用户、`chpasswd -e` / `useradd -p` / `usermod -p` 预哈希导入及 IPMI 组限制逐项核对 | TST-02、05、10 |
| AT-08 | FR-A-02/06（H03） | 用线程和进程分别在校验与写回之间改密、锁定、改名、删除并重建同名用户。旧请求不得覆盖新记录或误改日期与历史 | TST-01、05 |
| AT-09 | FR-A-15、3.2.3.1、LIBC-CRYPT-02（H04） | 合成记录覆盖 3.2.3.1 各类格式，逐类核对预检、登录、升级和锁定计数。平台不支持不得当作错误口令 | TST-06、09 |
| AT-10 | SEC-PRIV-01、FR-P-12（H05） | 检查非受信路径、特权与非特权 `pam_start_confdir`、同名模块、依赖缺失、循环、边界和不可静态判定参数。核对运行对象，离线检查不得触发模块初始化 | TST-03、04、09 |
| AT-11 | FR-W-05～08/12/13/16、3.1.1（H06） | 对标 libpwquality 1.4.5 与 CrackLib 2.9.11，三入口对比 3/4 字符 GECOS、正负 credit、分片覆盖、无旧口令、多规则同时触发及 UTF-8 与 512 字节边界。结果、错误码、承诺逐字兼容的文本均符合各自基准 | TST-01、02 |
| AT-12 | FR-W-15/16（H07） | 两词库重载其一损坏，旧快照仍完整可用。并发切换无混代，首次失败、映射回退、内存不足均有明确结果 | TST-01、04、08 |
| AT-13 | FR-I-01～06、CRYPTO-02（H08） | 测未登记（确认不影响 SSH/Web 正常登录）、退组再入组、同名重建、锁定、密钥轮换中断与缺失、记录损坏、关闭重启和长度边界。不可用或撤销状态不得取回凭据 | TST-10 |
| AT-14 | LIBC-BASE-03、LIBC-NSS-01/02/04、LIBC-TIME-01（H09） | 各目标架构验证链接、`<pwd.h>`/`<shadow.h>`/`<grp.h>` 查询未命中、非 root 读 shadow 返回 `EACCES`、枚举结束 `ENOENT`、缓冲不足 `ERANGE`、共享枚举和跨 2038 年时间边界。结果与冻结 ABI 一致 | TST-07 |
| AT-15 | FR-A-04、NFR-REL-03（H10） | 单独及同时损坏配置与账号主备。验证普通服务被限制、未授权者被拒、维护者可受控修复，复验通过后方可退出 | TST-05、09 |
| AT-16 | NFR-PERF-01～03、NFR-RES-02（M01） | 目标板分线程数和缓存状态采样。逐轮按签署口径检查延时、吞吐、内存、错误数和竞争检测结果 | TST-08 |
| AT-17 | FR-W-14、NFR-SEC-02（M02） | 用合成标识检查标准输出、标准错误、审计和测试产物，仅显式兼容标准输出可包含该输入 | TST-02、03 |
| AT-18 | FR-W-09/10/13（M03） | 固定样本验证评分边界与重复性。可行配置生成结果通过同策略，互斥配置和耗尽路径有界返回且无部分输出 | TST-01、08 |
| AT-19 | NFR-SEC-06、NFR-MNT-01（M04） | 分宿主、目标架构及产物类型核对参数、导出符号、静动态链接和独立检测报告。缺项须有适用性结论 | TST-03、07 |

### 8.2 上游版本对照场景

四项固定版本（Linux-PAM 1.5.3、shadow 4.14.3、CrackLib 2.9.11、libpwquality 1.4.5）的对照结果须分别提交，不能以同系列其他补丁版本的结果替代（libpwquality 1.4.5 对照并入 AT-11 单独记录）。只依据公开接口、手册和隔离黑盒结果测试，遵守第 7 章。对每项用例标注“上游一致、已批准差异、产品扩展、失败、未验证”之一，有条件的构建项另附适用性依据。

| 场景 | 对标版本与条款 | 操作与通过条件 | 测试组 |
| :--- | :--- | :--- | :--- |
| AT-20 | Linux-PAM 1.5.3 · FR-P-01～12、LIBC-TTY-01 | 复跑 AT-03/04/06/10。覆盖本地与厂商同名服务、历史配置与数据路径分离、默认 limits 缺失、分片排序、空口令选项、512 字节边界、标准宏/头文件编译和无控制终端。核对有效配置来源、调用顺序、返回码、日志和最终写入位置。旧配置扩展单列 | TST-02、07、09 |
| AT-21 | shadow 4.14.3 · FR-A-11/12/15、MIG-05/06 | 用启用和未启用 PAM 的构建分别复跑 AT-07，对照默认、`-c` 和 `-e` 模式以及 `useradd -p`/`usermod -p`；核对 `passwd` 非交互管理参数与 `chage`/`chpasswd`/`passwd` 的 `-P` 和 `-R`。核对目标目录、宿主配置读取、退出码和副作用，隔离宿主的账号数据不得被意外更新。启用会话记录时核对首次登录 utmp | TST-02、05、09 |
| AT-22 | CrackLib 2.9.11 · FR-W-12/14、MIG-03 | 用相同明文词表复跑 AT-11/17 的适用部分。调用三项 C 接口，覆盖 `dictpath == NULL`、默认路径与显式前缀、当前进程 UID（`FascistCheck`）与显式用户名/GECOS（`FascistCheckUser`）、连续与并发调用、缺失词库。比较通过/拒绝、英文提示、结果有效期及兼容 CLI 输出。路径变化和原生增强规则单列 | TST-01、02、09 |

---

## 9. 分阶段交付计划

```mermaid
flowchart LR
    P0["阶段零: 门禁 A 签署与 C 库基础契约"] --> P1["阶段一: common + wardlib (独立先行)"]
    P0 --> P0B["门禁 B: 账号事务 / 非 root 权限 / PAM 栈与板卡口径"]
    P1 --> P2["阶段二: libacct + 不依赖 PAM 的 CLI 工具"]
    P0B --> P2
    P2 --> P3["阶段三: ward-pam + 依赖 PAM 的 CLI 工具 + 可选 IPMI 凭据 + 迁移验收"]
```

| 阶段 | 内容 | 入口条件 | 验收 |
| :--- | :--- | :--- | :--- |
| **阶段零（门禁 A）** | 下发 5.2 节（含修正后的 `$sm3$` 与 NSS 契约）及 5.3/5.4 节，按 CMP-04 登记四项上游版本，确认 `wardlib` 范围与 C 库基础清单 | 第 11 章**门禁 A**有结论即可冻结 SRS 并放行阶段一，**无需等待门禁 B 全部完成** | 签署 LIBC-ACK-01～04 排期、CRYPTO-05 及阶段一边界 |
| **阶段一** | `common`、`wardlib`、`ward-pack`、`ward-check`、`<crack.h>`/`<pwquality.h>` 兼容库、`.wdict` 格式规范（与门禁 B 跨团队对齐并行推进） | 门禁 A 完成 | TST-01/02/03/04/08 中与 `wardlib` 相关的部分；覆盖 AT-11/12/16～19 及 AT-22 的适用部分 |
| **阶段二** | `libacct`（提交日志与原子写、`acct-fsck`、哈希、生命周期、失败锁定、历史口令、钩子）、口令校验辅助程序、**不依赖 PAM 的 CLI 工具**：`useradd`、`userdel`、`usermod`、`group*`、`gpasswd`、`chpasswd`（非 PAM 路径）、`chage`、`pwck`、`grpck`、`faillock` | **门禁 B**完成，且 C 库提供 LIBC-NSS、LIBC-CRYPT-01/02、LIBC-FILE 系列接口 | TST-05、TST-06、CLI 差分测试；验证 AT-01/04/07～09/14/15 及 AT-21 的非 PAM 部分 |
| **阶段三** | `libpam`、`libpam_misc`、内置模块、`ward-pam-check`、**依赖 PAM 的 CLI 工具**：`passwd`、`login`、`su` 以及 `chpasswd` 的 PAM 路径；可选交付 IPMI 凭据模块 | 阶段二完成，且 C 库提供 LIBC-DL、LIBC-PROC、LIBC-TTY（及选用时的 LIBC-IPC）接口 | TST-07、TST-09、TST-10；完成 AT-02/03/05/06/10/13、AT-20、AT-21 的 PAM 部分及所有跨层复测，按 8.1、8.2 节汇总结果 |

> [!TIP]
> 为尽早发现问题，阶段二和阶段三的开发期间可以先在 Linux 主机上，用 Linux-PAM 1.5.3 和 glibc 2.34 联调；正式验收必须在自研 OS 上完成。

---

## 10. 需求追踪矩阵

U1～U12 保留 v1.3 原始需求。下表列主要验证入口，8.1 节关联专项回归用例，8.2 节关联四项固定的上游版本。

| 用户需求（详见 1.3 节） | 对应章节 / 需求编号 | 验证入口 |
| :--- | :--- | :--- |
| U1 自研替代 PAM + shadow + cracklib | 1.3.1、2.1、2.2、第 3 章 | TST-01、09，AT-01、02、06、07、20～22 |
| U2 cracklib 替代品命名为 `wardlib` 且支持重新分层组合 | 1.3.1、2.1、2.2、3.1 | TST-02，AT-11、12、18、19、22 |
| U3 面向自研嵌入式 OS，源码接口级与接口功能级兼容 Linux 迁移 | 1.3.3、2.4（CMP-01 至 05）、3.6、第 4 章 | TST-02、09，AT-03、05、07、10、11、17、20～22 |
| U4 原来是 C 的继续用 C | 1.3.3、CON-02 | TST-03、07，AT-19 |
| U5 C 库与 glibc 2.34 兼容；依赖的 C 库接口要列出并说明 | 1.3.4、CON-03、5.2 节（LIBC-*） | TST-07，AT-14、19、20、21 |
| U6 libcrypt 由 C 库团队提供与长期维护，约束写入诉求章节 | 1.3.4、1.5、LIBC-BASE-02、LIBC-CRYPT-01 至 03 | LIBC-ACK-01/02，TST-06、07 |
| U7 BMC 大型设备，资源充足，`/etc` 可写 | 1.3.2、CON-01、6.1 | TST-05、08，AT-01、08、12、15、16 |
| U8 需要国密 SM3 | 1.3.5、FR-A-05、LIBC-CRYPT-02、CRYPTO-01 | TST-06，AT-09 |
| U9 需要 `dlopen` 第三方 PAM 模块 | 1.3.5、FR-P-05、LIBC-DL-01、CON-05、MIG-04 | TST-09，AT-03、10、20 |
| U10 复用现有密码算法库，并写入对外依赖 | 1.3.4、5.3 节（CRYPTO-*） | TST-06、10，AT-09、13 |
| U11 IPMI 作为可选特性，默认关闭 | 1.3.5、3.4 节（FR-I-*） | TST-10，AT-05、07、13 |
| U12 失败锁定支持重启后保持和不保持两种配置，默认保持 | 1.3.5、FR-A-07、4.4、KERN-05/06 | TST-01、05，AT-04、08、20 |

---

## 11. 待确认事项与分级放行门禁

为避免阶段二/三的跨团队平台细节阻塞阶段一 `wardlib` 启动，待确认事项按**两级门禁**管理：

### 门禁 A：SRS 冻结、下发 C 库契约及启动阶段一（`wardlib`）
| # | 事项 | 对应条款 | 负责方 |
| :--- | :--- | :--- | :--- |
| A1 | 确认 5.2 节接口清单与 `LIBC-ACK-01～04` 交付排期（含 `$sm3$` 的 `sha256crypt` 结构互通样例） | 5.2、LIBC-ACK-01～04 | C 库团队 |
| A2 | 补充公司密码算法库名称、版本、接口文档及早期启动路径约定 | CRYPTO-04/05 | 密码库团队 |
| A3 | 确认首版发布组合（FR-W-13 九项 `<pwquality.h>` 接口为 P0、标准与裁剪清单、差异批准人）与四项上游对照环境登记 | CMP-04/05、FR-W-13 | 产品 / 项目组 / 测试团队 |
| A4 | 冻结 `wardlib` 词库限额、输入/生成上限及阶段一默认策略参数（ASM-01、ASM-06） | FR-W-16、4.4 | 产品 / 研发团队 |

### 门禁 B：启动阶段二（`libacct`）与阶段三（`ward-pam`）前锁定（可与阶段一并行推进）
| # | 事项 | 对应条款 | 负责方 |
| :--- | :--- | :--- | :--- |
| B1 | 确认默认哈希算法（ASM-02：默认 `SM3` 还是 `SHA512`）、并发基线、参考板卡及 `/etc` 与持久状态目录文件系统类型（ASM-03～05） | 2.6、6.1、KERN-01/05 | 产品 / OS 团队 |
| B2 | 确认非 root 服务是否需要代验**任意用户**口令，锁定授权矩阵、特权执行路径（含是否启用本地守护进程及 `LIBC-IPC-01`）与 Web 结构化反馈 | SEC-PRIV-02～05、LIBC-IPC-01 | BMC 业务 / 安全 / C 库团队 |
| B3 | 确认多文件事务提交日志与持久挂载组合、独立维护身份、本地控制台判定及不可恢复时的设备维护流程 | 3.2.1、FR-A-04、NFR-REL-03、KERN-08 | 账号内核 / OS / 安全团队 |
| B4 | 确认失败锁定共享计数域、时间异常保守退化策略、最大等待上限与恢复责任 | 3.2.2、FR-A-07、KERN-06 | 产品 / OS / 账号内核团队 |
| B5 | 确认 PAM 基准栈、设备实际包清单（含 `login`/`su` 是否含 `util-linux` 选项及 `passwd --stdin` 需求）、旧模块迁移方案与 P2 CLI 裁剪边界（FR-A-13） | FR-A-11/13、FR-P-08、CMP-04 | PAM / 迁移测试 / 产品团队 |
| B6 | 若产品决定交付 IPMI 特性：确认密钥保护、轮换与恢复、无硬件时是否准许文件方案、关闭后存量清理及授权进程清单 | 3.4、CRYPTO-02/03、KERN-07 | 产品 / 密码库 / OS / 安全团队 |
| B7 | 确定第 2、3 层及整套套件的正式名称，并冻结 6.1 节性能分位数、吞吐与真实掉电测试分配 | 文档属性、6.1、TST-05/08 | 项目组 / 性能与可靠性测试团队 |

**放行规则**：门禁 A 全部确认后即可正式冻结 SRS、向外部团队签发第 5 章并启动阶段一 `wardlib` 研发；门禁 B 与阶段一并行收敛，须在阶段二/三对应模块开工前完成结论回填。在 8.1、8.2 节登记用例不代表测试通过。
