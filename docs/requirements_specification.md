# 软件需求分析说明书（SRS）
## 嵌入式认证与账号安全套件（替代 Linux-PAM + shadow + cracklib）

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | v1.3 |
| **编制日期** | 2026-12-19 |
| **组件命名** | 第 1 层 `wardlib`（已定名）；第 2 层 `libacct`、第 3 层 `ward-pam`、套件总称均为**暂定代号**，最终命名待定 |
| **目标平台** | 面向 BMC 等大型嵌入式设备的自研嵌入式操作系统（Flash/RAM 资源充足，`/etc` 可写） |
| **底层 C 库** | 自研 C 库，符合 POSIX，**以 glibc 2.34 为兼容基线** |
| **开发语言** | 纯 C 语言（C99 / C11） |
| **替代目标** | `cracklib`（并吸收 `libpwquality` 核心能力）、`shadow`（`shadow-utils`）、`Linux-PAM` |

### 修订记录

| 版本 | 日期 | 变更说明 |
| :--- | :--- | :--- |
| v1.0 | 2026-12-19 | 初稿：确立纯 C 三层共享内核架构与 Linux 迁移兼容的总体需求 |
| v1.1 | 2026-12-19 | 明确 BMC 场景；SM3、`dlopen` 升为 P0；新增对 C 库的接口依赖章节 |
| v1.2 | 2026-12-19 | 按审查报告修复全部 20 个问题，并写入已确定的决策：<br>1. 兼容级别定为**源码接口级 + 接口功能级**（2.4 节）；<br>2. 自研 C 库**以 glibc 2.34 为兼容基线**，`libcrypt`（含 `$sm3$` 扩展）**由 C 库团队提供和长期维护**（5.2 节）；<br>3. 新增对**公司现有密码算法库**的外部依赖（5.3 节）；<br>4. IPMI 凭据作为**可选特性，默认关闭**（3.4 节）；<br>5. 失败锁定可选“重启后保持 / 不保持”，**默认保持**（FR-A-07）；<br>6. 新增：范围外声明、权限模型、假设与约束、构建与链接兼容、配置文件兼容矩阵、默认策略参数、内核/文件系统依赖、开源合规、需求追踪矩阵；<br>7. 调整分阶段计划的依赖顺序；所有需求统一编号，优先级重新分级。 |
| v1.3 | 2026-12-19 | 全面重构第 1 章引言：新增**多角色阅读引导**、**项目背景与自研动因**以及按五大维度系统梳理的**原始需求陈述（U1–U12）**，与第 10 章需求追踪矩阵建立端到端闭环。 |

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

本文档是后续**概要设计、跨团队接口签署（自研 C 库 / 密码算法库 / OS 内核）、洁净室编码开发与集成验收**的权威基准。不同角色可按以下路径快速定位重点章节：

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
    L2["第 2 层: libacct (账号与凭据事务内核, 唯一读写 passwd / shadow / group)"]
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
| **CMP-02** | **接口功能级兼容**：在相同输入和配置下，接口的返回值、错误码、副作用（文件内容、日志事件）和调用时序语义与 Linux 原实现一致。CLI 工具的参数、退出码和标准输出格式一致。若有差异，必须在《兼容差异说明》中逐条列出。 | P0 |
| **CMP-03** | **不要求二进制级兼容**：不要求 Linux 上已编译的程序或 `.so` 直接运行，不要求 SONAME 版本、ELF 符号版本、结构体内存布局逐字节一致。**建议**公共常量的数值（如 `PAM_SUCCESS`、`PAM_PROMPT_ECHO_OFF`、各 `PAM_*` item 编号）与 Linux 保持一致，方便排查问题和移植调试工具。 | P0 |

兼容对象与参照版本（具体版本号在概要设计阶段冻结）：

| 兼容对象 | 参照基线 |
| :--- | :--- |
| PAM 应用接口、模块 SPI、配置语法 | Linux-PAM 1.5.x |
| 账号 CLI 工具 | shadow-utils 4.x（参数以主流发行版为准） |
| `<crack.h>` | cracklib 2.9.x |
| `<pwquality.h>` | libpwquality 1.4.x |
| `<crypt.h>` | glibc 2.34 自带的 libcrypt（由 C 库团队提供） |

### 2.5 权限模型

| 编号 | 需求 | 优先级 |
| :--- | :--- | :--- |
| **SEC-PRIV-01** | **SUID 程序清单受控**：只有以下程序允许设置 SUID root，且必须在启动时清理环境变量（`secure_getenv`）、尽早降权、禁止生成 core 文件：`passwd`、`su`、`chage`（仅限非 root 用户查看自己的信息）、`gpasswd`、`newgrp`（若纳入）、口令校验辅助程序（见 SEC-PRIV-02）。`useradd`、`usermod` 等管理工具**不设 SUID**，只允许 root 执行。 | P0 |
| **SEC-PRIV-02** | **非 root 调用方的口令认证**：BMC 上的 Web/Redfish 等服务可能以非 root 身份调用 `pam_authenticate`。必须支持以下两种机制，由产品配置选择：<br>1. **shadow 组模式**：`/etc/shadow` 权限为 `0640 root:shadow`，可信服务加入 `shadow` 组后直接读取；<br>2. **SUID 校验辅助程序**（暂定名 `ward_chkpwd`，功能对标 Linux 的 `unix_chkpwd`）：非 root 进程只能校验**自身账号**的口令；口令通过管道传递，不出现在命令行或环境变量中；失败要有延时。<br>若服务需要以非 root 身份校验**任意用户**的口令，在设计阶段评估是否增加本地特权认证守护进程（Unix Socket + `SO_PEERCRED` 鉴别调用方）。 | P0 |
| **SEC-PRIV-03** | 内置模块和 CLI 写账号文件前，必须确认有效用户为 root；文件属主和权限必须保持：`passwd`/`group` 为 `0644`，`shadow`/`gshadow` 为 `0640` 或 `0600`，可逆凭据库为 `0600`。 | P0 |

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
| **FR-W-06** | 上下文检测 | 支持传入用户名、GECOS、旧口令、禁用词：口令不得包含用户名或 GECOS 中长度 ≥3 的词（包括反转形式）；新旧口令的差异字符数不少于 `difok`；新口令不得只是旧口令的大小写变化或循环移位。 | P0 |
| **FR-W-07** | 字符编码 | 口令按 **UTF-8** 处理，由 `wardlib` **自行解码 UTF-8**，不依赖 C 库的区域设置。长度按**字符数**计算（可配置为按字节数）。非 ASCII 字符归入“其他字符”类别。非法 UTF-8 序列一律拒绝，返回专用错误码。 | P0 |
| **FR-W-08** | 结构化检查结果 | `ward_check()` 返回：是否通过、拒绝原因枚举（每种失败规则一个固定码）、可读提示文本、触发规则的参数值。提示文本提供**英文（默认）和简体中文**两套内置文本表，按上下文参数选择，不依赖 `gettext`。 | P0 |
| **FR-W-09** | 强度评分 | 输出 0–100 分和估算熵值（比特）。评分算法在概要设计中定义，并保证单调性：同一口令在满足更多规则时，评分不降低。 | P1 |
| **FR-W-10** | 随机口令生成 | `ward_generate()` 用 `getrandom` 生成满足当前策略的口令，长度和字符集可配置；生成结果必须能通过 `ward_check()`。 | P1 |
| **FR-W-11** | 原生 C API | 使用显式上下文句柄 `ward_ctx_t *`，无全局可变状态，可重入、线程安全。 | P0 |
| **FR-W-12** | `<crack.h>` 兼容 | 实现 `FascistCheck()`、`FascistCheckUser()`、`GetDefaultCracklibDict()`。返回的提示字符串与 cracklib 2.9.x 的英文原文**逐字一致**（便于上层程序按字符串匹配）。`GetDefaultCracklibDict()` 返回系统默认词库路径（可在编译期配置）。 | P0 |
| **FR-W-13** | `<pwquality.h>` 兼容 | 实现 libpwquality 的常用接口：`pwquality_default_settings`、`pwquality_free_settings`、`pwquality_read_config`、`pwquality_set_option`、`pwquality_set_int_value`、`pwquality_get_int_value`、`pwquality_check`、`pwquality_generate`、`pwquality_strerror`，并读取 `/etc/security/pwquality.conf`。**错误码与 libpwquality 一致**；评分**不保证**与 libpwquality 数值一致（写入《兼容差异说明》）。 | P1 |
| **FR-W-14** | 命令行工具 `ward-check` | 从标准输入逐行读取口令并输出结果；提供 `cracklib-check` 兼容模式（输出格式为 `口令: OK` 或 `口令: 原因`）。 | P1 |

### 3.2 第 2 层：账号与凭据事务内核 `libacct` 及 CLI 工具

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-A-01** | 唯一读写入口 | `/etc/passwd`、`/etc/shadow`、`/etc/group`、`/etc/gshadow`（可选）的增、删、改操作，只能通过 `libacct` 完成。本套件内的 CLI 工具和内置 PAM 模块不得自行改写这些文件。读取既可以用 `libacct`，也可以用 C 库的 NSS 接口，两者结果必须一致。 | P0 |
| **FR-A-02** | 并发互斥 | 写操作前调用 C 库的 `lckpwdf()` 获取全局锁（`/etc/.pwd.lock`），与使用 `lckpwdf()` 的迁移程序互斥。获取锁超时（15 秒，与 glibc 一致）则返回明确错误。进程异常退出时锁自动释放。 | P0 |
| **FR-A-03** | 掉电原子写 | 写入流程：在同一目录下创建临时文件（`O_CREAT \| O_EXCL \| O_NOFOLLOW \| O_CLOEXEC`）→ 设置属主和权限 → 写入完整内容 → `fsync(文件)` → 把原文件保存为备份（`/etc/passwd-`、`/etc/shadow-`、`/etc/group-`）→ `rename()` 原子替换 → `fsync(目录)`。写入过程中屏蔽 `SIGINT`、`SIGTERM`、`SIGHUP`、`SIGTSTP` 信号。 | P0 |
| **FR-A-04** | 损坏检测与开机恢复 | 提供 `acct_verify()`，从三方面判定文件是否损坏：① 文件非空；② 每行字段数正确（`passwd` 7 个、`shadow` 9 个、`group` 4 个），数字字段合法；③ `root` 账号存在。提供开机自检程序 `acct-fsck`，由 OS 启动流程在多用户服务启动前调用：发现主文件损坏而备份文件完好时，自动用备份恢复并记录审计事件；两者都损坏时进入**紧急恢复模式**（只允许本地串口控制台的 root 登录，具体策略在设计中定义）。 | P0 |
| **FR-A-05** | 口令哈希 | 调用 C 库 `libcrypt` 的 `crypt_r()` 计算和校验哈希（不自行实现算法）。新口令支持的算法：`SM3`（`$sm3$`，默认）、`SHA512`（`$6$`）、`SHA256`（`$5$`）。可以校验存量的 `$1$`（MD5）和 DES 哈希，但禁止用它们生成新哈希。哈希轮数可配置（`SHA_CRYPT_MIN_ROUNDS` / `SHA_CRYPT_MAX_ROUNDS`，以及新增的 `SM3_CRYPT_ROUNDS`）。由于 glibc 2.34 不提供 `crypt_gensalt*`，**盐串由 `libacct` 用 `getrandom` 自行生成**（16 个 `[./0-9A-Za-z]` 字符）。哈希比较必须使用恒定时间比较。 | P0 |
| **FR-A-06** | 哈希算法升级 | 支持配置项 `rehash_on_login = yes \| no`（默认 `no`）。为 `yes` 时，如果用户的存量哈希不是当前默认算法，则在**认证成功后**用本次输入的口令按新算法重新计算并写回。改密时一律使用当前默认算法。 | P1 |
| **FR-A-07** | 失败锁定状态机 | 统一记录每个用户的连续失败次数、首次和末次失败时间、来源（服务名、远端地址、终端）、锁定截止时间。供 PAM 失败锁定模块、IPMI 服务（通过公开 C 接口）和 `faillock` 工具使用。**锁定状态在重启后是否保持，由配置项 `lock_persist` 决定**：<br>• `yes`（**默认**）：记录存放在持久化目录（默认 `/var/lib/ward/faillock/`），重启后锁定照常生效。计时使用系统实时时间，并**检测时间回拨**：如果发现当前时间早于记录时间，锁定继续有效，直到满 `unlock_time`。<br>• `no`：记录存放在内存文件系统（默认 `/run/ward/faillock/`），重启后清零；运行期间用单调时钟计时，修改系统时间不影响锁定。<br>root 账号是否参与锁定由 `even_deny_root` 控制。 | P0 |
| **FR-A-08** | 历史口令 | 保存每个用户最近 N 次口令的哈希（默认 N=5）。存储格式**兼容 Linux 的 `/etc/security/opasswd`**（可读写），供历史口令模块检查口令是否重复使用。 | P0 |
| **FR-A-09** | 账号生命周期 | 完整实现 `/etc/shadow` 第 3–8 字段的语义：上次改密日期、最短和最长使用天数、到期提醒天数、过期宽限期、账号失效日期。支持首次登录强制改密（上次改密日期为 0）和锁定标记（哈希前加 `!`）。对外提供查询接口，返回：正常 / 即将过期 / 必须改密 / 已过期 / 已失效 / 已锁定。 | P0 |
| **FR-A-10** | 账号联动钩子 | 用户新建、删除、改名、锁定或解锁、改密成功时，回调已注册的钩子。可选的 IPMI 凭据模块通过钩子同步更新数据。 | P0 |
| **FR-A-11** | 核心 CLI 工具（P0） | `useradd`、`userdel`、`usermod`、`groupadd`、`groupdel`、`groupmod`、`chpasswd`、`chage`、`passwd`、`login`、`su`。参数、退出码与 shadow-utils 4.x 一致（`login`、`su` 以主流发行版的行为为准）。`useradd -m` 复制 `/etc/skel`，`userdel -r` 删除家目录。`chpasswd` 支持 `-e`（输入已是哈希）和 `-c SM3/SHA512/SHA256`，并在非 `-e` 模式下调用 `wardlib` 检查口令强度。`passwd` 交互改密走 PAM 的 `password` 流程。 | P0 |
| **FR-A-12** | 运维 CLI 工具（P1） | `gpasswd`、`pwck`、`grpck`、`faillock`（查询和清除锁定）、`lastlog`（若启用登录记录）。 | P1 |
| **FR-A-13** | 可选 CLI 工具（P2） | `chfn`、`chsh`、`expiry`、`vipw`/`vigr`、`newgrp`/`sg`、`newusers`、`newuidmap`/`newgidmap`。通过编译开关启用。 | P2 |

### 3.3 第 3 层：嵌入式 PAM 框架 `ward-pam`

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-P-01** | 应用接口（`libpam`） | 头文件 `<security/pam_appl.h>`。接口：`pam_start`、`pam_start_confdir`、`pam_end`、`pam_authenticate`、`pam_setcred`、`pam_acct_mgmt`、`pam_open_session`、`pam_close_session`、`pam_chauthtok`、`pam_set_item`、`pam_get_item`、`pam_putenv`、`pam_getenv`、`pam_getenvlist`、`pam_strerror`、`pam_fail_delay`。支持全部标准 item：`PAM_SERVICE`、`PAM_USER`、`PAM_USER_PROMPT`、`PAM_TTY`、`PAM_RUSER`、`PAM_RHOST`、`PAM_CONV`、`PAM_AUTHTOK`、`PAM_OLDAUTHTOK`、`PAM_FAIL_DELAY`、`PAM_XDISPLAY`、`PAM_XAUTHDATA`、`PAM_AUTHTOK_TYPE`。 | P0 |
| **FR-P-02** | 辅助库（`libpam_misc`） | 按 Linux 的做法单独提供 `libpam_misc`（链接参数 `-lpam_misc`），头文件 `<security/pam_misc.h>`。接口：`misc_conv`（终端对话函数，输入口令时关闭回显，被信号中断后恢复终端状态）、`pam_misc_paste_env`、`pam_misc_drop_env`、`pam_misc_setenv`。 | P0 |
| **FR-P-03** | 模块 SPI | 头文件 `<security/pam_modules.h>`、`<security/pam_ext.h>`、`<security/pam_modutil.h>`。支持 6 个服务入口：`pam_sm_authenticate`、`pam_sm_setcred`、`pam_sm_acct_mgmt`、`pam_sm_open_session`、`pam_sm_close_session`、`pam_sm_chauthtok`。辅助接口：`pam_get_user`、`pam_get_authtok`、`pam_get_authtok_noverify`、`pam_get_authtok_verify`、`pam_set_data`、`pam_get_data`、`pam_prompt`、`pam_vprompt`、`pam_info`、`pam_error`、`pam_syslog`、`pam_vsyslog`，以及常用的 `pam_modutil_getpwnam`、`pam_modutil_getpwuid`、`pam_modutil_getgrnam`、`pam_modutil_getspnam`、`pam_modutil_user_in_group_nam_nam`、`pam_modutil_getlogin`。 | P0 |
| **FR-P-04** | 配置语法 | 读取 `/etc/pam.d/<服务名>`，找不到时使用 `/etc/pam.d/other`。支持：4 类管理组；`required`、`requisite`、`sufficient`、`optional`、`include`、`substack`；`[值=动作 ...]` 细粒度控制；行首 **`-`**（模块不存在时静默跳过）；**`@include`**；行尾 `\` 续行；`#` 注释；模块参数中的 `[...]` 方括号转义。可选读取旧式的 `/etc/pam.conf`（P2）。 | P0 |
| **FR-P-05** | 模块加载 | **内置模块**以静态注册表方式编入 `libpam`；配置中写 `pam_unix.so` 等模块名或绝对路径时，优先匹配内置模块。**第三方模块**通过 `dlopen` 加载（默认开启），加载前检查：路径在受信任目录内（默认 `/lib/security`、`/usr/lib/security`，可配置）；文件和所在目录的属主为 root，且组和其他用户不可写。检查不通过则按“模块加载失败”处理。 | P0 |
| **FR-P-06** | 内置核心模块（P0） | 模块名与 Linux 一致，**常用参数兼容**：<br>• `pam_unix`（直接调用 `libacct`）：`nullok`、`try_first_pass`、`use_first_pass`、`use_authtok`、`shadow`、`sha512`、`sha256`、`sm3`、`rounds=`、`remember=`、`minlen=`、`obscure`、`nodelay`、`audit`、`debug`；<br>• `pam_pwquality` 和 `pam_cracklib`（直接调用 `wardlib`）：`retry=`、`enforce_for_root`、`local_users_only`、`authtok_type=`，以及 FR-W-05 列出的全部策略参数；<br>• `pam_faillock`（直接调用 `libacct`）：`preauth`、`authfail`、`authsucc`、`deny=`、`unlock_time=`、`fail_interval=`、`even_deny_root`、`root_unlock_time=`、`silent`、`audit`，以及新增的 `lock_persist=`；<br>• `pam_pwhistory`：`remember=`、`enforce_for_root`、`use_authtok`；<br>• 基础模块：`pam_deny`、`pam_permit`、`pam_rootok`、`pam_nologin`、`pam_env`、`pam_limits`、`pam_wheel`、`pam_succeed_if`、`pam_securetty`、`pam_shells`、`pam_umask`。 | P0 |
| **FR-P-07** | 内置扩展模块（P1） | `pam_access`（按来源地址和用户限制登录）、`pam_mkhomedir`（远端账号首次登录时创建家目录）、`pam_lastlog`、`pam_loginuid`、`pam_exec`、`pam_listfile`、`pam_time`、`pam_motd`、`pam_keyinit`（若内核支持）。 | P1 |
| **FR-P-08** | 未知模块与配置错误 | 配置引用的模块既不是内置模块、也加载不到时：带 `-` 前缀的行静默跳过；`optional` 行记录告警后跳过；`required`、`requisite`、`sufficient` 行按 Linux-PAM 的语义返回错误（默认拒绝）。`pam_tally2`（已被 Linux 废弃）映射为 `pam_faillock` 并记录告警。提供配置检查工具 `ward-pam-check`，可以**离线检查** `/etc/pam.d`，列出不支持的模块和参数，供迁移前使用，避免上线后管理员被锁在门外。 | P0 |
| **FR-P-09** | 失败延时 | 实现 `pam_fail_delay`；认证失败后统一延时（默认 2 秒，带随机抖动）。 | P0 |
| **FR-P-10** | 审计事件 | 以下事件写入 `syslog`（`LOG_AUTHPRIV`）并回调已注册的钩子：登录成功或失败、改密成功或失败、口令被历史记录或强度检查拒绝、账号锁定和解锁、`su` 切换用户、会话开始和结束。事件内容包括：时间、服务、用户、远端地址或终端、结果码、原因码。**任何日志都不得包含口令明文或哈希。** | P0 |

### 3.4 可选特性：IPMI 凭据支持（默认关闭）

> [!NOTE]
> IPMI 2.0 RMCP+ 的 RAKP 认证需要可逆口令，与 `/etc/shadow` 只存单向哈希的方式冲突，并且协议本身存在无法修补的缺陷（CVE-2013-4786）。因此本特性**默认关闭**，由产品按目标客户的需要通过编译开关和运行时配置开启。IPMI 服务进程本身不在本项目范围内。

| 编号 | 名称 | 需求描述 | 优先级 |
| :--- | :--- | :--- | :--- |
| **FR-I-01** | 开关 | 编译开关 `ENABLE_IPMI_CRED`（默认关闭）。编译时开启后，还需要运行时配置 `ipmi_cred = yes` 才会生效（默认 `no`）。 | P1 |
| **FR-I-02** | 适用范围 | 只对指定组（默认 `ipmi`）的成员生效；不在该组的用户不保存可逆凭据。 | P1 |
| **FR-I-03** | 可逆凭据存储 | 独立于 `/etc/shadow` 的加密凭据库（默认 `/etc/ward/ipmi_cred`，权限 `0600 root:root`）。调用公司密码算法库，用 **SM4**（可配置为 AES-128/256）加密，加密密钥用 HMAC-SM3 从主密钥派生。**主密钥优先保存在硬件安全存储中**（OTP、TPM、安全启动密钥区，取决于 OS 提供的接口）；没有硬件安全存储时，退回到 `0600` 权限的密钥文件，并在启动时输出安全告警。写入同样遵守 FR-A-03 的原子写流程。 | P1 |
| **FR-I-04** | 改密同步 | 提供内置 PAM 模块（暂定名 `pam_ipmi_cred`，`password` 管理组），完成两件事：① 改密前检查：IPMI 组用户的口令不得超过 **20 字节**，且只能使用可打印 ASCII 字符；② 改密成功后同步写入可逆凭据库。可选提供与 OpenBMC 一致的模块名映射：`pam_ipmicheck`、`pam_ipmisave`。 | P1 |
| **FR-I-05** | 生命周期联动 | 通过 FR-A-10 的钩子，在用户删除、改名、移出 IPMI 组时，同步删除或改名凭据条目；用户被锁定时，凭据查询接口返回“已锁定”。 | P1 |
| **FR-I-06** | 对 IPMI 服务开放的接口 | 提供 C 接口供 IPMI 服务调用：查询某用户的可逆凭据（只允许 root 进程调用，用完必须安全清零）、上报认证成功或失败（计入 FR-A-07 的统一失败计数）、查询锁定状态。 | P1 |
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
| **FR-B-01** | 头文件安装路径与 Linux 一致：`/usr/include/security/pam_*.h`、`/usr/include/crack.h`、`/usr/include/pwquality.h`。 | P0 |
| **FR-B-02** | 提供与 Linux 同名的链接名，使迁移代码原有的链接参数不用修改：`-lpam`、`-lpam_misc`、`-lcrack`、`-lpwquality`。`libcrack` 和 `libpwquality` 是 `wardlib` 的兼容封装库（也可以做成指向 `libward` 的链接）。`-lcrypt` 由 C 库团队提供（见 LIBC-CRYPT-01）。 | P0 |
| **FR-B-03** | 提供 `pkg-config` 文件：`pam.pc`、`pam_misc.pc`、`pwquality.pc`、`libward.pc`、`libacct.pc`。确保常见的 autoconf、CMake 探测写法（如 `AC_CHECK_LIB(pam, pam_start)`、`AC_CHECK_LIB(crack, FascistCheck)`、`find_package(PAM)`）能够通过。 | P0 |
| **FR-B-04** | 编译开关：`ENABLE_CRACKLIB_COMPAT`、`ENABLE_PWQUALITY_COMPAT`、`ENABLE_PAM_DLOPEN`（默认开）、`ENABLE_IPMI_CRED`（默认关）、`ENABLE_GSHADOW`、`CLI_PROFILE=core \| standard \| full`。 | P0 |

---

## 4. Linux 迁移兼容范围

### 4.1 迁移验证对象

| 编号 | 迁移对象 | 验证内容 |
| :--- | :--- | :--- |
| **MIG-01** | OpenSSH `sshd`（启用 PAM 编译） | 口令登录、口令过期后强制改密、失败锁定、会话建立、非 root 用户权限分离 |
| **MIG-02** | BMC Web/Redfish 后端（调用 PAM 的 C 程序） | 以 root 和非 root 身份分别完成认证（覆盖 SEC-PRIV-02）、改密、获取结构化的口令拒绝原因 |
| **MIG-03** | 调用 `<crack.h>`、`<pwquality.h>` 的业务代码 | 不改源码即可编译，结果与原版一致（评分数值除外） |
| **MIG-04** | 第三方 PAM 模块（如 `pam_ldap`、`pam_radius_auth`） | 重新编译后能被 `dlopen` 加载，认证流程正常 |
| **MIG-05** | `login`、`su`、`sudo` | 串口控制台登录、切换用户、`sudo` 的 PAM 认证 |
| **MIG-06** | 运维和安装脚本 | `useradd`、`usermod`、`userdel`、`groupadd`、`passwd`、`chpasswd`、`chage` 的常用参数和退出码 |
| **MIG-07** | 迁移前的配置检查 | 用 `ward-pam-check` 离线检查原 Linux BMC 的 `/etc/pam.d`，不支持的项能被全部列出 |

### 4.2 配置与数据文件兼容矩阵

| 文件 | 兼容方式 | 说明 |
| :--- | :--- | :--- |
| `/etc/passwd`、`/etc/shadow`、`/etc/group` | **完全兼容读写** | 标准冒号分隔格式，与 C 库的 NSS 接口结果一致 |
| `/etc/gshadow` | 兼容读写（P1） | 由 `ENABLE_GSHADOW` 控制 |
| `/etc/pam.d/*` | **兼容读取** | 语法见 FR-P-04；不支持的模块和参数按 FR-P-08 处理 |
| `/etc/login.defs` | 兼容读取（核心字段） | `UID_MIN`/`UID_MAX`、`GID_MIN`/`GID_MAX`、`SYS_UID_MIN`/`SYS_UID_MAX`、`PASS_MAX_DAYS`、`PASS_MIN_DAYS`、`PASS_WARN_AGE`、`ENCRYPT_METHOD`（新增取值 `SM3`）、`SHA_CRYPT_MIN_ROUNDS`/`SHA_CRYPT_MAX_ROUNDS`、新增的 `SM3_CRYPT_ROUNDS`、`UMASK`、`CREATE_HOME`、`USERGROUPS_ENAB`；不认识的字段忽略并告警 |
| `/etc/default/useradd`、`/etc/skel/` | 兼容读取 | `useradd` 的默认值和家目录模板 |
| `/etc/security/pwquality.conf`（含 `pwquality.conf.d/`） | **兼容读写** | `wardlib` 的策略来源之一（见 4.3 节）。读写兼容是为了让 BMC 用户管理服务能够直接修改策略参数 |
| `/etc/security/faillock.conf` | **兼容读写** | 新增 `lock_persist` 字段 |
| `/etc/security/pwhistory.conf` | 兼容读取 | — |
| `/etc/security/opasswd` | **兼容读写** | 历史口令存储（FR-A-08） |
| `/etc/security/limits.conf`、`limits.d/*.conf` | 兼容读取 | `pam_limits` |
| `/etc/security/pam_env.conf`、`/etc/environment` | 兼容读取 | `pam_env` |
| `/etc/security/access.conf`、`/etc/securetty`、`/etc/shells` | 兼容读取 | 对应的内置模块 |
| faillock 记录文件 | **新格式** | 目录由 `lock_persist` 决定（FR-A-07）；`faillock` 工具兼容 Linux 的查询和清除用法 |
| cracklib 默认词库 | **新格式** | 用 `ward-pack` 从原明文词表生成 `.wdict`；`GetDefaultCracklibDict()` 返回新路径 |
| IPMI 可逆凭据库 | **新格式**（可选特性） | 不兼容 OpenBMC 的 `/etc/ipmi_pass`；如有需要，另行提供一次性迁移工具（P2） |

### 4.3 统一策略来源与优先级
口令策略只由 `wardlib` 和 `libacct` 解释执行。当同一参数在多处出现时，按以下顺序取值（前者覆盖后者）：

1. PAM 配置中的模块参数（如 `pam_pwquality.so minlen=12`）；
2. `/etc/security/*.conf`（`pwquality.conf`、`faillock.conf`、`pwhistory.conf`）；
3. `/etc/login.defs`（只用于口令有效期和哈希算法相关的字段）；
4. 编译期默认值（见 4.4 节）。

`ward-pam-check --effective <服务名>` 可以输出某个服务最终生效的全部策略参数及其来源，便于排查。

### 4.4 默认策略参数（建议值，产品可配）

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
> 5.2 节可以直接交给**自研 C 库团队**，5.3 节交给**密码算法库团队**，5.4 节交给 **OS 内核/文件系统团队**，作为跨团队的接口契约和联调验收清单。每条依赖都有编号，便于跟踪。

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
| **LIBC-BASE-03** | **库合并的链接兼容**：按 glibc 2.34 的做法，`libpthread`、`libdl`、`librt`、`libutil` 已合并进 `libc.so.6`，但须保留 `-lpthread`、`-ldl`、`-lrt`、`-lutil` 的链接名（可以是空库），保证迁移代码的链接参数不用修改。`libcrypt` 按 glibc 2.34 的做法**保持独立**（`libcrypt.so.1`，链接参数 `-lcrypt`）。 | P0 |
| **LIBC-BASE-04** | **ISO C 标准库**：完整提供 C99/C11 标准库（`stdio`、`stdlib`、`string`、`ctype`、`errno`、`stdint`、`inttypes`、`limits`、`stdarg`、`stdbool`）。其中 `strtol`、`strtoul`、`strtoll`、`strtoull` 在溢出时设置 `errno = ERANGE`；`ctype` 系列在 `C` 区域设置下的行为与 glibc 一致。 | P0 |
| **LIBC-BASE-05** | **特性宏**：支持 `_GNU_SOURCE`、`_DEFAULT_SOURCE`、`_POSIX_C_SOURCE=200809L`、`_XOPEN_SOURCE=700`，且在各种宏组合下接口可见性与 glibc 2.34 一致。特别是 `strerror_r`：定义 `_GNU_SOURCE` 时为返回 `char *` 的 GNU 版本，否则为返回 `int` 的 XSI 版本。 | P0 |

#### 5.2.2 账号与组数据库（NSS）

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-NSS-01** | `<pwd.h>` | `getpwnam_r`、`getpwuid_r`、`getpwent_r`、`setpwent`、`endpwent`、`fgetpwent_r`、`putpwent`（以及非可重入的 `getpwnam`、`getpwuid`，供迁移程序使用） | `_r` 系列线程安全；缓冲区不足时返回 `ERANGE`；用户不存在时返回 0 且结果指针为 NULL | P0 |
| **LIBC-NSS-02** | `<shadow.h>` | `getspnam_r`、`getspent_r`、`setspent`、`endspent`、`fgetspent_r`、`sgetspent_r`、`putspent`（以及 `getspnam`） | 正确解析 9 个字段，空的数字字段解析为 -1；`putspent` 的输出格式与 glibc 一致 | P0 |
| **LIBC-NSS-03** | `<shadow.h>` | `lckpwdf`、`ulckpwdf` | 锁文件固定为 `/etc/.pwd.lock`，使用 `fcntl` 写锁，超时 15 秒，进程退出时自动释放，与 glibc 行为一致 | P0 |
| **LIBC-NSS-04** | `<grp.h>` | `getgrnam_r`、`getgrgid_r`、`getgrent_r`、`setgrent`、`endgrent`、`fgetgrent_r`、`putgrent`、`getgrouplist`、`initgroups`、`setgroups` | `initgroups` 和 `getgrouplist` 能收集用户的全部附加组 | P0 |
| **LIBC-NSS-05** | `<gshadow.h>` | `getsgnam_r`、`fgetsgent_r`、`sgetsgent_r`、`putsgent` | 启用 gshadow 时需要 | P1 |
| **LIBC-NSS-06** | `/etc/nsswitch.conf` | NSS 后端动态加载（`libnss_*.so.2`） | `files` 后端内置在 C 库中（与 glibc 2.34 一致）；支持按配置加载外部后端（如 LDAP），以支持 BMC 的远端域账号 | P1 |

#### 5.2.3 口令哈希（`libcrypt`）

| 编号 | 头文件 | 接口 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **LIBC-CRYPT-01** | `<crypt.h>` | `crypt`、`crypt_r`（`struct crypt_data`） | 独立库 `libcrypt.so.1`（链接参数 `-lcrypt`）。`crypt_r` 线程安全。支持 `$1$`（MD5，仅用于校验存量哈希）、`$5$`（SHA-256）、`$6$`（SHA-512，含 `rounds=`），以及传统 DES。输出格式和失败时的返回语义与 glibc 2.34 一致。 | P0 |
| **LIBC-CRYPT-02** | `<crypt.h>` | `crypt`、`crypt_r` 的 **SM3-crypt 扩展** | 在 `crypt`/`crypt_r` 中增加 SM3 口令哈希。**格式与 openEuler libxcrypt 保持一致**：`$sm3$[rounds=N$]<盐>$<哈希>`，盐为最多 16 个 `[./0-9A-Za-z]` 字符，默认 5000 轮（轮数范围与 sha512crypt 相同：1000–999999999），算法结构参照 sha512crypt。SM3 算法**建议复用公司密码算法库**（见 CRYPTO-01）。须用 openEuler 生成的 `$sm3$` 样例通过互相校验测试。 | P0 |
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
| **LIBC-PROC-01** | `<unistd.h>`、`<sys/wait.h>`、`<signal.h>` | `fork`、`execve`、`execv`、`execvp`、`waitpid`、`_exit`、`exit`、`setsid`、`getpid`、`getppid`、`kill`、`alarm`、`pipe`、`pipe2`、`dup2`、`chdir`、`fchdir`、`closefrom` | `su`、`login` 启动用户 shell；登录超时；PAM 调用口令校验辅助程序；`pam_exec` | P0 |
| **LIBC-TTY-01** | `<termios.h>`、`<unistd.h>`、`<sys/ioctl.h>` | `tcgetattr`、`tcsetattr`、`tcflush`、`isatty`、`ttyname_r`、`ioctl(TIOCSCTTY)`、`vhangup`、`getlogin_r` | 输入口令时关闭回显；`login` 获取控制终端 | P0 |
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
| **LIBC-TIME-01** | `<time.h>` | `time`、`clock_gettime`（`CLOCK_REALTIME`、`CLOCK_MONOTONIC`、`CLOCK_BOOTTIME`）、`nanosleep`、`gmtime_r`、`localtime_r`、`mktime`、`strftime`、`tzset` | 口令有效期按天计算、审计时间戳、失败锁定计时 | P0 |
| **LIBC-THR-01** | `<pthread.h>` | `pthread_mutex_*`、`pthread_rwlock_*`、`pthread_once`、`pthread_key_create`、`pthread_getspecific`、`pthread_setspecific`、`pthread_atfork` | 位于 `libc.so.6` 中，保留 `-lpthread` 链接名；支持多线程服务并发认证 | P0 |
| **LIBC-OPT-01** | `<getopt.h>` | `getopt`、`getopt_long` | CLI 工具的长参数 | P0 |
| **LIBC-SYS-01** | `<unistd.h>` | `sysconf`（`_SC_GETPW_R_SIZE_MAX`、`_SC_GETGR_R_SIZE_MAX`、`_SC_NGROUPS_MAX`、`_SC_PAGESIZE`、`_SC_OPEN_MAX`）、`gethostname` | 为 `_r` 系列接口分配缓冲区 | P0 |
| **LIBC-UTMP-01** | `<utmpx.h>`、`<utmp.h>` | `setutxent`、`getutxent`、`getutxline`、`pututxline`、`endutxent`、`updwtmpx` | `login` 记录登录会话；`lastlog` | P1 |
| **LIBC-NET-01** | `<arpa/inet.h>`、`<netdb.h>` | `inet_pton`、`inet_ntop`、`getaddrinfo`、`freeaddrinfo`、`getnameinfo` | `pam_access` 按来源地址匹配 | P1 |

#### 5.2.8 需与 C 库团队书面确认的事项

| 编号 | 事项 |
| :--- | :--- |
| **LIBC-ACK-01** | 确认 LIBC-BASE-02（长期提供 libcrypt）的责任人，以及将来升级兼容基线时的通知流程 |
| **LIBC-ACK-02** | 确认 SM3-crypt 的交付时间点（本项目阶段二开始前需要可用，见第 9 章）和测试样例来源 |
| **LIBC-ACK-03** | 确认 NSS 外部后端（LIBC-NSS-06）是否支持，以及计划时间 |
| **LIBC-ACK-04** | 提供 5.2 节全部接口的实现状态表（已支持 / 部分支持 / 计划中），作为联调的入口条件 |

### 5.3 对公司密码算法库的依赖（复用现有库）

| 编号 | 能力 | 使用方 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **CRYPTO-01** | SM3 杂凑（GB/T 32905-2016） | 自研 C 库 `libcrypt` 的 SM3-crypt（LIBC-CRYPT-02，建议复用） | 支持流式计算（init / update / final）；可重入；通过国标测试向量 | P0 |
| **CRYPTO-02** | SM4 分组密码（GB/T 32907-2016）；可选 AES-128/256 | IPMI 凭据模块（FR-I-03） | 支持 CBC 或 GCM 模式（推荐 GCM，同时提供加密和完整性校验） | P1 |
| **CRYPTO-03** | HMAC-SM3（可选 HMAC-SHA256） | IPMI 凭据模块的密钥派生 | 标准 HMAC 构造 | P1 |
| **CRYPTO-04** | 工程要求 | 全部使用方 | 提供 C 接口和头文件；线程安全，无全局可变状态；同时提供静态库和动态库；支持 CON-05 列出的全部 CPU 架构；自身只依赖 glibc 2.34 范围内的 C 库接口；`libcrypt.so.1` 依赖该库时不得形成循环依赖 | P0 |
| **CRYPTO-05** | 信息补充 | — | 待补充：库名称、版本、接口文档、授权方式、维护团队 | — |

### 5.4 对 OS 内核与文件系统的依赖

| 编号 | 依赖 | 使用方 | 要求 | 优先级 |
| :--- | :--- | :--- | :--- | :--- |
| **KERN-01** | 文件和目录的 `fsync` 真正落盘 | `libacct` | 在 `/etc`、`/var/lib/ward` 所在的文件系统上，`fsync(文件)` 返回后数据已经持久化；`fsync(目录)` 返回后目录项（新建、重命名）已经持久化。如果是 overlayfs，须对底层可写层同样成立 | P0 |
| **KERN-02** | `rename` 原子替换 | `libacct` | 同一文件系统内重命名时，掉电后要么是旧文件、要么是新文件，不会出现空文件或半个文件 | P0 |
| **KERN-03** | 文件锁 | `libacct` | `fcntl` 记录锁和 `flock` 在进程退出（包括被 `SIGKILL` 杀死）时自动释放 | P0 |
| **KERN-04** | 随机数源 | `libacct`、`wardlib` | 提供 `getrandom` 系统调用；启动早期随机源能尽快完成初始化（建议使用硬件随机数发生器） | P0 |
| **KERN-05** | 文件系统布局与挂载 | 全部模块 | `/run` 为内存文件系统（`lock_persist=no` 时使用）；`/var/lib` 为持久化分区（`lock_persist=yes` 时使用）；存放 SUID 程序的分区不能用 `nosuid` 挂载 | P0 |
| **KERN-06** | 实时时钟 | `libacct` | 有带电池的硬件时钟，或开机时完成时间同步，供口令有效期和持久化锁定计时使用；时间回拨检测见 FR-A-07 | P1 |
| **KERN-07** | 硬件安全密钥存储 | IPMI 凭据模块 | 提供访问 OTP、TPM 或安全启动密钥区的接口，用于保存主密钥；不提供时启用 FR-I-03 中的文件退化方案 | P1 |
| **KERN-08** | 启动流程挂接 | `acct-fsck` | 在多用户服务启动前运行 `acct-fsck` 自检（FR-A-04） | P0 |

---

## 6. 非功能需求

### 6.1 性能与资源（参考平台见 ASM-04）

| 编号 | 指标 | 目标 |
| :--- | :--- | :--- |
| **NFR-PERF-01** | `wardlib` 单次口令检查（4 MB 词库，全部变形检测开启） | ≤ 10 ms |
| **NFR-PERF-02** | 单次口令哈希校验（SM3 或 SHA-512，默认 5000 轮） | ≤ 50 ms（如果超出，在设计阶段调整默认轮数） |
| **NFR-PERF-03** | 并发 | ≥ 16 个线程同时调用时无数据竞争，吞吐量随线程数基本线性增长（受 CPU 核数限制） |
| **NFR-RES-01** | 词库大小 | 默认发布词库 ≤ 4 MB；最大支持 32 MB（多个词库合计） |
| **NFR-RES-02** | 内存 | 词库通过 `mmap` 在进程间共享；单次检查额外堆内存 ≤ 64 KB |
| **NFR-REL-01** | 长时间运行 | 连续 100 万次认证和改密调用，无内存泄漏、无文件描述符泄漏 |

### 6.2 安全

| 编号 | 需求 |
| :--- | :--- |
| **NFR-SEC-01** | 对外部输入（口令、`.wdict`、`/etc/shadow`、`/etc/pam.d`、`/etc/security/*.conf`、可逆凭据库）做严格边界检查：超长口令（超过 `maxlen` 或 4096 字节）直接拒绝；畸形输入不得导致越界访问、整数溢出、空指针解引用或无限循环 |
| **NFR-SEC-02** | 日志、错误信息、core 文件中不得出现口令明文或可逆凭据；SUID 程序禁止生成 core 文件 |
| **NFR-SEC-03** | 创建或替换文件时防止符号链接攻击（`O_NOFOLLOW`、`O_EXCL`、`fchown`、`fchmod`） |
| **NFR-SEC-04** | 第三方模块加载前按 FR-P-05 校验属主和权限 |
| **NFR-SEC-05** | 认证失败统一延时；失败锁定按 FR-A-07 执行 |
| **NFR-SEC-06** | 编译选项：`-Wall -Wextra -Werror -Wconversion -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now` |

### 6.3 可靠性

| 编号 | 需求 |
| :--- | :--- |
| **NFR-REL-02** | 写入 `/etc/passwd`、`/etc/shadow`、`/etc/group`、`opasswd`、失败记录、可逆凭据库的任意时刻掉电或看门狗复位，重启后数据要么是修改前、要么是修改后的完整状态；经 `acct-fsck` 处理后系统可以正常登录 |
| **NFR-REL-03** | PAM 配置错误时默认拒绝（FR-P-08），并且保留本地串口控制台的 root 恢复通道（FR-A-04 的紧急恢复模式） |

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
| **TST-02** | 差分测试 | 在 Linux 上用相同的输入和配置，对比本套件与原版（cracklib、libpwquality、Linux-PAM、shadow-utils）的返回值、错误码、文件内容和 CLI 输出。差异必须为零，或已记入《兼容差异说明》 |
| **TST-03** | 动态检测与静态分析 | ASan、UBSan、LSan、TSan 全部通过；clang-tidy、cppcheck 无高危告警 |
| **TST-04** | 模糊测试 | 对 `.wdict`、口令检查入口、`shadow`/`passwd`/`group` 解析、`pam.d` 解析、`*.conf` 解析、可逆凭据库解析做持续模糊测试，无崩溃、无内存耗尽 |
| **TST-05** | 掉电与故障注入 | 在 ASM-05 确定的文件系统上，对每个写入步骤做断电或 `SIGKILL` 注入（每个场景至少 1000 次），并测试磁盘满、只读、并发改密，结果符合 NFR-REL-02 |
| **TST-06** | 算法测试向量 | SM3 通过 GB/T 32905-2016 测试向量；`$sm3$` 与 openEuler 互相校验；`$5$`、`$6$` 通过 glibc 的标准样例 |
| **TST-07** | C 库接口一致性 | 按 5.2 节的编号逐项测试，结果作为与 C 库团队联调的验收依据；同时用工具扫描本套件的二进制，确认没有调用 glibc 2.34 以外的接口（CON-03） |
| **TST-08** | 性能与资源 | 在参考平台上实测，满足 6.1 节全部指标 |
| **TST-09** | 迁移验收 | 第 4.1 节 MIG-01 到 MIG-07 全部通过 |
| **TST-10** | 可选特性 | IPMI 凭据：默认关闭时不生成任何凭据文件；开启后改密同步、生命周期联动、失败计数联动、20 字节限制全部通过 |

---

## 9. 分阶段交付计划

```mermaid
flowchart LR
    P0["阶段零: 跨团队契约 (C 库 / 密码库 / 内核依赖确认)"] --> P1["阶段一: common + wardlib"]
    P1 --> P2["阶段二: libacct + 不依赖 PAM 的 CLI 工具"]
    P2 --> P3["阶段三: ward-pam + 依赖 PAM 的 CLI 工具 + 可选 IPMI 凭据 + 迁移验收"]
```

| 阶段 | 内容 | 入口条件 | 验收 |
| :--- | :--- | :--- | :--- |
| **阶段零** | 把 5.2、5.3、5.4 节交给对应团队，拿到书面确认（LIBC-ACK-01 至 04、CRYPTO-05） | 本文档评审通过 | 跨团队契约签署 |
| **阶段一** | `common`、`wardlib`、`ward-pack`、`ward-check`、`<crack.h>`/`<pwquality.h>` 兼容库、`.wdict` 格式规范 | 阶段零完成 | TST-01/02/03/04/08 中与 `wardlib` 相关的部分 |
| **阶段二** | `libacct`（原子写、`acct-fsck`、哈希、生命周期、失败锁定、历史口令、钩子）、口令校验辅助程序、**不依赖 PAM 的 CLI 工具**：`useradd`、`userdel`、`usermod`、`group*`、`chpasswd`、`chage`、`pwck`、`grpck`、`faillock` | C 库提供 LIBC-NSS、LIBC-CRYPT-01/02、LIBC-FILE 系列接口 | TST-05、TST-06、CLI 差分测试 |
| **阶段三** | `libpam`、`libpam_misc`、内置模块、`ward-pam-check`、**依赖 PAM 的 CLI 工具**：`passwd`、`login`、`su`、`gpasswd`；可选的 IPMI 凭据模块 | C 库提供 LIBC-DL、LIBC-PROC、LIBC-TTY 系列接口 | TST-07、TST-09、TST-10 |

> [!TIP]
> 为尽早发现问题，阶段二和阶段三的开发期间可以先在 Linux 主机上，用开源 Linux-PAM 和 glibc 2.34 联调；正式验收必须在自研 OS 上完成。

---

## 10. 需求追踪矩阵

| 用户需求（详见 1.3 节） | 对应章节 / 需求编号 |
| :--- | :--- |
| U1 自研替代 PAM + shadow + cracklib | 1.3.1、2.1、2.2、第 3 章 |
| U2 cracklib 替代品命名为 `wardlib` 且支持重新分层组合 | 1.3.1、2.1、2.2、3.1 |
| U3 面向自研嵌入式 OS，源码接口级与接口功能级兼容 Linux 迁移 | 1.3.3、2.4（CMP-01 至 03）、3.6、第 4 章、TST-02、TST-09 |
| U4 原来是 C 的继续用 C | 1.3.3、CON-02 |
| U5 C 库与 glibc 2.34 兼容；依赖的 C 库接口要列出并说明 | 1.3.4、CON-03、5.2 节（LIBC-*）、TST-07 |
| U6 libcrypt 由 C 库团队提供与长期维护，约束写入诉求章节 | 1.3.4、1.5、LIBC-BASE-02、LIBC-CRYPT-01 至 03 |
| U7 BMC 大型设备，资源充足，`/etc` 可写 | 1.3.2、CON-01、6.1 |
| U8 需要国密 SM3 | 1.3.5、FR-A-05、LIBC-CRYPT-02、CRYPTO-01、TST-06 |
| U9 需要 `dlopen` 第三方 PAM 模块 | 1.3.5、FR-P-05、LIBC-DL-01、CON-05、MIG-04 |
| U10 复用现有密码算法库，并写入对外依赖 | 1.3.4、5.3 节（CRYPTO-*） |
| U11 IPMI 作为可选特性，默认关闭 | 1.3.5、3.4 节（FR-I-*）、TST-10 |
| U12 失败锁定支持重启后保持和不保持两种配置，默认保持 | 1.3.5、FR-A-07、4.4、KERN-05 |

---

## 11. 待确认事项

| # | 事项 | 负责方 |
| :--- | :--- | :--- |
| 1 | 第 2、3 层及整套套件的正式名称 | 项目组 |
| 2 | 公司密码算法库的名称、版本、接口文档（CRYPTO-05） | 密码库团队 |
| 3 | 假设 ASM-01 至 06：等保 2.0 基线、默认 SM3、并发数、参考硬件、`/etc` 文件系统类型、默认策略参数 | 产品 / OS 团队 |
| 4 | 第 2.4 节兼容对象参照版本的最终冻结（Linux-PAM、shadow-utils、cracklib、libpwquality） | 项目组 |
| 5 | FR-A-13 中 P2 工具首版是否纳入 | 产品 |
| 6 | SEC-PRIV-02：是否有服务需要以非 root 身份校验**任意用户**的口令（决定是否增加特权认证守护进程） | BMC 业务团队 |
| 7 | 跨团队书面确认：LIBC-ACK-01 至 04 | C 库团队 |
