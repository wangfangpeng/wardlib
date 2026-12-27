# AC-00 自研 C 库能力探针

依据 [SRS §5.2](../../requirements_specification.md) 的 glibc 2.34 兼容基线。[platform.c](../../../tests/acct/platform.c) 只编译和链接。探针不执行，不打开账号文件，不获取真实账号或凭据，不调用身份、锁、网络或算法接口。

## 本轮证据

Apple arm64、Apple Clang 21、C99 和 C11 默认组均链接成功。C11 优化构建用 `nm -u` 核对 180 个唯一引用，136 项按指定函数指针原型核对，44 项按 SDK 声明类型取址。后者仅证明声明可见且符号可链接。独立 XSI 和 64 位时间与文件偏移探针也通过。GCC 与 Clang 支持这里用于 SDK 特定类型的 `__typeof__`。每项取址均经 volatile 指针保留，防止未使用的引用被优化掉。

当前 SDK 预处理检查缺少 `shadow.h`、`gshadow.h`、`crypt.h`、`sys/prctl.h`、`sys/auxv.h`。仅有 `sys/random.h` 不能证明 Linux 的 getrandom 接口。按当前特性宏编译时 chroot 不可见，已纳入 Linux 强制组。强制 Linux 在 Apple 上明确编译失败。单独开启 gshadow、UTMP、IPC 或 closefrom 但未指定 Linux 组时也分别失败。缺失接口不使用空实现代替。

## 能力表

以下编号均带 `LIBC-` 前缀。HOST 只确认本表中的编译和链接项。所有 TARGET 项仍待自研 C 库、SDK 与设备验证。

| §5.2 项 | HOST 已验证 | Linux 专项、条件项与运行期缺口 |
| --- | --- | --- |
| BASE-01～05 | C99/C11 编译、标准头、四种整数转换、XSI strerror_r | GNU strerror_r 返回 char *，核对宏组合、转换溢出、C 区域设置、glibc 2.34 符号版本与库归属。核实保留链接名及按迁移清单选择 anl |
| NSS-01～06 | passwd、group 的按名、ID 查询及枚举起止，附加组相关符号 | Linux 组包含可重入枚举、流读写、shadow、lckpwdf 与 ulckpwdf。按配置选 gshadow。未验 15 秒锁、EACCES、ERANGE、枚举位置、files 及其他后端 |
| CRYPT-01～03 | 缺少目标接口 | Linux 组强制 crypt、crypt_r 和完整 crypt_data。另验独立 libcrypt.so.1、格式及互通、线程行为和 SM3 扩展。CRYPT-03 可选接口不作前提 |
| DL-01、FILE-01～06、DIR-01 | 装载声明、打开及锁、文件和目录操作、映射、临时名、遍历 | Linux 组另验 fdatasync。待测动态装载依赖、同目录替换、目录同步、权限、故障与文件系统语义 |
| PROC-01、TTY-01、ID-01 | 常用进程、终端、真实和有效 ID 接口 | Linux 组另验 chroot、pipe2、vhangup、保存 ID。closefrom 单列条件组。待测进程资源继承和终端语义 |
| SEC-01、ENV-01、SIG-01 | 环境读写、信号及线程掩码 | Linux 组另验 secure_getenv、getauxval、AT_SECURE、prctl、clearenv。运行期策略待验 |
| RAND-01、STR-01、MATCH-01、LOG-01 | 字符串、格式、匹配、日志 | Linux 组另验 getrandom 与 explicit_bzero。随机源阻塞语义、清零、日志内容与设施待验 |
| RES-01、TIME-01、THR-01、OPT-01、SYS-01 | 资源、时间、互斥和读写锁、线程特定数据、选项及系统配置。time_t 与 off_t 均 8 字节 | Linux 组另验 prlimit、CLOCK_BOOTTIME。ARM32 冻结时宽和文件偏移宏，另测单调时钟、线程和配置结果 |
| UTMP-01、NET-01、IPC-01 | 地址转换与查询符号 | 分别按登录记录、B2 守护进程分支启用 UTMP 与本地 IPC。接收者凭据、不同时钟及登录记录格式仍待验 |
| ACK-01～04 | 无书面签署证据 | 由负责团队逐项签署，不用探针代签 |

## 复测

在仓库根目录执行，临时输出限构建目录。下列命令均只生成可执行文件，不启动这些文件。

```sh
set -eu
mkdir -p build/acct-platform
src=tests/acct/platform.c
out=build/acct-platform
for std in c99 c11; do
    cc -std="$std" -Wall -Wextra -Werror -O2 -D_POSIX_C_SOURCE=200809L "$src" \
        -pthread -o "$out/$std"
done
cc -std=c11 -Wall -Wextra -Werror -DACCT_PROBE_XSI=1 "$src" -o "$out/xsi"
cc -std=c11 -Wall -Wextra -Werror -DACCT_PROBE_TIME64=1 "$src" -pthread -o "$out/width"
nm -u "$out/c11" > "$out/host-required.txt"
```

取得目标编译器和显式 SDK 后，按每种架构单独链接。以下为待验模板，`TARGET_CC` 和 `SDK` 必须来自目标构建清单。时间宽度开关用于选定 64 位方案的组合。XSI 单独编译，禁止同时定义 GNU 特性宏。可选项仅在适用时传入，未选用时不要传值为零的宏。

```sh
set -eu
mkdir -p build/acct-platform
src=tests/acct/platform.c
"$TARGET_CC" --sysroot="$SDK" -std=c11 -Wall -Wextra -Werror -O2 \
    -DACCT_PROBE_LINUX=1 -D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64 -DACCT_PROBE_TIME64=1 \
    "$src" -lpthread -ldl -lutil -lrt -lcrypt -o build/acct-platform/linux
"$TARGET_CC" --sysroot="$SDK" -std=c11 -Wall -Wextra -Werror -O2 \
    -DACCT_PROBE_XSI=1 "$src" -o build/acct-platform/linux-xsi
```

可选宏为 `ACCT_PROBE_GSHADOW`、`ACCT_PROBE_UTMP`、`ACCT_PROBE_IPC`、`ACCT_PROBE_CLOSEFROM`。只传链接名不能证明库中有实现。目标验收还须核查 ELF 依赖、具体提供者和符号版本，区分 libc 已收纳的接口与独立 libcrypt，并完成 AT-14 适用运行期用例。
