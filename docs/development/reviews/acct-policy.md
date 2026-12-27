# AC-04 离线验证记录

范围为 [FR-A-09、FR-A-14 与 FR-W-16](../../requirements_specification.md)、[生命周期候选判据](../../design/libacct/operations.md)及 [AC-04](../libacct-plan.md)。[私有接口](../../../src/libacct/policy.h)只接收合成的本地记录、显式时间和已解析的受信配置。[实现](../../../src/libacct/policy.c)不访问账号库、系统时间和设备配置，不产生写入或授予权限。

| 范围 | 结果及适用边界 |
| --- | --- |
| 日期和状态 | 复用 shadow 单行解析，空数值保留未设置语义。拒绝未来 last、非法负值、最短大于最长和日期溢出。UTC 当日达到 expire 即失效，expire 为 0 另标记待核实。失效优先于锁定，锁定优先于强改或过期。管理禁用、标记、有效失败锁和期限原因均保留。last 为空时停用老化，0 进入首次强改。剩余天数不大于非空提醒天数时提醒，超过最长天数须改密，再超过非空宽限期则已过期。等号含义仍须对照目标包 |
| 域配置 | 同域同代的每个服务提供有效值和来源 ID，逐项核对历史位置、保留条数、裁剪规则、失败锁定与计时。不同值返回首处冲突的双方服务、值和来源。位置 ID 代表上游配置解析器已核验的对象。输入为解析后的有效值，未实现文件读取、路径信任、来源映射及覆盖层解析 |
| 写入通道 | 按原始字节求长度和字符集交集，复用 wardlib UTF-8 校验。最大长度可按码点或字节，内嵌 NUL、未知通道、无映射和关闭的 IPMI 均拒绝。最多 8 个合成通道，字符集支持 UTF-8、ASCII 和可打印 ASCII。自有 PAM 上限 512 字节，原生硬上限 4096 字节 |
| 只读计划 | 核对受信授权与当前操作者、服务、会话、操作、用途及启动代次，单调时钟到达授权截止值即拒绝。普通自助强制最短天数，强改仅限必须改密状态，已授权管理重置可跳过最短天数。复验重新读取内存身份和域策略，重判日期、锁定和通道，拒绝过期授权、只读域及重建、配置或代次漂移。计划不保留输入字节、借用指针或受保护字段 |

六态仅描述口令生命周期。`!` 手工标记、`*` 禁止口令和有效失败锁各有独立原因位，单独出现时都不写入 `account_reasons`。该字段只汇总账号失效和管理禁用。非口令通道须独立核实授权及适用的失败锁策略，不能据口令状态放行或拒绝。

## 验证

[合成测试](../../../tests/acct/policy.c)涵盖边界前后日、闰日、同时命中多种原因、各项同域冲突、511/512/513 字节、多字节和非法 UTF-8、外部短通道，以及授权到期、跨日、同名同 UID 重建等场景。独立使用 Apple Clang 21.0.0 严格编译、ASan、UBSan 分别通过。clang-tidy 23.1.6、cppcheck 2.22.0 和源码检查通过。仅统计 `policy.c`，llvm-cov 实测行覆盖 347/350，分支覆盖 428/472。

针对首轮审查提出的空行问题，核对[单行解析器](../../../src/libacct/records.c)后确认空输入返回 `AC_EMPTY`，换行返回 `AC_SEPARATOR`，行号用于定位错误。未复现空行返回成功。调用处仍显式初始化记录，拒绝空输入、超长、CR/LF 及无首字段的结果。补充了空行与多行的直接解析、准备和复验测试，以及服务编号为零、UTC 日期回退、首次设置和批量操作的断言。

从仓库根目录可独立复测。

```sh
mkdir -p build/acct-policy-local
cc -std=c11 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -Wvla -O2 -Isrc/libacct -Itests/harness -Isrc/common -Isrc/wardlib \
  src/libacct/policy.c src/libacct/identity.c src/libacct/records.c src/libacct/verify.c \
  src/wardlib/utf8.c tests/acct/policy.c -o build/acct-policy-local/release
build/acct-policy-local/release
```

实际授权签发与吊销、请求不可替换和一次性消费、强度与历史、账号变更及事务提交均由后续执行端实现。时间和通道输入必须由受信端提供，未核实的值不得直接填入模型。设备联调仍待实际配置与 CLI 映射、同域来源、平台 ABI、B2～B5 授权及 AT-08/14 实测。上述结果仅用于 HOST 回归。
