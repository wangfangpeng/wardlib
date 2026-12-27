# AC-04 配置与号码分配离线验证

[私有接口](../../../src/libacct/defaults.h)与[实现](../../../src/libacct/defaults.c)接收显式长度的单份合成 `login.defs` 和调用方已经校验的同代索引。读取设备配置、访问 NSS、持久分配和创建账号均不在本次范围。

## 配置

按 [SRS §4.2、§4.4、LIBC-CRYPT-02](../../requirements_specification.md) 与[配置清单](../../design/libacct/settings.tsv)核对 79 个上游键。其中支持 19 个上游键和产品扩展 `SM3_CRYPT_ROUNDS`。

| 项目 | 处理 |
| --- | --- |
| 普通、系统 UID/GID 上下界 | 成对提供，闭区间，同类的两个号段不得相交。缺少整段时不推测设备缺省，分配请求返回缺项 |
| PASS_MIN_DAYS、PASS_MAX_DAYS、PASS_WARN_AGE | 产品缺省为 0、90、7。只用于新账号。最短大于最长时报告冲突 |
| ENCRYPT_METHOD、SHA_CRYPT_MIN/MAX_ROUNDS、SM3_CRYPT_ROUNDS | 接受 SM3、SHA512、SHA256 的配置标识，轮数 1000 至 999999999。按产品缺省填入 SM3、SM3 轮数和 SHA 下界 5000，不推测 SHA 上界。未执行密码计算 |
| UMASK、HOME_MODE、CREATE_HOME、USERGROUPS_ENAB、MAX_MEMBERS_PER_GROUP | 权限字段限定以 0 起始的八进制，布尔值用 yes 或 no。拆分组成员限制取 0 至当前 HOST 列表上限 64 |

[建号配置补测](acct-home.md)覆盖 UMASK、HOME_MODE、CREATE_HOME 的重复定义。当前 HOST 配置解析返回 `AC_DEF_DUPLICATE`，`other_line` 定位首次定义，`line` 定位第一次重复，输出配置清空。按 [AH-04 已选方案 A](../compatibility.md)，同值、显式覆盖和禁止创建也须拒绝。

受支持的显式值保存快照来源 ID 和行号，产品缺省与未设置分别标记。重复键和相互冲突的上下界给出相关键和双方行号，产品缺省以第 0 行表示。其他已知键和另一个 TCB 拼写明确返回不支持。未识别的规范键累计告警数和首行。歧义数字、非法分隔符、嵌入 NUL 和超限拒绝，输出清空。模型限单份配置 65535 字节。实际设备仍须核对文件可信性、支持的发行版选项、命令覆盖与 `/etc/default/useradd`、缺省和错误语义。

## 分配

分配器只生成候选值。普通号段从段内已用最大值的下一位开始，达到上界后从下界查空位。系统号段默认从上界递减。可指定首选位置或要求精确命中。UID 和 GID 使用不同索引，0、UINT32_MAX 与外部保留号不得分配。无空位、命中保留号、指定号码已用和超出扫描预算分别报告。单次号段探测次数不超过已用行数、预留数之和加一，亦不超过号段容量和调用者预算。

[系统组原版对照](acct-shadow-groups.md)补充了调度层的首选位置。`groupadd -r` 自动分配或在获准的 `-f` 显式占号后重选时，若段内最小已用 GID 大于下限，先尝试它的前一号。无此候选时从上界开始。逐次向下探测，到下限后回绕上界。已占用的显式号消耗一次预算。例如 5～9 已用 8、保留 5～7，自动选择用三次预算无法成功，第四次才可选 9。该规则不影响系统 UID 和自动私组。

设备 ID 上限、行数和探测预算必须显式提供。它们仅为合成约束，无法替代 B7 性能与可靠性实测。现有本地行上限仍为 64。正式分配前须锁内重验索引、号段、保留号及外部身份冲突。复用数字不继承稳定身份、失败锁或历史。

## 验证

[合成测试](../../../tests/acct/defaults.c)覆盖来源与冲突、未知键、显式与缺省、非法值、保留号、耗尽、上下界回绕、UID 与 GID 独立、系统号段及预算。Apple Clang 21.0.0 严格编译、ASan、UBSan、clang-tidy 23.1.6、cppcheck 2.22.0 和源码检查均通过。早期单文件验证只统计 `defaults.c`，当时 llvm-cov 实测行覆盖 253/254，分支覆盖 274/284。当前覆盖见[宿主汇总](acct-host.md)。

```sh
mkdir -p build/acct-defaults-local
cc -std=c11 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -Wvla -O2 -Isrc/libacct -Itests/harness src/libacct/defaults.c src/libacct/records.c \
  src/libacct/verify.c tests/acct/defaults.c -o build/acct-defaults-local/release
build/acct-defaults-local/release
```
