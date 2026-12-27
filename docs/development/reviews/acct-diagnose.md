# AC-01 四表多问题诊断

依据[诊断接口](../../design/libacct/framework.md)、[四表规则](../../design/libacct/operations.md)和[开发计划](../libacct-plan.md)。[私有接口](../../../src/libacct/diagnose.h)与[实现](../../../src/libacct/diagnose.c)只读合成切片。调用方须先清空报告并核验权限，拒绝时不得传入文件或交付位置。纯函数不接收授权标志。输出只含条数、截断标志和错误类型、表、行、列，不保留输入、名称、凭据字段或指针。

先调用现有四表校验器保留准确首错。数据损坏时按表序补充诊断，解析失败的物理行只报告首项格式错误，跨表引用按能解析的行核对。相同位置和类型合并为一项。拆分组按规则对齐，成员无法解析时抑制不可靠的集合比较。每表最多 64 行、4 MiB。未扫描完整张表时标记截断，并抑制因未读后缀导致的缺项推断。报告容量为 0 到 64，恰好填满且未漏报时不标截断。零容量不掩盖既有错误，诊断结果不能用来恢复正常快照或据此自动修复。

[测试](../../../tests/acct/diagnose.c)遍历 65 种容量，覆盖空行、嵌入 NUL、CR、列数、数值、缺 root、重名、重复 UID 或 GID、主组、拆分成员、管理员引用、禁用 gshadow 和扫描上限。对四表 111 个位置各做 8 种单字节替换，共 888 组与原校验器对照首错。另逐字节核对报告清空。真实权限由上层执行端验证。

严格 C11、ASan 加 UBSan、TSan、LSan、clang-tidy、cppcheck 和源码检查通过。llvm-cov 仅统计 diagnose.c，行覆盖 186/186，分支覆盖 164/164。未完成 Antigravity 复审。

```sh
mkdir -p build/ac-failure
cc -std=c11 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -Wvla -O2 -Isrc/libacct -Itests/harness src/libacct/diagnose.c src/libacct/records.c \
  src/libacct/verify.c tests/acct/diagnose.c -o build/ac-failure/diagnose
build/ac-failure/diagnose
```
