# AC-09 · chage 的只读日期显示

[选项清单](../../design/libacct/commands.tsv)中的 chage.04 和 chage.06 用于 `chage -l [-i] NAME`。按 [SRS 的 FR-A-09、FR-A-11](../../requirements_specification.md)、[兼容规格](../../design/libacct/compatibility.md)及 shadow 4.14.3 的 chage(1) 与 shadow(5) 手册核对。展示范围限于合成 HOST 数据。

[调度层](../../../src/libacct/dispatch.c)先向账号域查询。只有 `acct_age_summary` 成功后才调用[显示接口](../../../src/libacct/age_display.h)，输入依次为 shadow 第 3～8 列的 UTC 天数。账号域独立核验管理员或真实 UID 与有效 UID 都匹配的本人。输出不含账号名和凭据。失败时不发布查询内容，不申请编辑编号。

## 七行显示如何取值

| 显示项 | 取值 |
| --- | --- |
| 上次改密日 | last 大于零时按 UTC 整日转换。-1 表示未设，0 表示下次登录强制改密 |
| 口令到期日 | last 为正且 max 已设时取 last + max |
| 口令宽限截止日 | 口令到期日存在且 inactive 已设时，再加 inactive。宽限期为 0 时与口令到期日相同 |
| 账号失效日 | 单独使用 expire。-1 未设，0 按 UTC 纪元日显示。手册注明 0 在不同工具间有歧义，仍须按设备包核对 |
| 最短、最长和提醒天数 | 分三行按原值输出。保留 -1 和 0 的差别 |

前三行在 last 为 -1 时显示 `never`，last 为 0 时显示 `password must be changed`。其余日期无从推算或未设时显示 `never`。非空最大天数按原数值推算。常用大数值是否有特殊显示仍待原版差分。显示结果不决定生命周期、授权或当前是否过期。

[实现](../../../src/libacct/age_display.c)使用公历年首日查找与月偏移计算，覆盖 1970-01-01 至 9999-12-31。ISO 模式固定 YYYY-MM-DD。普通模式固定英文月缩写。两者均不依赖宿主时钟、时区、语言环境或 time_t 宽度。输入小于 -1、最短大于已设最长、日期越界、加法溢出或输出空间不足时拒绝，不产生截断文本。缓冲区上限 512 字节，成功时交付有效长度且不含 NUL，失败时长度归零并保留原缓冲区。

[账号域](../../../src/libacct/domain.c)在普通编辑批次完成全部变更后，按稳定身份找回仍然存在且修改过期限的账号，调用 `ac_age_validate`。校验函数与显示函数共用日期推算规则。单项调整使最短天数超出当前最长天数时拒绝，批次同时提高最短和最长天数且最终组合有效时允许。程序先验证最终组合再提交，避免写入后无法查询。

## 验证

[合成单测](../../../tests/acct/age_display.c)用独立逐月累加法核对 8030 年共 192720 个月首和月末日期，并核对世纪闰年、六列哨兵、越界、精确容量与少一字节。额外启用全日期测试，将全部 2932897 个 UTC 账号失效日逐日显示为 ISO 日期，交给 `chage -E` 参数解析器，逐一核对还原的第 8 列天数，全部通过。[调度测试](../../../tests/acct/dispatch.c)核对授权查询、两种显示及拒绝时输出为空。

Apple Clang 21.0.0 严格 Release、ASan、UBSan、clang-tidy、cppcheck 和源码检查通过。加入写前校验后，llvm-cov 单文件统计覆盖 114/114 行、62/65 分支。HOST 模式联测 user_defaults、usage、command、age_display、dispatch、domain、identity、failcmd、image、sort、command_scope 共 11 项通过。以下命令复跑额外全日期检查。

```sh
b=build/acct-age_display-local
mkdir -p "$b"
cc -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -DACCT_EXHAUSTIVE_DATES -Isrc/libacct -Itests/harness src/libacct/age_display.c \
  src/libacct/command.c src/libacct/records.c tests/acct/age_display.c -o "$b/dates"
"$b/dates"
```

仍需 AT-21 的原版与目标包差分，核对布局、翻译、未设和边界值显示、时区、退出码及授权环境。此处未进行本地化兼容验收或访问真实账号。
