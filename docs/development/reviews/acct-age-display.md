# AC-09 · chage 的只读日期显示

[选项清单](../../design/libacct/commands.tsv)中的 chage.04 和 chage.06 用于 `chage -l [-i] NAME`。按 [SRS 的 FR-A-09、FR-A-11](../../requirements_specification.md)、[兼容规格](../../design/libacct/compatibility.md)及 shadow 4.14.3 的 chage(1) 与 shadow(5) 手册核对。原版观察使用隔离 Linux 的合成数据。自研回放限 HOST 私有调度入口。

[调度层](../../../src/libacct/dispatch.c)先向账号域查询。只有 `acct_age_summary` 成功后才调用[显示接口](../../../src/libacct/age_display.h)，输入依次为 shadow 第 3～8 列的 UTC 天数。账号域独立核验管理员或真实 UID 与有效 UID 都匹配的本人。输出不含账号名和凭据。失败时不发布查询内容，不申请编辑编号。

## 七行显示如何取值

| 显示项 | 取值 |
| --- | --- |
| 上次改密日 | last 大于零时按 UTC 整日转换。-1 表示未设，0 表示下次登录强制改密 |
| 口令到期日 | last 为正且 max 在 0～9999 时取 last + max，其余见下文 |
| 口令宽限截止日 | 口令到期日存在且 inactive 已设时，再加 inactive。宽限期为 0 时与口令到期日相同 |
| 账号失效日 | 单独使用 expire。-1 未设，0 按 UTC 纪元日显示。手册注明 0 在不同工具间有歧义，仍须按设备包核对 |
| 最短、最长和提醒天数 | 分三行按原值输出。保留 -1 和 0 的差别 |

前三行在 last 为 -1 时显示 `never`，last 为 0 时显示 `password must be changed`。其余日期无从推算或未设时显示 `never`。在有效输入范围内，last 为正且 max 从 10000 起时，口令到期日和宽限截止日均显示 `never`。第六行和结构化天数保留原值。单独将 inactive 或 expire 设为 99999 不触发这条显示规则。显示结果不决定生命周期、授权或当前是否过期。

[实现](../../../src/libacct/age_display.c)使用公历年首日查找与月偏移计算，覆盖 1970-01-01 至 9999-12-31。ISO 模式固定 YYYY-MM-DD。普通模式固定英文月缩写。两者均不依赖宿主时钟、时区、语言环境或 time_t 宽度。输入小于 -1、最短大于已设最长、日期越界、加法溢出或输出空间不足时拒绝，不产生截断文本。缓冲区上限 512 字节，成功时交付有效长度且不含 NUL，失败时长度归零并保留原缓冲区。

[账号域](../../../src/libacct/domain.c)在普通编辑批次完成全部变更后，按稳定身份找回仍然存在且修改过期限的账号，调用 `ac_age_validate`。校验函数与显示函数共用日期推算规则。先校验，后决定是否隐藏两个日期。即使 max 达到 10000，越界值也不能绕过校验。单项调整使最短天数超出当前最长天数时拒绝，批次同时提高最短和最长天数且最终组合有效时允许。程序先验证最终组合再提交，避免写入后无法查询。

## 2026-12-27 原版差分

在 [A3 原版环境](../templates/a3-environments.csv)使用 shadow 4.14.3、启用 shadowgrp、关闭 PAM 和 NLS，files NSS。两次独立启动均以合成管理员执行同一批 66 项只读查询。每项使用独立的只读临时表。查询前后五个文件的摘要一致，全部退出 0，标准错误为空。控制台两次 SHA-256 均为 `05a60ba41209d39b5453b30b9b77678495bac58e522518e139ad02f1d243e3da`。原版 chage 文件 SHA-256 为 `0336529328305b396c6bc279d4c07393c836d565a2b0dfda02599586b28bb09a`。

| [观测编号](../../../tests/acct/age_observations.tsv) | 核对内容 |
| --- | --- |
| a01～12，每组普通和 ISO 各一次 | 空字段、零、强制改密、闰日、2038 年、2100 年和 9999 年末 |
| b01～12，各两次 | max 的 9999、10000、10001、99998、99999、100000，以及未设、为零或很大的宽限天数 |
| c01～06，各两次 | 纪元附近的 9999 与 10000，宽限期 0 或未设，强制改密或未设与大 max 组合 |
| x01～06 | 同 a07 的两种组合短标志、长选项、参数顺序和 EST5 下的普通与 ISO 输出 |

[静态核对](../../../tests/acct/command_scope.py)从七列恢复英文标签、制表符、空格和末尾换行，逐项比对原版输出长度及 SHA-256，再核对[回放向量](../../../tests/acct/age_vectors.inc)。[调度测试](../../../tests/acct/dispatch.c)按原始字段构造合成表，保留空列，使用实际参数顺序调用自研解析、授权查询与格式化，核对六列、七行文本、未发号和代次不变。各批重跑不累计。

在 `88555ac` 上，42 项逐字节相同，22 项日期文本不同，另有 x01、x05 不接受组合短标志。修正后 66 项均一致。仅对 chage 放行精确的 `-il` 和 `-li`，两者沿用 `-l -i` 的查询授权，仍拒绝重复、夹带编辑或追加其他字母。Antigravity 同意本轮显示和选项范围。另测非管理员本人、越权拒绝、其他命令同拼写拒绝以及普通显示 9999 天。

## 验证

[合成单测](../../../tests/acct/age_display.c)用独立逐月累加法核对 8030 年共 192720 个月首和月末日期，并核对世纪闰年、六列哨兵、越界、精确容量与少一字节。额外启用全日期测试，将全部 2932897 个 UTC 账号失效日逐日显示为 ISO 日期，交给 `chage -E` 参数解析器，逐一核对还原的第 8 列天数，全部通过。[调度测试](../../../tests/acct/dispatch.c)核对授权查询、两种显示及拒绝时输出为空。

Apple Clang 21.0.0 严格 Release、ASan、UBSan、clang-tidy、cppcheck 和源码检查通过。首次加入写前校验时，llvm-cov 单文件统计覆盖 114/114 行、62/65 分支。当前值见[合并覆盖](acct-host.md#合并覆盖)。HOST 模式联测 user_defaults、usage、command、age_display、dispatch、domain、identity、failcmd、image、sort、command_scope 共 11 项通过。以下命令复跑额外全日期检查。

```sh
b=build/acct-age_display-local
mkdir -p "$b"
cc -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes -Wmissing-prototypes \
  -DACCT_EXHAUSTIVE_DATES -Isrc/libacct -Itests/harness src/libacct/age_display.c \
  src/libacct/command.c src/libacct/records.c tests/acct/age_display.c -o "$b/dates"
TZ=UTC "$b/dates"
TZ=EST5 "$b/dates"
```

上述全日期往返在 UTC 和 EST5 下分别通过。原版 66 项中仅 x03、x04 使用 EST5。仍需 AT-21 目标包、实际权限、其他语言和异常输入的命令级差分。未验证设备 CLI 的进程退出码和输出流，也未接触真实账号。
