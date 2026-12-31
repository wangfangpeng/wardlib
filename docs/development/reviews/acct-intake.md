# libacct 产品准入准备 · 按构建收件

[R2～R4 决策](../../architecture_decisions.md) · [E06 归档](acct-e06.md) · [产品输入表](../templates/acct-e01-input.csv) · [逐项关联表](../templates/acct-e06-routing.csv)

**本轮结论　保持 PRE。** [E06 推送基线](https://github.com/wangfangpeng/wardlib/commit/a58b338b753a6ee6c27f5b1f15e4ad7431b069e4)确定了填报方式。19 项实际产品输入尚无已填齐行，11 项直接准入条件均未齐。产品决策日期、材料收件日期、责任方签署日期各自登记。这里的脚本仅处理模板和离线副本。

## 1. 三组并行交付

每个适用的机型和镜像构建单独建一批。先由项目组发出统一构建编号，各团队在 [工作单](e06/libacct-E06-intake.html)填写本组的行，用相同的“适用机型与构建”原文。各团队均导出完整的 19 行 CSV，未负责的部分留空，其他表格按构建和样本编号关联。只填可交接的统计值、岗位和受控索引。

| 归口 | 优先交付与依据 | 缺失时下一步 |
| --- | --- | --- |
| R2 · 产品、项目组、平台和性能 | M01 的实际首发 standard 镜像、AST2600 级代表板及版本负责人。用[负载和内存表](../templates/acct-e06-workload.csv)按入口填写 M07～09 并关联测量范围。M02～06、M10～13 补齐硬件、SDK、库、词库、存量及容量依据 | 构建未定时可整理设备清单。W01 分场景记录高峰窗口和业务延迟目标，W02 按构建记录总内存预算，注明与 W01 的对应关系。没有实测依据时保留空值 |
| R3 · 业务、产品、安全和迁移 | M14 按账号类别分别核定控制台、SSH、Web、Redfish 等登录入口，关联 [C01～08](../templates/acct-e03-channel.csv)。M15 用命令清单登记调用脚本。M16 对应 [S01～11](../templates/acct-e03-service.csv) 的主体、代验必要性和记账责任 | B2 已过原定时点，应优先核实。全部可由获准特权入口承担时建议 B，确需非 root 服务代理时再评估 A。仍由业务与安全联合决定，C 库会签。缺实证时两支保留 |
| R4 · 产品、OS、运维和账号内核 | M17 提交授时前需要保障的业务和容忍等待范围，M18 明确告警、授权恢复及交接，M19 用[时钟样本表](../templates/acct-e06-time.csv)关联 [T01～05](../templates/acct-e04-recovery.csv) | U01～08 是采集场景。每批、每次启动分别留证，次数和累计等待分别评估。普通锁 300 秒不得套用。依据实测由产品、OS 和账号内核三方签署，区分拟定值与签署值 |

[逐项关联表](../templates/acct-e06-routing.csv)的 S 为服务，C 和 I 为通道与 IPMI 存量，F、R、L、T 为文件系统、恢复、计数域和时钟，D 为设备试验。在 [E03](acct-e03.md)、[E04](acct-e04.md)、[E05](acct-e05.md) 的 54 个条目中，本次对照 51 项的材料或计划。D06 算法互通性能在阶段二实测，D09、D10 在相应设备试验执行时留实测。引用条目只表明有依赖。B7.1 现阶段签分配计划，B1+B7 性能条件先于正式 AT-16 采样，阶段一验收通过 A 影响准入。

## 2. 实际收件

命令从完整仓库根目录执行，使用现有 Python 3.9 及以上版本和 POSIX 文件系统。建议在忽略目录 `build/` 下为各批建立不同的副本目录。下面的文件名是示例。实际填报只在副本中进行。

```sh
python3 -B tests/acct/intake.py
python3 -B tests/acct/intake.py --self-test
python3 -B tests/acct/intake.py --output build/e06-inbox/combined.csv \
  build/e06-inbox/product.csv build/e06-inbox/business.csv build/e06-inbox/ops.csv
python3 -B tests/acct/intake.py --strict build/e06-inbox/combined.csv
```

- [收件工具](../../../tests/acct/intake.py)无参数时检查仓库模板。传入一份或多份仓库内的 CSV 时，仅按传入副本逐格合并。每份保留表头、19 个编号及前五列原文，顺序可变。副本序号按命令行顺序，汇总只列对应编号、字段、来源序号和缺口。
- 每个有内容的行都应写明本批构建。单份检查会列缺项，多份合并不从另一副本推定构建。空白可由其他副本补齐，重复相同内容保留来源。任何非空原文冲突，包括占位符与实际值冲突，先人工复核再修订副本。不同构建分开处理。
- 页面进度只看非空。脚本另将“待填”“无”“N/A”等占位符列为缺项，确实不适用时写明范围与依据。疑似公式须改成明确文字再导出。输出限 `build/` 已存在目录中的新 `.csv` 文件，不覆盖既有文件。
- 普通模式缺项仍可生成待补副本，成功返回 0。严格模式缺项返回 1 且不写文件。冲突、混入其他构建、格式或文件错误返回 2。实际内容及签署资格由相应团队复核。正式材料按 [E06 第 3 节](acct-e06.md)另行核对。

## 3. 生成待填清单

以下导出写至独立新目录。保留原始模板，真实填报不进入测试目录或 Git 提交。

```sh
set -e
mkdir -p build
batch=$(mktemp -d build/acct-input.XXXXXX)
python3 -B tests/acct/entry.py
python3 -B tests/acct/entry.py --render callers > "$batch/M15.csv"
python3 -B tests/acct/platform_matrix.py
for arch in ARM32 ARM64 RISC-V x86_64
do
  python3 -B tests/acct/platform_matrix.py --export "$arch" > "$batch/$arch.csv"
done
```

**脚本依赖。** [entry.py](../../../tests/acct/entry.py) 核对模板中的关联键及设备时点。M15 导出沿用 [PRE-05](acct-pre05.md) 的 139 条命令及形式，含 shadow 4.14.3 的 134 条和 Linux-PAM 1.5.3 的 5 条。保留 standard 的优先级与 core 的 114 条范围、25 条关闭要求。每条用案例编号关联实际调用方和选项组合。多个调用方可分别复制，`<base>` 表示基本形式。清单只覆盖阶段二已登记的形式。目录外依赖与阶段三服务另记。导出不检查设备、执行命令或推断脚本存在。

**平台交付。** [platform_matrix.py](../../../tests/acct/platform_matrix.py) 对照 [A1 明细](../templates/a1-libc.csv) 与 [E04 汇总](../templates/acct-e04-platform.csv) 共 56 个架构与接口族组合。每个架构导出 94 条，含 P0 的 88 条和 P1 的 6 条。键由架构、需求编号和接口或约束原名组成。名称相同的不同语义分别保留。前 10 列用于定位，后 12 列由平台和测试填写。P1 逐项说明适用性，禁止整组豁免。按构建把索引回填 A1 与 E04，保留实际编译、链接、运行及错误语义证据。

## 4. 阶段一覆盖率复核

复核 [E02](acct-e02.md) 的 46 份原始 HOST profile 和 40 个可执行映像，受测源及构建输入共 66 个文件与 `57dfd09` 同源。两次独立重算的 5 份报告和逐文件汇总一致。去重后共 36 个 C 文件，行 3,504/3,598（97.39%），分支 2,972/3,200（92.88%）。详见[逐文件复核](acct-e02-coverage.csv)。这是存档复算，未新增设备样本。

**TST-01 仍待补证。** 现有 LLVM 数据没有语句计数，逐文件行和分支均超过 85% 不能证明各核心模块的语句覆盖达标。建议研发与测试共同确定模块边界、配置组合、宏和多语句计数口径，先用小样验证分母与执行计数，再独立采集语句和分支并保留排除依据。保持原有各 ≥85% 要求。该测量工作由研发与测试负责。

## 5. 宿主回归

2026-12-31 使用 E01 的 HOST Release、DEV-08 与账号模型配置，复核 core 和 standard 各自搭配 gshadow OFF、ON 的四个缓存。重新构建并逐组运行 CTest，每组 438/438 通过，其中账号层 289 项。相对 E06 归档增加 `acct.intake`、`acct.intake_self_test` 和 `acct.platform_matrix`。四次配置存在相同用例，不能累加为独立功能。

收件工具通过 44 项内置反例，独立复验了 114 个填报位的缺项和冲突、混合构建、多行 CSV、占位、不可覆盖及写入失败。四架构候选和汇总共 432 条逐一删除、重复的 864 个变更均被识别。19 项对应 54 个分表条目共 94 处关联，复核了同总数错配和表头变化。原始收件表和准入登记严格检查均返回 1，表示仍需补交材料。
