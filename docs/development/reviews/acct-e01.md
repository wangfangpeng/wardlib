# E01　首发配置核对与产品输入

[产品化清单](../libacct-product-backlog.md) · [原决策](../../architecture_decisions.md) · [产品输入表](../templates/libacct-input.md) · [19 项填报清单](../templates/acct-e01-input.csv)

**R1 已选 A，首发 standard。** 源码基线为 [4fdd688](https://github.com/wangfangpeng/wardlib/commit/4fdd68870de2fb4e0994124f060ab107daa007d2)。本轮核对配置、必须覆盖的入口与 HOST 观测。发行产物、迁移证据与责任团队签署仍待补。

## 1. 四种配置

[档位和开关清单](../templates/acct-e01-profiles.csv)由[核对程序](../../../tests/acct/entry.py)从 [PRE-05](acct-pre05.md) 生成。两档均要求 ENABLE_IPMI_CRED 关闭。两套兼容库和 PAM 动态加载选项保持开启，同时选中静态与动态构建。gshadow 单列验证，实际交付取值由 M06 的设备记录确定。

| 配置档位 | shadow 4.14.3 命令 | Linux-PAM 1.5.3 的 faillock | 逐项义务 |
| --- | --- | --- | --- |
| core | useradd、usermod、userdel、groupadd、groupmod、groupdel、chage、非 PAM chpasswd | FL01/02 | 112+2 项在范围内，另验 25 项未开放 |
| standard | core 及 gpasswd、pwck、grpck | FL01～05 | 134+5 项在范围内，P2 未默认纳入 |

每个档位均单列 ENABLE_GSHADOW 的 ON 与 OFF。命令档位仅控制交付范围，选项的适用条件、拒绝策略与审批要求继续有效。四组当前使用同一套 HOST 私有模型，CMake 中的档位本身没有生成可交付程序。开关生效、可执行文件、权限、ABI、调用脚本以及关闭路径仍需在实际安装树逐项复核。

**复测结果。** 使用 macOS arm64、Apple Clang 21、CMake / CTest 4.5.1、Python 3.9.6，HOST Release + DEV-08，开启账号层模型。四组缓存配置均与预期相符。开发与独立审核分别检查了每份结果记录。

| CLI_PROFILE | ENABLE_GSHADOW | 首轮 | 索引补齐后全量复跑 | 其中账号层 |
| --- | --- | ---: | ---: | ---: |
| core | OFF | 432/432 | 432/432 | 283 |
| core | ON | 431/432 | 432/432 | 283 |
| standard | OFF | 431/432 | 432/432 | 283 |
| standard | ON | 432/432 | 432/432 | 283 |

两组首轮均仅在 `acct.evidence` 失败。测试执行时 E02、E03 和 `entry.py` 已写入，尚未登记到[宿主交付清单](acct-evidence.md)。补齐索引后四组均无失败或跳过。测试名有重叠，不能将四组相加作为独立功能数。

## 2. 已确认的执行方案与待交付数据

2026-12-31　产品负责人已采纳下表 R2～R4 建议，见[决策单](../../architecture_decisions.md)。实测记录与团队签署另按 [E06](acct-e06.md) 核对。

| 资料范围 | 已确认的处理方式 | 缺失影响 |
| --- | --- | --- |
| R2，M01～13 | 指定一套实际交付的标准镜像、代表板及版本负责人。以可核实的高峰窗口和匿名规模数据定容量、保留、存储及响应目标。若存量或脚本依赖 gshadow，优先验证开启构建。关闭前先取得无依赖或已完成迁移的证据 | 无法确定设备试验对象和资源预算。参考双核 1.2 GHz 及 HOST 的 64 行、16 项、8 槽不能代替设备规格 |
| R3，M14～16 | 业务逐类列出必需入口、可选入口和实际脚本，标明对接人。按 [E03](acct-e03.md) 核实是否有跨账号代验场景 | B2 仍按业务与安全联合决定、C 库会签。不能用原型的通道假设冻结写入交集 |
| R4，M17～19 | 产品给出失去可信时间后必须保障的业务及最长可容忍等待。运维指定告警和恢复责任人，再按 [E04](acct-e04.md) 的设备记录核定两项上限 | 连续未授时启动次数上限、累计等待上限均未签。300 秒普通锁定时长不能代填 |

按实际构建和账号域复制输入行，各组通过构建清单编号与 [E02](acct-e02.md)、[E03](acct-e03.md)、[E04](acct-e04.md)、[E05](acct-e05.md) 对账。仅记录统计量、岗位与受控证据索引，不录入生产账号内容。原[准入登记](../templates/libacct-entry.csv)仍是状态依据。

## 3. 复核命令

使用现有 CMake、CTest 和 Python 3.9 以上版本，在仓库根目录执行。每个目录对应一个组合。检查读取实际 CMakeCache，并对照 PRE-05 的 139 项范围。

```sh
set -e
for p in core standard; do
  for g in OFF ON; do
    b="build/e01-$p-$g"
    cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DBUILD_TESTING=ON \
      -DWARD_ACCT_MODEL=ON -DWARD_DEV08_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release \
      -DCLI_PROFILE="$p" -DENABLE_GSHADOW="$g" -DENABLE_IPMI_CRED=OFF
    cmake --build "$b" --parallel 4
    ctest --test-dir "$b" --parallel 4 --no-tests=error --output-on-failure
  done
done
python3 -B tests/acct/entry.py --caches build/e01-core-OFF build/e01-core-ON \
  build/e01-standard-OFF build/e01-standard-ON
python3 -B tests/acct/entry.py --render profiles | cmp - docs/development/templates/acct-e01-profiles.csv
```
