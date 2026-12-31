# PRE-05　Linux-PAM 1.5.3 的 faillock 原版观测

2027-01-01　适用范围为阶段二 AC-09d 的 FL01～02 和 AC-10b 的 FL03～05。

两次独立冷启动分别从同一官方归档编译。两次构建所得的命令、动态库和 13 次命令观测均逐字节一致。每个编号都包含零退出与非零退出，合计 7 次成功、6 次失败。压缩包、二进制和整份串口日志保留在本地工作区，仓库记录[原版运行脚本](../../../tests/acct_cli/oracle_faillock.sh)、[逐例退出码与流摘要](../../../tests/acct/pre05_pam.tsv)和 [A3 环境表](../templates/a3-environments.csv)。

## 1　观测与边界

| 编号 | 输入与隔离条件 | 退出码 | stdout 字节 | stderr 字节 |
|---|---|---:|---:|---:|
| FL01 | 定向读取，已知合成用户的空文件 | 0 | 88 | 0 |
| FL01 | 定向读取，合成表中不存在的用户 | 1 | 0 | 94 |
| FL02 | 定向重置，已知合成用户的空文件 | 0 | 0 | 0 |
| FL02 | 定向重置，合成表中不存在的用户 | 1 | 0 | 94 |
| FL03 | 无参数列表，目录只有一个空文件 | 0 | 88 | 0 |
| FL03 | 无参数列表，配置所指的目录缺失 | 2 | 0 | 124 |
| FL04 | 全量重置，目录只有一个空文件 | 0 | 0 | 0 |
| FL04 | 全量重置，配置所指的目录缺失 | 2 | 0 | 124 |
| FL05 | 仅 `--dir`、仅 `--conf`、两者并用，各跑一次 | 各 0 | 各 88 | 各 0 |
| FL05 | `--dir` 指向不存在的目录 | 2 | 0 | 124 |
| FL05 | `--conf` 指向不存在的文件 | 1 | 0 | 188 |

FL05 并用时，指定目录与配置指向不同位置，仅显式目录有合成空文件。命令成功并打印合成用户头，证实此样例采用显式目录。三种读取方式和 FL01、FL03 的输出摘要相同。错误诊断可能包含程序调用路径和合成用户名，其他路径下的长度、摘要需重新采集。

计数文件始终为 0 字节。重置只验证命令接受参数、退出和空文件终态，无法判断非空记录是否被正确清除。本批没有执行登录、认证、口令校验、模块加载或安装。跨启动保留、非空计数的内容与顺序、授权和审计、不同发行版、候选产品命令对齐及目标设备验收均需另取证。FL03～05 在 core 的拒绝要求保持不变。详见 [PRE-05 台账](acct-pre05.md)。

## 2　构建和复现

- 使用官方 [v1.5.3 发布归档](https://github.com/linux-pam/linux-pam/releases/download/v1.5.3/Linux-PAM-1.5.3.tar.xz)，归档内源码无补丁。复验仅使用已校验的本地归档。
- 沿用 shadow 4.14.3 对照环境的只读内核和已锁定工具链。使用 Linux 6.12.115-0-virt aarch64、Debian GCC 12.2.0、glibc 2.36-9+deb12u14，`LC_ALL=C`、`TZ=UTC`。内存客体只有回环接口，无宿主共享目录或持久磁盘。每次冷启动单独初始化。
- 在原有内存镜像中只取基础环境，省去 shadow 应用负载。将 `Linux-PAM-1.5.3.tar.xz` 放在客体 `/work/`，脚本作为客体 `/work/run.guest`（0555），`/etc/wardlib-fixture` 写入单行 `isolated-PAM-1.5.3`。保留客体标记 `/WARDLIB-VIRTUAL-MACHINE`。启动前不放置账号、组、NSS 配置或安全目录。仅由已有客体 init 调用脚本，宿主不得直接执行。
- 初始化仅在内存创建 1 条合成用户和 1 条合成组，NSS 限定 files。脚本清空附属组并切换至 UID/GID 1001，随后才开始编译和测试。编译使用 `CFLAGS='-O2 -g0'` 和 `SOURCE_DATE_EPOCH=1700000000`，关闭 NLS、audit、SELinux、文档等。完整 configure 参数在脚本中固定。仅构建 `make -j4 -C libpam libpam.la` 与 `make -j4 -C modules/pam_faillock faillock`。直接执行 `modules/pam_faillock/.libs/faillock`，由命令级 `LD_LIBRARY_PATH` 指向同源 `libpam/.libs`。动态依赖为 `libpam.so.0` 和 `libc.so.6`。
- 关闭第一台客体后再以同一镜像启动。分别将完整串口文本保存在工作区的 `pam01.log`、`pam02.log`，另核两次虚拟机均正常关机。在仓库根目录执行以下只读复核，`PAM_LOG_DIR` 指向日志目录。

```sh
python3 -B - "$PAM_LOG_DIR" <<'PY'
from pathlib import Path
import hashlib
import sys

logs = Path(sys.argv[1])
first, second = [(logs / name).read_bytes() for name in ("pam01.log", "pam02.log")]
if first != second:
    raise SystemExit("cold boots differ")
lines = first.decode("ascii").splitlines()
if lines[:3] != ["WARD-BEGIN", "Linux 6.12.115-0-virt aarch64 GNU/Linux", "lo"] or \
        lines[-3:] != ["PAM-COMPLETE", "WARD-RC=0", "WARD-END"]:
    raise SystemExit("incomplete run")
rows = [s.split("\t", 1)[1] for s in lines if s.startswith("PAMROW\t")]
table = Path("tests/acct/pre05_pam.tsv").read_text(encoding="ascii").splitlines()
if len(rows) != 13 or rows != table[1:]:
    raise SystemExit("observation mismatch")
print(hashlib.sha256(first).hexdigest())
PY
python3 -B tests/acct/pre05.py
```

## 3　本次 SHA-256

| 对象 | 摘要 |
|---|---|
| 发布归档 | `7ac4b50feee004a9fa88f1dfd2d2fa738a82896763050cd773b3c54b0a818283` |
| 客体脚本 | `bc1d2f193f30be68f11007015d9cf31eafbc418d862fcafa497b3d84631289f6` |
| 内存镜像 guest.cpio | `af232dd102149049c449444d3494056f1d4d3858e1c851670eb57dfbc2660317` |
| 原版 faillock ELF | `87edc2afd6589ff29bda3d6dc8433601b2105075963250db7ed753e913cd67d1` |
| 同源 libpam.so.0 | `e9ef7f4dcb6505c8cf2642e9b8faa238eb82828357251b55e4753868d787ec1f` |
| 默认配置 | `1583957e357773176e9d96972502903d97ca11a0dcd8eb0171aaa25ec276b159` |
| 显式配置 | `9935a30f44b04afbaa41342f63abca52feb7fa24f30ddbcdf8ccfb1b62ceaf1f` |
| 两次原始串口日志各自的摘要 | `824f9337422356c042787a7d483ff3b34f62860328226332a21612979f38b718` |
| pre05_pam.tsv | `6bb9d401c2dfdabf9676eafc7b135f826d87f0d9f2f720da91403ad3d3f1438d` |

原始串口日志摘要包含客体控制台行尾。导出表按 ASCII、制表符和 LF 记录，每行流摘要针对命令在重定向文件中实际产生的原始字节，未套用控制台换行转换。
