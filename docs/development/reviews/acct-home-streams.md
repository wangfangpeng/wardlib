# AC-09c　家目录命令的三项原版输出

2027-01-01 · [原版客体脚本](../../../tests/acct_cli/oracle_home_streams.sh) · [原始 18 项](../../../tests/acct/home_lifecycle.tsv) · [预览回放](../../../tests/acct_cli/linux_managed.sh)

**本次给 mv09、mv10、rm05 补上两路流的 SHA-256。** 原表已记录退出码和流长度，三项仍按原编号计数。两次冷启动的结果逐字相同。三项均未修改六张合成表，未留下表备份或锁文件，原家目录的根对象、模式及两处样例内容保持不变。

| 样例 | 退出 | 非空流 | 字节 | 非空流 SHA-256 |
| --- | --- | --- | --- | --- |
| mv09 | 6 | stderr | 38 | `7b594ed2d2186b2eebf45c818449a9dc8a03db0c980b98b17213e0354eaf6f3f` |
| mv10 | 0 | stdout | 20 | `a97247823158a7145ef1e25a3d3d5dc11f85023b176420f1f4f1e3a1a1851c05` |
| rm05 | 6 | stderr | 38 | `8f941a9dedf0783f117404d65f6040eb30f921f318379f715071f83c806fdcc9` |

另一条流均为空，摘要为 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`。mv09 和 rm05 的合成命令目标不存在。mv10 指定原目录并要求移动，结果为无变更。预览端的[进程测试](../../../tests/acct_cli/lifecycle.py)与 Linux 回放逐字检查相应提示，目标不存在时另查状态文件未变化。只允许普通管理命令在同代复核后提示经校验的目标参数。以上样例不证明存在目录的移动、隔离、销毁或生产授权。

## 客体复现

沿用 [A3](../templates/a3-environments.csv) 的 shadow 4.14.3、启用 shadowgrp、无 PAM 构建。在 Linux 6.12.115-0-virt aarch64 内存客体运行，实际和有效 UID 均为 0，语言环境 C，时区 UTC。无宿主共享目录、持久盘或外部网络。**脚本仅由客体 init 启动，禁止在宿主执行。**

1. 沿用已锁定的 Linux 内存基础镜像与 BusyBox init。保留 `/WARDLIB-VIRTUAL-MACHINE`，不预置账号或组表。仅加入下面两个原版程序到 `/work/tools/`，将脚本置于 `/work/run.guest`，三者模式 0555。向 `/work/ward-home-streams` 写入单行 `home-streams-shadow-4.14.3`，模式 0400。
2. 每次启动逐案新挂载 tmpfs，沿用原表的 `tree` 合成预置。各案在独立表上运行，输入来自空设备，标准流重定向于客体内。控制台仅登记样例、退出码、字节数和摘要。确认关机后再冷启动一次，保留两次串口日志和正常关机记录。
3. 每份日志应有三行 `STREAM`，列为样例、退出码、stdout 长度和摘要、stderr 长度和摘要。结尾依次为 `PASS-HOME-STREAMS`、`WARD-RC=0`、`WARD-END`。下列命令只读两次输出，在仓库根执行，`HOME_LOG_DIR` 指向独立日志目录。

```sh
python3 -B - "$HOME_LOG_DIR" <<'PY'
import csv, hashlib, sys
from pathlib import Path
logs = Path(sys.argv[1])
a, b = [logs / name for name in ("run1.log", "run2.log")]
data = a.read_bytes()
if a.samefile(b) or data != b.read_bytes() or hashlib.sha256(data).hexdigest() != (
        "84847d28b0f605f89adfbc256764104aab4a99aff86989810d30a06c83711766"):
    raise SystemExit("check cold boot logs")
with open("tests/acct/home_lifecycle.tsv", encoding="ascii") as file:
    table = {row["sample"]: row for row in csv.DictReader(file, delimiter="\t")}
for line in data.decode("ascii").splitlines():
    if line.startswith("STREAM\t"):
        _, case, code, out, _, err, _ = line.split("\t")
        row = table[case]
        if (code, out, err) != (row["exit"], row["stdout_bytes"], row["stderr_bytes"]):
            raise SystemExit(case)
        print(case, "ok")
PY
```

## 本轮输入与记录的 SHA-256

| 对象 | SHA-256 |
| --- | --- |
| 原版程序包 `tools.tar.xz` | `7a508729962209611e23155d425464057935c5c420fa754aa13868da8e66f793` |
| `usermod` | `72d5daa46b9db069bdf940e4de4a9a2c00a16c8614eea4dd5b1f9ed06347c7ed` |
| `userdel` | `2a1366de44400df13ad257ec5a0051dd4e7fd923c880df8ad3eb8bb422df31d0` |
| 客体脚本 | `0e438a10b2f5a2db2ec02140d840f787c86cccc96aac54ac7a9f3a86992b1a67` |
| 内存镜像 `guest.cpio` | `81ba114879cce8d26dcc210658fc228b5a1c401ef2bdd6dee9cadb318aa71c2c` |
| 两次原始串口日志各自的摘要，含控制台换行 | `84847d28b0f605f89adfbc256764104aab4a99aff86989810d30a06c83711766` |
