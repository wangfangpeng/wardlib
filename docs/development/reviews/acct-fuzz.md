# AC-01 与 AC-04 解析模糊验证（TST-04）

## 范围

最初两个独立的 HOST 入口直接编译被测源文件，复用 Homebrew LLVM 23.1.6 所带的 libFuzzer。阶段一 dev09 的入口覆盖 wardlib，本次补充 libacct。所有夹具在内存中构造，仅读取本地合成语料。没有账号、配置文件、NSS 查询、认证调用、口令计算和安装动作。

- [files.c](../../../tests/acct/fuzz/files.c) 把首字节的低两位映射到 passwd、shadow、group、gshadow，第 2、3 位从低位 0 起算，分别控制 gshadow 和拆分组。其余字节先按一条原始记录解析，再替换合成四表中的对应文件。成功时校验字段视图精确覆盖原始记录，失败时检查输出清空。两种跨表接口必须给出相同的错误、表、行、字段，失败索引和临时区必须清空。
- [defaults.c](../../../tests/acct/fuzz/defaults.c) 直接传入整份配置，切换快照来源编号与可选诊断，逐字段核对返回值、取值、来源、行号、告警以及失败时零输出。该入口限已实现的 login.defs 解析器，不含平台加载链。后文单列 useradd 默认值写回检查。

## 复现

从仓库根目录执行，复用本机已登记工具。每轮创建独立目录，避免自动拾取历史语料。文件种子 11 份，配置种子 12 份，包括四表成功样本、拆分组、嵌入 NUL、数值上界、65 个成员或记录、65,535 与 65,536 字节边界、重复及不支持配置项。参数给文件预留一字节选择符。所有语料、日志和异常复现件留在 build，禁止使用实际账号文件或真实凭据。

```sh
set -eu
mkdir -p build
cc=/opt/homebrew/opt/llvm/bin/clang
out=$(mktemp -d build/acct-fuzz-XXXXXX)
printf '%s\n' "$out"
compile_acct_fuzzer() {
    name=$1
    shift
    "$cc" -std=c11 -O1 -g -Wall -Wextra -Wpedantic -Werror -Wconversion \
        -Wstrict-prototypes -Wmissing-prototypes -Wvla -fno-omit-frame-pointer \
        -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc/libacct \
        -o "$out/$name" "tests/acct/fuzz/$name.c" "$@"
    mkdir "$out/$name-seeds" "$out/$name-artifacts"
}
compile_acct_fuzzer files src/libacct/records.c src/libacct/verify.c
compile_acct_fuzzer defaults src/libacct/defaults.c

python3 - "$out" <<'PY'
from pathlib import Path
import sys

d = Path(sys.argv[1])
for n, sample in enumerate([
    b"\x04root:x:0:0:::\nu:x:1:0:::",
    b"\x05root:!:::::::\nu:!:::::::",
    b"\x06root:x:0:u,root",
    b"\x07root:!:root:u,root",
    b"\x0eroot:x:0:u\nroot:x:0:root",
    b"\x00u:x:1:0:\0::",
    b"\x01u::9223372036854775807::::::18446744073709551615",
    b"\x02g:x:0:" + b"a" * (65535 - 6),
    b"\x02g:x:0:" + b"a" * (65536 - 6),
    b"\x02g:x:0:" + b"u," * 64 + b"u",
    b"\x00root:x:0:0:::\n" + b"".join(f"u{i}:x:{i}:0:::\n".encode() for i in range(1, 65)),
]):
    (d / "files-seeds" / str(n)).write_bytes(sample)
for n, sample in enumerate([
    b"UID_MIN 10\nUID_MAX 15\nSYS_UID_MIN 1\nSYS_UID_MAX 4\n",
    b"GID_MIN 10\nGID_MAX 15\nSYS_GID_MIN 1\nSYS_GID_MAX 4\n",
    b"PASS_MIN_DAYS 0\nPASS_MAX_DAYS 90\nPASS_WARN_AGE 7\n",
    b"ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 1000\nSHA_CRYPT_MAX_ROUNDS 999999999\n",
    b"ENCRYPT_METHOD SM3\nSM3_CRYPT_ROUNDS 5000\n",
    b"CREATE_HOME yes\nUSERGROUPS_ENAB no\nUMASK 022\nHOME_MODE 0700\nMAX_MEMBERS_PER_GROUP 64",
    b"# fixture\r\nVENDOR 1\r\nUMASK 022\r\nUMASK 077",
    b"PASS_MIN_DAYS 91",
    b"LOGIN_RETRIES 5",
    b"UID_MIN 1\0",
    b"#" * 65535,
    b"#" * 65536,
]):
    (d / "defaults-seeds" / str(n)).write_bytes(sample)
PY
for name in files defaults; do
    "$out/$name" -seed=2381 -runs=100000 -max_len=65537 -rss_limit_mb=512 \
        -timeout=5 -print_final_stats=1 -artifact_prefix="$out/$name-artifacts/" \
        "$out/$name-seeds" >"$out/$name.log" 2>&1
    grep -E 'DONE|^stat::' "$out/$name.log"
done
```

以下命令接续上面的 shell，分别启用 ASan 与 UBSan，使用前一轮语料继续变异。周期复跑可保留该轮合成语料，在独立作业中调整时间预算。若发现异常，先保留日志和合成输入，核实后把最小化的合成样本纳入常规回归。

```sh
set -eu
for sanitizer in address undefined; do
    for name in files defaults; do
        if test "$name" = files; then
            set -- src/libacct/records.c src/libacct/verify.c
        else
            set -- src/libacct/defaults.c
        fi
        "$cc" -std=c11 -O1 -g -fno-omit-frame-pointer -fno-sanitize-recover=all \
            -fsanitize=fuzzer,"$sanitizer" -Isrc/libacct -o "$out/$name-$sanitizer" \
            "tests/acct/fuzz/$name.c" "$@"
        "$out/$name-$sanitizer" -max_total_time=30 -max_len=65537 -timeout=5 -rss_limit_mb=512 \
            -print_final_stats=1 -artifact_prefix="$out/$name-artifacts/" "$out/$name-seeds" \
            >"$out/$name-$sanitizer.log" 2>&1
        grep -E 'DONE|^stat::' "$out/$name-$sanitizer.log"
    done
done
```

## 结果和边界

macOS arm64，Clang 23.1.6。合计执行 16,959,669 次，六轮均正常退出，未观察到断言失败、检测器报告、超时或内存耗尽，异常产物目录为空。每行峰值 RSS 包含模糊框架与检测器开销，不代表产品内存需求。重复执行的语料、执行次数与 RSS 可能随调度及工具版本变化。

| 入口 | 检测器 | 预算 | 实际执行次数 | 峰值 RSS（MB） |
|---|---|---|---:|---:|
| 文件 | ASan + UBSan | 100,000 次 | 100,000 | 286 |
| 配置 | ASan + UBSan | 100,000 次 | 100,000 | 227 |
| 文件 | ASan | 30 秒 | 2,396,839 | 278 |
| 配置 | ASan | 30 秒 | 2,738,125 | 388 |
| 文件 | UBSan | 30 秒 | 1,872,531 | 30 |
| 配置 | UBSan | 30 秒 | 9,752,174 | 30 |

这些是本次有界宿主实测，尚无定时任务或长期持续运行证据。真实目标平台、鉴权路径、PAM 配置及其他 TST-04 对象须分别验证。

## 默认值编辑与回读

[第三个入口](../../../tests/acct/fuzz/user_defaults.c)使用固定组索引与独立来源，首字节选择切分长度，前段为基目录参数，余段为合成默认文件。编辑成功后重新解析，按字段核对仅 HOME 改变，原有告警数、有效掩码与目录模式保持一致。失败时核对结果清空和输出哨兵。全部在内存中运行。

构建后三个注册入口各执行 10,000 次短测。另以 4 份人工构造的初始输入运行第三个入口，ASan 与 libFuzzer 在 121 秒内完成 36,277,515 次，峰值 RSS 为 438 MB。进程正常退出，异常样本目录为空。加强组名与 GID 双向唯一性校验后，另建语料目录重复下方命令，121 秒完成 25,006,760 次，峰值 RSS 471 MB，正常退出且无异常样本。两次执行分别记录，不能把修订前结果并入修订后的覆盖。

```sh
set -eu
b=build/acct-fuzz-model
cmake -S . -B "$b" -DWARD_BUILD_ROLE=HOST -DBUILD_TESTING=ON \
  -DCMAKE_C_COMPILER=/opt/homebrew/opt/llvm/bin/clang -DWARD_ACCT_MODEL=ON \
  -DWARD_DEV08_PREVIEW=ON -DENABLE_PWQUALITY_COMPAT=ON \
  -DWARD_ENABLE_ASAN=ON -DWARD_DEV09_FUZZ=ON
cmake --build "$b" --parallel 4 --target acct_fuzz_files acct_fuzz_defaults acct_fuzz_user_defaults
ctest --test-dir "$b" -R '^acct\.fuzz_' --no-tests=error --output-on-failure
out=$(mktemp -d "$b/ud-XXXXXX")
mkdir "$out/seeds" "$out/repro"
printf '\000HOME=/opt\nGROUP=staff\n' > "$out/seeds/valid"
printf '\004/tmp# retained\nGROUPS=staff,root\n' > "$out/seeds/path"
printf '\000HOME=/tmp\r\nSHELL=/bin/sh\n' > "$out/seeds/mixed"
printf '\000EXPIRE=2038-01-19\nINACTIVE=-1\nLOG_INIT=yes\n' > "$out/seeds/time"
"$b/tests/acct/acct_fuzz_user_defaults" -max_total_time=120 -seed=17 -max_len=65536 \
  -rss_limit_mb=768 -timeout=8 -artifact_prefix="$out/repro/" "$out/seeds"
```
