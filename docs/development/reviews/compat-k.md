# K01～K03 身份与词库兼容复核

2026-12-26 · HOST Apple arm64 · [FR-W-12、AT-22、MIG-03](../../requirements_specification.md) · [接口约定](../../design/compatibility.md) · [差异登记](../compatibility.md)

**结论**　修复 K01 的身份未命中放行和错误优先级问题。用同一[公开接口探针](../../../tests/dev08/oracle/crack.c)分别静态链接隔离的 CrackLib 2.9.11 与候选库，640 次检查的返回结果、英文提示和 UID 查询次数全部相同。这里只核对合成场景，AT-22 和 MIG-03 的设备验收仍未完成。

## 发现与修订

按 `33de8a62` 的 K01 代码回放，280 次中有 256 次至少一项不同。196 次的 UID 查询次数不同，172 次的返回内容不同，其中 **9 次原版拒绝、候选通过**。两类计数有重叠。这 9 次来自同一未命中场景的三个输入与三种有效词库路径。

原预览把 UID 查无记录当作无上下文，且在检查词库和结构前就查询身份。隔离结果推翻了这一假设。[K01](../../../src/wardlib/compat/crack.c) 现在经[专用内部入口](../../../src/wardlib/compat/legacy.c)先验证词库和结构，再用真实 UID 查询账号。查无记录、权限错误和 I/O 错误均拒绝并按原版返回相同英文提示。内部查询仍区分错误。K02 与 Q07 的显式上下文语义不变，Q07 单独查 GECOS 时不会套用 K01 的拒绝规则。

| 项目 | 对照内容与边界 | 状态 |
| --- | --- | --- |
| K01，280 次 | 7 种查询结果 × 5 种路径 × 8 个输入。查询命中、成功但无记录、EACCES、EPERM、EIO、ENOENT 和一次 ERANGE 后成功。验证词库错误优先于结构，结构优先于身份，身份优先于词条命中 | 上游一致 |
| K02，360 次 | 9 种显式上下文 × 相同路径和输入。含空字符串用户名、NULL 与空字符串 GECOS、多字段 GECOS，均不触发 UID 查询 | 上游一致 |
| K03 | 对照编译时登记的各自默认位置。路径可交给 K01、K02，连续调用之间指针稳定。只比较路径语义，迁移路径另列 | 上游一致 |
| 参数与资源限制 | K02 用户名为 NULL、持续 ERANGE、身份缓冲分配失败、超长账号字段均有候选回归，见下表。缺可比较的原版结果 | 未验证 |
| 路径替换和并发 | 候选通过下述两组测试。沿用 [DEV-08B](./dev-08.md) 的原版并发证据缺口，无可比较结果 | 未验证 |
| 设备迁移 | 正式词表、旧前缀清单、目标账号数据库、真实业务调用与设备并发尚缺证据。兼容 CLI 沿用 [DEV-09](./dev-09.md) 的独立记录 | 未验证 |

## FR-W-12 参数和资源边界（CMP-05）

以下由 [faults](../../../tests/dev08/faults.c) 在候选 HOST 构建中注入故障，配合 [identity](../../../tests/dev08/identity.c) 核对重试上限。四项均未获批准，不计入前述 640 次对照。

| 情形 | 原版证据 | 候选行为和回归断言 | 影响与建议 |
| --- | --- | --- | --- |
| K02 用户名为 NULL | 公开头只明确 GECOS 可为 NULL，未假定缺少用户名合法 | 返回 `missing user context`，不查询 UID。空字符串用户名另行对照 | 缺参的业务调用会被拒绝。用显式用户名，需要当前身份的调用改用 K01 |
| K01 持续 ERANGE | 一次重试成功已对照，持续失败未取得可比结果 | 按 1、2、4、8、16 KiB 请求，5 次仍失败返回 `error reading user information` | 超大 NSS 记录可能无法读取。核对目标数据库记录大小，保留有界重试 |
| K01 身份缓冲分配失败（OOM） | 仅在候选注入 | 结构合规时分配失败 1 次、UID 查询 0 次，返回 `error reading user information`。过短输入返回 `it is WAY too short`，两次计数均为 0 | 内存紧张时拒绝当前请求。调用方不得将读取失败视作通过 |
| K01、K02 超长用户名或 GECOS | 仅在候选注入 | 两个字段分别测 4096、4097 字节。前者在本组合成输入下通过，后者返回 `invalid input`。K01 各查 4 次，在 8 KiB 缓冲取得完整记录后再判定。K02 全程不查 UID | 大字段会导致拒绝。联调时核查实际字段长度，不截断后继续 |

建议维持以上明确拒绝。设备团队须提供调用者和目标 NSS 证据。若与既有行为不一致，在[差异登记](../compatibility.md)按构建补齐编号、原版结果、预期、调用方、原因、风险、批准人和回归用例。测试团队独立复核，产品负责人本人逐项终审。未批准的差异或缺失能力阻断验收。

## 合成词库与测试

[词表](../../../tests/dev08/words.txt) SHA-256 为 `cba8f3061557b07f43220556ad055fc76ef9701b2d55f2e8117715ae7dbc8113`。原版 packer 输入和保留均为 10，unpacker 输出与源文件逐字节相同。ward-pack v1 输入 10 行，过短、过长、重复均为 0，保留 10 词，9 块、2376 字节。重建文件与各自的默认合成词库逐字节相同。候选文件 SHA-256 为 `043fe98f8167fe02528ba6aa7f254dd1d4d7d962c716328e7f0104388d7c7da5`。

五条路径依次为 NULL、K03、显式前缀、缺失路径、空字符串。原版显式前缀指向新生成的隔离词库。候选将预览旧前缀 `/usr/share/cracklib/pw_dict` 映射到构建目录中的 `fixtures/baseline.wdict`，不打开系统词库。显式坏路径一律返回词库错误。原版缺库时附带的标准错误流不计入 C 返回值比较。

[facade](../../../tests/dev08/facade.c) 的静态和共享用例各自先执行同名词库替换，再执行并发检查。两组独立，未模拟替换与读取同时发生。

- 同名热替换用 `rename` 依次发布有效、损坏、恢复有效的文件，分别验证词条命中和正常通过两类输入。损坏时两类均报词库错误。随后验证不可读（当前进程确实无读权限时）、权限过宽及删除后均拒绝。
- 并发检查使用 6 线程各 32 次 K02 调用，交替传入 NULL 和 K03 的返回路径。相同输入配三种上下文，分别得到用户名拒绝、GECOS 拒绝和通过，逐次核对英文提示与 K03 指针稳定性。

本轮使用 CMake/CTest 4.5.1，五个构建分别执行 6 个用例。另用 DEV-08B 已保存的 K02 对照结果回归共享库，162 次一致，与上述 640 次分开统计。

| HOST 构建 | 编译器 | facade 静态、共享（各含替换和并发） | identity、faults、quality 静态和共享 | 合计 |
| --- | --- | --- | --- | --- |
| Release | Apple Clang 21.0.0 | 2/2 | 4/4 | 6/6 |
| Debug + ASan | Apple Clang 21.0.0 | 2/2 | 4/4 | 6/6 |
| Debug + UBSan | Apple Clang 21.0.0 | 2/2 | 4/4 | 6/6 |
| Debug + TSan | Apple Clang 21.0.0 | 2/2 | 4/4 | 6/6 |
| Debug + LSan | Homebrew LLVM 23.1.6 | 2/2 | 4/4 | 6/6 |

## 复现

在任务工作区内新建空目录执行。将 `repo`、`ref`、`build` 分别指向仓库、[DEV-08 隔离原版根目录](./dev-08.md)和开启 `WARD_DEV08_PREVIEW` 的 Release 构建目录，均使用绝对路径。原版编译时默认前缀须为 `$ref/fixture/baseline`。探针在测试进程内以合成记录代替账号查询，不读取真实用户记录，不输出输入样本。

```sh
set -eu
umask 077
export LC_ALL=C
src="$repo/tests/dev08/oracle/crack.c"
words="$repo/tests/dev08/words.txt"
base="$build/src"
lib="$base/wardlib/compat"
"$ref/build-crack/util/cracklib-packer" "$PWD/roundtrip" < "$words"
"$ref/build-crack/util/cracklib-unpacker" "$PWD/roundtrip" > unpack.txt
cmp "$words" unpack.txt
for ext in hwm pwd pwi; do
    cmp "roundtrip.$ext" "$ref/fixture/baseline.$ext"
done
"$base/tools/ward-pack" -o roundtrip.wdict "$words"
cmp roundtrip.wdict "$lib/fixtures/baseline.wdict"
cc -std=c99 -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    -I"$ref/cracklib-2.9.11/lib" "$src" "$ref/build-crack/lib/.libs/libcrack.a" -o k.ref
cc -std=c99 -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -Wall -Wextra -Werror \
    -I"$lib/headers/crack" "$src" "$lib/libdev08_crack_STATIC.a" \
    "$base/wardlib/libdev03_engine.a" "$base/common/libdev02_common.a" \
    "$base/common/libdev01_common.a" -pthread -o k.new
./k.ref "$ref/fixture/baseline" "$PWD/roundtrip" > ref.log 2>ref.err
./k.new "$lib/fixtures/baseline.wdict" /usr/share/cracklib/pw_dict > new.log
wc -l ref.log new.log
cmp ref.log new.log
ctest --test-dir "$build" -R '^dev08\.(facade|identity|faults|quality)' \
    --no-tests=error --output-on-failure
```

### K02 共享库的历史回归

沿用上文变量，仅对照 DEV-08B 自有合成探针及其已保存的基线输出。此命令适用于本次 macOS 宿主。历史探针未随库分发，独立的 640 组复测可用上文仓内探针完成。

```sh
LC_ALL=C python3 - "$ref" "$lib/libdev08_crack_SHARED.dylib" <<'PY'
import ctypes
import re
import sys
from pathlib import Path

base = Path(sys.argv[1])
check = ctypes.CDLL(sys.argv[2]).FascistCheckUser
check.argtypes = [ctypes.c_char_p] * 4
check.restype = ctypes.c_char_p
count = 0
for name, key, prefix in (("probe", "v", "K%02d "), ("extra", "names", "K%d "),
                          ("ordering", "kk", "%d "), ("variations", "inputs", "K%d ")):
    data = (base / (name + ".c")).read_text(encoding="utf-8")
    array = re.search(r"\*" + key + r"\[\]=\{([^;]+)\};", data).group(1)
    lines = (base / (name + ".log")).read_text(encoding="utf-8").splitlines()
    for i, item in enumerate(re.findall(r'"([^"]*)"', array)):
        tag = prefix % i
        expected = [line[len(tag):] for line in lines if line.startswith(tag)]
        value = check(item.encode(), None, b"hosttest", b"customperson,Field")
        if expected != ["OK" if value is None else value.decode()]:
            raise SystemExit((name, i))
        count += 1
if count != 162:
    raise SystemExit("incomplete fixture set")
print(count)
PY
```

### 复跑并发、同名替换及故障注入

在独立的工作区目录内执行。沿用上面的 `repo`。以下为本机已验证的 LSan 编译器路径，换宿主时按实际环境指定。其他构建使用默认 Apple Clang。

```sh
set -eu
export LC_ALL=C
lsan_cc=/opt/homebrew/opt/llvm/bin/clang
run_ward_k_checks() {
    out="$1"
    shift
    cmake -S "$repo" -B "$out" -DWARD_DEV08_PREVIEW=ON "$@"
    cmake --build "$out" --parallel 4 --target \
        dev08_test_facade_STATIC dev08_test_facade_SHARED dev08_identity dev08_faults \
        dev08_test_quality_STATIC dev08_test_quality_SHARED
    ctest --test-dir "$out" -j3 -R '^dev08\.(facade|identity|faults|quality)' \
        --no-tests=error --output-on-failure
}
run_ward_k_checks build -DCMAKE_BUILD_TYPE=Release
run_ward_k_checks ASAN -DCMAKE_BUILD_TYPE=Debug -DWARD_ENABLE_ASAN=ON
run_ward_k_checks UBSAN -DCMAKE_BUILD_TYPE=Debug -DWARD_ENABLE_UBSAN=ON
run_ward_k_checks tsan -DCMAKE_BUILD_TYPE=Debug -DWARD_ENABLE_TSAN=ON
run_ward_k_checks lsan -DCMAKE_BUILD_TYPE=Debug -DWARD_ENABLE_LSAN=ON \
    -DCMAKE_C_COMPILER="$lsan_cc"
```

**后续**　K01 已按原版纠正，无需批准放行差异。设备团队应提供旧前缀、授权词表、受管目标与真实调用清单，测试团队复核目标 NSS、路径、并发和业务样例。本记录不批准任何差异。
