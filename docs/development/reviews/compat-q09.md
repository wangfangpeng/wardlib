# Q09 零容量错误诊断复核

2026-12-26 · HOST Apple arm64 · [FR-W-13 / CMP-05](../../requirements_specification.md) · [Q09 契约](../../design/compatibility.md) · [差异登记](../compatibility.md)

**结论**　按[02 已选 A](../../architecture_decisions.md)保留[现有实现](../../../src/wardlib/compat/diagnostic.c)。每种候选构建与 libpwquality 1.4.5 比较 384 组，372 组一致，12 组只在返回指针上不同。本次选择限下表末行，设备验收仍需补证。

## 观察与影响

| 输入 | 组数 | 原版 | 自研 |
| --- | ---: | --- | --- |
| 无辅助信息 | 192 | 返回对应的只读文案，不写调用者缓冲 | 同左 |
| 有辅助信息，缓冲指针为 NULL | 96 | 返回完整文案，本次容量参数均不影响内容 | 同左 |
| 有辅助信息，非空缓冲且容量大于零 | 84 | 返回调用者指针，最多写容量减一字节文案并以 NUL 结尾 | 同左 |
| 有辅助信息，非空缓冲且容量为零 | 12 | 原缓冲保持不变，返回原指针 | 原缓冲保持不变，返回线程私有的完整文案 |

原版公开头没有保证返回值等于入参。零容量时没有空间写入终止符，探针只核对原缓冲字节和指针关系，不把未写入的缓冲当字符串读取。自研在该分支可提供可读文本，若改成原指针，旧调用者可能读到旧内容或越界。

仓内 `src` 只找到声明和定义。设备服务、脚本绑定和第三方二进制尚未核实。设备联调需记录调用者、构建、缓冲参数、是否依赖地址相等、是否读取返回串。调用方需要文案时应传 NULL 或提供实际可写容量，使用返回指针并在下次调用前复制。每份辅助信息与原错误码交给 Q09 一次，之后清空调用者槽。

- **已选 A**　仅允许表末一行的差异，保留可读文本。待设备调用清单和测试团队独立复核齐备后，由产品负责人按 CMP-05 具名终审。
- **未选 B**　若设备确实依赖指针相等且无法迁移，先修改 Q09 契约，明确此组合不提供可读取的字符串，逐个验证调用方只比较指针，然后调整实现和回归断言。

## 证据与复现

[独立探针](../../../tests/dev08/oracle/q09.c)只用公开接口。Q03 取 `-2/-5`，Q07 取 `-10/-11/-12/-13/-14/-18/-19/-22/-27/-29`。每种错误分别请求或省略辅助信息，传 NULL 或非空缓冲，容量取 `0、1、2、3、n-1、n、n+1、256`，其中 n 是相应完整英文文案的字节数。逐次核对错误码、辅助信息有无、可读文本、截断、终止符和保护字节。只输出错误码、辅助标志、缓冲标志、容量、返回值是否等于入参五列。

复用 [DEV-08 隔离原版和合成词库](./dev-08.md)。Release、ASan、LSan 分别用 Apple Clang 21.0.0、Apple Clang 21.0.0、Homebrew LLVM 23.1.6，CMake/CTest 4.5.1。三套候选的静态与共享探针结果逐行一致，每套 [settings](../../../tests/dev08/settings.c)、quality 和 faults 共 5/5 通过。并行修订 K01 时，首次 LSan 的 faults 在旧断言提前退出，伴随未释放的设置对象。更新 K01 断言后重建复测通过。

以下在独立、空的测试目录内执行，`repo`、`ref` 和 `build` 分别指向仓库、已隔离的原版根目录和按 DEV-08 构建的 Release 目录，均为绝对路径。原版使用 `fixture/baseline` 前缀，候选使用同一合成词表构建的 `.wdict`。

```sh
set -eu
umask 077
export LC_ALL=C
probe="$repo/tests/dev08/oracle/q09.c"
lib="$build/src/wardlib/compat"
printf 'minclass=bad\n' > integer.conf
printf 'unknown=4\n' > unknown.conf
cc -std=c99 -I"$ref/libpwquality-1.4.5/src" "$probe" \
  "$ref/build-pw/src/.libs/libpwquality.a" "$ref/build-crack/lib/.libs/libcrack.a" -o original
cc -std=c99 -I"$lib/headers/quality" "$probe" "$lib/libdev08_quality_SHARED.dylib" \
  -Wl,-rpath,"$lib" -o shared
cc -std=c99 -I"$lib/headers/quality" "$probe" "$lib/libdev08_quality_STATIC.a" \
  "$build/src/wardlib/libdev03_engine.a" "$build/src/common/libdev02_common.a" \
  "$build/src/common/libdev01_common.a" -o static
./original "dictpath=$ref/fixture/baseline" > original.log
./shared "dictpath=$lib/fixtures/baseline.wdict" > shared.log
./static "dictpath=$lib/fixtures/baseline.wdict" > static.log
cmp shared.log static.log
wc -l original.log shared.log
diff original.log shared.log
```

当前 `diff` 返回 1，12 行差异均为第 2～4 列等于 `1 1 0` 时第 5 列由 1 变为 0。保留原始差异用于审查，不将其归一化。
