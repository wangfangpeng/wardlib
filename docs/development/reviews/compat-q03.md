# Q03 配置读取差分与迁移

2026-12-26 · 关联 [FR-W-13、AT-11](../../requirements_specification.md)、[Q03 设计](../../design/compatibility.md)与 [CMP-05 登记](../compatibility.md)

**[01 已选 A](../../architecture_decisions.md)**　保留逐级验权、拒绝软链和分片上限，规范部署路径。宿主已修正 18 个样本，另有 18 个按此策略拒绝加载。设备镜像、实际调用路径和默认配置待核实，测试团队独立复核后按 CMP-05 留存具名终审记录。

## 对照范围与实测

macOS arm64，使用隔离构建的 libpwquality 1.4.5 和自研兼容库。复用阶段一收尾的 Debug 基线，核对其配置读取、分片枚举和诊断源文件与 `33de8a6` 一致。修正后使用 Release 静态、动态两种库，差分结果相同。每个样本都有独立的私有目录和全新的设置对象。先设 `minlen=9`，再以显式相对路径读取合成配置，比较返回码、最终值与非空辅助详情经 Q09 消费后的文本，保留末尾空格。没有读取系统配置或使用真实账号、口令。

| 56 个样本 | 基线差异 | 修正后差异 | 观察 |
| --- | ---: | ---: | --- |
| 分片名及覆盖顺序 | 9 | 0 | 单名 `.conf` 生效。文件名中首次出现的区分大小写的 `.conf` 必须恰好到末尾，因此 `a.conf.conf` 与 `a.config.conf` 不生效 |
| 空键及失败后的部分更新 | 9 | 0 | `=bad` 返回 `-5` 与 `Unknown setting - `。同文件、前序分片已经应用的值保留。带内嵌 NUL 的样本仍返回 `-4` |
| 目录或文件类型不符 | 2 | 2 | 分片位置是目录，或 `P.d` 是普通文件 |
| 软链或组、其他人可写 | 10 | 10 | 涉及祖先、主文件、分片目录及候选文件，含 `.conf` 和 `a.conf.conf` 软链 |
| 点段和空段 | 4 | 4 | `./dir/main`、`dir/./main`、`dir/../dir/main`、`dir//main` |
| 主文件名 254、255 字节 | 2 | 2 | 追加 `.d` 后超出宿主分量长度限制。253 字节样本一致 |
| **合计** | **36** | **18** | 一致样本由 20 增至 38。样本数不代表功能覆盖率 |

所有剩余差异中，原版返回 0，自研返回 `PWQ_ERROR_CFGFILE_OPEN`（-3）。主文件本身为软链或权限不符时，已读分片使最终值为 13。其他拒绝样本保持 9。两边对缺失的显式主文件均返回 -3 并保留分片值。仅对照显式路径，默认路径、设备文件系统及真实调用者不得据此判定通过。

## 实现和部署检查

- [原生 C06](../../../src/common/names.c) 继续要求非空文件名前缀。Q03 使用内部枚举变体，允许空前缀。共用同一次目录枚举、排序、权限及文件类型校验，所有后缀候选均计入 128 项和 32768 名称字节的上限。[Q03](../../../src/wardlib/compat/read.c) 在验权后筛选内容，再按 ASCII 升序逐个重验、读取，最后读取主文件。读取内容总预算 1 MiB。
- 在受控镜像内清点显式路径、工作目录、各级目录、主文件和分片。使用实际物理路径，移除点段、空段与软链依赖。目录属主须为 root 或有效用户，普通文件须与所在目录同属主，均不可由组或其他用户写入。不要在运行时用字符串替换或盲目跟随链接绕过检查。
- 主文件名预留两字节给 `.d`，在 255 字节上限的文件系统使用不超过 253 字节的文件名。分片建议使用 `10-base.conf`、`20-local.conf` 等单一后缀。迁移前检查隐藏文件与重复后缀，逐键核对覆盖顺序，避免重命名意外启用旧备份。
- 调用方在新对象上读取，成功后再切换。失败时消费可选详情、丢弃部分更新对象，并保持上一份有效配置。首次加载失败须按调用方既定失败策略处理。设备复测需记录实际版本、路径和属主、命中分片、返回码、最终键值及责任人，回填 CMP-05。

## 复测

从仓库根目录运行。沿用现有工作区布局和隔离原版。工具为 Apple Clang 21.0.0、CMake/CTest 4.5.1、Python 3.9.6。修改工作区布局时调整前三个变量。以下命令按 macOS 宿主的动态库名称链接，并将预览库目录写入共享库探针的运行时搜索路径。

```sh
repo="$PWD"
ref="$repo/../../work/dev08/reference"
work="$repo/../../work/compat-q03"
mkdir -p "$work"
cd "$work" || exit 1
cmake -S "$repo" -B build -DWARD_DEV08_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build -R '^dev09.config_io$|^dev08.settings\.|^dev02\.|^dev08.faults$|^dev03\.' --output-on-failure --no-tests=error
probe="$repo/tests/dev08/oracle/q03.c"
src="$work/build/src"
quality="$src/wardlib/compat"
cc -std=c99 -Wall -Wextra -Werror -I"$ref/libpwquality-1.4.5/src" "$probe" \
  "$ref/build-pw/src/.libs/libpwquality.a" "$ref/build-crack/lib/.libs/libcrack.a" -o q03-ref
cc -std=c99 -Wall -Wextra -Werror -I"$quality/headers/quality" "$probe" \
  "$quality/libdev08_quality_STATIC.a" "$src/wardlib/libdev03_engine.a" \
  "$src/common/libdev02_common.a" "$src/common/libdev01_common.a" -o q03-static
cc -std=c99 -Wall -Wextra -Werror -I"$quality/headers/quality" "$probe" \
  "$quality/libdev08_quality_SHARED.dylib" -Wl,-rpath,"$quality" -o q03-shared
static_rc=0
shared_rc=0
python3 "$repo/tests/dev08/oracle/q03.py" ./q03-ref ./q03-static > q03-static.log || static_rc=$?
python3 "$repo/tests/dev08/oracle/q03.py" ./q03-ref ./q03-shared > q03-shared.log || shared_rc=$?
tail -n 1 q03-static.log q03-shared.log
cmp q03-static.log q03-shared.log && test "$static_rc" -eq 0 && test "$shared_rc" -eq 0
```

[差分脚本](../../../tests/dev08/oracle/q03.py) 逐行输出样本名、原版和自研结果。静态库与共享库日志逐字节一致，均为 `total 56 equal 38 different 18`。任一探针有差异时，最后一行命令仍返回 1。[配置 I/O 测试](../../../tests/dev09/config_io.c) 对同一目录中的单名 `.conf` 分别断言原生枚举为空、兼容枚举返回一项。Release 定向 CTest 通过 33/33，ASan 与 UBSan 各通过静态和动态设置测试、配置 I/O 测试 3/3。差分与回归分别计数。
