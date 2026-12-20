# DEV-08　宿主兼容预览

Codex 实现，Antigravity（Gemini Neon，XHigh）独立复审。只验证 HOST。未安装任何上游库，未形成产品头、安装目标、设备包、许可证结论或团队签署。

## 原版与隔离环境

2026-12-20 在 Apple arm64 宿主、Apple Clang、CMake/CTest 4.5.1 上执行。任务工作区的 `work/dev08/reference` 单独保存发布包、构建目录、合成数据和本地探针。仅对公开接口做编译和黑盒调用。原版与候选各自链接，统一 `LC_ALL=C`。以下为本次下载文件的 SHA-256，不能代替发布者签名校验。

| 发布包 | SHA-256 | 隔离构建 |
| --- | --- | --- |
| [CrackLib 2.9.11](https://github.com/cracklib/cracklib/releases/download/v2.9.11/cracklib-2.9.11.tar.xz) | `2c83a91dd21d035eab98bded764eb4579b73fd837b683e1a447b11ef604ee130` | 静态库和 util，关闭 Python、zlib、NLS 和共享库，默认词库指向隔离的合成词库 |
| [libpwquality 1.4.5](https://github.com/libpwquality/libpwquality/releases/download/libpwquality-1.4.5/libpwquality-1.4.5.tar.bz2) | `6fcf18b75d305d99d04d2e42982ed5b787a081af2842220ed63287a2d6a10988` | 仅构建 libpwquality.la，链接上述 CrackLib，关闭 PAM、Python、NLS 和共享库 |

```sh
cmake -S . -B build/dev08 -DWARD_DEV08_PREVIEW=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build/dev08 --parallel 4
ctest --test-dir build/dev08 --output-on-failure --no-tests=error
```

## DEV-08A　Q01～06、Q09

[配置接口](../../../src/wardlib/compat/include/pwquality.h) · [设置](../../../src/wardlib/compat/settings.c) · [分片读取](../../../src/wardlib/compat/read.c) · [错误文本](../../../src/wardlib/compat/diagnostic.c) · [测试](../../../tests/dev08/settings.c)

- 各实例独立，先按字节序读取分片再读取主文件。保留每项最后一次写入的文件名、行号和顺序。错误前已生效的修改会保留。辅助错误只消费一次。显式路径拒绝空段、点段、软链和不可信目录。默认目标为 Linux 的 `/etc/security/pwquality.conf`。Apple 使用对应的物理路径，避免跟随系统软链。
- 按两种独立链接方式比较 79 行设置及文案、11 行配置和 16 行数值及缺省路径探针，106 行相同。另测零容量，原版可返回未写入的调用者指针，候选在有详情时返回线程私有文本。该项及路径限制单独登记，未批准为产品差异。
- 源码树 `94a0ec7a` 的 Release、Debug、RelWithDebInfo 各 127/127，ASan 91/91、UBSan 90/90、TSan 与覆盖率各 89/89，关闭预览 40/40。首次 UBSan 有四个 DEV-02 用例超时，原样重跑全组通过，未确认超时原因。七项动态符号、格式、C99 客户端和 Clang 分析通过。Apple Clang 不支持独立 LSan。修订中对配置客户端运行系统 leaks，报告 0 字节泄漏，Linux LSan 待验。
- 首轮复审要求逐级核对目录及分片属主与权限、修复零容量输出、补负例和内存检查。按意见修订后 Antigravity 同意提交。

### DEV-08B　K01～03 与合成词库

[入口](../../../src/wardlib/compat/crack.c) · [当前用户](../../../src/wardlib/compat/identity.c) · [兼容规则](../../../src/wardlib/compat/legacy.c) · [词表](../../../tests/dev08/words.txt)

- 词表为本项目自建的 10 个合成词，SHA-256 为 `cba8f3061557b07f43220556ad055fc76ef9701b2d55f2e8117715ae7dbc8113`。分别用原版 cracklib-packer 与本项目 ward-pack 生成词库。预览默认路径指向专有构建目录中的合成词库。预览映射仅识别 `/usr/share/cracklib/pw_dict` 和显式受管的 `.wdict`，没有设备路径批准记录。
- K03 的返回值可以直接用于 K01 和 K02。K01 用实际 UID 查询，ERANGE 时在 1024～16384 字节内扩容，平台错误明确拒绝。K02 使用显式用户名，GECOS 可空。返回文案均为只读常量。每次重新验证指定文件，不维护全局路径缓存。
- K02 以相同用户名和 GECOS 对照 162 个合成样例，K01 另对照当前 UID 的 8 个样例、两种词库路径共 16 次，判定与英文提示相同。候选库六线程各执行 32 轮并行调用通过。隔离原版在并行探针中异常退出，未获得可比较的并发结果。未将这一现象归因到特定组件。
- `e88fe2c7` 在三种常规构建各 135/135，ASan 99/99、UBSan 98/98、TSan 和覆盖率各 97/97。通过样本不证明所有派生规则、缺参及系统用户数据库行为与上游相同。

Antigravity 复核 Apple 路径修正和 K01～03 后同意本批 HOST 提交。正式词库、用户缺参和未命中、长输入以及其他派生规则仍需按 AT-22 验证。

### DEV-08C　Q07、Q08 和命令行

[检查](../../../src/wardlib/compat/quality.c) · [兼容评分](../../../src/wardlib/compat/rating.c) · [生成](../../../src/wardlib/compat/random.c) · [命令行](../../../src/tools/ward-check.c)

**分值决定**　产品负责人要求与 libpwquality 1.4.5 对齐，未批准分值差异。第一轮以原生 v1 作对照时，1,217 次检查的判定与负错误码一致，670 次通过中 667 次分值不同。已删去临时复用路径。兼容评分单独统计字节、类别、不同字节数及相邻变化，按最短长度换算整数分值。原生评分继续采用独立的码点模型。

- 修订后同一组 1,217 次检查的结果及分值逐项相同。另用 [score.c](../../../tests/dev08/oracle/score.c) 在两种头文件和库上分别构建，按 [compare.py](../../../tests/dev08/oracle/compare.py) 的五组字符集生成 3,000 个合成样例，各取 6～12 七个 minlen。18,828 次通过与 2,172 次拒绝均一致。两个集合分别计数，不能当作互不相交的唯一样例数。
- 检查按辅助错误约定返回状态与文案。结果 0 为成功。生成在边界处钳制请求，使用公共随机源和相同兼容策略复验。55、56、256、257 等请求及三组最短长度共 27 次状态一致。缺失词库另测返回 -24，无部分输出。未宣称随机文本、长度分布或实际熵值与原版相同。
- 原生命令只输出行号和脱敏结果。超长行排空，拒绝内嵌 NUL。显式 `--compat-cracklib` 会向标准输出回显输入，请勿用于真实凭据或日志。12 组兼容调用的标准输出、标准错误和退出码逐项相同，另以 4 组标记核对默认输出无回显。
- 候选树 `0e122052` 的三种常规构建各 142/142，ASan 106/106、UBSan 105/105、TSan 和覆盖率各 104/104，关闭预览 40/40。一次 Debug 并行运行的八项前序测试超时，原样全组重跑通过。C99 编译、配置客户端、Clang 分析和格式检查通过。

### 补充验证与复现

[签名和常量](../../../tests/dev08/oracle/abi.c) 在两套环境中分别以 C99 和警告即错误方式构建，验证 12 个原型及 53 个常量。比较的是源码与公开数值契约，不代表系统二进制兼容。签名探针只打印常量名与数值，评分探针只读合成样例。

在仓库根目录执行以下命令。先将 `REF` 指向前述隔离构建根，`HOST` 指向已启用两个兼容库的 Release 构建目录。此示例使用 Apple 宿主的动态库后缀和隔离构建的目录布局，不需要安装原版。

```sh
set -eu
work="$HOST/oracle"
lib="$HOST/src/wardlib/compat"
mkdir -p "$work"
for probe in abi score; do
    cc -std=c99 -Wall -Wextra -Werror -I"$REF/libpwquality-1.4.5/src" \
        -I"$REF/cracklib-2.9.11/lib" "tests/dev08/oracle/$probe.c" \
        "$REF/build-pw/src/.libs/libpwquality.a" "$REF/build-crack/lib/.libs/libcrack.a" \
        -o "$work/$probe.ref"
    cc -std=c99 -Wall -Wextra -Werror -I"$lib/headers/crack" -I"$lib/headers/quality" \
        "tests/dev08/oracle/$probe.c" "$lib/libdev08_quality_SHARED.dylib" \
        "$lib/libdev08_crack_SHARED.dylib" -Wl,-rpath,"$lib" -o "$work/$probe.preview"
done
"$work/abi.ref" > "$work/ref.txt"
"$work/abi.preview" > "$work/preview.txt"
diff -u "$work/ref.txt" "$work/preview.txt"
python3 tests/dev08/oracle/compare.py "$work/score.ref" "$work/score.preview"
```

测试树 `4cf51153` 补入独立测试对象，注入分配、清零、随机源、用户查询和词库失败，测试专用符号不进入库。三种常规构建各 143/143，ASan 107/107、UBSan 106/106、TSan 及覆盖率各 105/105，关闭预览 40/40。对兼容实现和 ward-check 汇总 LLVM 行覆盖率 908/939（96.70%），分支 719/818（87.90%）。这是宿主合计，不代表单文件或目标板验收。Antigravity 同意本批测试提交。

Q07 复审要求 GECOS 查询只使用成功返回的记录。查询层已有清零保证，调用方也改为独立初始化，仅在命中时读取并释放。缺少记录时继续执行禁用词检查。补齐 3、4 字符配置、缺记录、usersubstr 及评分内部参数防护后，Antigravity 确认关闭该项，同意 Q07、Q08 提交。修订后的 DEV-08 源码树 `06e968ba` Release 143/143，C99 编译、格式和静态分析通过。

命令行与集成脚本经 Antigravity 独立终审，同意仅提交 HOST 预览。自动化联动曾因宿主长间隔超时，以上结论取自成功返回的复审记录。
