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

[配置接口](../../../src/compat/include/pwquality.h) · [设置](../../../src/compat/settings.c) · [分片读取](../../../src/compat/read.c) · [错误文本](../../../src/compat/diagnostic.c) · [测试](../../../tests/dev08/settings.c)

- 各实例独立，先按字节序读取分片再读取主文件。保留每项最后一次写入的文件名、行号和顺序。错误前已生效的修改会保留。辅助错误只消费一次。显式路径拒绝空段、点段、软链和不可信目录。默认目标为 Linux 的 `/etc/security/pwquality.conf`。Apple 使用对应的物理路径，避免跟随系统软链。
- 按两种独立链接方式比较 79 行设置及文案、11 行配置和 16 行数值及缺省路径探针，106 行相同。另测零容量，原版可返回未写入的调用者指针，候选在有详情时返回线程私有文本。该项及路径限制单独登记，未批准为产品差异。
- 源码树 `94a0ec7a` 的 Release、Debug、RelWithDebInfo 各 127/127，ASan 91/91、UBSan 90/90、TSan 与覆盖率各 89/89，关闭预览 40/40。首次 UBSan 有四个 DEV-02 用例超时，原样重跑全组通过，未确认超时原因。七项动态符号、格式、C99 客户端和 Clang 分析通过。Apple Clang 不支持独立 LSan。修订中对配置客户端运行系统 leaks，报告 0 字节泄漏，Linux LSan 待验。
- 首轮复审要求逐级核对目录及分片属主与权限、修复零容量输出、补负例和内存检查。按意见修订后 Antigravity 同意提交。

### DEV-08B　K01～03 与合成词库

[入口](../../../src/compat/crack.c) · [当前用户](../../../src/compat/identity.c) · [兼容规则](../../../src/compat/legacy.c) · [词表](../../../tests/dev08/words.txt)

- 词表为本项目自建的 10 个合成词，SHA-256 为 `cba8f3061557b07f43220556ad055fc76ef9701b2d55f2e8117715ae7dbc8113`。分别用原版 cracklib-packer 与本项目 ward-pack 生成词库。预览默认路径指向专有构建目录中的合成词库。预览映射仅识别 `/usr/share/cracklib/pw_dict` 和显式受管的 `.wdict`，没有设备路径批准记录。
- K03 的返回值可以直接用于 K01 和 K02。K01 用实际 UID 查询，ERANGE 时在 1024～16384 字节内扩容，平台错误明确拒绝。K02 使用显式用户名，GECOS 可空。返回文案均为只读常量。每次重新验证指定文件，不维护全局路径缓存。
- K02 以相同用户名和 GECOS 对照 162 个合成样例，K01 另对照当前 UID 的 8 个样例、两种词库路径共 16 次，判定与英文提示相同。候选库六线程各执行 32 轮并行调用通过。隔离原版在并行探针中异常退出，未获得可比较的并发结果。未将这一现象归因到特定组件。
- `e88fe2c7` 在三种常规构建各 135/135，ASan 99/99、UBSan 98/98、TSan 和覆盖率各 97/97。通过样本不证明所有派生规则、缺参及系统用户数据库行为与上游相同。

Antigravity 复核 Apple 路径修正和 K01～03 后同意本批 HOST 提交。正式词库、用户缺参和未命中、长输入以及其他派生规则仍需按 AT-22 验证。
