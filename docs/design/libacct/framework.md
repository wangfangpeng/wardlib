# 第二层整体框架 v0.1

**目标**　让本地账号、组、有效期、凭据状态及其审计具有同一个写入决定，让原有 NSS 客户端仍能读取标准文件。[功能与兼容规格](compatibility.md)确定外部行为，[套件架构 §6～8](../../architecture_design.md)规定特权与恢复边界。开发基线为 `33de8a6`。本文给出实现方案，B 项会签后冻结设备参数。

```mermaid
flowchart TB
    tool[非 PAM 命令和受控运维] --> exec[获授权的本地执行端]
    pam[阶段三 PAM 模块] --> exec
    service[业务服务] -.B2 待选.-> exec
    self[本人只读辅助程序] --> view[快照和查询]
    exec --> view
    exec --> plan[准备和计划复验]
    view --> data[记录编解码和跨文件约束]
    plan --> view
    plan --> policy[域配置 期限 历史 失败状态]
    plan --> tx[事务协调与回执]
    boot[开机或运行时恢复] --> tx
    tx --> data
    tx --> fs[受保护目录和持久替换]
    tx --> events[待投递索引]
    policy --> quality[libward 和 C 库 libcrypt]
    data --> common[common 资源与错误处理]
    fs --> common
```

箭头代表依赖。运行时按先取快照、锁外准备、锁内复验与提交、锁外通知的次序执行。禁止 libacct 依赖 PAM、CLI 或 Linux 兼容外壳。普通 NSS 只查单文件，不能据多次独立查询做跨文件安全决定。旧工具、离线编辑器与第三方写者必须迁移或在停服维护期导入，否则不允许宣称事务一致。

## 代码边界和所有权

下表为计划中的 `src/libacct` 内部模块。公有头候选 `<ward/acct.h>`，库 `-lacct`，包 `libacct.pc`。发布前做名字冲突、C99/C11 头、静态依赖和共享符号检查。私有 HOST 测试不安装头、不导出 ABI、不生成产品库。

| 组件 | 接受和产生 | 明确限制 |
| --- | --- | --- |
| format / verify | 不可变字节切片 → 记录视图 → 身份索引与引用检查，输出错误种类、行和字段号 | 不访问文件，不保留借用切片，不回显内容 |
| domain / snapshot | 受信域配置和目录描述符 → 受保护的同代副本与公开摘要 | 目录和配置归域句柄，副本归调用者。权限不足不能拿敏感副本 |
| lifecycle / failure | 明确传入时间、代次与事件，输出状态、原因集合和变更集 | 无隐式系统时间、I/O、插件或全局缓存 |
| credential / history | 原始输入、通道表、原生策略和历史 → 一次性准备对象 | 只调用 libward 原生接口、C 库和公共层。不记录敏感数据 |
| mutation | 类型化操作与有界批次 → 受影响记录、前置条件、后置任务 | 不接受原始路径或外部传入的校验成功标志 |
| lock / persist / recovery | 预留、决定、同目录替换、同代复验、回执、回收 | 唯一持久写者。开机和运行中恢复使用同一判定器 |
| receipt / notify | 调用绑定、操作号 → 状态查询、审计索引与去重通知 | 不在锁内发送，不用外部成功覆盖本地失败 |
| 上层入口 | CLI 解析、PAM 对话、辅助程序或恢复服务 → 受限请求 | 命令退出码、翻译、TTY 与会话归上层。不能直接改库文件 |

## 接口契约

私有原型的语义先冻结，导出清单由 B2、B3、B5 审查后单列。`acct_rc` 为执行状态，`acct_result` 另含业务决定和后置状态。所有结构禁止直接序列化。`id` 为受信端分配的 16 字节不透明编号，代次为非零 u64，天数为 i64，长度均以字节计。指针非空、枚举和长度在入口验证。除明确转移外，输入仅借用至返回。

```c
acct_rc acct_open(const acct_config *cfg, acct_domain **out);
acct_rc acct_issue_op(acct_domain *d, const acct_actor *a, const acct_scope *scope,
                      acct_id *op);
acct_rc acct_cancel_op(acct_domain *d, const acct_actor *a,
                       const acct_id *op, acct_result *out);
acct_rc acct_merge_failure(acct_domain *d, const acct_actor *a,
                           const acct_failure *event, acct_result *out);
acct_rc acct_snapshot(acct_domain *d, const acct_actor *a,
                      const acct_query *q, acct_view **out);
acct_rc acct_status(const acct_view *v, acct_summary *out);
acct_rc acct_check_secret(const acct_view *v, acct_secret_span input, acct_verdict *out);
acct_rc acct_prepare(acct_domain *d, const acct_actor *a, const acct_view *v,
                     const acct_intent *in, acct_plan **out);
acct_rc acct_apply(acct_domain *d, const acct_actor *a,
                   acct_plan **consume, acct_result *out);
acct_rc acct_lookup(acct_domain *d, const acct_actor *a,
                    const acct_id *op, acct_result *out);
acct_rc acct_verify(const acct_view *v, acct_issues *out);
acct_rc acct_preflight(acct_domain *d, const acct_actor *a,
                       const acct_view *v, acct_inventory *out);
acct_rc acct_recover(acct_domain *d, const acct_actor *a, acct_result *out);
acct_rc acct_verify_storage(acct_domain *d, const acct_actor *a, acct_issues *out);
acct_rc acct_notify_next(acct_domain *d, const acct_actor *a, acct_event *out);
acct_rc acct_notify_ack(acct_domain *d, const acct_actor *a, const acct_event_id *id);
void acct_plan_drop(acct_plan **p);
void acct_view_drop(acct_view **v);
void acct_close(acct_domain **d);
```

- 域由受信启动配置解析并持有文件描述符、容量、挂载标识和冻结策略引用。域可跨线程只读共享，关闭前必须结束调用并释放派生对象。视图不可变，计划限单线程单次使用，不允许跨进程、跨域、跨会话传递。派生计划独立持有预期版本与必需数据，准备后即可释放视图。释放函数接受空值并置空，敏感区按完整容量清零。fork 后不复用域。
- `actor` 是库内不透明、仅由受信执行端构造的进程内句柄。每次请求和提交都从平台重取真实与有效 UID/GID、进程和会话身份，与句柄及操作绑定比对。真实 UID 非 0 而有效 UID 为 0 时，不能继承管理员操作范围，仅能行使已授权的特定入口和本人范围。服务代办另按 B2 核实业务主体、对端与目标。不接受业务传来的身份结构或布尔许可。名称或数字身份有歧义时拒绝自助、本人校验及按号授权，移交管理员按稳定身份消歧。
- `actor` 来自执行端核验的真实和有效身份、业务操作者、服务、会话、能力范围、授权和失效时间。目标名与操作者分开。`intent` 为带判别标签的联合体，包含请求号、预先交付的操作号、目标集和变更值。身份引用包含域、名称、稳定 ID、账号代次、凭据代次。另绑定提交代次、配置代次与临时状态版本。新增对象以名称和 ID 的不存在为前提。原计划不能换输入后重用。
- 所有有效出参先清空，结果初值为未知。准备失败不返回计划。apply 在所有返回路径消费并清零计划。调用取消、超时及对话重试由调用者销毁未耗用计划。回执包含请求号、操作号、决定、提交代次、后置状态位和脱敏原因。不得保存原始输入作重试判等。首次答复丢失时只凭已交付的编号按授权查询，旧编号不得再执行。
- `OK` 表示调用有明确结果。业务结果分只读完成、允许、拒绝、要求变更、已提交、未提交、待判定。`INVALID / LIMIT / FORMAT / NOT_FOUND / DENIED / UNSUPPORTED / CONFLICT / BUSY / IO / RECOVERY / UNKNOWN` 区分错误。记录首个系统错误，外部仅给权限允许的摘要。`CONFLICT` 要求重新取快照与授权，`BUSY` 在未开始提交前允许有界等待。`IO` 不蕴含未提交，决定不明时只查询或恢复。禁止把系统错误计为凭据错误。
- acct_issue_op 在取业务快照前发行绑定范围的编号，持久与纯临时分开，先交付再执行，编号不能授权。acct_status 仅输出允许的摘要。acct_check_secret 限带有效校验用途的视图，输入仅在调用期间借用，调用方负责立即清除。每次调用单独分配有界私有工作区并在返回前清零释放，域对象中不保存可变工作区。返回匹配、不匹配或不可判定，不记账、不授予写权限。
- acct_cancel_op 按原绑定取消未使用编号，重试仅取回执，已决定不可撤销。超时由受信恢复端回收。acct_merge_failure 只接收受信端生成且绑定原请求和操作号的最终事件，不接受业务传入计数。核对模式、代次、事件水位后在锁内按最新窗口合并，详见[事务 §2](transaction.md)。临时号与持久号混用返回 CONFLICT，不写。
- acct_verify_storage 是开机或运行期恢复端的受限诊断入口，即使无有效视图也能在全局锁及对应状态锁内检查原始证据，输出到调用者定长问题数组。满时标记截断并保持失败，不将损坏记录当正常视图。acct_verify 仅复验已建立的快照，使用同样的多问题输出和截断规则。acct_notify_next 仅给已注册接收端输出下一条脱敏事件，解锁后调用接收端。acct_notify_ack 核实接收端和事件绑定后经协调者持久确认。未确认可重投。
- 迁移工具的 acct_preflight 限有迁移审查权限者，校验只读快照与域、用途和身份的绑定。调用方提供定长分类计数与有界受限索引空间，返回的行定位符仅在本快照有效。容量不足清除结果并返回 LIMIT，不给部分通过结论。未授权时不返回记录存在性或任何凭据值，未支持、损坏与平台故障分别阻断。
- 服务选型 B2 仍保留两条路径。禁止代验分支中非 root 服务不能替其他账号执行受保护操作。允许分支须由独立授权的特权执行端核验对端、请求、会话和目标后执行。未选择前不开放代验、不启守护进程。两支均保留 `ward_chkpwd` 本人只读管道和受信 shadow 组只读校验边界。有效 UID 0 是写入必要条件，另须有相应授权。

## 一次请求的边界

以“改名后另一个会话尝试提交旧计划”为例。A 在代次 41 读取用户甲，释放锁计算。B 将甲改为乙并提交代次 42，保留稳定 ID 和账号代次。A 再入锁发现名称绑定和代次不符，丢弃结果，返回冲突。即使乙随后被删除并用相同 UID 重建甲，账号代次也不同，旧计划、计数和回执不能迁移过去。

保守方案对基于旧计划的持久写按域的提交代次整体比较，无关并发写也可能使计划失效。先以正确性为准，AT-16 记录冲突率。最终失败记账不应用先前的写计划，而是在锁内根据当前版本和已核实事件新建单次合并计划。将来缩小比较范围前必须证明跨组、策略、通道和状态依赖均被覆盖。

继续阅读[记录、操作与状态](operations.md)、[提交与恢复](transaction.md)及[开发计划](../../development/libacct-plan.md)。
