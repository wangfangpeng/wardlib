# wardlib 阶段一功能验收

**宿主功能回归通过，正式产品验收暂缓。** 2026-12-21 按 [SRS v1.7](../../../requirements_specification.md#L273-L288) 复测提交 [`50a7e1b`](https://github.com/wangfangpeng/wardlib/commit/50a7e1badfe5cb5cca00316b117db673ef3668c9)。16 项功能需求中，14 项的宿主检查点通过，FR-W-12 和 FR-W-13 两项兼容需求仅部分验证。

| 文件 | 内容 |
| --- | --- |
| [PDF 评审版](./wardlib-acceptance-50a7e1b.pdf) | 6 页，含逐项结论、兼容差异、实板判据及责任分工 |
| [Word 可编辑版](./wardlib-acceptance-50a7e1b.docx) | 与 PDF 同版，供评审和补充记录 |
| [验收记录 ZIP](./wardlib-evidence-50a7e1b.zip) | 36 个独立功能检查点、149 项 CTest、8 组构建组合、差分摘要、需求矩阵和验收场景 |

Release、Debug、RelWithDebInfo 三种构建分别通过 149 项 CTest 和 36 个独立功能检查点。覆盖率、静态分析、动态检测和限次模糊测试沿用 [12 月 20 日收尾记录](../phase1-close.md)。

正式验收前仍需核实[兼容差异](../../compatibility.md#L43-L57)，完成 [A1～A4 联签](../../gate_a.md)和自研 OS、目标板验证。后续安排见[开发计划](../../plan.md)。
