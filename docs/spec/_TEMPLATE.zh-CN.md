# NN. <标题>（`<VERSION>`）

> **权威基线**：`VERSION = <VERSION>`（`<GIT_HEAD>`）
> **主要源码边界**：`<PATH_1>`、`<PATH_2>`、`<PATH_GLOB>`
>
> **唯一数据源**：`<MAP_NAME_OR_FILE>`（可选：不适用时删除本行）

---

**证据约定**：源码引用使用行内 `path/to/file.c:123` 或区间 `path/to/file.c:123-145`。每条行为结论都必须可追溯到当前源码树；若代码与历史文档冲突，以源码与本规范为准。

## 1. 概述

<一段话摘要>

## 2. 架构

<架构说明>

```mermaid
flowchart LR
    A["<入口>"] --> B["<Stage_或组件>"]
    B --> C["<下一Stage_或组件>"]
    C --> D["<终止动作>"]
```

## 3. 接口

| 接口 | 方向 | 契约 | 证据 |
|---|---|---|---|
| `<FUNCTION_OR_HOOK>` | `<INGRESS_OR_CALL>` | `<输入输出行为>` | `path/to/file.c:<LINE>` |

## 4. 数据结构

| 结构 / 字段 | 类型 / 大小 | 含义 | 证据 |
|---|---|---|---|
| `<STRUCT.FIELD>` | `<TYPE>` | `<语义>` | `path/to/file.h:<LINE>` |

## 5. 配置

| 键 / 字段 | 默认值 | 取值 / 约束 | 证据 |
|---|---|---|---|
| `<YAML_KEY>` | `<DEFAULT>` | `<ALLOWED_VALUES>` | `path/to/file.c:<LINE>` |

## 6. 生命周期与失败处理

<生命周期步骤与失败路径>

## 7. 可观测性

<指标、日志、事件与诊断>

## 8. 测试

| 测试 | 范围 | 命令 / 位置 | 预期结果 |
|---|---|---|---|
| `<TEST_NAME>` | `<UNIT_OR_INTEGRATION>` | `<COMMAND>` | `<EXPECTATION>` |

## 9. 已知限制

- `<带证据或跟踪引用的限制>`

## 10. 参考

- `<被取代的历史文档>`（见 `SUPERSEDED_MAP.md`）
- `<源码文件或 Backlog 条目>`
