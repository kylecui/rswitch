# NN. <TITLE> (`<VERSION>`)

> **Authoritative baseline**: `VERSION = <VERSION>` (`<GIT_HEAD>`)
> **Source scope**: `<PATH_1>`, `<PATH_2>`, `<PATH_GLOB>`
>
> **Single source of truth**: `<MAP_NAME_OR_FILE>` (optional: delete this line when not applicable)

---

**Evidence convention**: cite source inline as `path/to/file.c:123` or `path/to/file.c:123-145`. Every behavior statement must trace to the current tree; if code and legacy docs disagree, source code and this spec win.

## 1. Overview

<ONE_PARAGRAPH_SUMMARY>

## 2. Architecture

<ARCHITECTURE_DESCRIPTION>

```mermaid
flowchart LR
    A["<ENTRY_POINT>"] --> B["<STAGE_OR_COMPONENT>"]
    B --> C["<NEXT_STAGE_OR_COMPONENT>"]
    C --> D["<TERMINAL_ACTION>"]
```

## 3. Interfaces

| Interface | Direction | Contract | Evidence |
|---|---|---|---|
| `<FUNCTION_OR_HOOK>` | `<INGRESS_OR_CALL>` | `<INPUT_OUTPUT_BEHAVIOR>` | `path/to/file.c:<LINE>` |

## 4. Data Structures

| Structure / field | Type / size | Meaning | Evidence |
|---|---|---|---|
| `<STRUCT.FIELD>` | `<TYPE>` | `<SEMANTICS>` | `path/to/file.h:<LINE>` |

## 5. Configuration

| Key / field | Default | Values / constraints | Evidence |
|---|---|---|---|
| `<YAML_KEY>` | `<DEFAULT>` | `<ALLOWED_VALUES>` | `path/to/file.c:<LINE>` |

## 6. Lifecycle and Failure Handling

<LIFECYCLE_STEPS_AND_FAILURE_PATHS>

## 7. Observability

<METRICS_LOGS_EVENTS_AND_DIAGNOSTICS>

## 8. Tests

| Test | Scope | Command / location | Expected result |
|---|---|---|---|
| `<TEST_NAME>` | `<UNIT_OR_INTEGRATION>` | `<COMMAND>` | `<EXPECTATION>` |

## 9. Known Limitations

- `<LIMITATION_WITH_EVIDENCE_OR_TRACKING_REF>`

## 10. References

- `<SUPERSEDED_LEGACY_DOC>` (see `SUPERSEDED_MAP.md`)
- `<SOURCE_FILE_OR_BACKLOG_ITEM>`
