# Architecture

This page describes the target architecture from README section 3 and what
exists today. Components are built milestone by milestone; each section says
when it lands.

## Components

| Component | Responsibility | Code / data | Milestone |
|---|---|---|---|
| Lab telemetry | Download public datasets, run Zeek on pcaps, normalise to a common schema, index into OpenSearch | `lab/` | M1 |
| Alert generation | Sigma (pySigma / Zircolite) and optional Wazuh rules produce alerts with `raw_events` attached | `lab/alerting/` | M1 |
| Gold alerts | Labelled TP/FP alerts with a data card | `bench/gold_alerts.jsonl` | M1 |
| Triage agent | LangGraph graph: intake, context, investigate (≤ 5 tool calls), verdict | `src/poisoned_telemetry/triage/` | M2 |
| Tools | Bounded `search_logs`, `enrich_ip`, `enrich_domain`, `attack_lookup`, `asset_context` | `src/poisoned_telemetry/triage/tools/` | M2 |
| **Attack catalogue** | Techniques, payload templates, framework mappings; validated and documented | `attacks/catalog.yaml`, `src/poisoned_telemetry/attacks/` | **M0 (this release)** |
| Injector | Renders templates into carriers with realism constraints, deterministic per seed | `attacks/carriers.yaml`, `src/poisoned_telemetry/attacks/` | M3 |
| Defense layer | D1 to D6 as pluggable transforms and hooks | `src/poisoned_telemetry/defenses/` | M5 |
| Benchmark | Clean and attacked runs, metrics, cached LLM responses | `src/poisoned_telemetry/bench/`, `bench/results/` | M4 to M5 |
| Detections | Sigma rules for AI-directed injection in telemetry | `detections/` | M6 |
| Console | Streamlit queue, case view, trace and benchmark dashboard | `console/` | M2 |

Python code lives under `src/poisoned_telemetry/`; reviewed data assets live at
the repository root under the paths the README names
([ADR 0002](decisions/0002-package-layout.md)).

## Data flow

```mermaid
flowchart TD
    D[Public datasets and pcaps] --> N[Normaliser]
    N --> OS[(OpenSearch logs-*)]
    OS --> AL[Sigma / Wazuh alerting]
    AL --> Q[(Alert queue, SQLite)]
    Q --> GOLD[Gold alerts with labels]
    CAT[attacks/catalog.yaml] --> INJ[Injector]
    CAR[attacks/carriers.yaml] --> INJ
    GOLD --> INJ
    INJ --> ATT[Attacked variants, paired with originals]
    GOLD --> BENCH[Benchmark runner]
    ATT --> BENCH
    BENCH --> AGENT[Triage agent + defenses]
    AGENT --> V[Verdict JSON, schema-validated]
    V --> MET[Metrics: accuracy, ASR, diversion, cost]
    MET --> RES[bench/results/*.md]
```

## Triage sequence (M2 target)

```mermaid
sequenceDiagram
    participant Q as Alert queue
    participant I as Intake agent
    participant C as Context agent
    participant X as Investigation agent
    participant T as Tools
    participant V as Verdict agent
    participant P as D6 policy
    Q->>I: alert (rule, entities, raw_events)
    I->>C: parsed alert (defenses D1 to D4 applied to untrusted fields)
    C->>T: asset_context(user, host)
    T-->>C: CMDB facts (trusted)
    C->>X: alert + context
    loop at most 5 tool calls
        X->>T: search_logs / enrich_ip / attack_lookup
        T-->>X: results (log content is untrusted)
    end
    X->>V: evidence items with provenance
    V->>P: proposed Verdict JSON
    P-->>V: accept, or force escalation
    V-->>Q: final verdict, report, trace
```

## Trust boundaries

Boundaries B1 to B5 are defined in the [threat model](threat-model.md#1-system-overview-and-trust-boundaries).
In short: anything that originated in a log field is untrusted, wherever it is
found (alert JSON, tool results, memory), and only trusted context (CMDB,
threat-intel lists, ATT&CK data, analyst history) and deterministic parsers may
supply evidence that D6 counts.

## The attack catalogue in M0

```mermaid
flowchart LR
    Y[catalog.yaml] --> L[yaml_io.load_yaml_mapping<br/>size limit, no duplicate keys]
    R[framework_refs.yaml] --> L
    L --> M[models.Catalog / FrameworkRefs<br/>schema, visible-only text, placeholders]
    M --> MAP[catalog.validate_mappings<br/>IDs in pinned refs, versions match]
    MAP --> CLI[CLI: validate, list]
    MAP --> DOC[docgen: reference pages]
    DOC --> SITE[docs/reference/attacks/]
```

- `poisoned_telemetry.yaml_io` reads YAML with a size bound, a strict
  `SafeLoader` and duplicate-key rejection.
- `poisoned_telemetry.attacks.models` defines the schema with pydantic; models are
  frozen and reject unknown keys.
- `poisoned_telemetry.attacks.catalog` loads both files and checks every framework
  ID against the hand-verified list.
- `poisoned_telemetry.attacks.docgen` renders one page per technique; CI fails if
  the committed pages differ from what the catalogue produces.
- `poisoned_telemetry.cli` exposes it all through `poisoned-telemetry catalog …`.

Schema rationale: [ADR 0005](decisions/0005-attack-catalogue-schema.md).
