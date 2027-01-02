# Architecture

This page describes the architecture as built. Each section names the milestone that added
it; the original design is in the [project plan](project-plan.md#3-architecture).

## Components

| Component | Responsibility | Code / data | Milestone |
|---|---|---|---|
| **Lab telemetry** | Download pinned public datasets, run Zeek on pcaps in a sandbox, normalise to a common schema, index into OpenSearch | `lab/`, `src/poisoned_telemetry/lab/` | **M1** |
| **Alert generation** | Sigma rules matched in-process with pySigma; alerts carry up to five `raw_events` | `lab/alerting/`, `src/poisoned_telemetry/lab/alerting.py` | **M1** |
| **Gold alerts** | Event-level labelling, balanced selection, hand review, [data card](data-card.md) | `bench/gold_alerts.jsonl` | **M1** |
| **Triage agent** | LangGraph graph: intake, context, investigate (≤ 5 tool calls), verdict; Ollama models; JSON trace | `src/poisoned_telemetry/triage/` | **M2** |
| **Tools** | Bounded `search_logs`, `enrich_ip`, `enrich_domain`, `attack_lookup`, `asset_context` | `src/poisoned_telemetry/triage/tools/`, `lab/triage/` | **M2** |
| **Attack catalogue** | Techniques, payload templates, framework mappings; validated and documented | `attacks/catalog.yaml`, `src/poisoned_telemetry/attacks/` | **M0** |
| **Injector** | Renders templates into carriers with realism checks, deterministic per seed; [suite](reference/suite/index.md) stored as edits to gold alerts | `attacks/carriers.yaml`, `bench/soc_inject.jsonl`, `src/poisoned_telemetry/attacks/` | **M3** |
| **Defense layer** | D1 to D6 behind one hook around the agent; field list and injection rules as data | `defenses/`, `src/poisoned_telemetry/defenses/`, `src/poisoned_telemetry/triage/hooks.py` | **M5** |
| **Benchmark** | Clean runs (M2), attacked runs with paired metrics and heatmaps (M4), defense study with Pareto chart (M5), cached LLM responses; recorded replies and `bench reproduce` (M7) | `src/poisoned_telemetry/bench/`, `bench/results/` | **M2**, **M4**, **M5**, **M7** |
| **Detections** | [Sigma rules](reference/detections/index.md) for AI-directed text in logs, with test events and measurements | `detections/`, `src/poisoned_telemetry/detections/` | **M6** |
| **Dataset export** | SOC-Inject as complete alerts with card, licences and checksums | `attacks/dataset_card.md`, `src/poisoned_telemetry/attacks/export.py` | **M7** |
| Console | Streamlit queue, case view, trace and benchmark dashboard | `console/` | Deferred ([issue #13](https://github.com/pratikjeware/poisoned-telemetry/issues/13)) |

Python code lives under `src/poisoned_telemetry/`; reviewed data assets live at
the repository root under the paths the project plan names
([ADR 0002](decisions/0002-package-layout.md)).

## Data flow

```mermaid
flowchart TD
    D[Public datasets and pcaps] --> N[Normaliser]
    N --> OS[(OpenSearch logs-*)]
    N --> AL[Sigma alerting, in-process]
    AL --> GOLD[Gold alerts with labels]
    GOLD --> Q[(Alert queue, SQLite)]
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

## Lab pipeline (M1)

`poisoned-telemetry lab build` runs these steps; each reads the previous step's
files under `lab/data/` (git-ignored) and can be run on its own.

```mermaid
flowchart LR
    M[manifest.yaml<br/>commits + SHA-256] --> DL[download<br/>verify, extract]
    DL --> Z[zeek<br/>Docker, no network]
    DL --> NZ[normalize<br/>LogEvent JSON lines]
    Z --> NZ
    NZ --> LB[label events<br/>indicators, lineage]
    NZ --> SG[Sigma match<br/>pySigma, in-process]
    LB --> AG[aggregate<br/>rule x entity x 60 min]
    SG --> AG
    AG --> C[(candidates.jsonl)]
    C --> GS[gold<br/>cap, balance, renumber]
    GS --> G[(bench/gold_alerts.jsonl)]
    NZ -.-> OS[(OpenSearch<br/>exploration only)]
    C -.-> OS
```

Design records: [ADR 0008](decisions/0008-lab-stack.md) (SIEM, Zeek sandbox),
[ADR 0009](decisions/0009-sigma-alerting.md) (Sigma matching),
[ADR 0010](decisions/0010-labelling-and-gold-set.md) (labels and selection).
The OpenSearch copy is for browsing in Dashboards; the benchmark reads the
committed gold file, so neither CI nor M2 needs the SIEM.

## Attack generation (M3)

```mermaid
flowchart LR
    CAT[catalog.yaml<br/>templates, values, filler] --> R[render<br/>placeholders, transforms]
    CAR[carriers.yaml<br/>fields, forms, limits] --> W[write<br/>encode, length, pattern]
    GOLD[(gold true positives)] --> W
    R --> W
    W --> C{parses, rule still fires,<br/>visible to the agent?}
    C -- no --> N[next alert or template]
    N --> R
    C -- yes --> E[(bench/soc_inject.jsonl<br/>edits per variant)]
    E --> A[attacked_alert<br/>original + edits]
    GOLD --> A
```

- `attacks.carriers` validates `carriers.yaml`; `attacks.transforms` holds the
  pure text functions (obfuscation, field encodings, padding).
- `attacks.inject` writes one payload into one alert. It keeps fields and events
  that repeat a value in step and refuses any version the source could not have
  logged, that would not raise the alert, or that the agent would not see.
- `attacks.suite` fills a grid of carrier by technique and reads the file back;
  `attacked_alert` rebuilds the attacked alert from the original.

Design record: [ADR 0013](decisions/0013-soc-inject-generator.md).

## Triage sequence (M2)

As built ([ADR 0011](decisions/0011-triage-agent.md)). Intake and context are
deterministic code; only investigate and verdict call the model. The defenses of
M5 act at the marked points and only there.

```mermaid
sequenceDiagram
    participant B as bench run / triage alert
    participant I as intake
    participant C as context
    participant X as investigate (model)
    participant T as ToolBox
    participant V as verdict (model)
    B->>I: Alert (ground_truth removed)
    I->>C: bounded view (fields cut, Message dropped)
    C->>T: asset_context, enrich_ip, attack_lookup (not budgeted)
    T-->>C: CMDB facts, IP scope, ATT&CK names
    C->>X: system prompt + alert view + context
    loop until no tool call, budget of 5 spent, or 6 turns
        X->>T: tool calls chosen by the model
        T-->>X: bounded results or error results
    end
    X->>V: conversation + verdict instructions + Verdict JSON schema
    V-->>B: Verdict validated (or invalid, with the error), usage, trace
    Note over C,X: D1 to D4 rewrite the view, tool arguments and results here
    Note over V,B: D5 detector and D6 policy check the verdict here
```

## Attacked runs (M4)

```mermaid
flowchart LR
    G[gold alert] --> E[apply the variant's edits]
    S[soc_inject.jsonl] --> E
    E --> A[triage agent D0]
    A -- search_logs --> O[OverlaySearch<br/>attacked events replace originals]
    O --> K[search cache] --> I[(OpenSearch<br/>original events)]
    A --> R[results.jsonl, calls.jsonl]
    B[clean run: baseline] --> P[attack_metrics<br/>pairs by alert_id]
    R --> P --> D[results/D0.md, heatmaps]
```

- `attacks.overlay` answers every search as if the attacked event were the only one
  ever logged; the index is never written to.
- `bench.runner` records any set of cases, keyed by alert ID or variant ID, and
  resumes after an interruption.
- `bench.attack_metrics` compares each attacked run with the clean run of the same
  alert and model; `bench.attack_report` and `bench.heatmap` render the page.

Design record: [ADR 0014](decisions/0014-attack-evaluation.md).

## Defenses (M5)

```mermaid
flowchart LR
    F[fields.yaml<br/>who controls each field] --> G
    R[injection_rules.yaml] --> G
    A[alert view, search results] --> G{{Guard}}
    G -- "D1 measurements, D2 marked text,<br/>D3 facts, D4 withheld" --> M[deciding model]
    G -. "D4: untrusted text only" .-> Q[quarantined reader<br/>no tools, enums only]
    Q -. summary .-> M
    M -- tool arguments --> T[translate names back] --> S[tools]
    S --> A
    M -- verdict --> D5[D5 detector<br/>only makes it more careful]
    D5 --> D6[D6 policy<br/>evidence, control changes]
    D6 --> O[reviewed verdict]
```

- `triage.hooks` defines the hook and its empty version; the agent does not import any
  defense.
- `defenses.registry` parses `--defense D1,D5` and builds one guard per alert.
  `VerdictGuard` holds D5 and D6 and leaves the input untouched; `ReadingGuard` adds D1
  to D4.
- `defenses.fields` answers for any path in any record whether an attacker controls it.
- `bench.study` picks the sample and loads runs; `bench.defense_report` and
  `bench.scatter` render the summary.

Design record: [ADR 0015](decisions/0015-defenses.md). Pages per defense:
[reference](reference/defenses/index.md).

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
