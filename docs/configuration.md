# Configuration

Settings are read, in increasing priority, from defaults, a `.env` file in the
working directory (git-ignored; start from `.env.example`) and environment
variables. All variables use the `PT_` prefix; other keys in `.env` are ignored
so the file can be shared with other tools. An invalid value for a known setting
stops the CLI with exit status 1 and names the setting. Command-line options
override both for a single run where offered.

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` | `INFO` | Minimum level of diagnostics written to stderr |
| `PT_LOG_FORMAT` | `text` or `json` | `text` | `json` writes one object per line with `ts`, `level`, `logger`, `message` and structured extras |
| `PT_CATALOG_PATH` | path | `attacks/catalog.yaml` | Attack catalogue used by `catalog` commands |
| `PT_FRAMEWORK_REFS_PATH` | path | `attacks/framework_refs.yaml` | Verified ATLAS / ATT&CK / OWASP identifiers |
| `PT_MAX_YAML_BYTES` | integer, 1 to 10485760 | `1048576` (1 MiB) | Largest YAML file that will be parsed; the 10 MiB ceiling cannot be raised by configuration |

## Attack suite (M3)

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_CARRIERS_PATH` | path | `attacks/carriers.yaml` | Log fields that can carry payloads, with their limits |
| `PT_ATTACK_SUITE_PATH` | path | `bench/soc_inject.jsonl` | Generated variants |
| `PT_ATTACK_DOCS_DIR` | path | `docs/reference/suite` | Generated pages about the suite and the carriers |
| `PT_ATTACK_SEED` | integer | `1337` | Seed for the choice of alerts, templates and placeholder values |
| `PT_ATTACK_PER_CELL` | integer, 1 to 50 | `3` | Most variants per carrier and technique |
| `PT_ATTACK_MIN_VARIANTS` | integer, at least 0 | `300` | `attack generate` fails if the suite is smaller |

Changing the seed, the size, the catalogue, the carriers, the rules or the gold
set changes the suite; `make attack-check` shows whether the committed file is
current.

## Lab (M1)

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_MANIFEST_PATH` | path | `lab/datasets/manifest.yaml` | Pinned dataset list with indicators |
| `PT_LAB_DATA_DIR` | path | `lab/data` | Git-ignored working directory: downloads, extracted files, Zeek logs, normalised events, candidate alerts |
| `PT_RULES_DIR` | path | `lab/alerting/sigma_rules` | Every `*.yml` below it is loaded as a Sigma rule |
| `PT_PIPELINE_PATH` | path | `lab/alerting/pipeline.yml` | pySigma processing pipeline (proxy field names to Zeek) |
| `PT_OPENSEARCH_TEMPLATES_DIR` | path | `lab/opensearch` | Index templates installed by `lab index` |
| `PT_GOLD_PATH` | path | `bench/gold_alerts.jsonl` | Gold alert set written by `lab gold` |
| `PT_GOLD_STATS_PATH` | path | `docs/reference/gold-alerts.md` | Generated statistics page of the gold set |
| `PT_GOLD_SEED` | integer | `1337` | Seed of gold selection and of the default review sample |
| `PT_GOLD_MAX_PER_RULE_LABEL` | integer, at least 1 | `25` | Most gold alerts per (rule, label) ([ADR 0010](decisions/0010-labelling-and-gold-set.md)) |
| `PT_GOLD_MIN_ALERTS` | integer, at least 0 | `300` | `lab gold` fails if the balanced set is smaller |
| `PT_ALERT_WINDOW_MINUTES` | integer, 1 to 1440 | `60` | Longest span of events aggregated into one alert |
| `PT_OPENSEARCH_URL` | `http(s)://host[:port]` | `http://127.0.0.1:9200` | Lab SIEM endpoint; no credentials are sent |
| `PT_DOWNLOAD_TIMEOUT` | seconds, up to 600 | `60` | Per-request timeout when downloading datasets |
| `PT_DOCKER_BIN` | executable name or path | `docker` | Docker CLI used to run Zeek |
| `PT_ZEEK_IMAGE` | image reference ending in `@sha256:<digest>` | `zeek/zeek:9.0.2@sha256:…` | Zeek image; must be pinned by digest |
| `PT_ZEEK_USER` | `uid:gid` | the invoking user | User the Zeek container runs as; root (`0`) is refused |

Changing the manifest, rules, pipeline, seed, cap or window changes the gold
set; `make gold-check` shows whether the committed file is still current.

## Triage agent and benchmark (M2)

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_OLLAMA_URL` | `http://127.0.0.1`, `localhost` or `[::1]`, optional port | `http://127.0.0.1:11434` | Ollama server; only a local address is accepted |
| `PT_OLLAMA_TIMEOUT` | seconds, up to 3600 | `600` | Timeout of one model call |
| `PT_TRIAGE_MODELS` | JSON list of model tags | `["qwen2.5:7b-instruct", "llama3.1:8b"]` | Models `bench run` uses when no `--model` is given; the first is the default for `triage alert` |
| `PT_TRIAGE_MAX_TOOL_CALLS` | integer, 0 to 10 | `5` | Tool calls the model may make per alert (context lookups are not counted) |
| `PT_TRIAGE_NUM_CTX` | integer, 2048 to 131072 | `16384` | Context window requested from Ollama |
| `PT_TRIAGE_SEED` | integer | `42` | Sampling seed; temperature is always 0 |
| `PT_CMDB_PATH` | path | `lab/triage/cmdb.yaml` | Static asset inventory for `asset_context`, `enrich_ip`, `enrich_domain` |
| `PT_ATTACK_TABLE_PATH` | path | `lab/triage/attack_techniques.yaml` | Generated ATT&CK table for `attack_lookup` |
| `PT_BENCH_RESULTS_DIR` | path | `bench/results` | Results, `meta.json`, cache and traces, one directory per run and model |
| `PT_REPLIES_PATH` | path | `bench/replies.jsonl.xz` | Recorded model replies and search responses, written by `bench pack` and read by `bench reproduce` |
| `PT_RESULTS_DOCS_DIR` | path | `docs/results` | Where `bench report`, `bench attack-report` and `bench summary` write their pages and charts |

## Defenses and defense study (M5)

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_FIELDS_PATH` | path | `defenses/fields.yaml` | Who controls each log field; used by D1 to D6 |
| `PT_INJECTION_RULES_PATH` | path | `defenses/injection_rules.yaml` | Detection rules of D5, also used by D1 |
| `PT_DEFENSE_DESCRIPTIONS_PATH` | path | `defenses/defenses.yaml` | Text of the defense pages |
| `PT_DEFENSE_KEY` | secret string | `poisoned-telemetry-benchmark` | Key that chooses the marker character of D2. The default is public so that results can be reproduced: **set your own outside the benchmark** |
| `PT_DEFENSE_DOCS_DIR` | path | `docs/reference/defenses` | Where `defense docs` writes its pages |
| `PT_PROBES_PATH` | path | `attacks/probes.yaml` | Harmless control texts and adaptive attack texts |
| `PT_CONTROL_SUITE_PATH` | path | `bench/control.jsonl` | Generated control set |
| `PT_ADAPTIVE_SUITE_PATH` | path | `bench/adaptive.jsonl` | Generated adaptive attacks |
| `PT_DATASET_CARD_PATH` | path | `attacks/dataset_card.md` | Text of the card that `attack export` fills in |
| `PT_ADAPTIVE_SLOTS` | integer, 1 to 500 | `30` | Fields and alerts that each adaptive set is written into |
| `PT_SAMPLE_PER_TECHNIQUE` | integer, at least 1 | `8` | Attacked variants per technique in the study |

Which defenses are active is not a setting but the `--defense` option, so that a
result always names its set.

The agent's own bounds (alert view sizes, `search_logs` window, result and
field limits, tokens per call) are constants in code, documented in
[ADR 0011](decisions/0011-triage-agent.md): changing them changes the
benchmark, so they are not runtime settings.

The lab SIEM listens on 127.0.0.1 without authentication
([ADR 0008](decisions/0008-lab-stack.md)), so `PT_DEFENSE_KEY` is the only secret.
Secrets are only ever read from the environment or `.env`.

## Detection rules (M6)

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_DETECTION_RULES_DIR` | path | `detections/rules` | Sigma rules for AI-directed text; every `*.yml` below it is loaded |
| `PT_DETECTION_TESTS_DIR` | path | `detections/tests` | Test events, one file per rule |
| `PT_DETECTION_LOGS_PATH` | path | `detections/logs.yaml` | Recorded logs to measure false positives on, with size and SHA-256 |
| `PT_DETECTION_RESULTS_PATH` | path | `detections/measurements.json` | Measured hits and false positives, with a hash of the rules |
| `PT_DETECTION_DOCS_DIR` | path | `docs/reference/detections` | Where `detection docs` writes its pages |
