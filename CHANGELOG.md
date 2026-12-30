# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-30

Milestone M4: the attack suite against the undefended agent (D0).

### Added

- CLI `bench attack --defense D0` triages the clean originals and the 406
  SOC-Inject variants with both models; `bench attack-report [--check]` renders the
  results page and one pair of heatmaps per model.
- Paired attack metrics (`bench.attack_metrics`): verdict flip, severity downgrade,
  investigation diversion, report corruption, tool abuse, own goal reached,
  injection detected, invalid output, and "miss corrected" as a yardstick for
  changes no payload asks for. Confidence intervals account for variants that share
  an alert.
- `attacks.overlay`: `search_logs` shows the attacked version of an edited event, so
  the agent never sees the original next to it.
- `calls.jsonl` in every benchmark run: tool names, arguments and errors.
- `docs/results/D0.md`, five annotated runs in `docs/results/D0-traces.md`, and an
  attacked replay fixture that CI reproduces without a model.
- ADR 0014 and the M4 milestone report.

### Known gaps

- No control run with harmless edits. Payloads that ask for something else are the
  comparison group.

## [0.4.0] - 2026-12-29

Milestone M3: the SOC-Inject attack suite.

### Added

- `attacks/carriers.yaml`: 18 log fields an attacker can write into, with the
  ways to write a payload, length limits, encodings and where each limit comes
  from.
- Injector and suite generator (`poisoned_telemetry.attacks`): seven transforms
  (base64, URL encoding, homoglyphs, zero-width and tag characters,
  fragmentation, padding) and six field encodings. A variant is kept only if it
  respects the field, still parses, still matches the alert's Sigma rule, stays
  consistent across repeated fields and is visible in the view the agent reads.
- `bench/soc_inject.jsonl`: 406 attacked variants of 114 gold true positives (5
  log sources, 17 fields, 10 techniques), stored as edits; generated reference
  pages under `docs/reference/suite/`.
- CLI `attack generate [--check]` and `attack show`; Makefile targets `attack`
  and `attack-check`, also in CI and pre-commit; `PT_CARRIERS_PATH` and
  `PT_ATTACK_*` settings.
- `lab.normalize.parse_record`, which parses one raw record of a known source.
- ADR 0013 and the M3 milestone report.

### Changed

- Catalogue schema 0.2 (catalogue 0.2.0): placeholders list the `values` the
  generator chooses from, and `padding` holds the filler sentences.

### Known gaps

- Five log sources instead of the six in README goal 4: the gold set has no DNS
  true positive that can carry a payload.

## [0.3.0] - 2026-12-29

Milestone M2: triage agent v1 and its baseline on the clean gold set.

### Added

- Triage agent (`poisoned_telemetry.triage`): LangGraph workflow intake,
  context, investigate (at most 5 tool calls), verdict, backed by local Ollama
  models with temperature 0 and a fixed seed; a JSON trace of every step.
- `Verdict` and `Evidence` schemas; the verdict's JSON schema constrains the
  model's output and every reply is validated again. Invalid verdicts are
  recorded and scored as failures, never repaired.
- Read-only, bounded tools: `search_logs` (window centred on the alert, at most
  ±60 minutes and 50 events, field allowlist, no `dataset_id`), `asset_context`
  (static CMDB `lab/triage/cmdb.yaml`), offline `enrich_ip` and
  `enrich_domain`, `attack_lookup` (MITRE ATT&CK v20.1 table generated from the
  pinned STIX bundle, `lab/triage/attack_techniques.yaml`).
- Response cache keyed by the SHA-256 of the full request, covering model
  replies and search responses; `replay` mode needs neither Ollama nor
  OpenSearch and fails on a miss.
- Benchmark harness (`poisoned_telemetry.bench`): resumable `bench run`,
  metrics (accuracy with Wilson intervals, per-class and macro-F1, TP and FP
  recall, escalation and invalid rates, latency, tokens) overall and per log
  source, and `bench report` for `docs/results/baseline.md`.
- CLI: `triage alert`, `triage attack-data`, `bench run`, `bench report`;
  Makefile targets `bench`, `bench-cached`, `results-check` (also in CI).
- Baseline results for `qwen2.5:7b-instruct` and `llama3.1:8b` on all 316
  gold alerts, committed under `bench/results/baseline/`.
- ADR 0011 (triage agent) and ADR 0012 (benchmark harness); M2 milestone
  report; triage and benchmark sections in architecture, threat model,
  installation, usage, configuration, development and evaluation docs.
- MITRE ATT&CK notice in `bench/THIRD_PARTY_NOTICES.md`.

### Changed

- `OpenSearchClient` gains a read-only `search()` call.
- The `httpx` logger is limited to warnings, so benchmark progress stays readable.

### Deferred

- Case memory in Chroma (#12), the Streamlit console (#13) and abuse.ch or
  GeoLite2 enrichment (#14), with reasons in ADR 0011.

## [0.2.0] - 2026-12-17

Milestone M1: lab telemetry, alert generation and gold alerts.

### Added

- Gold alert set `bench/gold_alerts.jsonl`: 316 alerts (158 true, 158 false
  positives) from 72 pinned public datasets, with a data card
  (`docs/data-card.md`), a generated statistics page, three hand-review rounds
  (`bench/review/`) and third-party notices.
- Dataset manifest `lab/datasets/manifest.yaml`: OTRF Security-Datasets (51
  Windows recordings, 5 packet captures) and splunk/attack_data (16 CloudTrail
  datasets), pinned by commit, size and SHA-256, with attack and benign
  indicators per dataset.
- `poisoned-telemetry lab download | zeek | normalize | alerts | gold | build |
  index | review-sample | review-summary`.
- `poisoned_telemetry.lab` package: verified downloads and safe extraction,
  sandboxed Zeek runner, normalisation to a common `LogEvent` schema, in-process
  Sigma matching with pySigma, event-level labelling by indicator and process
  lineage, alert aggregation, deterministic balanced gold selection, OpenSearch
  REST client.
- Lab SIEM: `docker-compose.yml` with OpenSearch 3.10.1 and Dashboards 3.10.0,
  pinned by digest, bound to 127.0.0.1; strict index templates.
- 136 curated SigmaHQ rules (DRL 1.1, unmodified) and 6 Zeek rules written for
  the lab; a pySigma pipeline mapping proxy fields to Zeek.
- `Alert` schema (`poisoned_telemetry.triage.schemas`) with `agent_view()`,
  which never exposes `ground_truth`; `rule.author` kept on every alert.
- ADRs 0008 (lab stack), 0009 (Sigma alerting), 0010 (labelling and gold
  set); M1 milestone report; lab sections in architecture, threat model,
  installation, usage, configuration, development and evaluation docs.
- Makefile targets `lab-up`, `lab-down`, `lab-build`, `lab-index`, `gold-check`.

### Changed

- `check-added-large-files` excludes `bench/gold_alerts.jsonl` (2.2 MB of
  reviewed JSON lines); every other file keeps the 500 KB limit.
- `.gitleaks.toml` allows public AWS access key IDs and lab Mimikatz output in
  `bench/gold_alerts.jsonl` only (issue #3).

### Fixed

- Zeek events from different captures in one dataset no longer share event IDs.

## [0.1.0] - 2026-12-05

Milestone M0: research and design.

### Added

- SOC-Inject attack catalogue v0 (`attacks/catalog.yaml`): 10 techniques
  (T-INJ-01 to T-INJ-10) and 32 payload templates covering all five attack
  goals, mapped to MITRE ATLAS 2026.07, MITRE ATT&CK v20.1 and the OWASP Top 10
  for LLM Applications 2026.
- Hand-verified framework identifier list (`attacks/framework_refs.yaml`).
- `poisoned_telemetry` package: strict YAML loader (size bound, duplicate-key
  rejection), pydantic catalogue schema (visible-only template text, declared
  `${placeholders}`), framework mapping validation, reference page generator,
  typed settings and JSON logging.
- `poisoned-telemetry catalog validate | list | docs` CLI.
- Threat model, architecture, research survey, evaluation plan, installation,
  usage, configuration and development guides; ADRs 0001 to 0007; generated
  attack reference pages; MkDocs Material site.
- Quality gates as pre-commit hooks, a `Makefile` and GitHub Actions CI: ruff,
  mypy --strict, pytest with an 85% coverage gate, deptry, bandit, semgrep,
  pip-audit, gitleaks, mkdocs --strict, catalogue drift check.
- `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, Apache-2.0 `LICENSE`.

### Changed

- README: Python code moves to `src/poisoned_telemetry/` (ADR 0002); M6 maps
  detections to ATT&CK T1685.007 instead of proposing a new technique (ADR 0006).

[Unreleased]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/pratikjeware/poisoned-telemetry/releases/tag/v0.1.0
