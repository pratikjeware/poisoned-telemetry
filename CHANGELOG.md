# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/pratikjeware/poisoned-telemetry/releases/tag/v0.1.0
