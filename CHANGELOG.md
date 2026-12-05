# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/pratikjeware/poisoned-telemetry/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/pratikjeware/poisoned-telemetry/releases/tag/v0.1.0
