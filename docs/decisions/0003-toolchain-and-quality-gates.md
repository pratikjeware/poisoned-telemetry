# 0003. Toolchain and quality gates

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

AGENTS.md A.3 and A.4 fix the language (Python 3.12), the package manager (uv)
and a list of gates. M0 must set them up as pre-commit hooks and CI before
feature work starts.

## Decision

| Concern | Tool (version locked in `uv.lock` unless noted) |
|---|---|
| Environments and lockfile | uv 0.11, `requires-python = "==3.12.*"` |
| Build backend | hatchling |
| Format and lint | ruff 0.17 with rule sets E, W, F, I, N, UP, B, A, C4, C90 (complexity ≤ 10), SIM, RUF, S, BLE, T20, PT, RET, ARG, PTH, ERA, PL (≤ 50 statements per function), TRY, D (Google docstrings) |
| Types | mypy 2.4 `--strict` with the pydantic plugin, over `src/` and `tests/` |
| Tests | pytest 9 with `--doctest-modules`, warnings as errors, strict markers |
| Coverage | pytest-cov 7, branch coverage, fail under 85% |
| Unused / missing dependencies | deptry 0.25 |
| Code security | bandit 1.9 (`-ll`), semgrep 1.188.0 with `p/python` (run through `uv tool run`, not a project dependency, because it pins its own dependency tree) |
| Dependency vulnerabilities | pip-audit 2.10 over the hashed `uv export` of every group |
| Secrets | gitleaks 8.30.1 (pre-commit hook pinned by SHA; CI downloads the release and verifies its SHA-256) |
| Docs | `mkdocs build --strict` ([ADR 0004](0004-documentation-tooling.md)) |
| Settings | pydantic-settings, env prefix `PT_`, optional `.env` |
| CLI | typer |

Configuration choices:

- `D203`/`D213` are ignored because they contradict `D211`/`D212`; ruff needs
  one of each pair and Google style uses `D212`.
- `TRY003` (long messages at raise sites) is ignored: AGENTS.md A.3 requires
  actionable messages naming the file and field, and per-message exception
  subclasses would not make them clearer. Each module still defines its own
  exception type.
- Tests may use `assert` (`S101`), literal expectations (`PLR2004`) and omit
  docstrings (`D`).
- GitHub Actions are pinned to full commit SHAs and run with
  `permissions: contents: read` and `persist-credentials: false`.
- `make check` runs every gate locally, in the same order as CI.

## Consequences

- One command (`make check`) reproduces CI.
- Semgrep's `p/python` registry pack needs network access to semgrep.dev. In an
  environment without it, the same rules can be run from a checkout of
  `semgrep/semgrep-rules` (`--config <checkout>/python`); CI uses the registry.
- Branch protection on `main` (PR + passing checks) is a repository setting the
  maintainer must enable; it cannot be committed.

## Alternatives considered

- pyright strict instead of mypy: comparable; mypy has a first-party pydantic plugin.
- Poetry or pip-tools: AGENTS.md mandates uv.
- osv-scanner: equivalent coverage for Python; pip-audit integrates with the uv export directly.
