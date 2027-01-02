# 0002. Python package layout

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

Project plan section 5 shows top-level directories such as `triage/`, `defenses/`,
`attacks/` and `bench/` that mix Python modules (`inject.py`, `run_bench.py`)
with reviewed data (`catalog.yaml`, `gold_alerts.jsonl`). Installing top-level
packages named `attacks` or `triage` would pollute the import namespace and
could shadow other packages; tests could also import the working tree instead
of the installed package and hide packaging errors.

## Decision

- All Python code lives in one importable package, `src/poisoned_telemetry/`,
  with one subpackage per README component (`attacks`, later `triage`,
  `defenses`, `bench`, `lab`).
- Data assets that people review and edit stay at the repository-root paths the
  README names: `attacks/catalog.yaml`, `attacks/carriers.yaml`,
  `bench/gold_alerts.jsonl`, `detections/`, `lab/datasets/manifest.yaml`.
- Scripts named in the README (`inject.py`, `run_bench.py`, `download.py`)
  become `poisoned-telemetry` CLI subcommands backed by package modules.
- project plan section 5 is updated to show this layout.

## Consequences

- One namespace, one `mypy --strict` target and one coverage target.
- The `src/` layout forces tests to run against the installed package.
- Data paths in the README stay valid; code paths change.

## Alternatives considered

- Top-level packages exactly as in the README: simplest mapping, but generic
  package names and mixed code/data directories.
- Data inside the package (`importlib.resources`): hides reviewed security
  content from people browsing the repository.
