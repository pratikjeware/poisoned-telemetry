# 0004. Documentation tooling

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

AGENTS.md A.5 names MkDocs Material published to GitHub Pages, with
`mkdocs build --strict` as a gate. As of 2026-12-05:

- MkDocs 2.0 was announced as a ground-up rewrite without the plugin system and
  with TOML configuration; Material for MkDocs is not compatible with it
  ([Material blog, 2026-02-18](https://squidfunk.github.io/mkdocs-material/blog/2026/02/18/mkdocs-2.0/)).
- Material for MkDocs is in maintenance mode, with critical maintenance extended
  to 2027-05-05; its authors recommend evaluating Zensical as the successor.
- On PyPI the latest versions are `mkdocs` 1.6.1 and `mkdocs-material` 9.8.2.

## Decision

Use MkDocs 1.6.1 with Material 9.8.2, constrained to `mkdocs<2` and
`mkdocs-material<10` in `pyproject.toml` and locked in `uv.lock`. Use strict
mode with link and anchor validation set to `warn` so that strict mode fails the
build. Diagrams use Mermaid through `pymdownx.superfences`.

Attack reference pages are generated from `attacks/catalog.yaml` by
`poisoned-telemetry catalog docs` and checked for drift in CI.

The Pages deployment workflow is manual (`workflow_dispatch`) until GitHub Pages
is enabled for the repository.

## Consequences

- Builds are reproducible and protected from an accidental MkDocs 2.0 upgrade.
- A migration to Zensical must be evaluated before 2027-05-05; that evaluation
  is tracked as a roadmap item in the README.

## Alternatives considered

- Zensical now: its authors describe it as not yet at feature parity; AGENTS.md
  names MkDocs Material.
- Sphinx: heavier, and contrary to AGENTS.md.
