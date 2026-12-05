# 0007. Licence

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

AGENTS.md A.5 requires a `LICENSE`; the README asks for a licence section but
does not name one. The project will publish code, a generated benchmark
(SOC-Inject) and documentation, and may be reused by vendors and researchers.

## Decision

License the repository under the **Apache License 2.0** (SPDX
`Apache-2.0`), with the copyright held by "the poisoned-telemetry contributors".
Third-party datasets are never redistributed; the benchmark ships generators and
scripts, and each dataset keeps its own licence (documented in the M1 data card).

## Consequences

- Permissive reuse with an explicit patent grant and attribution requirement.
- Contributions are accepted under the same licence (inbound = outbound,
  stated in `CONTRIBUTING.md`).

## Alternatives considered

- MIT: simpler but no patent grant.
- A copyleft licence: would discourage the vendor adoption the project wants.
