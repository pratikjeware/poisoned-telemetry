# 0006. Framework versions for mappings

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

The README cites "OWASP LLM01" and "MITRE ATLAS" without versions, and plans for
M6 to propose "an ATT&CK-style technique description" for impairing AI-assisted
defenses via log injection. Checking the sources on 2026-12-05 found:

- **OWASP Top 10 for LLM Applications 2026** (August 2026) renumbered several
  entries relevant here (Excessive Agency is LLM03, Unbounded Consumption LLM06,
  Misinformation LLM07, Improper Output Handling LLM10). Prompt Injection stays
  LLM01.
- **MITRE ATLAS** data release 2026.07 (`dist/v6/ATLAS-2026.07.yaml`); the
  v5.6.0 `dist/ATLAS.yaml` is marked deprecated.
- **MITRE ATT&CK v20.1** contains **T1698 Indirect Prompt Injection** and
  **T1685.007 Impair Autonomous Defenses** (tactic Defense Impairment, TA0112),
  which is the technique the README intended to propose.

## Decision

- Pin mappings to ATLAS 2026.07, ATT&CK v20.1 and OWASP LLM 2026 in
  `attacks/framework_refs.yaml` and in the catalogue's `frameworks` block; the
  loader rejects a mismatch.
- Write OWASP IDs as `LLMNN:YYYY` (the convention of the 2025 edition) so the
  edition is explicit in every mapping.
- Change the M6 plan: map Sigma rules to T1685.007 and detection strategy
  DET0943 instead of proposing a new technique; contribute any gaps upstream.
  project plan section 9 (M6) is updated in the same change.

## Consequences

- Mapping updates are deliberate: bump the pinned version, re-verify the IDs,
  update both files, regenerate the reference pages.
- The OWASP ID format for the 2026 edition was taken from the 2025 convention;
  it was not confirmed from the 2026 PDF itself. If the official document uses
  a different suffix, update `framework_refs.yaml` and the catalogue together.

## Alternatives considered

- Unversioned IDs: ambiguous now that OWASP numbers moved between editions.
- Proposing a new ATT&CK-style technique (original plan): redundant with T1685.007.
