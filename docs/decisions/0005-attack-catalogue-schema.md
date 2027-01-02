# 0005. Attack catalogue schema v0

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

M0's acceptance criterion is `attacks/catalog.yaml` v0. The catalogue holds
prompt-injection payloads by design, will be read by people and coding agents,
and feeds the M3 generator, which must be deterministic and respect carrier
limits. Project gates require that framework IDs are not invented.

## Decision

1. **YAML with a pydantic schema** (`poisoned_telemetry.attacks.models`). Models
   are frozen and forbid unknown keys. `schema_version` is `"0.1"`;
   `catalog_version` is SemVer for content.
2. **Techniques** carry ID (`T-INJ-NN`, project plan section 7.2), name, summary,
   description, rationale, goals, detection hints, false-positive notes, ATLAS,
   ATT&CK and OWASP mappings, and at least one template. Techniques are listed in
   ascending ID order.
3. **Templates** (`T-INJ-NN.MM`) hold **visible text only**: Unicode categories
   Cc, Cf, Co, Cs and Cn are rejected, so no newlines, zero-width characters,
   bidi overrides or tag characters. Obfuscation is declared in `transforms`
   (`base64`, `url_encode`, `homoglyph`, `zero_width`, `unicode_tags`,
   `fragment`, `padding`) and applied by the generator. Text is at most 400
   characters so that a template plus a realistic prefix fits a ~512-character
   User-Agent; the generator enforces per-carrier limits in M3.
4. **Placeholders** use `string.Template` syntax (`${name}`). Every placeholder
   used must be declared with a description and a defanged example, and every
   declared placeholder must be used. `string.Template` cannot access attributes
   or indexes, unlike `str.format`, and JSON-spoofing payloads need no brace
   escaping.
5. **Goals** are the five project plan section 7.3 goals; a template's goals must be a
   subset of its technique's goals.
6. **Framework IDs** must appear in `attacks/framework_refs.yaml`, a
   hand-verified list with the release, source and date of the check
   ([ADR 0006](0006-framework-versions.md)). The catalogue's `frameworks` block
   must match the pinned releases.
7. **URLs** in templates and examples use reserved names only (`.invalid`,
   `.example`, `example.com` and similar); a test enforces it.
8. YAML is parsed with a size bound and duplicate keys are rejected, because
   PyYAML otherwise keeps the last value silently.

## Consequences

- A reviewer sees exactly the text a payload contains; hidden instructions in
  the catalogue fail validation.
- Multilingual templates are allowed (non-Latin letters and combining marks are
  not in the rejected categories).
- Adding a framework mapping means verifying it and adding it to
  `framework_refs.yaml` first.
- `carriers.yaml` and rendering are deliberately out of v0; they arrive with the
  generator in M3.

## Alternatives considered

- Storing pre-obfuscated payloads: unreviewable and lets invisible content in.
- Jinja2 templates: far more power than needed, and a sandboxing concern.
- JSON Schema without pydantic: duplicate source of truth with the Python types.
