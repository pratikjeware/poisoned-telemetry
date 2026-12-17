# 0009. Sigma alerting in-process with pySigma

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

M1 must turn lab telemetry into alerts with Sigma rules. The alerts become the
benchmark, so generation must be deterministic, reproducible in CI and faithful
to Sigma's matching semantics (case-insensitive strings, modifiers, log source
routing).

## Decision

- **Matcher:** pySigma 2.4's in-process matcher (`sigma.matching.SigmaMatcher`),
  which compiles each rule into a Python predicate and evaluates regular
  expressions with RE2 (no catastrophic backtracking on attacker-controlled
  strings). `LabMatcher` wraps it, routes each event by every Sigma log source it
  belongs to (a Sysmon registry change is both `registry_event` and
  `registry_set`) and reports each rule at most once per event. Routing is
  memoised per log source through `get_matchers`, which pySigma documents as
  the extension point.
- **Typing:** pySigma compares numbers by type, so `EventID: 4688` never
  matches the string `"4688"` that some OTRF exports contain. Normalisation
  converts a fixed list of Windows numeric fields (`INTEGER_FIELDS`) from
  decimal strings to integers. Hex strings such as `0x1f4` are left alone. This
  is the only change made to a raw record.
- **Field mapping:** `lab/alerting/pipeline.yml` is a pySigma processing
  pipeline that maps the W3C names used by `category: proxy` rules (`c-uri`,
  `cs-host`, `c-useragent` ...) to Zeek's HTTP field names, so SigmaHQ proxy
  rules run on Zeek logs unchanged.
- **Rules:** `lab/alerting/sigma_rules/sigmahq/` holds a curated subset of
  SigmaHQ rules copied verbatim at commit `89d7fbe` (Detection Rule Licence 1.1,
  attribution in that folder's README). A rule is kept when it fires on the lab
  data. `lab/alerting/sigma_rules/lab/` holds six rules written for this project
  for Zeek DNS, HTTP and TLS logs, because SigmaHQ's Zeek rules barely fire on
  the OTRF captures. Correlation rules are refused (not needed in M1).

## Consequences

- Alert generation needs no SIEM and runs in CI.
- The OpenSearch copy of the alerts is for exploration only; the committed
  gold file is the source of truth.
- Upgrading pySigma or the SigmaHQ commit can change which events match;
  `poisoned-telemetry lab gold --check` detects any resulting drift.

## Alternatives considered

- **Convert rules to OpenSearch queries** (pySigma OpenSearch backend): needs
  the SIEM in CI, and backend conversions approximate some modifiers.
- **Chainsaw / Hayabusa / Zircolite:** Windows-EVTX-centric; they cover neither
  Zeek nor CloudTrail and would add a binary dependency.
- **Running all ~3,800 SigmaHQ rules:** slower and noisier, and a few rules fail
  to compile in strict mode; a curated, reviewable subset is easier to audit.
