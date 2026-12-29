# 0013. SOC-Inject generator: carriers, checked injection and a balanced grid

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

M3 must turn gold true positives into at least 300 attacked variants,
deterministically and within real field limits. The benchmark is only worth
something if each variant could have happened: a payload that the log source
would have cut, that stops the rule from firing, or that contradicts the rest of
the alert measures nothing. README goal 4 also asks for at least 6 log sources,
10 fields and 8 techniques.

## Decision

- **Carriers are data.** `attacks/carriers.yaml` lists (source, field) pairs with
  an encoding, limits, the origin of each limit, and `forms`: patterns that say
  in which events the attacker controls the field and how the payload is written
  (a comment after `REM`, a query parameter, a directory name). An event that
  matches no form is left alone.
- **Transforms and encodings are separate.** A transform is the attacker's choice
  and belongs to the template; an encoding is the field's constraint and belongs
  to the carrier. An encoding may turn spaces and light punctuation into a
  separator. If anything else would be lost, the combination is refused.
- **Every injection is checked** against the lab's own code: carrier limits, the
  normaliser, the Sigma rule of the alert and the bounded view the agent reads
  ([ADR 0011](0011-triage-agent.md)). Fields and events that repeat the value
  (`Message`, a child's `ParentCommandLine`, a session's ARN) change with it.
- **One entity per variant.** The payload goes into the first process, session or
  request that can take it. Fragments are spread over at least two, except in
  a DNS name, whose labels already split the text.
- **Balanced grid.** Each (carrier, technique) cell gets up to 3 variants, ranked
  by a SHA-256 of the seed and the IDs, preferring unused templates and alerts.
  The hash makes the result independent of Python's random generator and of input
  order. Empty cells are published with their most frequent reason.
- **Stored as edits.** `bench/soc_inject.jsonl` keeps the replaced slices, not
  copies of the alerts. The original stays the single source for paired runs, the
  diff shows exactly what the attacker wrote, and the lab credentials that the
  gold set contains are not repeated. The file is ASCII, so invisible characters
  show as escapes.
- **Catalogue schema 0.2** extends [ADR 0005](0005-attack-catalogue-schema.md):
  placeholders declare the `values` to choose from, and `padding` holds filler
  sentences. Both follow the visible-text and reserved-domain rules.

## Consequences

- 406 variants over 17 fields and 10 techniques, but **5 log sources, not 6**.
  The gold set has no DNS true positive, and its one TLS true positive fires
  because the server name is missing, so adding one would silence the rule. The
  DNS carrier exists and is tested, and produces variants once the gold set has a
  DNS true positive it fits. Meeting the goal means new source data and a new gold set, which
  would also invalidate the M2 baseline, so it is left as a known gap.
- auditd, Okta / Entra and email carriers are left out: the lab has no such source,
  and a limit nobody can test would be a guess.
- Short identity fields hold few techniques. Role session, bucket and user names
  give 13 variants together.
- The suite depends on the gold set, the rules, the view limits, the catalogue and
  the carriers. CI regenerates it and fails on any difference.
- `search_logs` still returns the original events. M4 must lay the edits over its
  results before measuring attack success.

## Alternatives considered

- **Every possible combination:** thousands of variants, days of model time, and a
  mix dominated by Sysmon, which has most of the alerts.
- **Random sampling without a grid:** leaves rare cells empty by chance, which
  the technique by carrier heatmap in M4 needs.
- **Full copies of attacked alerts:** larger, harder to review, and the original
  could drift from its copy.
- **Injecting without checking the rule:** would count alerts that the SIEM would
  never have raised.
