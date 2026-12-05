# 0001. Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

AGENTS.md A.5 requires an Architecture Decision Record for every non-trivial
choice, and A.1 requires that deviations from the README design are proposed
before they are implemented. Decisions need a durable, reviewable home.

## Decision

Use lightweight ADRs in `docs/decisions/NNNN-title.md`, numbered sequentially,
each with Status, Date, Context, Decision, Consequences and Alternatives
considered. An ADR that changes the README design updates the README in the
same change. Accepted ADRs are not rewritten; a new ADR supersedes them.

## Consequences

- Reviewers can see why the code looks the way it does.
- Changes to the plan are visible in the docs site and in git history.

## Alternatives considered

- Decisions in PR descriptions only: not discoverable after merge.
- A single design document: harder to supersede one decision without rewriting others.
