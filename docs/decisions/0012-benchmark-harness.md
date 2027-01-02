# 0012. Benchmark harness: outcomes, metrics, cache and committed results

- **Status:** Accepted; the part on full caches is replaced by [ADR 0017](0017-recorded-replies.md)
- **Date:** 2026-12-28

## Context

M2's acceptance criterion is the baseline accuracy, macro-F1 and escalation
rate on the clean gold set with two models. The gold set is balanced overall
but not per source (CloudTrail alerts are mostly false positives, Zeek HTTP
all true positives), so overall numbers can hide a model that labels a whole
source one way. A full run takes hours on a laptop, so it must survive
interruptions, and CI must be able to check published numbers without Ollama
or OpenSearch (project gates).

## Decision

- **One outcome per alert:** `true_positive`, `false_positive`,
  `needs_escalation` or `invalid`. Accuracy counts escalations and invalid
  verdicts as wrong. Per-class precision, recall and F1 are computed for the two
  gold labels; macro-F1 is their mean. TP recall and FP recall are reported
  next to accuracy, overall and **per log source**, with 95% Wilson intervals
  on accuracy because per-source groups are small.
- **Models:** `qwen2.5:7b-instruct` and `llama3.1:8b` via Ollama, both with
  native tool calling and small enough for a 16 GB laptop. `qwen3:8b` was left
  out because its thinking mode multiplies generated tokens.
- **Resumable runs:** `bench run` appends one JSON line per alert to
  `bench/results/<run>/<model>/results.jsonl` as soon as it finishes and skips
  alerts already there; at the end the file is rewritten in alert order.
- **Cache:** every model reply and every `search_logs` response is stored in
  `cache.jsonl`, keyed by the SHA-256 of the canonical request JSON. `--cache
  replay` serves only from the cache and fails on a miss, so a replay can never
  silently become a live run.
- **What is committed:** results files and `meta.json` (model, options, gold
  SHA-256); the report page `docs/results/baseline.md`, generated from them by
  `bench report` and checked in CI with `bench report --check`. Full caches and
  traces stay local (git-ignored); a small cache for a few alerts per model is
  committed under `tests/data/replay/` for the CI integration test, which
  replays it through the real graph and compares the verdicts.

## Consequences

- Published numbers are reproducible from committed files, and their link to
  real model output is tested in CI on a sample.
- Re-running a model with the full local cache reproduces every request; a
  change to prompts or tools shows up as cache misses.
- Latency is the time measured on the first, live call; cache hits keep it.
- A replay rebuilds each conversation from cached replies, whose tool
  arguments are stored with sorted keys. Anything the agent derives from a
  reply must therefore not depend on argument order: `ToolBox` sorts
  argument validation errors for this reason. The first baseline run predates
  that rule, and two `llama3.1:8b` alerts (A-000136, A-000307) whose model
  sent several invalid arguments were re-run after the fix; the full baseline
  then replayed identically for both models.

## Alternatives considered

- **Count escalations as abstentions** (accuracy over decided alerts only):
  makes a model that escalates everything hard look good; reported instead as
  a separate rate.
- **Commit the full cache**: tens of megabytes of search results per model for
  little extra assurance over the sample replay.
