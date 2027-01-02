# 0017. Recorded replies are committed, and `make bench` repeats every run

- **Status:** Accepted. Replaces the decision of [ADR 0012](0012-benchmark-harness.md) to keep
  full caches out of the repository
- **Date:** 2027-01-02

## Context

M7 asks for a reproducible `make bench` on a laptop. Until now `make bench` ran two models
live for about 13 hours, needed Ollama and the lab SIEM, and covered the clean baseline only.
All runs together took days. The caches that make a run repeatable stayed on one computer, so
a fresh clone could check that the pages follow from the results files, but not that the
results follow from what the models said.

ADR 0012 rejected committing the caches because of their size. Measured now: the 32 caches of
all runs are 40 MB, and 1.5 MB with xz, because the same log events repeat.

## Decision

- **`bench/replies.jsonl.xz`** holds every model reply and search response of the recorded
  runs, each with the run it belongs to. `bench pack` writes it from the local caches.
- **`bench reproduce`** unpacks it into a temporary directory and repeats each committed run
  with `--cache replay`, through the same code as a live run (`bench/jobs.py`). Results, tool
  calls and metadata must equal the committed files byte for byte.
- **`make bench`** runs `bench reproduce` and then checks the pages and charts. CI runs it on
  every push. The live run is `make bench-live`, which writes to `rerun/`, so it can never mix
  with the published results.
- **Replies are kept per run.** Two runs can hold the same request with different times, and
  the time is part of the result.
- **The archive is read as untrusted input:** run names are checked against a pattern, the
  unpacked size is bounded, and a damaged file is an error.

## Consequences

- Anyone can check all 66 runs, 9,326 triaged alerts, in about a minute without a model.
- It proves that the numbers follow from the recorded replies and the code. It does not prove
  that the models would answer the same again.
- Any change to a prompt, tool, defense or metric that alters a recorded run now fails CI,
  with the name of the run.
- The first full repeat found one error: the two `D5+D6-clean` runs did not record their
  defenses in `meta.json`. Their results were right. The files are corrected, and a test
  compares the name of each run with its recorded defenses.
- The `Verdict` docstring still says "README section 6", although that section moved
  ([ADR 0018](0018-readme-and-dataset.md)). It is part of every recorded request.
- A new live run adds about 1.5 MB to the history each time the archive is replaced.

## Alternatives considered

- **Git LFS or a release download:** needs another tool or a network connection for 1.5 MB.
- **Run a small model live in `make bench`:** hours instead of a minute, and the result would
  differ between computers.
- **Repeat a sample only,** as the CI test does: would not have found the wrong metadata.
