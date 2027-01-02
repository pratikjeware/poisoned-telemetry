# 0018. README for readers, plan as a page, dataset as an export

- **Status:** Accepted
- **Date:** 2027-01-02

## Context

The README was the plan of the project: 600 lines of goals, schemas and tasks, followed by a
copy of AGENTS.md. M7 asks for a README that tells the story (build, break, harden). M7 also
asks to publish the SOC-Inject dataset. `bench/soc_inject.jsonl` stores edits to gold alerts,
which is good for review but useless without this package.

## Decision

- **The README is for a first visitor:** problem, results, diagram, quickstart, limits.
- **The plan moves to [Project plan](../project-plan.md)** with its section numbers, so "README
  section N" in older notes means section N there. Left out: the effort estimates, the
  copy of AGENTS.md, and the résumé texts with placeholder numbers.
- **`attack export` builds the dataset** from committed files: complete attacked alerts,
  the clean alerts, control and adaptive texts, a [card](https://github.com/pratikjeware/poisoned-telemetry/blob/main/attacks/dataset_card.md)
  with its warning, licences and checksums, as a directory and a `.tar.gz`. Equal inputs give
  equal bytes. The archive is made for a release and is not committed.
- **Only redistributable events are included.** They come from OTRF Security-Datasets (MIT)
  and splunk/attack_data (Apache-2.0). Logs without a licence, used in M6 to count false
  positives, appear as counts only.
- **Text is written as ASCII with escapes,** so hidden characters in the payloads can be seen
  and survive editors.

## Consequences

- AGENTS.md is unchanged. Its phrases "the plan in README" and "this README" are resolved by
  a sentence in the README's section on contributing.
- The dataset version equals the project version.

## Alternatives considered

- **Keep the plan in the README below the story:** the story would be the first 200 of 800
  lines.
- **Commit the exported files:** a second copy of the same data that can fall out of step.
- **Publish on a dataset hub:** useful for reach, but needs an account and a decision by the
  owner. The export can be uploaded as it is.
