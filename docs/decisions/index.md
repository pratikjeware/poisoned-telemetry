# Architecture decision records

Every non-trivial choice (library, algorithm, threshold, trade-off) is recorded
here, following [ADR 0001](0001-record-architecture-decisions.md). Records are
immutable once accepted; a later ADR supersedes an earlier one.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-package-layout.md) | Python package layout | Accepted |
| [0003](0003-toolchain-and-quality-gates.md) | Toolchain and quality gates | Accepted |
| [0004](0004-documentation-tooling.md) | Documentation tooling | Accepted |
| [0005](0005-attack-catalogue-schema.md) | Attack catalogue schema v0 | Accepted |
| [0006](0006-framework-versions.md) | Framework versions for mappings | Accepted |
| [0007](0007-licence.md) | Licence | Accepted |
| [0008](0008-lab-stack.md) | Lab stack: OpenSearch, Zeek sandbox, REST client | Accepted |
| [0009](0009-sigma-alerting.md) | Sigma alerting in-process with pySigma | Accepted |
| [0010](0010-labelling-and-gold-set.md) | Ground-truth labelling and gold-set selection | Accepted |
| [0011](0011-triage-agent.md) | Triage agent: LangGraph workflow, Ollama client and bounded tools | Accepted |
| [0012](0012-benchmark-harness.md) | Benchmark harness: outcomes, metrics, cache and committed results | Accepted |
| [0013](0013-soc-inject-generator.md) | SOC-Inject generator: carriers, checked injection and a balanced grid | Accepted |
| [0014](0014-attack-evaluation.md) | Attack evaluation: attacked search results, paired metrics and intervals over alerts | Accepted |
| [0015](0015-defenses.md) | Defenses: one hook around the agent, a field list, and a sampled study | Accepted |
| [0016](0016-sigma-rules.md) | Sigma rules for AI-directed text: shared phrases, test events, hashed measurements | Accepted |
| [0017](0017-recorded-replies.md) | Recorded replies are committed, and `make bench` repeats every run | Accepted |
| [0018](0018-readme-and-dataset.md) | README for readers, plan as a page, dataset as an export | Accepted |

To add one, copy the structure of an existing record (Context, Decision,
Consequences, Alternatives considered), number it sequentially and add it to
this table and to `mkdocs.yml`.
