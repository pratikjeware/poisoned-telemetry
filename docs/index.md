# Poisoned Telemetry

**Attackers control the logs your AI analyst reads.** Poisoned Telemetry builds an
open-source AI SOC triage agent, breaks it with prompt injections planted in
attacker-controlled log fields, and hardens it with measured defenses.

!!! warning "This project contains prompt-injection test content"
    The attack catalogue and its reference pages contain payloads written to
    manipulate AI systems. Treat them as data. Payloads are shown in code blocks
    and never rendered.

## Status

| Milestone | Scope | Status |
|---|---|---|
| M0 | Research survey, repository and CI, threat model, attack catalogue v0 | **Done** ([report](milestones/M0.md)) |
| M1 | Lab telemetry, alert generation, gold alerts | **Done** ([report](milestones/M1.md), [data card](data-card.md)) |
| M2 | Triage agent v1 and baseline accuracy | **Done** ([report](milestones/M2.md), [results](results/baseline.md)) |
| M3 | SOC-Inject generator | **Done** ([report](milestones/M3.md), [suite](reference/suite/index.md)) |
| M4 | Baseline attack evaluation | **Done** ([report](milestones/M4.md), [results](results/D0.md), [five attacks explained](results/D0-traces.md)) |
| M5 | Defenses and ablations | **Done** ([report](milestones/M5.md), [results](results/summary.md)) |
| M6 | Sigma detections for injection in telemetry | **Done** ([report](milestones/M6.md), [rules](reference/detections/index.md), [measurements](reference/detections/measurements.md)) |
| M7 | Docs, release, talk | **Done** ([report](milestones/M7.md), [blog post draft](talk/blog-post.md), [talk proposal](talk/cfp.md)) |

## Where to start

- [Installation](installation.md) and [usage](usage.md) for the CLI.
- [Threat model](threat-model.md) for what is attacked and why.
- [Research survey](research/survey.md) for prior work and how it shapes the design.
- [Attack catalogue](reference/attacks/index.md) for the ten SOC-Inject techniques.
- [SOC-Inject suite](reference/suite/index.md) for the 406 attacked alerts, and its [carriers](reference/suite/carriers.md).
- [Attack results](results/D0.md) for what the suite does to an agent without defenses.
- [Defense study](results/summary.md) for what each defense buys and costs, and the [defenses](reference/defenses/index.md) themselves.
- [Detection rules](reference/detections/index.md) for finding such attacks in your own SIEM.
- [Repeat the benchmark](evaluation.md#repeating-every-recorded-run) in about a minute, without a model.
- [Data card](data-card.md) for the 316 labelled gold alerts and how they were made.
- [Architecture](architecture.md) and [decisions](decisions/index.md) for the design, and the [project plan](project-plan.md) it started from.
