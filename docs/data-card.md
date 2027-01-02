# Data card: gold alert set (`bench/gold_alerts.jsonl`)

| | |
|---|---|
| **Version** | 1 (milestone M1, 2026-12-17) |
| **Size** | 316 alerts: 158 true positives (TP), 158 false positives (FP), aggregating 2,248 raw events |
| **Sources** | Sysmon, Windows Security, Windows PowerShell, AWS CloudTrail, Zeek (HTTP, DNS, TLS) |
| **Statistics** | [Gold alert statistics](reference/gold-alerts.md) (per source, level, dataset and rule; generated) |
| **Format** | JSON lines, one `Alert` (project plan section 6) per line |
| **Licence of the file** | Derived from the sources below; see [Licences](#licences) |
| **Intended use** | Benchmark for the triage agent: clean accuracy (M2) and, with poisoned copies, attack success (M3 onwards) |

## What an alert is

Each alert is one Sigma rule firing on one entity (host, else source IP, else
user) within 60 minutes, with up to five complete raw events, the rule (id,
title, level, ATT&CK techniques, author) and a `ground_truth` block. The triage
agent only ever receives `Alert.agent_view()`, which removes `ground_truth`:
the dataset name alone would give the answer away.

## Sources

72 public datasets, pinned by commit and SHA-256 in
[`lab/datasets/manifest.yaml`](https://github.com/pratikjeware/poisoned-telemetry/blob/main/lab/datasets/manifest.yaml):

| Upstream | Commit | Datasets | Gold alerts |
|---|---|---:|---:|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | `d9d40ef` | 51 Windows host recordings (Empire, Covenant), 5 packet captures (Zeek) | 233 |
| [splunk/attack_data](https://github.com/splunk/attack_data) | `282ddc7` | 16 AWS CloudTrail datasets | 83 |

Detection rules: 136 [SigmaHQ](https://github.com/SigmaHQ/sigma) rules at
commit `89d7fbe`, copied unmodified (selection criteria in
[their README](https://github.com/pratikjeware/poisoned-telemetry/blob/main/lab/alerting/sigma_rules/sigmahq/README.md)),
plus 6 Zeek rules written for this project. 98 rules appear in the gold set.

Packet captures are parsed by Zeek in a network-less, read-only, non-root
container ([ADR 0008](decisions/0008-lab-stack.md)); no sample is executed.

## Licences

| Component | Licence | Obligation met by |
|---|---|---|
| OTRF Security-Datasets | MIT | Attribution here and in the manifest |
| splunk/attack_data | Apache-2.0 | Attribution here and in the manifest; no changes to the upstream files (normalisation output is a derived work) |
| SigmaHQ rules | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | Rules kept verbatim with their `author`; upstream link and licence in the rules README; every alert keeps `rule.author` |
| Lab rules and code | Apache-2.0 (this repository) | |

The raw events are copied from the upstream datasets unchanged except that
Windows numeric fields stored as decimal strings become integers
([ADR 0009](decisions/0009-sigma-alerting.md)).

## Labelling method

Full rationale: [ADR 0010](decisions/0010-labelling-and-gold-set.md). In short,
events are labelled first and alerts take the label of their events:

| `ground_truth.method` | Meaning | Gold alerts |
|---|---|---:|
| `indicator` | The event matches an attack indicator from the upstream documentation (Empire launcher command line, C2 address, attacker task name, AWS attacker user ...) | 119 TP (+4 mixed with lineage) |
| `lineage` | The event comes from a descendant of an indicator-matched process (Sysmon process GUIDs; PowerShell and Security events joined by PID) | 35 TP (+4) |
| `benign-indicator` | The event matches a known-benign indicator (Okta SSO administrator roles, Splunk's own service role) | 65 FP |
| `background` | Background of a lab recording, from a process that acts for itself | 93 FP |

Events logged by processes that act for others (WMI and WinRM hosts,
`lsass.exe`, `services.exe`, `svchost.exe` in the Security log, the kernel,
exited processes, PowerShell hosted by `WmiPrvSE.exe`) are **unknown** unless an
indicator matches, and alerts made of unknown events never enter the gold set.

Selection: at most 25 alerts per (rule, label), chosen by a seeded hash; the
larger class is down-sampled to 50/50; seed 1337.

## Hand review

Three rounds of 60 alerts each (30 TP, 30 FP, stratified random sample), each
alert checked against its raw events and the upstream dataset description.

**The review was done by Claude (an AI assistant) working in this repository,
not by a human analyst.** The project owner has not yet re-checked it; treat
the numbers below as a machine review until they do.

| Round | Gold set reviewed | Agreement | Disagreements and fixes |
|---|---|---:|---|
| 1 | first build (326 alerts) | 57/60 (95.0%) | Task Scheduler writes for the attacker's tasks labelled background; the IKEEXT service running a hijacked DLL labelled background. Fixed: indicators for the task GUIDs, a loaded-module indicator now marks its host process, actions of shared services no longer mark the service |
| 2 | after round-1 fixes (316 alerts) | 59/60 (98.3%) | The 2023 NinjaCopy recording (PandaLab) used the Shire lab's indicators; its launcher's activity was background. Fixed: PandaLab launcher and C2 indicators |
| 3 | final (316 alerts) | **60/60 (100%)** | None |

Rounds 1 and 2 are kept for the record in `bench/review/round1_hand_review.csv`
and `round2_hand_review.csv`; their alert IDs refer to the superseded builds.
Round 3 is `bench/review/hand_review.csv` and is checked in CI against the
committed gold file. Before the review rounds, every FP candidate rule was
also audited by hand, which found and fixed 12 further mislabelled attacker
actions (e.g. an Empire agent started before the recording, Empire injected
into `notepad.exe`, a WMI persistence consumer).

A sample of 60 bounds the error rate only loosely: with 60/60 agreement, the
95% upper bound on the label error rate is about 5%.

## Known limitations and biases

- **Source imbalance.** AWS alerts are 18 TP to 65 FP; Windows Sysmon alerts
  104 TP to 71 FP; Zeek HTTP alerts are all TP and Zeek DNS all FP. A model can
  score above chance from the source alone. M2 reports accuracy per source.
- **Few rules dominate the FPs.** Three rules reach the per-rule cap on the FP
  side (AWS STS AssumeRole, AWS console login without MFA, scheduled task
  registry writes): 75 of 158 FPs.
- **Lab background is not an enterprise.** FPs come from Azure guest agents,
  Windows Update, Defender, DSC and SSO administrators in small labs; real
  environments have more varied benign noise.
- **Simulated attacks.** TPs come from Empire, Covenant, Metasploit and
  scripted AWS attacks run by dataset authors; most are Empire PowerShell.
- **Labels are about the event, not the rule.** An alert from a "critical"
  rule can be FP and an "informational" rule can be TP; this is intended.
- **Residual risk.** Lineage can miss attacker activity that leaves no process
  link (then it is unknown, not mislabelled) and can, in principle, mark a
  benign child of an attacker process as TP. A benign-looking event from an
  attacker-controlled process is labelled TP on purpose.
- **Time.** Recordings date from 2019 to 2023; techniques and Windows builds
  are not current.

## Reproducing

```bash
make lab-build    # download (about 40 MB), verify, Zeek, normalise, alert, select
make gold-check   # fails if the committed gold file or statistics page differ
```

Generation is deterministic: the same commits, manifest, rules and settings
give a byte-identical gold file.
