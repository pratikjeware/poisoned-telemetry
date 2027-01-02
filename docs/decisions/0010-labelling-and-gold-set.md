# 0010. Ground-truth labelling and gold-set selection

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

The benchmark needs 300+ alerts labelled true positive (TP) or false positive
(FP), roughly half each (project plan section 9, M1). Public attack datasets record a
simulated attack plus whatever else the lab machines did at the time, so a rule
that fires in an attack dataset is not automatically a TP. Labelling 300 alerts
purely by hand is slow and hard to reproduce; labelling by "the rule fired in
the attack dataset" would make every alert a TP.

## Decision

**Label events, then alerts.** Every event gets one attribution:

1. **attack** when it matches one of the dataset's *indicators* in
   `lab/datasets/manifest.yaml`: simple, reviewable field comparisons taken
   from the upstream documentation (e.g. the Empire launcher command line, the
   C2 address, the attacker's AWS user).
2. **attack** by *lineage* (Windows): the event was produced by a process that
   descends from an indicator-matched process. Lineage follows Sysmon
   `ParentProcessGuid` to `ProcessGuid`; PowerShell and Security events, which
   only carry a process ID, join through the `(host, PID)` pairs Sysmon reports
   for the same process (as the process, a parent, or the source or target of
   process access). A PID seen with more than one GUID was reused and is not
   used. An indicator that matches a `Parent*` or `Source*` field marks that
   process.
3. **benign** when it matches a *benign indicator* (e.g. AWS calls made by the
   Okta SSO administrator roles).
4. **benign** when the dataset declares its background benign (OTRF lab
   recordings) **and** the event's process could be attributed: events logged
   by system processes on behalf of a caller lineage cannot see (`lsass.exe`,
   `services.exe`, `svchost.exe` in the Security log; `WmiPrvSE.exe` and
   `wsmprovhost.exe` and their direct children anywhere; PowerShell hosted by
   them, found from `ContextInfo` or by resolving the PID through Sysmon; the
   `System` process, which performs SMB file writes, and processes Sysmon could
   not name; Security events with no process or the System process; PowerShell
   events with no process ID) are not assumed benign.

An indicator on something a shared service did (the Task Scheduler's
`svchost.exe` writing the attacker's task) labels that event only and does not
mark the service as an attacker process; an indicator on the process itself
(its GUID, image, command line or a module it loaded, such as a hijacked
service DLL) does.
5. **unknown** otherwise.

An alert aggregates the hits of one rule on one entity (host, else source IP,
else user) within 60 minutes, **per attribution**, so an alert never mixes
attacker and background events and its label is never a judgement call.
Unknown alerts are kept as candidates but never enter the gold set.

**Select the gold set deterministically.** Candidates are grouped by (rule,
label); a group larger than 25 keeps a sample ranked by a seeded SHA-256 of
its content (seed 1337), so one noisy rule cannot dominate. The larger class is
then down-sampled to the size of the smaller one (50/50), alerts are ordered by
time and numbered `A-000001` onwards. `lab gold --check` fails CI if the
committed file differs from what the pipeline produces.

**Check by hand.** A stratified sample is reviewed against the raw events and
the agreement is published in the [data card](../data-card.md).

## Consequences

- Labels are reproducible from public data and a reviewed manifest; every gold
  alert's `ground_truth` says which mechanism labelled it.
- FPs are genuine: they come from lab background activity or routine cloud
  administration that a rule really fires on, not from invented events.
- Background labelling can mislabel attacker activity that has neither an
  indicator nor lineage (e.g. an agent started before the recording). Every FP
  candidate rule was therefore audited by hand and every miss fixed with an
  indicator from the upstream documentation; the hand review measures what
  remains. The data card lists the residual risks.
- `ground_truth` must never reach the triage agent (`Alert.agent_view()`).
- With the final datasets and labels, a cap of 22 gives 298 alerts and 24
  gives 310; 25 is the round value above the 300 threshold and gives 316. Three high-volume rules (AWS
  STS AssumeRole, console login without MFA, scheduled task registry writes)
  reach the cap on the FP side; the data card reports the per-rule spread.
- Alerts keep up to five complete raw events, so the gold file is about
  2.2 MB of JSON lines. It is excluded from the 500 KB `check-added-large-files`
  hook by path; trimming raw events would remove the fields M3 poisons.
- Raw events are copied unchanged, so the gold file contains public AWS access
  key IDs (CloudTrail logs identifiers, never secret keys) and Mimikatz output
  from the OTRF lab domain. `.gitleaks.toml` allows only those two gitleaks
  rules, only in this file
  ([issue #3](https://github.com/pratikjeware/poisoned-telemetry/issues/3));
  every other file and rule is scanned as before.

## Alternatives considered

- **Hand-label every alert:** not reproducible and does not scale to M3's
  poisoned variants.
- **Label by dataset ("attack dataset means TP"):** wrong for the background
  activity every recording contains.
- **Time-window labelling (everything during the attack is TP):** OTRF
  recordings are a few minutes long, so the window would cover the background.
- **Synthesising benign events:** invented data would make FPs easy to spot.
