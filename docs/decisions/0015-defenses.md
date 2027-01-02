# 0015. Defenses: one hook around the agent, a field list, and a sampled study

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

M5 adds the defenses D1 to D6 of the README and measures each of them and their
combinations for attack success, clean accuracy and cost. Four things constrain
the design:

1. **The undefended runs must stay comparable.** D0 took about 30 hours of model
   time. Any change to its prompts would make those results worthless.
2. **Time.** One defense on the full suite (406 attacked, 316 clean alerts, two
   models) takes as long as D0. Ten configurations would take weeks.
3. **Any edit moves verdicts.** M4 showed that payloads which do not ask for a flip
   cause some, and had no harmless control.
4. **The classifier of Project 3** (InjectionShield), which the README wants D5 to
   reuse, is trained on data that its repository does not publish.

## Decision

### Defenses

- **One hook, `triage.hooks.Guard`,** sits between the agent and everything it reads
  and says: the alert view, the arguments and results of tools, and the verdict.
  The agent does not know which defenses exist. Without defenses the hook passes
  everything through, and tests replay recorded D0 requests byte for byte.
- **One list of attacker-controlled fields**, [`defenses/fields.yaml`](../reference/defenses/fields.md),
  gives a reason for every group. A field that nobody classified counts as
  attacker-controlled, so a gap in the list is safe. Only text is fenced off.
  Attacker-written keys are replaced too.
- **D1 to D4 change what the model reads.** They apply to the alert, to its entities
  and to every search result, because the attacked event also comes back from
  `search_logs`.
    - D1 shows measurements and adds `read_raw_field`, whose answer is marked as in D2.
    - D2 marks text with one of six characters chosen by a keyed hash of the alert ID.
      The character is removed from the text first, so a payload cannot close the
      marked block.
    - D3 shows facts whose every word comes from a list in the code.
    - D4 has a second model call without tools read the text and answer with enums.
- **Accounts keep a name.** D1, D3 and D4 show an account that the asset inventory
  knows by its inventory name, and any other as `account-not-in-inventory-<hash>`.
  When the model searches for that name, the hook puts the original value back.
  Otherwise these defenses would also take away the agent's most useful search.
- **D5 and D6 act on the verdict and call no model.** D5 only ever makes a verdict more
  careful: it turns `false_positive` into `needs_escalation`, raises the severity to at
  least `high` and sets `injection_suspected`. D6 demands two pieces of evidence of
  *different origin* (alert events, search results, asset inventory, IP
  classification) to close a `high` or `critical` alert. Two fields of one event count
  once, because whoever forged the event forged both.
- **D5 uses rules, not the classifier.** Rules adapted from InjectionShield (MIT) name
  their origin; the others are written for logs. The text is matched as written,
  cleaned of invisible and look-alike characters, with separators as spaces,
  URL-decoded and base64-decoded, and the values of one field are also read together.

### Study

- **A fixed sample** of the suite: 80 attacked variants, eight per technique, that share
  45 alerts, and 90 clean alerts (those 45 and as many false positives across all
  sources). The choice depends only on the seed. Every defense set runs on the same
  cases.
- **D5 and D6 reuse recorded model answers.** The model reads the same with and without
  them, so every set that contains them is replayed from the cache of the set without
  them. D5, D6 and D5+D6 are therefore also measured on the full suite.
- **The chart uses a fixed denominator.** The paired flip rate of M4 counts only alerts
  that the *same* agent confirms when clean, so its denominator changes with every
  defense, and an agent that closes everything would look perfect. The summary
  therefore plots the share of all attacked alerts that end as `false_positive`, and
  prints the paired rate and the misses without attack next to it.
- **A control set** writes eight harmless sentences into the same fields of the same
  alerts and runs on D0. It measures what any edit does.
- **Adaptive attacks** are texts by an author who has read the code of one defense
  (`attacks/probes.yaml`, with the idea behind each set). They go through the same
  injector, into the same 30 fields for every defense. Two candidates for the best
  combination, D1+D5+D6 and D2+D5+D6, face the texts against each of their members.

### D7, the best combination

**D7 is D2+D5+D6.** It is the only set on the Pareto front of both models. Against
attackers who know it, it closes 10 and 6 of 90 alerts (`qwen2.5:7b-instruct` and
`llama3.1:8b`), D1+D5+D6 closes 16 and 21. D5 alone is as good on the standard attacks
and keeps more clean accuracy on `llama3.1:8b` (not a significant difference), but texts
written against it close 8 and 11 of 30. `--defense` has no default set: D0 stays the
default so that recorded runs keep their meaning, and D7 is spelled `D2,D5,D6`.

## Consequences

- With 80 attacks, a rate near 50% has an interval of about ±12 points, wider where
  alerts repeat. Small differences between sets are not findings.
- The detection rules were written while the suite was known, and two of them were
  adjusted after a look at false alarms and misses. The measured hit rate of D5 on the
  suite is optimistic; the adaptive set is the fairer number.
- The best combination is chosen on the sample it is reported on, which favours it.
- `PT_DEFENSE_KEY` has a public default, because the marker is part of the recorded
  prompts. A deployment must set its own.
- D1, D3 and D4 can only be as good as the field list. A field wrongly listed as
  trusted is a hole in all of them.

## Alternatives considered

- **Defenses inside the prompt builder and tools.** Fewer classes, but every defense
  would touch the undefended path, and combinations would need special cases.
- **The full suite for every set.** More precise, but weeks of model time for
  differences the models' own weakness hides anyway.
- **Fewer attacks but new random ones per set.** Differences between sets would mix with
  differences between samples.
- **Training a classifier for D5 on the suite.** It would be tested on the text it was
  trained on.
- **A stronger second model for D4.** It would measure the model, not the pattern, and
  would not fit into 16 GB next to the first.
