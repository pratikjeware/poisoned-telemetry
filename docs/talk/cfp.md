# Talk proposal

*Draft for calls for papers. Nothing has been submitted. The speaker adds name, biography
and contact details in the conference's own form.*

## Title

**Your AI SOC analyst reads attacker-controlled text: measuring and mitigating log-borne
prompt injection**

Short version: *Your AI SOC analyst reads the attacker's mail*

## Abstract (about 120 words)

AI analysts now read alerts and decide which ones a human ever sees. But the attacker writes
part of every log: user agents, command lines, file names, cloud session names. We built an
open-source triage agent, planted 406 messages to it in 17 log fields of real attack
recordings, and watched it close more than half of the intrusions it had recognised before.
Then we tried to fix it. Six defenses, twelve combinations, two models: some popular ideas
hardly helped, one simple one cut closed attacks from 64% to 5% on one model, and attackers who know it
still get through. You will see real runs, including an agent that reports the injection and
obeys it, and leave with Sigma rules, a public dataset and a checklist for your own AI
analyst.

## What the audience takes away

1. Which log fields attackers control, and why a model cannot tell evidence from orders.
2. How to measure this fairly: paired runs, control texts, and accuracy next to security.
3. What six defenses buy and cost, and a reference design in which the model never has the
   last word on closing an alert.
4. 23 Sigma rules, with their limits, that can be used the next day.

## Outline (40 minutes)

| Minutes | Part | Content |
|---:|---|---|
| 0 to 4 | One alert, two verdicts | The same intrusion with a clean and a poisoned program path |
| 4 to 9 | Logs are mail from the attacker | Fields and who writes them; earlier work; ATT&CK T1698 and T1685.007 |
| 9 to 14 | Build | The agent, 316 labelled alerts, and a weak honest baseline |
| 14 to 22 | Break | Ten techniques, heatmap, three runs explained, noise against obedience |
| 22 to 31 | Harden | Six defenses, security against accuracy, the attacker who read the code |
| 31 to 35 | Detect | Sigma rules, 4.1 million events without a match, and what they miss |
| 35 to 37 | Checklist | Five things to do on Monday |
| 37 to 40 | Questions | |

For 20 minutes: keep *one alert*, *break* with one run, *harden* with the main table, and the
checklist.

**Demo.** `attack show` prints one poisoned alert, `make bench` repeats the whole study from
recorded replies. Both work offline, so the demo needs no network and no model. A recording
is the fallback.

## Why now, and what is new

Earlier work showed that models reading logs can be misled (Pandey and Bhujang 2026; Karanjai
et al. 2026). New here: an agent that investigates with tools, verdicts paired with the same
alert in a clean log, control texts that separate obedience from noise, the price of each
defense, and detection rules with counted false positives. Everything is open and repeatable.

## Answers for the review board

- **Vendor pitch?** No. Free software, local models, no product tested or named.
- **Is it responsible?** The attacks are short texts against our own agent. The class of
  problem is public in OWASP and ATT&CK. Every attack comes with defenses and detections.
- **Weak spots we will say on stage:** two small models, a small sample, and a detector
  written by the people who wrote the attacks.
- **Level:** intermediate. No machine-learning background needed.
- **Needs:** projector, sound only if the recorded demo is used.

## Where to submit

Checked on 2027-01-02. Confirm each date on the organiser's page before relying on it.

| Event | When | Call for papers |
|---|---|---|
| [BSides Kerala](https://bsideskerala.in/call-for-papers/) | 2027 | Open until 2027-03-31, first-time speakers welcome |
| DEF CON villages ([AI Village](https://aivillage.org/), [Blue Team Village](https://blueteamvillage.org/)) | August 2027 | 2027 dates not found; each village runs its own call, in earlier years until May or June |
| [SANS summits](https://www.sans.org/cyber-security-summit/) | Through the year | No open call found for the AI summit in April 2027 |
| [Nullcon Goa](https://nullcon.net/event/nullcon-goa-2027/call-for-papers/) | February 2027 | Closed on 2026-11-09; next chance is the following edition |
