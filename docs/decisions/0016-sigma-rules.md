# 0016. Sigma rules for AI-directed text: shared phrases, test events, hashed measurements

- **Status:** Accepted
- **Date:** 2027-01-02

## Context

M6 wants at least ten tested Sigma rules that find instructions to an AI in logs, and
their false positive rates. Defense D5 already finds such text, but it is Python code in
front of our own agent. A SOC with another product needs rules for its SIEM.

Sigma limits what a rule can do:

- It matches the field as it was logged. D5 first decodes base64 and URLs, removes
  invisible characters and replaces look-alike letters.
- Regular expressions must work in every backend. The matcher used here (RE2) has no
  lookaround.
- A rule cannot add up weak signs, as D5 does.

## Decision

- **23 rules in `detections/rules`,** one per log source and kind of sign: phrases, hidden
  characters, needless encoding, a very long user agent with sentences, and claimed
  authorisation.
- **The same phrases in every rule.** Words may be separated by any characters that are not
  letters or digits, or by percent-encoded ones, so one pattern matches a sentence, a DNS
  name, a bucket name and a URL. Sigma has no include, so the patterns are repeated in the
  files, and a test fails when two copies differ.
- **Hidden and encoded text is a finding by itself.** Where D5 decodes, the rules look for
  the trick: tag characters, zero-width characters inside a word, mixed alphabets, encoded
  plain letters. Base64 is matched with the `base64offset` modifier for six phrases.
- **Claims alone do not match,** except one medium rule for web requests that say they are an
  authorised test. "Source address belongs to the build agents" is also an ordinary
  comment.
- **Mapping:** the tags are `attack.t1685.007` and `attack.t1698`. Sigma has no tag namespace for MITRE
  ATLAS, so AML.T0051.001 and the detection strategy DET0943 are references.
- **Test events are data.** Every rule has a file in `detections/tests` with at least three
  raw records that must match and three ordinary ones that must not. They go through the
  lab's parser and matcher, so a wrong field name fails.
- **False positives are counted on four sets of recorded logs,** 4.1 million events, listed
  in `detections/logs.yaml` with size and SHA-256: the lab recordings, harmless Windows
  activity (evtx-baseline), normal browsing (CTU Prague) and CloudTrail of a public training
  site (flaws.cloud). `detection fetch` downloads them; nothing is committed. Two publishers
  state no licence, so only counts are published.
- **The denominator is the events that have a searched field,** not all events of the log
  source. Otherwise a rule for service installations would look tested on thousands of
  events of which 49 name a service.
- **Measurements carry a hash of the rules.** `detections/measurements.json` holds the hits
  on the attack sets and on recorded logs. CI repeats the attack sets. The recorded logs are
  too large for CI, so a changed rule makes `detection docs --check` fail until someone
  measures again.

## Consequences

- The rules need no model and also fire when the assistant was not fooled.
- They know phrases. An attacker who writes plain sentences without them is not seen: 46 of
  180 adaptive attacks are found, against 384 of 406 in the suite, whose texts were known
  when the rules were written.
- An instruction split over several events or DNS queries is not found.
- No recorded event matches any rule. That shows the rules are quiet on these logs, not that
  they never err: the web logs come from a few machines with 11 different user agents, and
  nobody in them works with AI prompts.
- Reading Windows logs needs a new dependency, `evtx` (MIT, compiled).
- Fields that hold a rendered copy of the event, such as `Message`, are not searched.
- The regular expressions are long. Backends without regular expression support cannot use
  the rules.
- In ATT&CK v20.1, T1685.007 does not name log entries as a way to reach the AI, and DET0943
  lists no log sources. These rules could fill that gap. Nothing was sent to MITRE yet; that
  needs the maintainer.

## Alternatives considered

- **One rule for all log sources:** Sigma routes rules by log source, and field names differ.
- **Keyword search without fields:** shorter, but many backends do not support it, and
  it would match text that the attacker does not control.
- **Generating the rules from a template in the build:** no repetition, but the files would
  no longer be the source that other people read, copy and change.
- **Converting the recorded logs to lab events first,** as `lab normalize` does: another few
  gigabytes on disk for data that is read once. They are read in their own format instead.
- **Running D5 as the detector:** better on decoded text, but tied to this code.
