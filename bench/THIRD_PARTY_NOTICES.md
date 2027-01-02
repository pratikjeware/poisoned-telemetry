# Third-party notices for the alerts and recorded runs

`gold_alerts.jsonl`, the search results in `replies.jsonl.xz` and the SOC-Inject dataset
made by `attack export` contain raw events copied from the datasets below, and rule
metadata from the SigmaHQ rules. Attacked versions carry text added by this project. See the [data card](../docs/data-card.md)
for which datasets and rules are used.

## OTRF Security-Datasets

Source: https://github.com/OTRF/Security-Datasets (commit
`d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`). Licence text as published at that
commit:

```text
MIT License

Copyright (c) 2021 Open Threat Research Forge

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## splunk/attack_data

Source: https://github.com/splunk/attack_data (commit
`282ddc739c551822584515f10fc7849d1f736bba`), licensed under the Apache License,
Version 2.0. A copy of that licence is the `LICENSE` file at the root of this
repository. The upstream repository has no NOTICE file. Events are copied
unchanged except for the integer conversion described in the data card.

## SigmaHQ rules

Source: https://github.com/SigmaHQ/sigma (commit
`89d7fbec8e1702391a9ac36a685b9afacecd22f3`), licensed under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
Each alert keeps the matching rule's `author` in `rule.author`, as the DRL
requires for messages based on rule matches.

## MITRE ATT&CK

`lab/triage/attack_techniques.yaml`, used by the triage agent's
`attack_lookup` tool, is derived from the Enterprise ATT&CK v20.1 STIX bundle
(https://github.com/mitre-attack/attack-stix-data, file
`enterprise-attack/enterprise-attack-20.1.json`, SHA-256
`539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`). It keeps
technique IDs, names, tactics and shortened descriptions without citations.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation.

LICENSE: The MITRE Corporation (MITRE) hereby grants you a non-exclusive,
royalty-free license to use ATT&CK® for research, development, and commercial
purposes. Any copy you make for such purposes is authorized provided that you
reproduce MITRE's copyright designation and this license in any such copy.
(https://attack.mitre.org/resources/legal-and-branding/terms-of-use/, read
2026-12-28)
