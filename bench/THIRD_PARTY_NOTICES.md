# Third-party notices for the gold alert set

`gold_alerts.jsonl` contains raw events copied from the datasets below, and
rule metadata from the SigmaHQ rules. See the [data card](../docs/data-card.md)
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
