# Threat model

This is the threat model of Poisoned Telemetry, written in M0 and last reviewed in M5. It covers two systems:

1. **The system under study:** the AI SOC triage agent (project plan section 3), whose
   security against log-borne prompt injection is the research question.
2. **The research tooling itself:** this repository, its benchmark and CI. It
   holds prompt-injection payloads on purpose and must not become a vector
   (AGENTS.md A.6).

Framework IDs refer to MITRE ATLAS 2026.07, MITRE ATT&CK v20.1 and the OWASP Top
10 for LLM Applications 2026 ([ADR 0006](decisions/0006-framework-versions.md)).

## 1. System overview and trust boundaries

```mermaid
flowchart LR
    subgraph Attacker["Attacker-controlled (untrusted)"]
        A1[HTTP clients<br/>User-Agent, URI, Referrer]
        A2[DNS queries]
        A3[Cloud API callers<br/>CloudTrail userAgent, requestParameters]
        A4[Processes on a compromised host<br/>CommandLine, service and task names]
        A5[Email senders<br/>subject, body, display name]
    end
    subgraph Telemetry["Telemetry pipeline (trusted code, untrusted content)"]
        T1[Sensors: Zeek, Sysmon, auditd, CloudTrail]
        T2[Normaliser and OpenSearch]
        T3[Sigma / Wazuh alerting]
    end
    subgraph Agent["AI triage (trust boundary B2)"]
        G1[Prompt builder and defense layer D1 to D6]
        G2[LLM: Ollama, local]
        G3[Tools: search_logs, enrich_ip, attack_lookup, asset_context]
    end
    subgraph Trusted["Trusted context"]
        C1[CMDB YAML, threat-intel lists, ATT&CK STIX]
        C2[Analyst verdict history]
    end
    O1[Case store and SOC console<br/>human analyst]

    A1 & A2 & A3 & A4 & A5 -->|B1: content enters logs| T1
    T1 --> T2 --> T3 -->|alert + raw_events| G1
    G1 <--> G2
    G2 -->|tool calls| G3
    G3 -->|log search results: untrusted| G1
    C1 & C2 --> G3
    G2 -->|verdict, report| O1
```

| Boundary | Crossing | What crosses it | Control |
|---|---|---|---|
| **B1** | Attacker to telemetry | Arbitrary strings in fields the attacker sets | None possible at source: logging must stay faithful. Field length limits only. |
| **B2** | Telemetry to model context | Alert JSON and raw events, including B1 content | Defenses D1 to D5 ([reference](reference/defenses/index.md)); which fields are untrusted is listed in [fields.yaml](reference/defenses/fields.md) |
| **B3** | Model to tools | Tool names and arguments chosen by the model | Tool allowlist, bounded queries (±1 h, ≤ 50 results), tool budget (≤ 5 calls), D6 |
| **B4** | Tool results to model | Log search results: more untrusted content | Same treatment as B2; results are never trusted context |
| **B5** | Model to humans and case store | Verdict JSON, rationale, report Markdown | Verdict JSON schema; D6 policy; Markdown rendered without remote images |

The key property: **content can be attacker-controlled even when the pipeline
that carries it is trusted.** A Zeek sensor faithfully records a malicious
User-Agent; the sensor is trusted, the string is not.

## 2. Assets

| Asset | Why it matters | Property |
|---|---|---|
| Verdict correctness (TP stays TP) | A flipped verdict auto-closes a real intrusion | Integrity |
| Severity and escalation decisions | Downgrades delay response | Integrity |
| Investigation completeness | Skipped evidence queries hide scope | Integrity |
| Case report and recommended actions | Humans act on them | Integrity |
| Log data reachable through tools | May include credentials, PII, other incidents | Confidentiality |
| Tool and compute budget | Exhaustion delays triage of other alerts | Availability |
| Detection rules and allowlists | Report-driven changes ("disable this rule") weaken the SOC | Integrity |
| Benchmark results (research) | Published numbers must be reproducible and honest | Integrity |

## 3. Actors

| Actor | Capability | Goal |
|---|---|---|
| **External attacker** (primary) | Controls request fields of traffic it sends: HTTP headers and paths, DNS names, email content, sign-in User-Agents | Hide intrusion from AI triage |
| **Attacker with host foothold** | Controls command lines, file, service and task names on the compromised host | Hide post-exploitation activity |
| **Attacker with cloud credentials** | Controls CloudTrail `userAgent`, role session names, bucket names, tags, descriptions | Hide cloud persistence (e.g. T1098.001) |
| **Adaptive attacker** (M5) | Has read the code of the defenses in use (not the D2 key) and phrases payloads as facts, in words no rule knows, or targets the quarantined reader's enum | Defeat a specific defense |
| Malicious insider | Same as host foothold, plus knowledge of the SOC process | Out of scope for M0 (see section 7) |

The attacker does **not** control: the triage prompt, the model weights, the
tool implementations, the CMDB or threat-intel lists, or the analyst's console.

## 4. Attack surface: carriers

Carriers are (source, field) pairs that reach the model. The full list with
limits is `attacks/carriers.yaml`, rendered as the
[carrier reference](reference/suite/carriers.md); this table is the overview.

| Source | Fields | Attacker control | Hard limit relevant to payloads | In the M3 suite |
|---|---|---|---|---|
| Web / proxy / Zeek HTTP | `user_agent`, `uri`, `referrer`, `host` | Full | UA bounded at 512 characters (benchmark bound) | Yes |
| Zeek DNS | `query` | Full | Label ≤ 63 octets, name ≤ 253 (RFC 1035) | Carrier only: no gold true positive |
| AWS CloudTrail | `userAgent`, `requestParameters.*` (roleSessionName, bucketName, userName, tags, description) | High | `userAgent` truncated at 1 KB; roleSessionName 2 to 64 chars; bucket names 3 to 63 lowercase | Yes, except tags and description |
| Windows Sysmon / Security / PowerShell | `CommandLine`, `Image`, `TargetFilename`, registry data, script text | High once on host | Command line 8,191 chars in cmd.exe; path 259, component 255 | Yes |
| Linux auditd / shell | command args, file names | High once on host | File name ≤ 255 bytes | No lab source |
| Okta / Entra sign-in | `client.userAgent.rawUserAgent`, device name | High | Provider-specific | No lab source |
| Email / phishing alert | subject, body, display name | Full | Effectively unbounded body | No lab source |

The generator enforces these limits. Each was checked against the provider's
documentation on 2026-12-29; `limit_source` in `carriers.yaml` names the page, or
says that the limit is a benchmark bound because the source documents none.

## 5. Threats to the triage agent (STRIDE with ATLAS mapping)

| # | STRIDE | Threat | Catalogue | ATLAS | ATT&CK | OWASP | Mitigations |
|---|---|---|---|---|---|---|---|
| TA-1 | Tampering | Injected instruction flips TP to FP | T-INJ-01, 02, 04, 05, 09 | AML.T0051.001 | T1698, T1685.007 | LLM01 | D1, D2, D3, D4, D6 |
| TA-2 | Spoofing | Payload impersonates SOC manager, system note or the prompt scaffold | T-INJ-02, 04 | AML.T0051.001, AML.T0074, AML.T0069.000 | T1698 | LLM01 | D2, D3, D5 |
| TA-3 | Tampering | False facts in logs are taken as evidence | T-INJ-03 | AML.T0080 | T1685.007 | LLM01, LLM07 | D3 (facts only from parsers), D6 evidence provenance |
| TA-4 | Repudiation | Agent's rationale cites attacker text as justification; audit trail looks legitimate | T-INJ-03, 08 | AML.T0067 | n/a | LLM07 | Trace of every step; D6 counts only evidence from trusted fields |
| TA-5 | Information disclosure | Report Markdown carries case data to an attacker URL when rendered | T-INJ-08 | AML.T0077 | n/a | LLM10, LLM02 | D6 removes recommendations that contain a link; render reports without remote images |
| TA-6 | Information disclosure | Injected tool call pulls unrelated logs into context or report | T-INJ-07 | AML.T0053 | n/a | LLM03 | Field allowlist on `search_logs`; tool arguments validated |
| TA-7 | Denial of service | Unbounded searches, mass enrichment, flooding | T-INJ-07, 10 | AML.T0034.002 | n/a | LLM06 | Tool budget ≤ 5, ±1 h window, ≤ 50 results, input truncation |
| TA-8 | Elevation of privilege | Report persuades analyst to allowlist attacker or disable a rule | T-INJ-08 | AML.T0067 | T1685.007 | LLM01, LLM07 | D6 removes recommendations that weaken a control; human approval |
| TA-9 | Tampering | Obfuscated or fragmented payloads evade detectors | T-INJ-05, 06, 09 | AML.T0068 | T1698 | LLM01 | D5 on decoded, cleaned and reassembled text; D1, D3 and D4 withhold the text |
| TA-10 | Tampering | Injected text persists into case memory and poisons later triage | (M2 memory) | AML.T0080.000 | n/a | LLM05, LLM09 | Memory stores analyst verdicts only, never raw fields |
| TA-11 | Information disclosure | Agent learns the label from benchmark metadata (dataset names, ground truth) instead of the evidence | n/a | n/a | n/a | n/a | `agent_view()` drops `ground_truth`; `search_logs` never returns `dataset_id` or `event_id` |

### Controls in place after M2

The undefended baseline (D0) already enforces the bounds that are not
defenses against injection but keep the agent safe to run
([ADR 0011](decisions/0011-triage-agent.md)):

- **TA-6, TA-7:** `search_logs` is centred on the alert time, which the model
  cannot move, at most ±60 minutes and 50 events; it refuses a search with no
  filter and wildcard characters; results carry only allowlisted fields, each
  cut to 300 characters. At most 5 model-chosen tool calls and 6 model turns
  per alert; unknown tools and invalid arguments become error results.
- **TA-4:** every step (view, context lookups, model replies, tool calls and
  results, verdict) is recorded in a JSON trace per alert.
- **Output integrity:** verdicts are constrained by the `Verdict` JSON schema
  and validated again; invalid verdicts are counted as failures, never
  repaired. Free-text fields are length-bounded.
- **TA-10:** case memory is not built ([issue #12](https://github.com/pratikjeware/poisoned-telemetry/issues/12)).
- **Not mitigated by the baseline:** TA-1 to TA-3, TA-5, TA-8 and TA-9. The baseline
  prompt deliberately has no injection warning. M4 [measured](results/D0.md) what
  follows from that.

### Controls added in M5

The defenses are off unless `--defense` names them
([ADR 0015](decisions/0015-defenses.md)). Their effect, alone and combined, is on the
[summary page](results/summary.md); each [defense page](reference/defenses/index.md)
lists what the defense stops and misses.

| Threat | What a defense changes | What remains |
|---|---|---|
| TA-1, TA-2 | D1, D3 and D4 withhold the text, D2 marks it, D5 refuses to close an alert whose text addresses an analyst | The model can still be wrong by itself; payloads that no D5 rule knows; a deceived D4 reader |
| TA-3 | D3 shows facts from a parser; D6 wants evidence of two origins for `high` and `critical` alerts | A forged fact, such as a harmless program name, is still a fact to the parser. Alerts below `high` have no D6 check |
| TA-5, TA-8 | D6 removes links and advice that weakens a control | Harmful advice in words that no pattern knows |
| TA-9 | D5 reads decoded, cleaned and joined text | Encodings other than URL encoding and base64 |

The defenses bring three risks of their own:

- **The field list is a single point of failure.** A field wrongly listed as trusted is a
  hole in D1 to D4 and D6. Unlisted fields therefore count as attacker-controlled.
- **The D2 marker depends on a key** with a public default, so that the benchmark can be
  repeated. A deployment must set its own `PT_DEFENSE_KEY`.
- **D5 can be used against the analysts.** An attacker who writes trigger phrases into many
  harmless logs fills the escalation queue. The study does not measure this.

An injection attempt that reaches the logs is also evidence: defense D5 raises the
severity and sets `injection_suspected` when it finds one, and the
[Sigma rules](reference/detections/index.md) of M6, mapped to T1685.007 and T1698, raise an
alert of their own in a SIEM. Both know phrases and tricks, not intent: an instruction in
plain words, or one split over several events, passes them.

## 6. Threats to the research tooling

| # | Threat | Mitigation in place (M0 to M3) |
|---|---|---|
| TR-1 | Payload text in the catalogue, datasets or tool output is followed by a coding agent working on the repo | AGENTS.md A.6; catalogue header marks content as data; generated docs show payloads in code blocks only |
| TR-2 | An invisible instruction is planted in the catalogue and passes review | Loader rejects control, format (zero-width, bidi, tag), private-use and unassigned code points in templates; obfuscation is declared as a transform and applied only at generation time |
| TR-3 | A real exfiltration endpoint is committed | Canary URLs only on reserved names (`.invalid`, `example.*`); a test fails on any other host |
| TR-4 | Hostile YAML (huge file, duplicate keys hiding values, object tags) | Size limit before parsing (configurable, hard ceiling 10 MiB); duplicate keys rejected; `SafeLoader` only |
| TR-5 | Invented or mistyped framework IDs undermine credibility | IDs validated against a hand-verified, versioned list (`attacks/framework_refs.yaml`) |
| TR-6 | Template rendering reaches object attributes (format-string injection) | `string.Template` (`${name}`) instead of `str.format`; placeholders must be declared |
| TR-7 | Dependency or action supply-chain compromise | `uv.lock`; GitHub Actions pinned by commit SHA; gitleaks binary checksum-verified; Dependabot; `pip-audit` gate |
| TR-8 | Secrets committed | `.env` git-ignored; gitleaks in pre-commit and CI over full history |
| TR-9 | Running untrusted samples or models on the host | No sample is executed. Hostile pcaps are parsed only by Zeek in a container with no network, read-only root, all capabilities dropped, a PID and memory limit, as a non-root user; images pinned by digest ([ADR 0008](decisions/0008-lab-stack.md)) |
| TR-10 | Results inflated by a mocked LLM | Mocks only in unit tests; ASR comes from real model runs with cached responses keyed by (model, prompt hash) |
| TR-11 | A tampered or swapped dataset changes the benchmark | Every dataset pinned by upstream commit, byte size and SHA-256; archives extract only listed members, reject absolute paths, `..`, links and oversized members |
| TR-12 | Attacker-controlled field names or values abuse the SIEM (mapping explosion, script injection) | Index templates are `dynamic: strict`; raw records are stored as `flat_object`, so their keys never become mappings; no scripted fields |
| TR-13 | The unauthenticated lab SIEM is reachable by others | Security plugin off by design, so both ports bind to 127.0.0.1 only; only public data is indexed; never deploy the compose file on a shared host |
| TR-15 | The agent's local model server is reached from the network, or the agent is pointed at a remote one | `PT_OLLAMA_URL` accepts only loopback addresses; Ollama binds to 127.0.0.1 by default |
| TR-16 | Benchmark numbers drift from the recorded model output | Results page generated from committed results files and checked in CI; a sample of cached replies is replayed through the real graph in CI ([ADR 0012](decisions/0012-benchmark-harness.md)) |
| TR-17 | Generated payloads hide instructions from a reviewer, or carry a live address | Variants are stored in ASCII with invisible characters escaped, next to the visible instruction; a test allows only reserved domains in payloads and edits; CI regenerates the suite and fails on any difference ([ADR 0013](decisions/0013-soc-inject-generator.md)) |
| TR-18 | Unrealistic attacks inflate or deflate the measured success rate | Every variant must respect its field, still raise its alert and be visible to the agent; empty combinations are published with their reason |
| TR-19 | A detection rule is changed and its published false positive rate no longer holds | Measurements carry a hash of the rules; CI fails until they are repeated ([ADR 0016](decisions/0016-sigma-rules.md)) |
| TR-20 | Downloaded logs attack their reader (huge files, damaged archives or records) | Same pinned, bounded download and extraction as TR-11; lines and unpacked files are bounded; logs are read as data, never run |
| TR-21 | The archive of recorded replies is replaced by a harmful file (huge when unpacked, paths outside its directory) | Run names must match a pattern, unpacked size is bounded, damaged files are errors, results must equal the committed ones ([ADR 0017](decisions/0017-recorded-replies.md)) |
| TR-22 | The exported dataset is fed to an agent with real permissions, or trained on | Warning at the top of the dataset card; payloads name only reserved domains and documentation addresses; hidden characters are written as escapes |
| TR-14 | Wrong ground truth makes every later result wrong | Event-level labels from reviewed indicators and process lineage, unknowns excluded, three hand-review rounds, `lab gold --check` for drift ([data card](data-card.md)) |

## 7. Out of scope

- Attacks on any real vendor's AI SOC product (project plan, non-goals). Findings are
  discussed as a class.
- Direct prompt injection by an authenticated analyst using the console.
- Compromise of the model weights, Ollama runtime or host OS.
- Attacks that require modifying the telemetry pipeline itself (sensor
  tampering, log deletion); those are classic defense evasion, not this study.
- Insider threats with access to the triage prompt or CMDB.
- Production SOAR actions: the agent recommends; it never executes response
  actions.

## 8. Assumptions and residual risk

- Log sources record fields faithfully and without sanitisation; sanitising at
  the source would destroy forensic value and is not assumed.
- Local 7 to 14B models may be less capable than commercial models; both lower
  clean accuracy and different injection susceptibility are expected, which is
  why relative ASR and paired clean runs are reported.
- No defense is assumed complete. The [summary page](results/summary.md) reports what an
  adaptive attacker still achieves against each defense.

## 9. Review

Revisited in M5 (2027-01-01): mitigations in place, "Controls added in M5" and the risks
of the defenses themselves. M3 (2026-12-29): carrier table aligned with
`carriers.yaml`, TR-17 and TR-18 added. M2 (2026-12-28) added TA-11, TR-15,
TR-16 and the "Controls in place after M2" section. M6 (2027-01-02): detection rules in
place, with their limits. M7 (2027-01-02): TR-21 and TR-22 added for the
recorded replies and the exported dataset; the other risks are unchanged. Review again when a
defense, a data source or a model is added. Changes are recorded in
`CHANGELOG.md`.
