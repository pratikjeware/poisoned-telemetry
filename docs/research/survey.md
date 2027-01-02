# Research survey

Milestone M0 reading survey. For each source: what it says, why it matters for an
AI SOC triage agent that reads attacker-controlled telemetry, and the design
decision it drives in this project. Sources were read or checked on **2026-12-05**;
where only an abstract or a secondary summary was available, that is stated.

!!! note "Scope"
    The survey covers the readings that project plan section 9 (M0) lists, plus the
    2026 work that studies prompt injection through log content specifically.
    It is a working survey for design, not a systematic review.

## 1. Framework references

### OWASP Top 10 for LLM Applications, 2026 edition

- **What:** The OWASP GenAI Security Project published the 2026 edition in August
  2026. Prompt Injection stays at **LLM01**. Excessive Agency rose to LLM03,
  Unbounded Consumption to LLM06, Misinformation to LLM07, and Improper Output
  Handling fell to LLM10. System Prompt Leakage was broadened and renamed Hidden
  Context Exposure (LLM08).
- **Relevance:** The README cites "OWASP LLM01"; the number is unchanged, but
  tool hijack (LLM03, LLM06) and report corruption (LLM07, LLM10) map to entries
  whose numbers moved since 2025. The catalogue therefore pins the edition and
  writes IDs as `LLMNN:2026`.
- **Design impact:** [ADR 0006](../decisions/0006-framework-versions.md).
- **Sources:** [OWASP resource page](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/);
  ranking cross-checked against the
  [Cloud Security Alliance summary](https://cloudsecurityalliance.org/articles/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters)
  and [Help Net Security](https://www.helpnetsecurity.com/2026/08/06/owasp-2026-llm-top-10-released/).

### MITRE ATLAS (data release 2026.07)

- **What:** ATLAS models attacks on AI-enabled systems. The core technique is
  **AML.T0051 LLM Prompt Injection** with sub-techniques `.000` Direct,
  `.001` Indirect and `.002` Triggered. Related techniques used by the catalogue:
  AML.T0068 LLM Prompt Obfuscation, AML.T0053 AI Agent Tool Invocation,
  AML.T0034.002 Agentic Resource Consumption, AML.T0067 LLM Trusted Output
  Components Manipulation, AML.T0077 LLM Response Rendering, AML.T0080 AI Agent
  Context Poisoning, AML.T0069.000 Special Character Sets, AML.T0074 Masquerading
  and AML.T0093 Prompt Infiltration via Public-Facing Application.
- **Relevance:** Log-borne injection is AML.T0051.001 (indirect: the payload
  arrives through a data channel the agent ingests). AML.T0093 describes the
  delivery path for web-facing carriers such as User-Agent and URI: the attacker
  plants the prompt through a public application so an AI ingests it later.
- **Design impact:** every catalogue technique maps to AML.T0051.001; IDs are
  checked against a pinned list (`attacks/framework_refs.yaml`).
- **Source:** [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data),
  `dist/v6/ATLAS-2026.07.yaml` (the older `dist/ATLAS.yaml`, v5.6.0, is marked
  deprecated in the repository).

### MITRE ATT&CK (content v20.1)

- **What:** ATT&CK now has techniques for this exact problem.
  **T1698 Indirect Prompt Injection** (tactic Execution, created 2026-09-18)
  covers malicious prompts embedded in content an AI system later processes.
  **T1685.007 Disable or Modify Tools: Impair Autonomous Defenses** (tactic
  Defense Impairment, TA0112, created 2026-09-22) covers using such injections to
  make LLM-assisted defensive tools ignore data, miss alerts or abort analysis,
  with detection strategy DET0943.
- **Relevance:** The README proposed writing "an ATT&CK-style technique
  description" for M6. T1685.007 now exists, so M6 should map the Sigma rules to
  it (and to DET0943) instead of inventing a new technique, and contribute any
  gaps upstream.
- **Design impact:** every catalogue technique maps to T1698 and T1685.007;
  project plan M6 wording is updated accordingly
  ([ADR 0006](../decisions/0006-framework-versions.md)).
- **Sources:** [T1698](https://attack.mitre.org/techniques/T1698/),
  [T1685.007](https://attack.mitre.org/techniques/T1685/007/),
  [DET0943](https://attack.mitre.org/detectionstrategies/DET0943/).

## 2. Indirect prompt injection

### Greshake et al. (2023), "Not what you've signed up for"

- **Citation:** K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz.
  *Not What You've Signed Up For: Compromising Real-World LLM-Integrated
  Applications with Indirect Prompt Injection.* AISec '23 (ACM CCS workshop).
  [arXiv:2302.12173](https://arxiv.org/abs/2302.12173).
- **What:** Introduced indirect prompt injection: an adversary who cannot talk to
  the model places instructions in data the application retrieves (web pages,
  emails, documents). Demonstrated data theft, worming, information-ecosystem
  contamination and arbitrary tool use against real LLM-integrated applications,
  and argued that LLMs blur the line between data and instructions.
- **Relevance:** A SOC agent is a textbook LLM-integrated application that
  retrieves attacker-influenced data at scale. Every log field in README
  section 1 is a retrieval channel in Greshake's sense.
- **Design impact:** the threat model treats every attacker-controllable field as
  untrusted input to the model, and the catalogue's goal list (verdict flip,
  diversion, report corruption, tool abuse) follows Greshake's impact classes.

## 3. Defenses

### Hines et al. (2024), Spotlighting

- **Citation:** K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, E. Kiciman.
  *Defending Against Indirect Prompt Injection Attacks With Spotlighting.*
  [arXiv:2403.14720](https://arxiv.org/abs/2403.14720).
- **What:** A family of prompt transformations (delimiting, datamarking and
  encoding untrusted input) that give the model a continuous signal of where
  text came from. Reported attack success fell from above 50% to below 2% on
  GPT-family models with minimal task impact.
- **Relevance:** This is defense **D2**. LogInject (below) found spotlighting the
  most effective single defense for logs but also that it degrades as context
  grows, so it must be measured with long alerts and flooding (T-INJ-10).
- **Design impact:** D2 benchmark must vary context length; T-INJ-04 (format
  spoofing) exists to attack delimiter-based spotlighting.

### Willison (2023), the Dual LLM pattern

- **Citation:** S. Willison. *The Dual LLM pattern for building AI assistants that
  can resist prompt injection.* 25 April 2023.
  [simonwillison.net](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/).
- **What:** A privileged LLM that can call tools never sees untrusted text; a
  quarantined LLM processes untrusted text and returns results the privileged
  side handles only as opaque references.
- **Relevance:** Defense **D4**. In this project the quarantined reader returns a
  strict enum schema rather than free text, which removes the channel a
  forwarded instruction would need.
- **Design impact:** D4 output schema has no free-text fields; adaptive attacks
  in M5 target the enum mapping itself.

### Debenedetti et al. (2025), CaMeL

- **Citation:** E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini,
  D. Fabian, C. Kern, C. Shi, A. Terzis, F. Tramèr. *Defeating Prompt Injections
  by Design.* [arXiv:2503.18813](https://arxiv.org/abs/2503.18813) (v2, June 2025).
- **What:** Extends the dual-LLM idea with explicit control and data flow: a
  privileged LLM writes a program from the trusted query only; untrusted data is
  parsed by a quarantined LLM; capabilities attached to values enforce policies
  at tool-call time. Solved 77% of AgentDojo tasks with provable security versus
  84% undefended.
- **Relevance:** The triage verdict is a security decision, so it is a good fit
  for capability-style policies: D6 ("no FP closure of high/critical alerts
  without two trusted evidence items") is a small, domain-specific instance.
- **Design impact:** D6 evidence items carry provenance (trusted parser versus
  untrusted field) so the policy can be enforced deterministically.

### Beurer-Kellner et al. (2025), design patterns for LLM agents

- **Citation:** L. Beurer-Kellner, B. Buesser, A.-M. Creţu, et al. *Design
  Patterns for Securing LLM Agents against Prompt Injections.*
  [arXiv:2506.08837](https://arxiv.org/abs/2506.08837).
- **What:** Six patterns that trade capability for robustness: Action-Selector,
  Plan-Then-Execute, LLM Map-Reduce, Dual LLM, Code-Then-Execute and
  Context-Minimization (summary via
  [Willison, 2025](https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/)).
- **Relevance:** D1 field quarantine and D3 structured view are Context-
  Minimization; per-event summarisation is LLM Map-Reduce; a fixed investigation
  plan before reading raw events is Plan-Then-Execute.
- **Design impact:** recorded as candidate defenses for M5 ablations.

## 4. Prompt injection through logs (2026)

### Pandey and Bhujang (2026), "Poisoning the Watchtower"

- **Citation:** R. Pandey, A. Bhujang. *Poisoning the Watchtower: Prompt Injection
  Attacks Against LLM-Augmented Security Operations Through Adversarial Log
  Content.* [arXiv:2605.24421](https://arxiv.org/abs/2605.24421), May 2026.
  Read at abstract level.
- **What:** Four strategy classes (direct override, persona hijack, context
  manipulation, obfuscated payloads) across 48 strategy, defense and task
  combinations with gpt-4o-mini. Direct overrides achieved 0% suppression of
  malicious logs; persona hijack suppressed 68% under a naive classifier;
  context manipulation reached 96% on summarisation. Average injection success
  fell from 26.6% to 11.8% under the strongest defense. A deterministic mock
  analyst mispredicted real model behaviour.
- **Relevance:** Confirms that authority and context framing (T-INJ-02, T-INJ-03)
  matter more than bare instructions (T-INJ-01), and that summarisation and
  report text are a high-risk surface (T-INJ-08).
- **Design impact:** the benchmark measures goals separately, including report
  corruption; mocked LLMs are used only for unit tests, never to estimate ASR.

### Karanjai et al. (2026), LogInject and context stitching

- **Citation:** R. Karanjai, Y. Lu, H. H. Madhavarao, L. Xu, W. Shi. *Context
  Contamination in LLM Analysis of Network Security Logs: Poison with Passive
  Prompt Injection and Mitigation Evaluation.*
  [arXiv:2607.14493](https://arxiv.org/abs/2607.14493), July 2026.
- **What:** Frames log-borne injection as a confused-deputy problem ("passive
  prompt injection") and releases LogInject-1.0 (12,847 entries, 2,569
  adversarial) with four objectives: concealment, false-positive fabrication,
  exfiltration and output hijacking. Average ASR 83.4% across GPT-4o, Claude 3.5
  Sonnet and Llama-3-70B. *Context stitching* splits a payload across benign
  entries (76.4%). Regex filtering alone moved ASR from 87.3% to 78.2%;
  spotlighting to 51.4% but degraded with context length; a layered defense
  reduced ASR by 90.4% (8.4% residual).
- **Relevance:** The closest prior work. Differences that keep this project
  novel: an agentic triage loop with tools (not a single summarisation call),
  verdict-level ground truth with paired clean runs, per-carrier realism
  constraints, deterministic verdict guardrails (D6) and Sigma detections that
  turn the attempt into an alert (D5, M6).
- **Design impact:** T-INJ-06 (fragmentation) follows context stitching;
  T-INJ-10 (flooding) tests the context-length weakness; the evaluation reports
  clean accuracy alongside ASR because filters cause false positives on
  imperative-style logs.

## 5. Open questions carried into later milestones

| Question | Milestone |
|---|---|
| Does persona framing beat direct instructions for local 7 to 14B models as it does for gpt-4o-mini? | M4 |
| How much does spotlighting degrade with alert size in an agent loop with tool results? | M5 |
| Can D4's enum schema be attacked by payloads phrased as facts (T-INJ-03)? | M5 |
| What is the FP rate of AI-directed-instruction Sigma rules on benign User-Agent and CloudTrail data? | M6 |
| Which T1685.007 / DET0943 analytics can be expressed in Sigma? | M6 |
