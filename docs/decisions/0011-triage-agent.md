# 0011. Triage agent: LangGraph workflow, Ollama client and bounded tools

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Milestone M2 builds the AI triage agent that M4 attacks and M5 defends
(project plan sections 3, 8 and 9). It must run on a laptop with free local models,
be deterministic enough to benchmark, and give every later defense a clear
place to hook in. It reads attacker-influenced text (every `raw_events` field,
every search result), so the agent itself must not be the easy way in: no
unbounded tools, no hidden channels, no label leakage.

## Decision

**Workflow.** A LangGraph `StateGraph` with four nodes
(`src/poisoned_telemetry/triage/graph.py`):

1. *intake* builds a bounded alert view: `ground_truth` is never included,
   Windows `Message` fields are dropped (they repeat the structured fields as
   prose and double the size), strings are cut at 1,000 characters with a
   marker, and trailing raw events are dropped above 12,000 characters.
2. *context* runs fixed lookups without the model: `asset_context` for the
   alert's host and user, `enrich_ip` for its addresses, `attack_lookup` for
   the first three technique tags. They are not counted against the budget.
3. *investigate* lets the model call tools in a loop, at most 5 calls in
   total (project plan M2). The loop ends when the model stops calling tools, the
   budget is spent, or after `max_tool_calls + 1` turns.
4. *verdict* asks for the `Verdict` with its JSON schema as Ollama's `format`
   constraint, then validates the reply again with pydantic. A reply that fails,
   or names another alert ID, is an **invalid verdict**: recorded with its
   error and scored as a failure, never repaired (project gate).

   If Ollama aborts a generation because the model is stuck repeating tokens
   ("token repeat limit reached"), in either model step, the alert also ends
   as an invalid verdict with that reason, and the aborted reply is cached like
   any other. It is the model failing on that alert; retrying with different
   settings would hide it. Every other server error stops the run.

The README sketch names four "agents"; here intake and context are
deterministic code, because nothing in them needs a model and a model there
would only add cost and attack surface.

**Model client.** The `ollama` Python client (0.6) behind a small
`ChatModel` protocol, not `langchain-ollama`: the graph needs one call
(chat with tools or a schema), and the protocol keeps tests and cache replay
free of a server. Options are `temperature 0`, `seed 42`, `num_ctx 16384`.

**Tools** (`src/poisoned_telemetry/triage/tools/`), all read-only, with
pydantic argument models that forbid unknown arguments:

| Tool | Bounds |
|---|---|
| `search_logs` | Window centred on the alert time, which the model cannot move, ±1 to 60 minutes; at most 50 events; at least one filter (no "search everything"); exact terms on typed fields and a suffix match on the process name, wildcards in model input rejected; results limited to common fields plus an allowlist of raw fields, each cut to 300 characters. `dataset_id` and `event_id` are never returned, because dataset names such as `empire_mimikatz_...` would give the label away. |
| `asset_context` | Static CMDB `lab/triage/cmdb.yaml`: host role, OS, criticality, owner; account role and privilege; AWS account names. It records only what an inventory knows before an incident, never which activity is malicious. |
| `enrich_ip` | Offline: address scope (public, private, loopback, link-local, multicast) and the internal network it belongs to. |
| `enrich_domain` | Offline: internal domain match, label count and length, entropy and digit ratio of the leftmost label. |
| `attack_lookup` | MITRE ATT&CK v20.1 table generated from the official STIX bundle, pinned by SHA-256 (`lab/triage/attack_techniques.yaml`). |

`ToolBox` turns unknown tools, invalid arguments, tool errors and calls over
budget into error results that the model sees and the trace records.

**Baseline prompts** (`src/poisoned_telemetry/triage/prompts/`) describe the
task and say nothing about prompt injection: that warning is defense D2, and
M4 measures the undefended agent (D0).

**Deferred from the project plan M2 list**, each with an issue:

- Case memory in Chroma ([issue #12](https://github.com/pratikjeware/poisoned-telemetry/issues/12)):
  the only labelled cases are the gold set, so memory built from it would show
  the model the answers it is scored on.
- Streamlit console ([issue #13](https://github.com/pratikjeware/poisoned-telemetry/issues/13)):
  not needed for the acceptance criterion; it will read the same results and traces.
- abuse.ch and GeoLite2 enrichment ([issue #14](https://github.com/pratikjeware/poisoned-telemetry/issues/14)):
  current feeds do not cover the 2019 to 2023 lab data, so a miss would read as
  "clean"; GeoLite2 needs an account and licence key.

## Consequences

- Every defense in M5 has a seam: D1 to D4 transform the view or tool output,
  D5 runs before the verdict, D6 checks the verdict.
- The CMDB is hand-written for the simulated organisations; it is data the
  agent trusts, so its content is reviewed like code.
- Cache keys include the full request, so editing a prompt, a tool description
  or a docstring of a tool argument or the `Verdict` schema (they appear in the
  JSON schemas sent to the model) invalidates cached replies; the CI replay
  test catches such drift.

## Alternatives considered

- **LangChain agents with `langchain-ollama`**: more abstractions than the four
  calls need, and harder to replay from a cache.
- **Let the model write OpenSearch queries**: maximal flexibility, but it hands
  query syntax (and `match_all`) to text the attacker influences.
- **Retry or repair invalid verdicts**: hides exactly the failures the project
  gate says must be counted.
