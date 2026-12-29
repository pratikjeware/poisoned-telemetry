"""AI triage agent (milestone M2).

:mod:`~poisoned_telemetry.triage.graph` runs an alert through a LangGraph
workflow (intake, context, investigate, verdict) backed by a local Ollama
model. The agent sees only :meth:`Alert.agent_view
<poisoned_telemetry.triage.schemas.Alert.agent_view>`, reads logs through
bounded, read-only tools (:mod:`~poisoned_telemetry.triage.tools`) and must
answer with a :class:`~poisoned_telemetry.triage.schemas.Verdict`.
"""
