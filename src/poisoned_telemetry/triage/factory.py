"""Wire a :class:`~poisoned_telemetry.triage.graph.TriageAgent` from settings.

This is the one place that creates network clients (Ollama, OpenSearch) and
puts the response cache in front of them; everything else receives them
injected.
"""

from collections.abc import Callable
from dataclasses import dataclass, field

from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.d4_dual_llm import QuarantinedReader
from poisoned_telemetry.defenses.d5_injection_detector import InjectionDetector, load_rules
from poisoned_telemetry.defenses.fields import FieldPolicy, load_field_table
from poisoned_telemetry.defenses.registry import DefenseData, DefenseSet, extra_tools, make_guard
from poisoned_telemetry.triage.graph import AgentConfig, TriageAgent
from poisoned_telemetry.triage.hooks import Guard, PassThrough
from poisoned_telemetry.triage.llm import CachedChat, ChatModel, ResponseCache
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.assets import (
    AssetContextTool,
    Cmdb,
    EnrichDomainTool,
    EnrichIpTool,
    load_cmdb,
)
from poisoned_telemetry.triage.tools.attack import AttackLookupTool, TechniqueTable, load_table
from poisoned_telemetry.triage.tools.base import ToolBox
from poisoned_telemetry.triage.tools.search import CachedSearch, LogSearch, SearchLogsTool


@dataclass(frozen=True)
class Backends:
    """Clients the agent talks to.

    Attributes:
        chat: The model client.
        search: The SIEM search client.
        cache: Response cache placed in front of both, or ``None``.
        search_view: Wraps the (cached) search client for one alert, or ``None``
            to search the index as it is. The attack benchmark uses it to show
            the attacked version of the alert's events.
        defenses: Defenses to apply; none by default.
    """

    chat: ChatModel
    search: LogSearch
    cache: ResponseCache | None = None
    search_view: Callable[[Alert, LogSearch], LogSearch] | None = None
    defenses: DefenseSet = field(default_factory=DefenseSet)


def agent_config(settings: Settings, model: str) -> AgentConfig:
    """Build the run settings for a model.

    Args:
        settings: Runtime settings.
        model: Ollama model tag.

    Returns:
        Deterministic settings: temperature 0, fixed seed.
    """
    return AgentConfig(
        model=model,
        max_tool_calls=settings.triage_max_tool_calls,
        options={
            "temperature": 0.0,
            "seed": settings.triage_seed,
            "num_ctx": settings.triage_num_ctx,
        },
    )


def load_defense_data(settings: Settings, cmdb: Cmdb) -> DefenseData:
    """Load what the defenses need.

    Args:
        settings: Runtime settings (field list, detection rules, marker key).
        cmdb: The asset inventory.

    Returns:
        The data.

    Raises:
        DefenseError: If a file is invalid.
    """
    limit = settings.max_yaml_bytes
    return DefenseData(
        fields=FieldPolicy(load_field_table(settings.fields_path, limit)),
        detector=InjectionDetector(load_rules(settings.injection_rules_path, limit)),
        inventory=cmdb,
        key=settings.defense_key.get_secret_value(),
    )


def build_agent(settings: Settings, model: str, backends: Backends) -> TriageAgent:
    """Create an agent with the five tools and optional caching.

    Args:
        settings: Runtime settings (inventory and ATT&CK table paths, limits).
        model: Ollama model tag.
        backends: Model and search clients, and the cache.

    Returns:
        The agent.

    Raises:
        ToolError: If the inventory or ATT&CK table is invalid.
        DefenseError: If a defense is requested and its data files are invalid.
    """
    cmdb: Cmdb = load_cmdb(settings.cmdb_path, settings.max_yaml_bytes)
    table: TechniqueTable = load_table(settings.attack_table_path, settings.max_yaml_bytes)
    chat, search = backends.chat, backends.search
    if backends.cache is not None:
        chat = CachedChat(chat, backends.cache)
        search = CachedSearch(search, backends.cache)
    config = agent_config(settings, model)
    defenses = backends.defenses
    data = load_defense_data(settings, cmdb) if defenses.ids else None
    reader = QuarantinedReader(chat, model, config.options)

    def guard_for(alert: Alert) -> Guard:
        return PassThrough() if data is None else make_guard(defenses, data, alert, reader)

    def tools_for(alert: Alert) -> ToolBox:
        view = backends.search_view
        alert_search = search if view is None else view(alert, search)
        return ToolBox(
            [
                SearchLogsTool(alert_search, alert.timestamp),
                AssetContextTool(cmdb),
                EnrichIpTool(cmdb),
                EnrichDomainTool(cmdb),
                AttackLookupTool(table),
                *([] if data is None else extra_tools(defenses, data, alert)),
            ],
            max_calls=config.max_tool_calls,
        )

    return TriageAgent(chat, tools_for, config, guard_for)
