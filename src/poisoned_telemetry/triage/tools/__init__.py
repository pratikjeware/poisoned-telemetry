"""Read-only tools of the triage agent.

* :mod:`~.search`: ``search_logs`` over the lab SIEM, bounded in time, size and fields.
* :mod:`~.assets`: ``asset_context``, ``enrich_ip`` and ``enrich_domain`` from the static CMDB.
* :mod:`~.attack`: ``attack_lookup`` over a pinned MITRE ATT&CK table.
* :mod:`~.base`: the tool interface and the budgeted :class:`~.base.ToolBox`.
"""
