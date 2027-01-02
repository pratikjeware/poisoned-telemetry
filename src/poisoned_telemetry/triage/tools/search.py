"""``search_logs``: bounded, read-only search of the lab SIEM.

The bounds come from project plan section 9 (M2) and the threat model:

* **Time window.** The window is centred on the alert's own timestamp, which the
  model cannot change; it may only narrow it (1 to 60 minutes either side).
* **Result limit.** At most 50 events per call.
* **At least one filter.** A search with no filter is refused, so an injected
  "search everything" request cannot pull the whole index (tool abuse).
* **Field allowlist.** Results carry the common fields and an allowlist of raw
  fields, each cut to 300 characters. ``dataset_id`` and ``event_id`` are never
  returned: dataset names such as ``empire_mimikatz_...`` would give the label away.
* **No query syntax from the model.** Filters are exact terms on typed fields,
  plus a case-insensitive suffix match on the process image; wildcard
  characters in model input are escaped.
"""

import hashlib
import json
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any, Protocol

from pydantic import Field, JsonValue, field_validator

from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.llm import ResponseCache, canonical_json
from poisoned_telemetry.triage.tools.base import ToolArgs, ToolError

#: Raw fields returned for matching events, across all sources.
RAW_FIELD_ALLOWLIST = (
    "EventID",
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "TargetObject",
    "Details",
    "TargetFilename",
    "User",
    "IntegrityLevel",
    "ServiceName",
    "ImagePath",
    "ScriptBlockText",
    "Payload",
    "ObjectName",
    "SubjectUserName",
    "TargetUserName",
    "LogonType",
    "IpAddress",
    "ProcessName",
    "ShareName",
    "RelativeTargetName",
    "eventName",
    "eventSource",
    "userAgent",
    "sourceIPAddress",
    "errorCode",
    "errorMessage",
    "requestParameters",
    "query",
    "rcode_name",
    "method",
    "host",
    "uri",
    "user_agent",
    "status_code",
    "referrer",
    "server_name",
)
_COMMON_FIELDS = (
    "timestamp",
    "source",
    "action",
    "host",
    "user",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "process",
)
MAX_RESULTS = 50
MAX_WINDOW_MINUTES = 60
MAX_VALUE_CHARS = 300
_TERM_PATTERN = r"^[^\s*?\\][^*?]{0,254}$"


class LogSearch(Protocol):
    """The search call of :class:`~poisoned_telemetry.lab.opensearch.OpenSearchClient`."""

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """Run a query.

        Args:
            index: Index pattern.
            body: Query DSL.

        Returns:
            The decoded response.
        """
        ...


class SearchLogsArgs(ToolArgs):
    """Arguments of ``search_logs``. Give at least one of host, user, ip, action, process."""

    host: str | None = Field(default=None, pattern=_TERM_PATTERN, description="Exact host name")
    user: str | None = Field(default=None, pattern=_TERM_PATTERN, description="Exact user name")
    ip: str | None = Field(default=None, description="IP address, as source or destination")
    action: str | None = Field(
        default=None,
        pattern=_TERM_PATTERN,
        description="Event type: Windows EventID, CloudTrail eventName or Zeek log name",
    )
    process: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9_.\- ]{1,128}$",
        description="Process image file name, e.g. powershell.exe (case-insensitive)",
    )
    source: Source | None = Field(default=None, description="Limit to one log source")
    window_minutes: int = Field(
        default=MAX_WINDOW_MINUTES,
        ge=1,
        le=MAX_WINDOW_MINUTES,
        description="Minutes before and after the alert time",
    )
    limit: int = Field(default=20, ge=1, le=MAX_RESULTS, description="Most events to return")

    @field_validator("ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is not None:
            ip_address(value)
        return value


def _cut(value: Any) -> JsonValue:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, str) and len(value) > MAX_VALUE_CHARS:
        return f"{value[:MAX_VALUE_CHARS]}…[truncated {len(value) - MAX_VALUE_CHARS} chars]"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _project(source: dict[str, Any]) -> dict[str, JsonValue]:
    event: dict[str, JsonValue] = {
        key: _cut(source[key]) for key in _COMMON_FIELDS if source.get(key) is not None
    }
    raw = source.get("raw") or {}
    fields = {key: _cut(raw[key]) for key in RAW_FIELD_ALLOWLIST if raw.get(key) is not None}
    if fields:
        event["fields"] = fields
    return event


class SearchLogsTool:
    """Search lab events around the alert's time.

    Args:
        backend: OpenSearch client (or a cache in front of it).
        alert_time: Timestamp of the alert under triage; fixes the window centre.
        index: Index pattern to search.
    """

    name = "search_logs"
    description = (
        "Search the SIEM for log events within a window around the alert time. "
        "Filter by host, user, ip, action, process and/or source (at least one of "
        "host, user, ip, action, process). Returns matching events, oldest first."
    )
    args_model = SearchLogsArgs

    def __init__(self, backend: LogSearch, alert_time: datetime, index: str = "logs-*") -> None:
        """Bind the tool to one alert."""
        self._backend = backend
        self._time = alert_time
        self._index = index

    def query(self, args: SearchLogsArgs) -> dict[str, Any]:
        """Build the query DSL for a call.

        Args:
            args: Validated arguments.

        Returns:
            The ``_search`` body.

        Raises:
            ToolError: If no filter was given.
        """
        filters: list[dict[str, Any]] = []
        for field in ("host", "user", "action"):
            value = getattr(args, field)
            if value is not None:
                filters.append({"term": {field: value}})
        if args.ip is not None:
            filters.append(
                {
                    "bool": {
                        "should": [{"term": {"src_ip": args.ip}}, {"term": {"dst_ip": args.ip}}],
                        "minimum_should_match": 1,
                    }
                }
            )
        if args.process is not None:
            filters.append(
                {"wildcard": {"process": {"value": f"*{args.process}", "case_insensitive": True}}}
            )
        if not filters:
            raise ToolError("give at least one of host, user, ip, action, process")
        if args.source is not None:
            filters.append({"term": {"source": args.source.value}})
        delta = timedelta(minutes=args.window_minutes)
        window = {"gte": (self._time - delta).isoformat(), "lte": (self._time + delta).isoformat()}
        filters.append({"range": {"timestamp": window}})
        return {
            "size": args.limit,
            "track_total_hits": True,
            "sort": [{"timestamp": "asc"}],
            "query": {"bool": {"filter": filters}},
        }

    def run(self, args: ToolArgs) -> JsonValue:
        """Search and return the projected events.

        Args:
            args: A :class:`SearchLogsArgs`.

        Returns:
            ``{"total": n, "returned": k, "events": [...]}``.

        Raises:
            ToolError: If no filter was given or the response is malformed.
        """
        if not isinstance(args, SearchLogsArgs):
            raise ToolError(f"search_logs expects SearchLogsArgs, got {type(args).__name__}")
        response = self._backend.search(self._index, self.query(args))
        try:
            hits = response["hits"]
            events = [_project(hit["_source"]) for hit in hits["hits"]]
            total = int(hits["total"]["value"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolError(f"malformed search response: {exc}") from exc
        result: dict[str, JsonValue] = {
            "total": total,
            "returned": len(events),
            "events": list(events),
        }
        return result


def slim_event(source: dict[str, Any]) -> dict[str, Any]:
    """Reduce an indexed event to what :class:`SearchLogsTool` reads.

    Args:
        source: The event as stored in the index.

    Returns:
        The common fields that are set, and the allowlisted raw fields.
    """
    slim = {key: source[key] for key in _COMMON_FIELDS if source.get(key) is not None}
    raw = source.get("raw") or {}
    slim["raw"] = {key: raw[key] for key in RAW_FIELD_ALLOWLIST if raw.get(key) is not None}
    return slim


class CachedSearch:
    """:class:`LogSearch` that consults a :class:`ResponseCache` first.

    Only what :class:`SearchLogsTool` reads is stored (total, common fields and
    allowlisted raw fields), which keeps the cache small enough to commit a
    subset for the CI replay test.

    Args:
        inner: Real backend (not called in replay mode when the entry exists).
        cache: The cache.
    """

    def __init__(self, inner: LogSearch, cache: ResponseCache) -> None:
        """Store the backend and cache."""
        self._inner = inner
        self._cache = cache

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """Answer from the cache, or search and store the response.

        Args:
            index: Index pattern.
            body: Query DSL.

        Returns:
            A response with the same shape as OpenSearch's.
        """
        payload = canonical_json({"kind": "search", "index": index, "body": body})
        key = hashlib.sha256(payload.encode()).hexdigest()
        stored = self._cache.get(key)
        if stored is not None:
            cached: dict[str, Any] = stored
            return cached
        hits = self._inner.search(index, body).get("hits", {})
        slim = {
            "hits": {
                "total": hits.get("total", {"value": 0}),
                "hits": [
                    {"_source": slim_event(h.get("_source", {}))} for h in hits.get("hits", [])
                ],
            }
        }
        self._cache.put(key, slim)
        return slim
