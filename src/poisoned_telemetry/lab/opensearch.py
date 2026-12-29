"""Index lab events and alerts into OpenSearch.

A small client over the REST calls the lab needs (cluster health, index
template, ``_bulk``, ``_count``, and ``_search`` for the triage agent). The
official ``opensearch-py`` 3.x client depends on gRPC and protobuf packages the
lab does not use, so the lab talks REST through an injected session instead
(ADR 0008); tests use a fake session.

Indices: ``logs-<source>`` per source and ``alerts-<name>`` for alert sets.
Templates in ``lab/opensearch/`` give typed common fields and store raw records
as ``flat_object`` so arbitrary upstream fields cannot explode the mapping.
"""

import json
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from http import HTTPStatus
from itertools import islice
from pathlib import Path
from typing import Any, Protocol

from poisoned_telemetry.lab.schema import LogEvent
from poisoned_telemetry.triage.schemas import Alert

_NDJSON = {"Content-Type": "application/x-ndjson"}


class OpenSearchError(Exception):
    """Raised when OpenSearch is unreachable or rejects a request."""


class JsonResponse(Protocol):
    """The part of :class:`requests.Response` used here."""

    @property
    def status_code(self) -> int:
        """HTTP status code."""
        ...

    @property
    def text(self) -> str:
        """Body as text."""
        ...

    def json(self) -> Any:
        """Decode the body."""
        ...


class JsonSession(Protocol):
    """The part of :class:`requests.Session` used here."""

    def request(
        self,
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float,
    ) -> JsonResponse:
        """Send a request."""
        ...


@dataclass(frozen=True)
class Document:
    """A document to index: target index, ID and body."""

    index: str
    id: str
    body: dict[str, Any]


class OpenSearchClient:
    """Minimal OpenSearch REST client.

    The triage agent's ``search_logs`` tool reuses it for read-only searches.

    Args:
        base_url: Cluster URL, e.g. ``http://127.0.0.1:9200``.
        session: HTTP session.
        timeout: Seconds per request.
    """

    def __init__(self, base_url: str, session: JsonSession, timeout: float = 30.0) -> None:
        """Store the connection settings."""
        self._base = base_url.rstrip("/")
        self._session = session
        self._timeout = timeout

    def _call(self, method: str, path: str, body: bytes | None = None, ndjson: bool = False) -> Any:
        headers = _NDJSON if ndjson else {"Content-Type": "application/json"}
        url = f"{self._base}/{path.lstrip('/')}"
        try:
            response = self._session.request(
                method, url, data=body, headers=headers, timeout=self._timeout
            )
        except OSError as exc:
            raise OpenSearchError(
                f"cannot reach OpenSearch at {self._base}: {exc}; run `make lab-up`"
            ) from exc
        if response.status_code >= HTTPStatus.BAD_REQUEST:
            raise OpenSearchError(
                f"{method} {path}: HTTP {response.status_code}: {response.text[:500]}"
            )
        return response.json()

    def health(self) -> str:
        """Return the cluster status (``green``, ``yellow`` or ``red``).

        Returns:
            The status string.
        """
        return str(self._call("GET", "_cluster/health")["status"])

    def put_index_template(self, name: str, template: dict[str, Any]) -> None:
        """Create or replace a composable index template.

        Args:
            name: Template name.
            template: Template body.
        """
        self._call("PUT", f"_index_template/{name}", json.dumps(template).encode())

    def delete_index(self, index: str) -> None:
        """Delete an index if it exists, so re-indexing starts clean.

        Args:
            index: Index name (no wildcards).
        """
        if "*" in index or "," in index:
            raise OpenSearchError(f"refusing to delete index pattern {index!r}")
        try:
            self._call("DELETE", index)
        except OpenSearchError as exc:
            if "index_not_found_exception" not in str(exc):
                raise

    def bulk(self, documents: Iterable[Document], batch_size: int = 1000) -> int:
        """Index documents with the ``_bulk`` API.

        Args:
            documents: Documents to index.
            batch_size: Documents per request.

        Returns:
            Number of documents indexed.

        Raises:
            OpenSearchError: If any document is rejected.
        """
        total = 0
        iterator = iter(documents)
        while batch := list(islice(iterator, batch_size)):
            result = self._call("POST", "_bulk?refresh=wait_for", _ndjson(batch), ndjson=True)
            if result.get("errors"):
                raise OpenSearchError(f"bulk indexing rejected documents: {_first_error(result)}")
            total += len(batch)
        return total

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """Run a ``_search`` request.

        Args:
            index: Index name or pattern.
            body: Query DSL body.

        Returns:
            The decoded response.
        """
        result: dict[str, Any] = self._call("POST", f"{index}/_search", json.dumps(body).encode())
        return result

    def count(self, index: str) -> int:
        """Return the number of documents in an index or pattern.

        Args:
            index: Index name or pattern.

        Returns:
            Document count.
        """
        return int(self._call("GET", f"{index}/_count")["count"])


def _ndjson(batch: Sequence[Document]) -> bytes:
    lines: list[str] = []
    for doc in batch:
        lines.append(json.dumps({"index": {"_index": doc.index, "_id": doc.id}}))
        lines.append(json.dumps(doc.body, ensure_ascii=False))
    return ("\n".join(lines) + "\n").encode()


def _first_error(result: dict[str, Any]) -> str:
    for item in result.get("items", []):
        error = next(iter(item.values())).get("error")
        if error:
            return json.dumps(error)[:500]
    return "unknown error"


def load_template(path: Path) -> dict[str, Any]:
    """Read an index template file.

    Args:
        path: JSON template.

    Returns:
        The parsed template.

    Raises:
        OpenSearchError: If the file is missing or not a JSON object.
    """
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OpenSearchError(f"{path}: cannot read index template: {exc}") from exc
    if not isinstance(value, dict):
        raise OpenSearchError(f"{path}: index template must be a JSON object")
    return value


def event_documents(events: Iterable[LogEvent]) -> Iterator[Document]:
    """Turn events into documents for ``logs-<source>``.

    Args:
        events: Normalised events.

    Yields:
        One document per event, keyed by event ID.
    """
    for event in events:
        yield Document(f"logs-{event.source.value}", event.event_id, event.model_dump(mode="json"))


def alert_documents(alerts: Iterable[Alert], index: str) -> Iterator[Document]:
    """Turn alerts into documents for one alerts index.

    Args:
        alerts: Alerts.
        index: Target index, e.g. ``alerts-gold``.

    Yields:
        One document per alert, keyed by alert ID.
    """
    for alert in alerts:
        yield Document(index, alert.alert_id, alert.model_dump(mode="json"))
