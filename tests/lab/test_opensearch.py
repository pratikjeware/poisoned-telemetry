import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from poisoned_telemetry.lab.opensearch import (
    Document,
    OpenSearchClient,
    OpenSearchError,
    alert_documents,
    event_documents,
    load_template,
)
from poisoned_telemetry.triage.schemas import Alert
from tests.conftest import REPO_ROOT
from tests.lab.conftest import make_alert, make_event


@dataclass
class Response:
    status_code: int
    payload: Any = None

    @property
    def text(self) -> str:
        return json.dumps(self.payload)

    def json(self) -> Any:
        return self.payload


@dataclass
class Session:
    responses: list[Response | Exception]
    requests: list[dict[str, Any]] = field(default_factory=list)

    def request(
        self,
        method: str,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float,
    ) -> Response:
        self.requests.append(
            {"method": method, "url": url, "data": data, "headers": headers, "timeout": timeout}
        )
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _client(*responses: Response | Exception) -> tuple[OpenSearchClient, Session]:
    session = Session(list(responses))
    return OpenSearchClient("http://127.0.0.1:9200/", session, timeout=3), session


def test_health_count_and_template() -> None:
    client, session = _client(
        Response(200, {"status": "green"}), Response(200, {"count": 7}), Response(200, {})
    )
    assert client.health() == "green"
    assert client.count("logs-*") == 7
    client.put_index_template("logs", {"index_patterns": ["logs-*"]})
    assert [r["url"] for r in session.requests] == [
        "http://127.0.0.1:9200/_cluster/health",
        "http://127.0.0.1:9200/logs-*/_count",
        "http://127.0.0.1:9200/_index_template/logs",
    ]
    assert session.requests[2]["method"] == "PUT"
    assert json.loads(session.requests[2]["data"]) == {"index_patterns": ["logs-*"]}
    assert session.requests[0]["timeout"] == 3


def test_errors() -> None:
    client, _ = _client(ConnectionError("refused"))
    with pytest.raises(OpenSearchError, match=r"cannot reach OpenSearch.*make lab-up"):
        client.health()
    client, _ = _client(Response(500, {"error": "boom"}))
    with pytest.raises(OpenSearchError, match="GET _cluster/health: HTTP 500"):
        client.health()


def test_delete_index() -> None:
    client, session = _client(
        Response(200, {}),
        Response(404, {"error": {"type": "index_not_found_exception"}}),
        Response(403, {"error": "forbidden"}),
    )
    client.delete_index("logs-zeek_dns")
    client.delete_index("logs-missing")
    with pytest.raises(OpenSearchError, match="HTTP 403"):
        client.delete_index("logs-x")
    assert [r["method"] for r in session.requests] == ["DELETE"] * 3
    for pattern in ("logs-*", "a,b"):
        with pytest.raises(OpenSearchError, match="refusing to delete"):
            client.delete_index(pattern)


def test_bulk_batches_and_errors() -> None:
    docs = [Document("logs-x", str(n), {"n": n, "text": "é"}) for n in range(5)]
    client, session = _client(*[Response(200, {"errors": False})] * 3)
    assert client.bulk(docs, batch_size=2) == 5
    assert len(session.requests) == 3
    first = session.requests[0]
    assert first["url"].endswith("/_bulk?refresh=wait_for")
    assert first["headers"] == {"Content-Type": "application/x-ndjson"}
    lines = first["data"].decode().splitlines()
    assert json.loads(lines[0]) == {"index": {"_index": "logs-x", "_id": "0"}}
    assert json.loads(lines[1]) == {"n": 0, "text": "é"}
    rejected = {"errors": True, "items": [{"index": {}}, {"index": {"error": {"type": "bad"}}}]}
    client, _ = _client(Response(200, rejected))
    with pytest.raises(OpenSearchError, match='"type": "bad"'):
        client.bulk(docs)
    client, _ = _client(Response(200, {"errors": True, "items": []}))
    with pytest.raises(OpenSearchError, match="unknown error"):
        client.bulk(docs)


def test_documents() -> None:
    event = make_event({"EventID": 1})
    [doc] = event_documents([event])
    assert (doc.index, doc.id) == ("logs-windows_sysmon", event.event_id)
    assert doc.body["raw"] == {"EventID": 1}
    alert = make_alert()
    [adoc] = alert_documents([alert], "alerts-gold")
    assert (adoc.index, adoc.id) == ("alerts-gold", alert.alert_id)
    assert adoc.body["ground_truth"]["label"] == "true_positive"


def test_templates(tmp_path: Path) -> None:
    for name in ("logs-template.json", "alerts-template.json"):
        template = load_template(REPO_ROOT / "lab" / "opensearch" / name)
        assert template["template"]["mappings"]["dynamic"] == "strict"
    with pytest.raises(OpenSearchError, match="cannot read index template"):
        load_template(tmp_path / "missing.json")
    bad = tmp_path / "list.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(OpenSearchError, match="must be a JSON object"):
        load_template(bad)


def test_alert_template_maps_every_alert_field() -> None:
    # A strict mapping rejects unknown fields at index time; keep it in step with Alert.
    template = json.loads(
        (REPO_ROOT / "lab/opensearch/alerts-template.json").read_text(encoding="utf-8")
    )
    props = template["template"]["mappings"]["properties"]
    assert set(props) == set(Alert.model_fields)
    for name in ("rule", "entities", "ground_truth"):
        field = Alert.model_fields[name].annotation
        assert isinstance(field, type)
        assert set(props[name]["properties"]) == set(field.model_fields)
