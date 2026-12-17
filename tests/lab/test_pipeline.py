import hashlib
import io
import json
import zipfile
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sigma.collection import SigmaCollection

from poisoned_telemetry.lab.alerting import LabMatcher
from poisoned_telemetry.lab.manifest import Manifest
from poisoned_telemetry.lab.normalize import NormalizeLimits
from poisoned_telemetry.lab.opensearch import OpenSearchClient
from poisoned_telemetry.lab.pipeline import (
    LabPaths,
    PipelineError,
    download_datasets,
    generate_alerts,
    index_lab,
    normalize_datasets,
    run_zeek_datasets,
)
from poisoned_telemetry.lab.zeek import ZeekConfig
from tests.conftest import REPO_ROOT
from tests.lab.conftest import make_alert
from tests.lab.test_download import FakeResponse, FakeSession
from tests.lab.test_opensearch import Response, Session

CT_RULE = """
title: CloudTrail Stopped
id: 9a0d3c55-1b6f-4e43-8d62-0b4f63d1aa01
status: test
level: high
logsource: {product: aws, service: cloudtrail}
detection:
  sel: {eventName: [StopLogging, DescribeTrails]}
  condition: sel
"""
WIN_RULE = """
title: Whoami
id: 9a0d3c55-1b6f-4e43-8d62-0b4f63d1aa02
status: test
level: low
logsource: {category: process_creation, product: windows}
detection:
  sel: {Image|endswith: '\\\\whoami.exe'}
  condition: sel
"""


def _ct_body() -> bytes:
    records = [
        {"eventName": name, "eventTime": f"2021-01-01T00:0{i}:00Z", "sourceIPAddress": "1.2.3.4"}
        for i, name in enumerate(["StopLogging", "DescribeTrails", "ListBuckets"])
    ]
    return json.dumps({"Records": records}).encode() + b"\n"


def _win_zip() -> bytes:
    def proc(guid: str, parent: str, cmd: str, image: str, minute: int) -> str:
        return json.dumps(
            {
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": "1",
                "@timestamp": f"2020-09-21T23:0{minute}:00Z",
                "Hostname": "WS1",
                "ProcessGuid": guid,
                "ParentProcessGuid": parent,
                "ProcessId": str(100 + minute),
                "Image": image,
                "CommandLine": cmd,
            }
        )

    lines = [
        proc("{A}", "{P}", "powershell -noP -sta -w 1 -enc AAA", "C:\\w\\powershell.exe", 0),
        proc("{B}", "{A}", "whoami /all", "C:\\w\\whoami.exe", 1),
        proc("{C}", "{P}", "whoami", "C:\\w\\whoami.exe", 2),
    ]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("host/win.json", "\n".join(lines) + "\n")
    return buffer.getvalue()


def _manifest(ct: bytes, win: bytes) -> Manifest:
    common: dict[str, Any] = {"upstream": "up", "techniques": ["T1562.008"], "notes": "n"}
    return Manifest.model_validate(
        {
            "schema_version": "0.1",
            "upstreams": {
                "up": {
                    "name": "U",
                    "homepage": "https://e.org",
                    "licence": "MIT",
                    "commit": "b" * 40,
                    "url_template": "https://e.org/{commit}/{path}",
                }
            },
            "indicator_sets": {
                "agent": [{"field": "CommandLine", "op": "contains", "value": "-noP -sta"}]
            },
            "datasets": [
                {
                    **common,
                    "id": "ct-test",
                    "path": "t/ct.json",
                    "sha256": hashlib.sha256(ct).hexdigest(),
                    "bytes": len(ct),
                    "archive": "none",
                    "format": "cloudtrail_json",
                    "title": "CT test",
                    "attack_indicators": [
                        {"field": "eventName", "op": "equals", "value": "StopLogging"}
                    ],
                    "background": "unknown",
                    "benign_indicators": [
                        {"field": "eventName", "op": "equals", "value": "ListBuckets"}
                    ],
                },
                {
                    **common,
                    "id": "win-test",
                    "path": "t/win.zip",
                    "sha256": hashlib.sha256(win).hexdigest(),
                    "bytes": len(win),
                    "archive": "zip",
                    "members": ["*.json"],
                    "format": "otrf_windows_json",
                    "title": "Win test",
                    "indicator_sets": ["agent"],
                    "background": "benign",
                },
            ],
        }
    )


class RoutingSession(FakeSession):
    def __init__(self, bodies: dict[str, bytes]) -> None:
        super().__init__(FakeResponse(200, b""))
        self.bodies = bodies

    def get(self, url: str, *, stream: bool, timeout: float) -> FakeResponse:
        self.calls.append((url, {"stream": stream, "timeout": timeout}))
        return FakeResponse(200, self.bodies[url])


def test_steps_end_to_end(tmp_path: Path) -> None:
    ct, win = _ct_body(), _win_zip()
    manifest = _manifest(ct, win)
    paths = LabPaths(tmp_path / "lab")
    session = RoutingSession(
        {manifest.url_for(d): b for d, b in zip(manifest.datasets, [ct, win], strict=True)}
    )
    assert download_datasets(manifest, manifest.datasets, paths, session, 3.0) == 2
    assert download_datasets(manifest, manifest.datasets, paths, session, 3.0) == 0
    assert paths.download(manifest.datasets[1]).name == "win-test.zip"

    # No pcap datasets: Zeek is not run at all.
    config = ZeekConfig("docker", "i", "1:1")
    assert run_zeek_datasets(manifest.datasets, paths, config, _never_run) == 0

    summary = normalize_datasets(manifest.datasets, paths, NormalizeLimits())
    assert summary == {"ct-test": {"aws_cloudtrail": 3}, "win-test": {"windows_sysmon": 3}}

    matcher = LabMatcher(SigmaCollection.from_yaml(CT_RULE + "---" + WIN_RULE))
    result = generate_alerts(manifest, manifest.datasets, paths, matcher, timedelta(hours=1))
    labels = sorted(
        (a.ground_truth.dataset_id, a.rule.title, a.ground_truth.label) for a in result.alerts
    )
    assert labels == [
        ("ct-test", "CloudTrail Stopped", "true_positive"),
        ("win-test", "Whoami", "false_positive"),
        ("win-test", "Whoami", "true_positive"),
    ]
    assert result.per_dataset["ct-test"]["unknown"] == 1  # DescribeTrails: unattributed
    assert result.per_dataset["win-test"]["events_attack"] == 2
    assert [a.alert_id for a in result.alerts] == ["A-000001", "A-000002", "A-000003"]
    assert paths.candidates.is_file()
    assert json.loads(paths.summary.read_text())["ct-test"]["attack"] == 1


def test_missing_inputs(tmp_path: Path) -> None:
    ct, win = _ct_body(), _win_zip()
    manifest = _manifest(ct, win)
    paths = LabPaths(tmp_path)
    with pytest.raises(
        PipelineError, match="no input files; run `poisoned-telemetry lab download`"
    ):
        normalize_datasets(manifest.datasets, paths, NormalizeLimits())
    pcap = manifest.datasets[1].model_copy(update={"format": "pcap", "id": "pcap-test"})
    with pytest.raises(PipelineError, match="not downloaded"):
        run_zeek_datasets([pcap], paths, ZeekConfig("docker", "i", "1:1"), _never_run)
    with pytest.raises(PipelineError, match="run `poisoned-telemetry lab zeek`"):
        normalize_datasets([pcap], paths, NormalizeLimits())


def _never_run(args: Sequence[str], timeout: float) -> tuple[int, str]:
    raise AssertionError(f"unexpected command {args} ({timeout})")


def test_zeek_step_runs_for_pcap_datasets(tmp_path: Path) -> None:
    manifest = _manifest(_ct_body(), _win_zip())
    pcap = manifest.datasets[1].model_copy(update={"format": "pcap", "id": "pcap-test"})
    paths = LabPaths(tmp_path)
    extracted = paths.extracted(pcap)
    extracted.mkdir(parents=True)
    (extracted / "c.pcap").write_bytes(b"\0")

    def runner(args: Sequence[str], timeout: float) -> tuple[int, str]:
        out = Path(args[args.index("--workdir") - 1].split(":")[0])
        (out / "dns.log").write_text("{}\n")
        return 0, f"ok {timeout}"

    assert run_zeek_datasets([pcap], paths, ZeekConfig("docker", "i", "1:1"), runner) == 1


def test_index_lab(tmp_path: Path) -> None:
    ct, win = _ct_body(), _win_zip()
    manifest = _manifest(ct, win)
    paths = LabPaths(tmp_path / "lab")
    session = RoutingSession(
        {manifest.url_for(d): b for d, b in zip(manifest.datasets, [ct, win], strict=True)}
    )
    download_datasets(manifest, manifest.datasets, paths, session, 3.0)
    normalize_datasets(manifest.datasets, paths, NormalizeLimits())
    os_session = Session([Response(200, {"errors": False, "acknowledged": True})] * 40)
    client = OpenSearchClient("http://127.0.0.1:9200", os_session)
    counts = index_lab(
        client,
        manifest.datasets,
        paths,
        REPO_ROOT / "lab" / "opensearch",
        {"gold": [make_alert(), make_alert("false_positive")]},
    )
    assert counts == {"alerts-gold": 2, "logs-aws_cloudtrail": 3, "logs-windows_sysmon": 3}
    methods = [(r["method"], r["url"].rsplit("/", 1)[-1]) for r in os_session.requests]
    assert methods[:2] == [("PUT", "pt-logs"), ("PUT", "pt-alerts")]
    assert ("DELETE", "alerts-gold") in methods
