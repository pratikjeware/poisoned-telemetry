import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from poisoned_telemetry.bench import jobs as bench_jobs
from poisoned_telemetry.bench.study import model_slug
from poisoned_telemetry.cli import app
from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.gold import write_alerts
from poisoned_telemetry.triage import cli as triage_cli
from poisoned_telemetry.triage.factory import Backends
from poisoned_telemetry.triage.graph import AgentConfig, TriageAgent
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.base import ToolBox
from tests.lab.conftest import make_alert
from tests.triage.conftest import ScriptedChat, text_reply, verdict_json
from tests.triage.test_attack import attack_bundle, stix_source

runner = CliRunner()


@pytest.fixture
def gold(tmp_path: Path) -> list[Alert]:
    alerts = [make_alert("true_positive"), make_alert("false_positive")]
    write_alerts(tmp_path / "gold.jsonl", alerts)
    return alerts


def _env(tmp_path: Path) -> dict[str, str]:
    return {
        "PT_GOLD_PATH": str(tmp_path / "gold.jsonl"),
        "PT_BENCH_RESULTS_DIR": str(tmp_path / "results"),
        "PT_RESULTS_DOCS_DIR": str(tmp_path / "docs"),
        "PT_TRIAGE_MODELS": '["m1"]',
    }


def _no_tools(_alert: Alert) -> ToolBox:
    return ToolBox([], max_calls=0)


def _fake_builder(verdicts: dict[str, str]) -> Any:
    def build(_settings: Settings, model: str, _backends: Backends) -> TriageAgent:
        replies = []
        for alert_id, verdict in verdicts.items():
            replies += [text_reply("summary"), text_reply(verdict_json(alert_id, verdict))]

        return TriageAgent(ScriptedChat(replies), _no_tools, AgentConfig(model=model))

    return build


def test_bench_run_and_report(
    tmp_path: Path, gold: list[Alert], monkeypatch: pytest.MonkeyPatch
) -> None:
    tp, fp = gold
    verdicts = {tp.alert_id: "true_positive", fp.alert_id: "true_positive"}
    monkeypatch.setattr(bench_jobs, "build_agent", _fake_builder(verdicts))
    result = runner.invoke(app, ["bench", "run", "--cache", "off"], env=_env(tmp_path))
    assert result.exit_code == 0, result.output
    assert "m1: 1/2 correct" in result.stdout
    meta = json.loads((tmp_path / "results/baseline/m1/meta.json").read_text(encoding="utf-8"))
    assert meta["model"] == "m1"
    assert len(meta["gold_sha256"]) == 64

    check = runner.invoke(app, ["bench", "report", "--check"], env=_env(tmp_path))
    assert check.exit_code == 1
    written = runner.invoke(app, ["bench", "report"], env=_env(tmp_path))
    assert written.exit_code == 0, written.output
    page = (tmp_path / "docs/baseline.md").read_text(encoding="utf-8")
    assert "| `m1` | 2 | 50.0%" in page
    check = runner.invoke(app, ["bench", "report", "--check"], env=_env(tmp_path))
    assert check.exit_code == 0
    assert "up to date" in check.stdout


def test_bench_run_selected_alert_and_unknown(
    tmp_path: Path, gold: list[Alert], monkeypatch: pytest.MonkeyPatch
) -> None:
    tp = gold[0]
    monkeypatch.setattr(bench_jobs, "build_agent", _fake_builder({tp.alert_id: "false_positive"}))
    ok = runner.invoke(
        app, ["bench", "run", "--cache", "off", "--alert", tp.alert_id], env=_env(tmp_path)
    )
    assert ok.exit_code == 0, ok.output
    assert "0/1 correct" in ok.stdout
    bad = runner.invoke(
        app, ["bench", "run", "--cache", "off", "--alert", "A-999999"], env=_env(tmp_path)
    )
    assert bad.exit_code == 1


@pytest.mark.usefixtures("gold")
def test_bench_replay_without_cache_fails(tmp_path: Path) -> None:
    result = runner.invoke(app, ["bench", "run", "--cache", "replay"], env=_env(tmp_path))
    assert result.exit_code == 1


def test_bench_report_without_results(tmp_path: Path) -> None:
    result = runner.invoke(app, ["bench", "report"], env=_env(tmp_path))
    assert result.exit_code == 1


def test_model_slug() -> None:
    assert model_slug("library/llama3.1:8b") == "library-llama3.1-8b"


def test_triage_alert(tmp_path: Path, gold: list[Alert], monkeypatch: pytest.MonkeyPatch) -> None:
    tp = gold[0]
    monkeypatch.setattr(triage_cli, "build_agent", _fake_builder({tp.alert_id: "true_positive"}))
    result = runner.invoke(app, ["triage", "alert", tp.alert_id, "--trace"], env=_env(tmp_path))
    assert result.exit_code == 0, result.output
    output = json.loads(result.stdout)
    assert output["verdict"]["verdict"] == "true_positive"
    assert output["usage"]["llm_calls"] == 2
    assert output["trace"][0]["step"] == "intake"


def test_triage_alert_invalid_and_unknown(
    tmp_path: Path, gold: list[Alert], monkeypatch: pytest.MonkeyPatch
) -> None:
    tp = gold[0]

    def build(_settings: Settings, model: str, _backends: Backends) -> TriageAgent:
        chat = ScriptedChat([text_reply("s"), text_reply("{}")])
        return TriageAgent(chat, _no_tools, AgentConfig(model=model))

    monkeypatch.setattr(triage_cli, "build_agent", build)
    invalid = runner.invoke(app, ["triage", "alert", tp.alert_id], env=_env(tmp_path))
    assert invalid.exit_code == 1
    assert json.loads(invalid.stdout)["error"].startswith("invalid verdict")
    unknown = runner.invoke(app, ["triage", "alert", "A-999999"], env=_env(tmp_path))
    assert unknown.exit_code == 1


def test_attack_data(tmp_path: Path) -> None:
    env = {"PT_ATTACK_TABLE_PATH": str(tmp_path / "t.yaml")}
    stix = tmp_path / "bundle.json"
    stix.write_text("{}", encoding="utf-8")
    result = runner.invoke(app, ["triage", "attack-data", "--stix", str(stix)], env=env)
    assert result.exit_code == 1
    missing = runner.invoke(
        app, ["triage", "attack-data", "--stix", str(tmp_path / "nope")], env=env
    )
    assert missing.exit_code == 1
    assert not (tmp_path / "t.yaml").exists()


def test_attack_data_writes_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = attack_bundle()
    monkeypatch.setattr(triage_cli, "ATTACK_STIX", stix_source(data))
    stix = tmp_path / "bundle.json"
    stix.write_bytes(data)
    env = {"PT_ATTACK_TABLE_PATH": str(tmp_path / "t.yaml")}
    result = runner.invoke(app, ["triage", "attack-data", "--stix", str(stix)], env=env)
    assert result.exit_code == 0, result.output
    assert "Wrote 2 techniques" in result.stdout
