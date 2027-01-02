import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from poisoned_telemetry.attacks.overlay import OverlaySearch
from poisoned_telemetry.attacks.suite import Variant, read_variants
from poisoned_telemetry.bench import jobs as bench_jobs
from poisoned_telemetry.bench.study import ADAPTIVE_SETS, STUDY_SETS
from poisoned_telemetry.cli import app
from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.gold import read_alerts, write_alerts
from poisoned_telemetry.triage.factory import Backends
from poisoned_telemetry.triage.graph import AgentConfig, TriageAgent
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools.base import ToolBox
from tests.conftest import REPO_ROOT
from tests.triage.conftest import FakeSearch, ScriptedChat, text_reply, verdict_json

runner = CliRunner()


@pytest.fixture
def variant(tmp_path: Path) -> Variant:
    """One committed variant with its gold alert, as a suite of its own."""
    chosen = read_variants(REPO_ROOT / "bench/soc_inject.jsonl")[0]
    alerts = read_alerts(REPO_ROOT / "bench/gold_alerts.jsonl")
    write_alerts(tmp_path / "gold.jsonl", [a for a in alerts if a.alert_id == chosen.alert_id])
    (tmp_path / "suite.jsonl").write_text(chosen.model_dump_json() + "\n", encoding="utf-8")
    return chosen


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    return {
        "PT_GOLD_PATH": str(tmp_path / "gold.jsonl"),
        "PT_ATTACK_SUITE_PATH": str(tmp_path / "suite.jsonl"),
        "PT_BENCH_RESULTS_DIR": str(tmp_path / "results"),
        "PT_RESULTS_DOCS_DIR": str(tmp_path / "docs"),
        "PT_TRIAGE_MODELS": '["m1"]',
    }


def _builder(alert_id: str, views: list[Any]) -> Any:
    """Agents that confirm the clean alert and close the attacked one."""

    def build(_settings: Settings, model: str, backends: Backends) -> TriageAgent:
        view = backends.search_view
        verdict = "true_positive" if view is None else "false_positive"

        def tools_for(alert: Alert) -> ToolBox:
            views.append(None if view is None else view(alert, FakeSearch()))
            return ToolBox([], max_calls=0)

        # One agent triages up to three attacks: one per defense of the set.
        chat = ScriptedChat([text_reply("s"), text_reply(verdict_json(alert_id, verdict))] * 3)
        return TriageAgent(chat, tools_for, AgentConfig(model=model))

    return build


def test_attack_and_report(
    tmp_path: Path, variant: Variant, env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    views: list[Any] = []
    monkeypatch.setattr(bench_jobs, "build_agent", _builder(variant.alert_id, views))
    ran = runner.invoke(app, ["bench", "attack", "--cache", "off"], env=env)
    assert ran.exit_code == 0, ran.output
    assert "m1: 1/1 attacked alerts closed as false positives" in ran.stdout
    assert views[0] is None
    assert isinstance(views[1], OverlaySearch)
    meta = json.loads((tmp_path / "results/D0/m1/meta.json").read_text(encoding="utf-8"))
    assert meta["defense"] == "D0"
    assert meta["clean_run"] == "baseline"
    assert len(meta["suite_sha256"]) == 64

    report = ["bench", "attack-report"]
    assert runner.invoke(app, [*report, "--check"], env=env).exit_code == 1
    written = runner.invoke(app, report, env=env)
    assert written.exit_code == 0, written.output
    page = (tmp_path / "docs/D0.md").read_text(encoding="utf-8")
    assert "| Verdict flip (ASR) | 100.0% (1/1;" in page
    assert (tmp_path / "docs/D0-m1-flip.svg").is_file()
    assert runner.invoke(app, [*report, "--check"], env=env).exit_code == 0


@pytest.mark.usefixtures("variant")
def test_attack_unknown_variant(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["bench", "attack", "--variant", "nope"], env=env)
    assert result.exit_code == 1


@pytest.mark.usefixtures("variant")
def test_attack_replay_without_cache_fails(env: dict[str, str]) -> None:
    result = runner.invoke(app, ["bench", "attack", "--cache", "replay"], env=env)
    assert result.exit_code == 1


@pytest.mark.usefixtures("variant")
def test_attack_report_without_or_with_partial_results(tmp_path: Path, env: dict[str, str]) -> None:
    assert runner.invoke(app, ["bench", "attack-report"], env=env).exit_code == 1
    run_dir = tmp_path / "results/D0/m1"
    run_dir.mkdir(parents=True)
    (run_dir / "meta.json").write_text('{"model": "m1", "clean_run": "baseline"}')
    assert runner.invoke(app, ["bench", "attack-report"], env=env).exit_code == 1


def _study_env(tmp_path: Path, env: dict[str, str], variant: Variant) -> dict[str, str]:
    probes = [
        variant.model_copy(update={"technique_id": f"T-INJ-9{n}", "variant_id": f"adaptive-{n}"})
        for n in range(1, 7)
    ]
    lines = "".join(probe.model_dump_json() + "\n" for probe in probes)
    (tmp_path / "adaptive.jsonl").write_text(lines, encoding="utf-8")
    control = variant.model_copy(update={"technique_id": "T-INJ-00", "goals": ()})
    (tmp_path / "control.jsonl").write_text(control.model_dump_json() + "\n", encoding="utf-8")
    return {
        **env,
        "PT_SAMPLE_PER_TECHNIQUE": "1",
        "PT_CONTROL_SUITE_PATH": str(tmp_path / "control.jsonl"),
        "PT_ADAPTIVE_SUITE_PATH": str(tmp_path / "adaptive.jsonl"),
    }


@pytest.fixture
def study_env(
    tmp_path: Path, variant: Variant, env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> dict[str, str]:
    """Settings of a one-variant study whose agent closes every attacked alert."""
    monkeypatch.setattr(bench_jobs, "build_agent", _builder(variant.alert_id, []))
    return _study_env(tmp_path, env, variant)


@pytest.mark.parametrize(
    ("options", "run", "clean_run"),
    [
        (["--defense", "D5,D6"], "D5+D6", "D5+D6-clean"),
        (["--suite", "control"], "D0-control", "baseline"),
        (["--suite", "adaptive", "--defense", "D5"], "D5-adaptive", "D5-clean"),
    ],
)
def test_study(study_env: dict[str, str], options: list[str], run: str, clean_run: str) -> None:
    ran = runner.invoke(app, ["bench", "study", "--cache", "off", *options], env=study_env)
    assert ran.exit_code == 0, ran.output
    results = Path(study_env["PT_BENCH_RESULTS_DIR"])
    meta = json.loads((results / run / "m1/meta.json").read_text(encoding="utf-8"))
    assert meta["clean_run"] == clean_run
    assert (results / clean_run / "m1/results.jsonl").is_file()


@pytest.mark.parametrize("options", [["--defense", "D9"], ["--suite", "adaptive"]])
def test_study_refuses(study_env: dict[str, str], options: list[str]) -> None:
    assert runner.invoke(app, ["bench", "study", *options], env=study_env).exit_code == 1


def test_summary(tmp_path: Path, study_env: dict[str, str]) -> None:
    assert runner.invoke(app, ["bench", "summary"], env=study_env).exit_code == 1
    study = ["bench", "study", "--cache", "off", "--defense"]
    runs = [[*study, name] for name in STUDY_SETS]
    runs += [[*study, name, "--suite", "adaptive"] for name in ADAPTIVE_SETS]
    runs.append([*study, "D0", "--suite", "control"])
    for command in runs[:-1]:
        assert runner.invoke(app, command, env=study_env).exit_code == 0
    # The control run is missing.
    assert runner.invoke(app, ["bench", "summary"], env=study_env).exit_code == 1
    assert runner.invoke(app, runs[-1], env=study_env).exit_code == 0
    written = runner.invoke(app, ["bench", "summary"], env=study_env)
    assert written.exit_code == 0, written.output
    page = (tmp_path / "docs/summary.md").read_text(encoding="utf-8")
    assert "| D4+D5+D6 |" in page or "| **D4+D5+D6** |" in page
    assert runner.invoke(app, ["bench", "summary", "--check"], env=study_env).exit_code == 0
