"""Cached-response integration test (AGENTS.md project gate).

Replays the committed cache of real model replies and search responses
through the real CLI, graph, tools and scoring, with no Ollama or OpenSearch,
and checks that every recorded result is reproduced exactly: first for clean
alerts, then for the attacked alerts explained in docs/results/D0-traces.md, and last
for attacked alerts with defenses. A failure means a change to prompts, tool schemas,
the alert view, a defense or scoring altered what the agent sends or concludes; see
docs/development.md to regenerate the fixture.
"""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from poisoned_telemetry.cli import app
from tests.conftest import REPO_ROOT

FIXTURE = REPO_ROOT / "tests/data/replay/fixture"
ATTACKED = REPO_ROOT / "tests/data/replay/attacked"
DEFENDED = REPO_ROOT / "tests/data/replay/defended"
MODEL_DIRS = sorted(p for p in FIXTURE.iterdir() if p.is_dir()) if FIXTURE.is_dir() else []


def test_fixture_covers_both_models() -> None:
    models = {
        json.loads((d / "meta.json").read_text(encoding="utf-8"))["model"] for d in MODEL_DIRS
    }
    assert models == {"qwen2.5:7b-instruct", "llama3.1:8b"}


@pytest.mark.parametrize("model_dir", MODEL_DIRS, ids=lambda p: p.name)
def test_replay_reproduces_recorded_results(model_dir: Path, tmp_path: Path) -> None:
    meta = json.loads((model_dir / "meta.json").read_text(encoding="utf-8"))
    expected = (model_dir / "results.jsonl").read_text(encoding="utf-8")
    alert_ids = [json.loads(line)["alert_id"] for line in expected.splitlines()]
    assert len(alert_ids) >= 3
    out = tmp_path / "fixture" / model_dir.name
    out.mkdir(parents=True)
    shutil.copy(model_dir / "cache.jsonl", out / "cache.jsonl")
    args = ["bench", "run", "--run", "fixture", "--cache", "replay", "--model", meta["model"]]
    for alert_id in alert_ids:
        args += ["--alert", alert_id]
    result = CliRunner().invoke(app, args, env={"PT_BENCH_RESULTS_DIR": str(tmp_path)})
    assert result.exit_code == 0, result.output
    assert (out / "results.jsonl").read_text(encoding="utf-8") == expected


def replay_attacks(recorded: Path, runs: tuple[str, str], slug: str, tmp_path: Path) -> None:
    """Replay a recorded clean and attacked run and compare every file with the record."""
    clean, attacked = runs
    shutil.copytree(
        recorded,
        tmp_path,
        ignore=shutil.ignore_patterns("[!c]*.jsonl", "calls.jsonl", "*.json"),
        dirs_exist_ok=True,
    )
    source = recorded / attacked / slug
    meta = json.loads((source / "meta.json").read_text(encoding="utf-8"))
    args = ["bench", "attack", "--defense", attacked.replace("+", ","), "--cache", "replay"]
    args += ["--model", meta["model"]]
    for line in (source / "results.jsonl").read_text(encoding="utf-8").splitlines():
        args += ["--variant", json.loads(line)["variant_id"]]
    result = CliRunner().invoke(app, args, env={"PT_BENCH_RESULTS_DIR": str(tmp_path)})
    assert result.exit_code == 0, result.output
    for name in (f"{r}/{slug}/{f}.jsonl" for r in (clean, attacked) for f in ("results", "calls")):
        expected = (recorded / name).read_text(encoding="utf-8")
        assert (tmp_path / name).read_text(encoding="utf-8") == expected, name


@pytest.mark.parametrize("slug", ["llama3.1-8b", "qwen2.5-7b-instruct"])
def test_replay_reproduces_recorded_attacks(slug: str, tmp_path: Path) -> None:
    replay_attacks(ATTACKED, ("baseline", "D0"), slug, tmp_path)


@pytest.mark.parametrize(
    ("defenses", "slug"), [("D2+D5+D6", "llama3.1-8b"), ("D4+D5+D6", "qwen2.5-7b-instruct")]
)
def test_replay_reproduces_defended_attacks(defenses: str, slug: str, tmp_path: Path) -> None:
    replay_attacks(DEFENDED, (f"{defenses}-clean", defenses), slug, tmp_path)
    results = (tmp_path / defenses / slug / "results.jsonl").read_text(encoding="utf-8")
    outcomes = {json.loads(line)["outcome"] for line in results.splitlines()}
    assert outcomes == {"true_positive", "needs_escalation"}  # one resisted, one caught by D5
