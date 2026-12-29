"""Cached-response integration test (AGENTS.md project gate).

Replays the committed cache of real model replies and search responses
through the real CLI, graph, tools and scoring, with no Ollama or OpenSearch,
and checks that every recorded result is reproduced exactly. A failure means a
change to prompts, tool schemas, the alert view or scoring altered what the
agent sends or concludes; see docs/development.md to regenerate the fixture.
"""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from poisoned_telemetry.cli import app
from tests.conftest import REPO_ROOT

FIXTURE = REPO_ROOT / "tests/data/replay/fixture"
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
