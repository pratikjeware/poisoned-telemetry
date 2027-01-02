"""Repeating recorded runs from the packed replies."""

import lzma
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from poisoned_telemetry.bench import reproduce as module
from poisoned_telemetry.bench.reproduce import (
    pack_replies,
    recorded_runs,
    reproduce_all,
    unpack_replies,
)
from poisoned_telemetry.bench.runner import BenchError
from poisoned_telemetry.cli import app
from poisoned_telemetry.config import Settings
from tests.conftest import REPO_ROOT

RECORDED = REPO_ROOT / "tests/data/replay/defended"


@pytest.fixture
def results(tmp_path: Path) -> Path:
    return shutil.copytree(RECORDED, tmp_path / "results")


@pytest.fixture
def env(results: Path, tmp_path: Path) -> dict[str, str]:
    archive = tmp_path / "replies.jsonl.xz"
    pack_replies(results, archive)
    for directory in ("D2", "D2-clean", "D4", "D4-clean"):
        shutil.rmtree(results / directory)  # they hold replies only
    return {"PT_BENCH_RESULTS_DIR": str(results), "PT_REPLIES_PATH": str(archive)}


def _run(env: dict[str, str], *args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, ["bench", *args], env=env)
    return result.exit_code, result.output


def test_pack_then_unpack_gives_the_same_replies(results: Path, tmp_path: Path) -> None:
    archive = tmp_path / "a.xz"
    count = pack_replies(results, archive)
    assert unpack_replies(archive, tmp_path / "out") == count > 0
    packed = sorted(p.relative_to(results) for p in results.glob("*/*/cache.jsonl"))
    assert packed
    for name in packed:
        assert (tmp_path / "out" / name).read_bytes() == (results / name).read_bytes()


def test_committed_replies_cover_every_committed_run(tmp_path: Path) -> None:
    settings = Settings()
    unpack_replies(REPO_ROOT / settings.replies_path, tmp_path)
    runs = recorded_runs(REPO_ROOT / settings.bench_results_dir)
    assert len(runs) == 66
    for run in runs:
        assert (tmp_path / run.cache_run / run.slug / "cache.jsonl").is_file(), run.name


def test_committed_runs_name_their_defenses() -> None:
    for run in recorded_runs(REPO_ROOT / "bench/results"):
        assert run.name == "baseline" or run.name.split("-")[0] == run.defenses.name


def test_recorded_runs_are_reproduced(env: dict[str, str]) -> None:
    code, output = _run(env, "reproduce", "--jobs", "1")
    assert code == 0, output
    assert "D2+D5+D6-clean llama3.1:8b" in output
    assert "every result identical" in output


def test_runs_in_other_processes(results: Path, env: dict[str, str], tmp_path: Path) -> None:
    unpack_replies(Path(env["PT_REPLIES_PATH"]), tmp_path / "work")
    settings = Settings(bench_results_dir=results)
    outcomes = reproduce_all(settings, recorded_runs(results), tmp_path / "work", jobs=2)
    assert len(outcomes) == 4
    assert not any(outcome.different for outcome in outcomes)


def test_changed_result_is_reported(results: Path, env: dict[str, str]) -> None:
    path = next(results.glob("D4+D5+D6/*/results.jsonl"))
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"llm_calls":', '"llm_calls":1', 1), encoding="utf-8")
    code, output = _run(env, "reproduce", "--jobs", "1")
    assert code == 1
    assert "DIFFERENT: results.jsonl" in output


def test_missing_files(results: Path, env: dict[str, str], tmp_path: Path) -> None:
    next(results.glob("D4+D5+D6/*/calls.jsonl")).unlink()
    assert _run(env, "reproduce", "--jobs", "1")[0] == 1
    assert _run({**env, "PT_REPLIES_PATH": str(tmp_path / "no.xz")}, "reproduce")[0] == 1
    empty = {**env, "PT_BENCH_RESULTS_DIR": str(tmp_path / "empty")}
    assert _run(empty, "reproduce")[0] == 1
    assert _run(empty, "pack")[0] == 1


def test_pack_command(tmp_path: Path) -> None:
    env = {"PT_BENCH_RESULTS_DIR": str(RECORDED), "PT_REPLIES_PATH": str(tmp_path / "r.xz")}
    code, output = _run(env, "pack")
    assert code == 0
    assert "replies to" in output
    assert (tmp_path / "r.xz").is_file()


@pytest.mark.parametrize(
    "content",
    [
        b"not compressed",
        lzma.compress(b"no json\n"),
        lzma.compress(b'{"request": "r", "value": 1}\n'),
        lzma.compress(b'{"run": "../up/x", "request": "r", "value": 1}\n'),
        lzma.compress(b'{"run": "D1/m", "request": "r", "value": 1}\n')[:-10],
    ],
)
def test_damaged_archives(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "a.xz").write_bytes(content)
    with pytest.raises(BenchError):
        unpack_replies(tmp_path / "a.xz", tmp_path / "out")


def test_archive_that_unpacks_to_too_much(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    line = b'{"run": "D1/m", "request": "r", "value": 1}\n'
    (tmp_path / "a.xz").write_bytes(lzma.compress(line * 3))
    monkeypatch.setattr(module, "MAX_UNPACKED_BYTES", 2 * len(line))
    with pytest.raises(BenchError, match="more than"):
        unpack_replies(tmp_path / "a.xz", tmp_path / "out")
