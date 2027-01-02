"""Test-event files, measurements, reference pages and the commands."""

import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import JsonValue
from sigma.collection import SigmaCollection
from typer.testing import CliRunner

from poisoned_telemetry.cli import app
from poisoned_telemetry.detections import measure
from poisoned_telemetry.detections.cases import (
    CaseFile,
    DetectionError,
    load_case_files,
    run_cases,
)
from poisoned_telemetry.detections.docgen import rule_docs
from poisoned_telemetry.detections.measure import (
    MAX_MATCHES,
    RuleSource,
    measure_logs,
    read_measurements,
)
from poisoned_telemetry.detections.readers import find_logs
from poisoned_telemetry.lab.alerting import RuleRef, load_rules
from poisoned_telemetry.lab.normalize import parse_record, write_events
from poisoned_telemetry.lab.schema import LogEvent, Source
from tests.conftest import MAX_BYTES, REPO_ROOT, WriteYaml

runner = CliRunner()
PIPELINE = REPO_ROOT / "lab/alerting/pipeline.yml"
RULE_ID = "0e2c7a52-3f5e-4a43-9a4f-9b0f7f1d2a11"
RULE = f"""title: Curl
id: {RULE_ID}
status: experimental
description: Detects curl.
logsource:
    category: proxy
detection:
    selection:
        c-useragent|startswith: curl
    condition: selection
falsepositives:
    - Everybody
level: low
"""


def _case_data(**changes: Any) -> dict[str, Any]:
    return {
        "rule": RULE_ID,
        "source": "zeek_http",
        "base": {"ts": "2026-06-01T10:00:00Z", "user_agent": "curl/8"},
        "match": [{"name": f"m{i}", "set": {"uri": f"/{i}"}} for i in range(3)],
        "no_match": [{"name": f"n{i}", "set": {"user_agent": f"Wget/{i}"}} for i in range(3)],
        **changes,
    }


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    """Settings for one rule with its test events in a temporary directory."""
    for name, text in (("rules", RULE), ("tests", yaml.safe_dump(_case_data()))):
        (tmp_path / name / "web").mkdir(parents=True)
        (tmp_path / name / "web/curl.yml").write_text(text, encoding="utf-8")
    return {
        "PT_DETECTION_RULES_DIR": str(tmp_path / "rules"),
        "PT_DETECTION_TESTS_DIR": str(tmp_path / "tests"),
        "PT_DETECTION_RESULTS_PATH": str(tmp_path / "measurements.json"),
        "PT_DETECTION_DOCS_DIR": str(tmp_path / "pages"),
        "PT_LAB_DATA_DIR": str(tmp_path / "data"),
    }


def _events(count: int, agent: str) -> list[LogEvent]:
    record: dict[str, JsonValue] = {"ts": "2026-06-01T10:00:00Z", "user_agent": agent}
    return [parse_record(Source.ZEEK_HTTP, record, f"{i:016x}", "d") for i in range(count)]


def _run(env: dict[str, str], *args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["detection", *args], env=env)
    return result.exit_code, result.output


def test_committed_measurements_and_pages_are_current() -> None:
    assert _run({}, "test")[0] == 0
    code, output = _run({}, "docs", "--check")
    assert code == 0, output


def test_case_records_merge_objects() -> None:
    cases = CaseFile.model_validate(
        _case_data(
            source="aws_cloudtrail",
            base={
                "eventTime": "2026-06-01T10:00:00Z",
                "eventName": "X",
                "userIdentity": {"type": "AssumedRole", "arn": "a"},
            },
        )
    )
    changed = cases.match[0].model_copy(update={"set": {"userIdentity": {"arn": "b"}}})
    assert cases.event(changed).raw["userIdentity"] == {"type": "AssumedRole", "arn": "b"}


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"match": [{"name": "one", "set": {"uri": "/"}}]}, "at least 3"),
        ({"no_match": [{"name": f"m{i}", "set": {"uri": "/"}} for i in range(3)]}, "same name"),
        ({"source": "syslog"}, "source"),
        ({"extra": 1}, "extra"),
    ],
)
def test_invalid_case_files(tmp_path: Path, changes: dict[str, Any], message: str) -> None:
    (tmp_path / "a.yml").write_text(yaml.safe_dump(_case_data(**changes)), encoding="utf-8")
    with pytest.raises(DetectionError, match=message):
        load_case_files(tmp_path, MAX_BYTES)


def test_two_files_for_one_rule_and_broken_yaml(tmp_path: Path, write_yaml: WriteYaml) -> None:
    for name in ("a.yml", "b.yml"):
        write_yaml(_case_data(), name)
    with pytest.raises(DetectionError, match="another file"):
        load_case_files(tmp_path, MAX_BYTES)
    (tmp_path / "a.yml").write_text("a: [", encoding="utf-8")
    with pytest.raises(DetectionError, match="invalid YAML"):
        load_case_files(tmp_path, MAX_BYTES)


def test_record_that_does_not_parse() -> None:
    cases = CaseFile.model_validate(_case_data(base={"user_agent": "curl/8"}))
    with pytest.raises(DetectionError, match="m0"):
        cases.event(cases.match[0])


def test_wrong_outcomes_and_missing_files_are_reported(env: dict[str, str]) -> None:
    source = RuleSource(Path(env["PT_DETECTION_RULES_DIR"]), PIPELINE)
    rules = (RuleRef(RULE_ID, "Curl", "low", ()), RuleRef("other", "Other", "low", ()))
    swapped = _case_data()
    swapped["match"], swapped["no_match"] = swapped["no_match"], swapped["match"]
    files = {RULE_ID: CaseFile.model_validate(swapped), "gone": CaseFile.model_validate(swapped)}
    report = run_cases(source.matcher(), rules, files)
    assert report.passed == 0
    assert report.failures[0] == "Other: no test events"
    assert report.failures[1] == "gone: no such rule, but test events"
    assert "Curl: did not match: n0" in report.failures
    assert "Curl: matched: m0" in report.failures


def test_scope_hits_and_matches(tmp_path: Path, env: dict[str, str]) -> None:
    write_events(tmp_path / "a.jsonl", _events(MAX_MATCHES + 5, "curl/8"))
    write_events(tmp_path / "b.jsonl", _events(3, "Wget/1") + _events(2, "curl/8"))
    source = RuleSource(Path(env["PT_DETECTION_RULES_DIR"]), PIPELINE)
    logs = find_logs(tmp_path, "events")
    result, matches = measure_logs(source, logs, jobs=2)
    assert (result.events, result.hit_events) == (MAX_MATCHES + 10, MAX_MATCHES + 7)
    assert result.scope == {RULE_ID: MAX_MATCHES + 10}
    assert result.rules == {RULE_ID: MAX_MATCHES + 7}
    assert len(matches) == MAX_MATCHES + 2
    assert [(m.file, m.record) for m in matches[-2:]] == [
        (f"{tmp_path.name}/b.jsonl", 4 + i) for i in (0, 1)
    ]
    assert measure_logs(source, logs, jobs=1) == (result, matches)


def test_events_without_a_searched_field_are_out_of_scope(
    tmp_path: Path, env: dict[str, str]
) -> None:
    record: dict[str, JsonValue] = {"ts": "2026-06-01T10:00:00Z", "uri": "/"}
    write_events(tmp_path / "a.jsonl", [parse_record(Source.ZEEK_HTTP, record, "0" * 16, "d")])
    source = RuleSource(Path(env["PT_DETECTION_RULES_DIR"]), PIPELINE)
    result, _ = measure_logs(source, find_logs(tmp_path, "events"), jobs=1)
    assert (result.events, result.scope) == (1, {})


def test_forgetting_outcomes_changes_nothing(
    tmp_path: Path, env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    events = [e for i in range(6) for e in _events(1, f"curl/{i % 3}") + _events(1, "Wget/1")]
    write_events(tmp_path / "a.jsonl", events)
    source = RuleSource(Path(env["PT_DETECTION_RULES_DIR"]), PIPELINE)
    monkeypatch.setattr(measure, "MAX_REMEMBERED", 1)
    result, _ = measure_logs(source, find_logs(tmp_path, "events"), jobs=1)
    assert (result.events, result.hit_events) == (12, 6)


def test_hash_follows_rules(env: dict[str, str]) -> None:
    source = RuleSource(Path(env["PT_DETECTION_RULES_DIR"]), PIPELINE)
    before = source.sha256()
    path = source.rules_dir / "web/curl.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("curl.", "Curl."), encoding="utf-8")
    assert source.sha256() != before


def test_measure_then_docs_then_drift(tmp_path: Path, env: dict[str, str]) -> None:
    assert _run(env, "docs")[0] == 1  # nothing measured yet
    code, output = _run(env, "measure", "--logs", "--set", "lab", "--jobs", "1")
    assert code == 1
    assert "lab build" in output
    write_events(tmp_path / "data/normalized/a.jsonl", _events(4, "curl/8"))
    code, output = _run(env, "measure", "--logs", "--set", "lab", "--jobs", "1")
    assert code == 0
    assert "lab: 4 of 4 events matched" in output
    matches = (tmp_path / "data/benign/matches/lab.jsonl").read_text(encoding="utf-8")
    assert len(matches.splitlines()) == 4
    assert "lab: 4 of 4 events matched" in _run(env, "measure")[1]  # kept: same rules
    assert _run(env, "docs", "--check")[0] == 1  # no pages yet
    assert "Wrote 2 of 2" in _run(env, "docs")[1]
    assert _run(env, "docs", "--check")[0] == 0
    page = (tmp_path / "pages/index.md").read_text(encoding="utf-8")
    assert "`lab`: 4 of 4 events matched" in page

    rule = tmp_path / "rules/web/curl.yml"
    rule.write_text(RULE.replace("level: low", "level: high"), encoding="utf-8")
    assert _run(env, "docs", "--check")[0] == 1  # the rules changed
    assert "lab" not in _run(env, "measure")[1].splitlines()[-1]  # dropped: other rules
    assert read_measurements(tmp_path / "measurements.json").datasets == {}


def test_check_measures_the_suites_again(tmp_path: Path, env: dict[str, str]) -> None:
    assert _run(env, "measure")[0] == 0
    assert _run(env, "docs")[0] == 0
    lines = (REPO_ROOT / "bench/control.jsonl").read_text(encoding="utf-8").splitlines()
    (tmp_path / "control.jsonl").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    changed = {**env, "PT_CONTROL_SUITE_PATH": str(tmp_path / "control.jsonl")}
    assert _run(env, "docs", "--check")[0] == 0
    assert _run(changed, "docs", "--check")[0] == 1


def test_commands_fail_cleanly(tmp_path: Path, env: dict[str, str]) -> None:
    (tmp_path / "tests/web/curl.yml").unlink()
    assert _run(env, "test")[0] == 1  # a rule without test events
    with pytest.raises(DetectionError, match="no test events"):
        rule_docs(load_rules(tmp_path / "rules"), {})
    shutil.rmtree(tmp_path / "rules")
    assert _run(env, "test")[0] == 1
    assert _run(env, "measure")[0] == 1


def test_rules_must_come_from_files() -> None:
    with pytest.raises(DetectionError, match="not a rule from a file"):
        rule_docs(SigmaCollection.from_yaml(RULE), {})
