import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from poisoned_telemetry.lab.gold import read_alerts
from poisoned_telemetry.triage.tools.attack import (
    MAX_SUMMARY_CHARS,
    AttackArgs,
    AttackLookupTool,
    StixSource,
    TechniqueTable,
    build_table,
    dump_table,
    load_table,
    summarise,
)
from poisoned_telemetry.triage.tools.base import ToolArgs, ToolBox, ToolError
from tests.conftest import REPO_ROOT


def _pattern(tech_id: str, name: str, **extra: Any) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "name": name,
        "description": f"Adversaries may {name.lower()}.(Citation: X)",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
        "external_references": [
            {"source_name": "capec", "external_id": "CAPEC-1"},
            {"source_name": "mitre-attack", "external_id": tech_id},
        ],
        **extra,
    }


def attack_bundle() -> bytes:
    objects = [
        _pattern("T1059", "Command and Scripting Interpreter"),
        _pattern("T1059.001", "PowerShell"),
        _pattern("T1000", "Old", revoked=True),
        _pattern("T1001", "Gone", x_mitre_deprecated=True),
        {"type": "attack-pattern", "name": "No ID", "external_references": []},
        {"type": "malware", "name": "X"},
    ]
    return json.dumps({"type": "bundle", "objects": objects}).encode()


def stix_source(data: bytes) -> StixSource:
    return StixSource("99.0", "https://example.org/b.json", hashlib.sha256(data).hexdigest())


def test_build_table_keeps_active_techniques_sorted() -> None:
    data = attack_bundle()
    table = build_table(data, stix_source(data))
    assert [t.id for t in table.techniques] == ["T1059", "T1059.001"]
    assert table.techniques[1].summary == "Adversaries may powershell."
    assert table.techniques[1].tactics == ("execution",)


def test_build_table_checks_checksum_and_format() -> None:
    data = attack_bundle()
    with pytest.raises(ToolError, match="does not match"):
        build_table(data, StixSource("1", "u", "0" * 64))
    with pytest.raises(ToolError, match="not a STIX bundle"):
        build_table(b"[]", stix_source(b"[]"))


def test_dump_and_load_roundtrip(tmp_path: Path) -> None:
    data = attack_bundle()
    table = build_table(data, stix_source(data))
    path = tmp_path / "t.yaml"
    path.write_text(dump_table(table), encoding="utf-8")
    assert load_table(path, 1_000_000) == table
    path.write_text("attack_version: 1\n", encoding="utf-8")
    with pytest.raises(ToolError, match="invalid ATT&CK table"):
        load_table(path, 1_000_000)


def test_summarise_keeps_whole_sentences() -> None:
    long = " ".join(f"Sentence number {i} is here." for i in range(40))
    summary = summarise(long)
    assert len(summary) <= MAX_SUMMARY_CHARS
    assert summary.endswith("is here.")
    assert summarise("x" * 500) == "x" * MAX_SUMMARY_CHARS


def test_lookup(attack_table: TechniqueTable) -> None:
    tool = AttackLookupTool(attack_table)
    out = tool.run(AttackArgs(technique_id="T1059.001"))
    assert isinstance(out, dict)
    assert out["name"] == "PowerShell"
    assert out["parent"] == "Command and Scripting Interpreter"
    top = tool.run(AttackArgs(technique_id="T1059"))
    assert isinstance(top, dict)
    assert "parent" not in top


def test_lookup_errors(attack_table: TechniqueTable) -> None:
    box = ToolBox([AttackLookupTool(attack_table)], max_calls=3)
    assert box.call("attack_lookup", {"technique_id": "T9999"}).error == (
        "T9999 is not an ATT&CK v20.1 technique"
    )
    bad = box.call("attack_lookup", {"technique_id": "AML.T0051"})
    assert bad.error is not None
    assert bad.error.startswith("invalid arguments")
    with pytest.raises(ToolError, match="expects AttackArgs"):
        AttackLookupTool(attack_table).run(ToolArgs())


def test_committed_table_is_pinned_and_covers_gold_rules(attack_table: TechniqueTable) -> None:
    assert attack_table.attack_version == "20.1"
    known = {t.id for t in attack_table.techniques}
    tags = {t for a in read_alerts(REPO_ROOT / "bench/gold_alerts.jsonl") for t in a.rule.attack}
    assert tags <= known
