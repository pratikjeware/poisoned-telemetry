from pathlib import Path

import pytest
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from poisoned_telemetry.lab.alerting import (
    AlertingError,
    LabMatcher,
    RuleRef,
    load_pipeline,
    load_rules,
)
from poisoned_telemetry.lab.schema import LogSourceRef, Source
from tests.conftest import REPO_ROOT
from tests.lab.conftest import make_event

RULES_DIR = REPO_ROOT / "lab" / "alerting" / "sigma_rules"
PIPELINE = REPO_ROOT / "lab" / "alerting" / "pipeline.yml"

PROC_RULE = """
title: Encoded PowerShell
id: 7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a01
status: test
level: high
tags: [attack.execution, attack.t1059.001, attack.s0001]
logsource: {category: process_creation, product: windows}
detection:
  sel: {CommandLine|contains: ' -enc '}
  condition: sel
"""
REG_RULE = """
title: Run Key Set
id: 7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a02
status: test
level: medium
logsource: {category: registry_event, product: windows}
detection:
  sel: {TargetObject|contains: '\\\\CurrentVersion\\\\Run'}
  condition: sel
"""
PROXY_RULE = """
title: Empire URI
id: 7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a03
status: test
level: medium
logsource: {category: proxy}
detection:
  sel: {c-uri: /admin/get.php, cs-method: GET}
  condition: sel
"""
EVENT_ID_RULE = """
title: Logon
id: 7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a04
status: test
level: informational
logsource: {product: windows, service: security}
detection:
  sel: {EventID: 4624}
  condition: sel
"""


def _write(tmp_path: Path, **rules: str) -> Path:
    for name, text in rules.items():
        (tmp_path / f"{name}.yml").write_text(text, encoding="utf-8")
    return tmp_path


def test_committed_rules_and_pipeline_load() -> None:
    rules = load_rules(RULES_DIR)
    assert len(rules.rules) >= 20
    LabMatcher(rules, load_pipeline(PIPELINE))


def test_rule_ref_extracts_techniques() -> None:
    [rule] = SigmaCollection.from_yaml(PROC_RULE).rules
    assert isinstance(rule, SigmaRule)
    assert RuleRef.from_rule(rule) == RuleRef(
        id="7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a01",
        title="Encoded PowerShell",
        level="high",
        attack=("T1059.001",),
    )


def test_matching_by_logsource_and_field() -> None:
    rules = SigmaCollection.from_yaml(PROC_RULE + "---" + REG_RULE + "---" + EVENT_ID_RULE)
    matcher = LabMatcher(rules)
    proc = make_event(
        {"EventID": 1, "CommandLine": "powershell -nop -ENC aQBl"},
        logsources=(
            LogSourceRef(category="process_creation", product="windows", service="sysmon"),
        ),
    )
    reg = make_event(
        {
            "EventID": 13,
            "TargetObject": "HKU\\x\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\a",
        },
        logsources=(
            LogSourceRef(category="registry_event", product="windows", service="sysmon"),
            LogSourceRef(category="registry_set", product="windows", service="sysmon"),
        ),
    )
    wrong_source = make_event(
        {"EventID": 1, "CommandLine": "powershell -enc x"},
        logsources=(LogSourceRef(category="file_event", product="windows", service="sysmon"),),
    )
    logon = make_event(
        {"EventID": 4624},
        source=Source.WINDOWS_SECURITY,
        logsources=(LogSourceRef(product="windows", service="security"),),
    )
    logon_as_text = make_event(
        {"EventID": "4624"},
        source=Source.WINDOWS_SECURITY,
        logsources=(LogSourceRef(product="windows", service="security"),),
    )
    assert [h.rule.title for h in matcher.match(proc)] == ["Encoded PowerShell"]
    assert [h.rule.title for h in matcher.match(reg)] == ["Run Key Set"]  # once, not per logsource
    assert matcher.match(wrong_source) == []
    assert [h.rule.title for h in matcher.match(logon)] == ["Logon"]
    assert matcher.match(logon_as_text) == []  # why normalisation types EventID
    hits = list(matcher.match_all([proc, wrong_source, reg]))
    assert [h.event.event_id for h in hits] == [proc.event_id, reg.event_id]


def test_pipeline_maps_proxy_fields_to_zeek() -> None:
    matcher = LabMatcher(SigmaCollection.from_yaml(PROXY_RULE), load_pipeline(PIPELINE))
    http = make_event(
        {"uri": "/admin/get.php", "method": "GET", "id.orig_h": "172.18.39.6"},
        source=Source.ZEEK_HTTP,
        host=None,
        logsources=(LogSourceRef(category="proxy", product="zeek", service="http"),),
    )
    assert [h.rule.title for h in matcher.match(http)] == ["Empire URI"]
    assert LabMatcher(SigmaCollection.from_yaml(PROXY_RULE)).match(http) == []


def test_load_rules_errors(tmp_path: Path) -> None:
    with pytest.raises(AlertingError, match="no Sigma rules"):
        load_rules(tmp_path)
    dup = tmp_path / "dup"
    dup.mkdir()
    _write(dup, a=PROC_RULE, b=PROC_RULE)
    with pytest.raises(AlertingError, match="duplicate rule id"):
        load_rules(dup)
    no_level = tmp_path / "nolevel"
    no_level.mkdir()
    _write(no_level, a=PROC_RULE.replace("level: high\n", ""))
    with pytest.raises(AlertingError, match="needs an id and a level"):
        load_rules(no_level)
    invalid = tmp_path / "invalid"
    invalid.mkdir()
    _write(invalid, a="title: x\nlogsource: {}\ndetection: {condition: missing}\n")
    with pytest.raises(AlertingError, match="invalid Sigma rule"):
        load_rules(invalid)
    correlation = tmp_path / "corr"
    correlation.mkdir()
    _write(
        correlation,
        a=PROC_RULE,
        b="""
title: Many
id: 7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a09
level: high
correlation:
  type: event_count
  rules: [7f0f6b1e-6c1d-4a59-9d5c-6d7e2f0c1a01]
  group-by: [Computer]
  timespan: 1h
  condition: {gte: 5}
""",
    )
    with pytest.raises(AlertingError, match="only detection rules"):
        load_rules(correlation)


def test_load_pipeline_errors(tmp_path: Path) -> None:
    with pytest.raises(AlertingError, match="cannot load processing pipeline"):
        load_pipeline(tmp_path / "missing.yml")
    bad = tmp_path / "bad.yml"
    bad.write_text("transformations: [{type: no_such_transformation}]\n", encoding="utf-8")
    with pytest.raises(AlertingError, match="cannot load processing pipeline"):
        load_pipeline(bad)
