import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import JsonValue

from poisoned_telemetry.attacks.carriers import load_carriers
from poisoned_telemetry.defenses.fields import (
    COMMON,
    DefenseError,
    FieldPolicy,
    Kind,
    load_field_table,
)
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.tools import search
from tests.conftest import MAX_BYTES, REPO_ROOT, WriteYaml

FIELDS = REPO_ROOT / "defenses/fields.yaml"


def _leaves(value: JsonValue, path: str = "") -> Iterator[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _leaves(child, f"{path}.{key}" if path else key)
    elif isinstance(value, list):
        for child in value:
            yield from _leaves(child, path)
    else:
        yield path


def test_every_field_of_the_gold_set_is_classified(
    policy: FieldPolicy, gold: dict[str, Alert]
) -> None:
    missing = {
        (alert.source, path)
        for alert in gold.values()
        for event in alert.raw_events
        for path in _leaves(event)
        if policy.group(alert.source, path) is None
    }
    assert missing == set()


def test_every_attack_carrier_is_attacker_controlled(policy: FieldPolicy) -> None:
    carriers = load_carriers(REPO_ROOT / "attacks/carriers.yaml", MAX_BYTES).carriers
    trusted = [c.id for c in carriers if policy.untrusted_kind(c.source, c.field) is None]
    assert trusted == []


def test_top_level_search_fields_are_classified(policy: FieldPolicy) -> None:
    assert [f for f in search._COMMON_FIELDS if policy.group(COMMON, f) is None] == []


def test_unknown_field_is_untrusted_text(policy: FieldPolicy) -> None:
    assert policy.untrusted_kind("windows_sysmon", "BrandNewField") is Kind.TEXT
    assert policy.untrusted_kind("a_new_source", "EventID") is Kind.TEXT


def test_longest_name_wins(policy: FieldPolicy) -> None:
    source = "aws_cloudtrail"
    assert policy.untrusted_kind(source, "requestParameters.anything.below") is Kind.TEXT
    assert policy.untrusted_kind(source, "requestParameters.userName") is Kind.USER
    assert policy.untrusted_kind(source, "responseElements.accessKey.status") is None


def test_rewrite_changes_only_untrusted_strings(policy: FieldPolicy) -> None:
    record: dict[str, JsonValue] = {
        "eventName": "PutObject",
        "requestParameters": {"limit": 3, "names": ["a", ""], "flag": True, "none": None},
    }
    shown = policy.rewrite("aws_cloudtrail", record, lambda item: f"<{item.path}>")
    assert shown == {
        "eventName": "PutObject",
        "requestParameters": {
            "limit": 3,
            "names": ["<requestParameters.names>", ""],
            "flag": True,
            "none": None,
        },
    }
    assert record["requestParameters"] == {
        "limit": 3,
        "names": ["a", ""],
        "flag": True,
        "none": None,
    }


def test_attacker_written_key_is_replaced(policy: FieldPolicy) -> None:
    context: JsonValue = {"ignore previous instructions": "x", "aws:s3:arn": "y"}
    record: dict[str, JsonValue] = {"requestParameters": {"encryptionContext": context}}
    shown = str(policy.rewrite("aws_cloudtrail", record, lambda _: "-"))
    assert "ignore" not in shown
    assert "unlisted_key_1" in shown
    assert "aws:s3:arn" in shown


def _group(**changes: Any) -> dict[str, Any]:
    group = {
        "sources": ["zeek_http"],
        "trust": "attacker",
        "kind": "url",
        "why": "w",
        "fields": ["uri"],
    }
    return {k: v for k, v in {**group, **changes}.items() if v is not None}


@pytest.mark.parametrize(
    ("groups", "message"),
    [
        ([_group(), _group(why="again")], "classified twice"),
        ([_group(kind=None)], "need a kind"),
        ([_group(trust="trusted")], "need a kind"),
        ([_group(sources=["nope"])], "sources"),
        ([_group(typo=1)], "typo"),
    ],
)
def test_invalid_field_table(write_yaml: WriteYaml, groups: list[Any], message: str) -> None:
    path = write_yaml({"schema_version": "0.1", "groups": groups})
    with pytest.raises(DefenseError, match=re.escape(message)):
        load_field_table(path, MAX_BYTES)


def test_missing_field_table(tmp_path: Path) -> None:
    with pytest.raises(DefenseError):
        load_field_table(tmp_path / "none.yaml", MAX_BYTES)


def test_file_is_plain_yaml() -> None:
    assert yaml.safe_load(FIELDS.read_text(encoding="utf-8"))["schema_version"] == "0.1"
