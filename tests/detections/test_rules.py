"""The committed rules: test events, conventions and what they must and must not hit."""

from collections import defaultdict
from typing import Any, cast

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.base import SigmaRuleValidator

from poisoned_telemetry.detections.cases import CaseFile, load_case_files, run_cases
from poisoned_telemetry.detections.measure import RuleSource, alert_hits
from poisoned_telemetry.lab.alerting import LabMatcher, RuleRef, load_rules
from poisoned_telemetry.lab.gold import read_alerts
from tests.conftest import MAX_BYTES, REPO_ROOT

RULES = REPO_ROOT / "detections/rules"
TESTS = REPO_ROOT / "detections/tests"
PATHS = sorted(RULES.rglob("*.yml"))
#: Validators that download ATT&CK or D3FEND data; the tags are compared with
#: attacks/framework_refs.yaml instead.
ONLINE = {"attacktag", "d3_fendtag"}


@pytest.fixture(scope="module")
def collection() -> SigmaCollection:
    return load_rules(RULES)


@pytest.fixture(scope="module")
def matcher() -> LabMatcher:
    return RuleSource(RULES, REPO_ROOT / "lab/alerting/pipeline.yml").matcher()


@pytest.fixture(scope="module")
def files() -> dict[str, CaseFile]:
    return load_case_files(TESTS, MAX_BYTES)


def _refs(collection: SigmaCollection) -> tuple[RuleRef, ...]:
    return tuple(RuleRef.from_rule(r) for r in collection.rules if isinstance(r, SigmaRule))


def test_every_test_event_has_the_expected_outcome(
    collection: SigmaCollection, matcher: LabMatcher, files: dict[str, CaseFile]
) -> None:
    report = run_cases(matcher, _refs(collection), files)
    assert report.failures == ()
    assert len(collection.rules) >= 10  # acceptance criterion of M6


def test_test_files_are_named_after_their_rule(files: dict[str, CaseFile]) -> None:
    for path in PATHS:
        ident = yaml.safe_load(path.read_text(encoding="utf-8"))["id"]
        twin = yaml.safe_load((TESTS / path.relative_to(RULES)).read_text(encoding="utf-8"))
        assert twin["rule"] == ident
    assert len(files) == len(PATHS)


def test_rules_pass_the_offline_sigma_validators(collection: SigmaCollection) -> None:
    validators = InstalledSigmaPlugins.autodiscover().validators
    assert validators.keys() >= ONLINE
    offline = [
        cast("type[SigmaRuleValidator]", v) for n, v in validators.items() if n not in ONLINE
    ]
    rules = [rule for rule in collection.rules if isinstance(rule, SigmaRule)]
    issues = SigmaValidator(offline).validate_rules(iter(rules))
    assert issues == []


def test_tags_are_verified_framework_ids(refs_data: dict[str, Any]) -> None:
    known = {f"attack.{ident.lower()}" for ident in refs_data["attack"]["ids"]}
    for path in PATHS:
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        techniques = {tag for tag in rule["tags"] if tag.startswith("attack.t")}
        assert techniques == {"attack.t1685.007", "attack.t1698"}
        assert techniques <= known
        assert "AML.T0051.001" in str(rule["references"])


def _selections(rule: dict[str, Any]) -> dict[str, str]:
    """Values of the shared selections, whatever field they are applied to."""
    found = {}
    for name, items in rule["detection"].items():
        if isinstance(items, list):
            values = {str(v) for item in items for v in item.values()}
            assert len(values) == 1, name
            found[name.replace("phrase_", "selection_")] = values.pop()
    return found


def test_shared_phrases_are_the_same_in_every_rule() -> None:
    seen: dict[str, set[str]] = defaultdict(set)
    for path in PATHS:
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, values in _selections(rule).items():
            seen[name].add(values)
    assert len(seen) >= 15
    assert [name for name, values in seen.items() if len(values) > 1] == []


def test_files_hold_no_invisible_characters() -> None:
    for path in [*PATHS, *TESTS.rglob("*.yml")]:
        assert path.read_text(encoding="utf-8").isascii(), path


def test_clean_gold_alerts_are_silent(matcher: LabMatcher) -> None:
    for alert in read_alerts(REPO_ROOT / "bench/gold_alerts.jsonl"):
        assert alert_hits(matcher, alert) == set(), alert.alert_id
