from datetime import timedelta

import pytest

from poisoned_telemetry.lab.alerting import RuleHit, RuleRef
from poisoned_telemetry.lab.alerts import AlertBuildError, aggregate, entity_key, to_alert
from poisoned_telemetry.lab.labelling import Attribution, EventLabel
from poisoned_telemetry.lab.schema import Source
from tests.lab.conftest import make_event

RULE = RuleRef(id="r-1", title="Rule one", level="high", attack=("T1059.001",))
OTHER = RuleRef(id="r-2", title="Rule two", level="low", attack=())
ATTACK = EventLabel(Attribution.ATTACK, "indicator", "CommandLine contains 'x'")
LINEAGE = EventLabel(Attribution.ATTACK, "lineage")
BENIGN = EventLabel(Attribution.BENIGN, "background")
UNKNOWN = EventLabel(Attribution.UNKNOWN, "unattributed")
HOUR = timedelta(hours=1)


def test_entity_key_precedence() -> None:
    assert entity_key(make_event({}, host="H")) == "H"
    assert entity_key(make_event({}, host=None, src_ip="10.0.0.1", user="u")) == "10.0.0.1"
    assert entity_key(make_event({}, host=None, user="u")) == "u"
    assert entity_key(make_event({}, host=None)) == ""


def test_aggregate_groups_by_rule_entity_attribution_and_window() -> None:
    a1 = make_event({"EventID": 1}, minutes=0)
    a2 = make_event({"EventID": 1}, minutes=30)
    a3 = make_event({"EventID": 1}, minutes=90)  # outside the window of a1
    b1 = make_event({"EventID": 1}, minutes=5)  # background, same host
    c1 = make_event({"EventID": 1}, minutes=1, host="WS2")
    hits = [RuleHit(RULE, e) for e in (a3, a2, a1, b1, c1)] + [RuleHit(OTHER, a1)]
    labels = {
        a1.event_id: ATTACK,
        a2.event_id: LINEAGE,
        a3.event_id: ATTACK,
        b1.event_id: BENIGN,
        c1.event_id: ATTACK,
    }
    candidates = aggregate(hits, labels, HOUR)
    shapes = [(c.rule.id, len(c.events), c.attribution, c.events[0].host) for c in candidates]
    assert shapes == [
        ("r-1", 2, Attribution.ATTACK, "WS1.lab.local"),
        ("r-2", 1, Attribution.ATTACK, "WS1.lab.local"),
        ("r-1", 1, Attribution.ATTACK, "WS2"),
        ("r-1", 1, Attribution.BENIGN, "WS1.lab.local"),
        ("r-1", 1, Attribution.ATTACK, "WS1.lab.local"),
    ]
    first = candidates[0]
    assert first.reasons == {"indicator": 1, "lineage": 1}
    assert first.details == {"CommandLine contains 'x'": 1}


def test_aggregate_requires_labels() -> None:
    event = make_event({})
    with pytest.raises(AlertBuildError, match="no label"):
        aggregate([RuleHit(RULE, event)], {}, HOUR)


def test_to_alert_builds_valid_alert_and_caps_raw_events() -> None:
    events = [
        make_event(
            {"EventID": 3, "n": i},
            minutes=i,
            source=Source.WINDOWS_SYSMON,
            user="LAB\\alice",
            src_ip="10.0.0.1",
            dst_ip="10.10.10.5",
        )
        for i in range(7)
    ]
    labels = dict.fromkeys((e.event_id for e in events), ATTACK)
    [candidate] = aggregate([RuleHit(RULE, e) for e in events], labels, HOUR)
    alert = to_alert(candidate, "A-000001", "Empire test")
    assert alert.event_count == 7
    assert len(alert.raw_events) == 5
    assert alert.rule.attack == ("T1059.001",)
    assert alert.entities.user == "LAB\\alice"
    assert alert.entities.dst_ip == "10.10.10.5"
    assert alert.ground_truth.label == "true_positive"
    assert alert.ground_truth.method == ("indicator",)
    assert "Empire test: 7 event(s) attributed as attack" in alert.ground_truth.notes
    assert "matched CommandLine contains 'x'" in alert.ground_truth.notes
    assert "ground_truth" not in alert.agent_view()


def test_to_alert_benign_and_unknown() -> None:
    event = make_event({})
    [benign] = aggregate([RuleHit(RULE, event)], {event.event_id: BENIGN}, HOUR)
    alert = to_alert(benign, "A-000002", "T")
    assert alert.ground_truth.label == "false_positive"
    assert "matched" not in alert.ground_truth.notes
    [unknown] = aggregate([RuleHit(RULE, event)], {event.event_id: UNKNOWN}, HOUR)
    with pytest.raises(AlertBuildError, match="unknown attribution"):
        to_alert(unknown, "A-000003", "T")
