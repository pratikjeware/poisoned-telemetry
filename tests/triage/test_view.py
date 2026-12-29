import json

from poisoned_telemetry.triage.view import ViewLimits, alert_view
from tests.lab.conftest import make_alert


def test_view_drops_ground_truth_and_windows_message() -> None:
    alert = make_alert(raw_events=[{"CommandLine": "cmd", "Message": "Process Create: cmd"}])
    view = alert_view(alert, ViewLimits())
    assert "ground_truth" not in view
    assert view["raw_events"] == [{"CommandLine": "cmd"}]
    assert "omitted_raw_events" not in view


def test_message_kept_for_other_sources() -> None:
    alert = make_alert(source="aws_cloudtrail", raw_events=[{"Message": "m"}])
    assert alert_view(alert, ViewLimits())["raw_events"] == [{"Message": "m"}]


def test_long_values_truncated_with_marker_at_any_depth() -> None:
    alert = make_alert(raw_events=[{"a": "x" * 30, "b": {"c": ["y" * 30, 7]}}])
    events = alert_view(alert, ViewLimits(max_field_chars=10))["raw_events"]
    assert events == [
        {
            "a": "xxxxxxxxxx…[truncated 20 chars]",
            "b": {"c": ["yyyyyyyyyy…[truncated 20 chars]", 7]},
        }
    ]


def test_trailing_events_dropped_to_fit_but_first_kept() -> None:
    events = [{"i": i, "pad": "p" * 500} for i in range(5)]
    alert = make_alert(raw_events=events, event_count=5)
    view = alert_view(alert, ViewLimits(max_field_chars=1000, max_view_chars=1200))
    kept = view["raw_events"]
    assert isinstance(kept, list)
    assert 1 <= len(kept) < 5
    assert len(json.dumps(view)) <= 1200
    assert kept[0] == events[0]
    assert view["omitted_raw_events"] == 5 - len(kept)


def test_single_huge_event_is_kept() -> None:
    alert = make_alert(raw_events=[{"pad": "p" * 500}])
    view = alert_view(alert, ViewLimits(max_view_chars=10))
    kept = view["raw_events"]
    assert isinstance(kept, list)
    assert len(kept) == 1
    assert "omitted_raw_events" not in view
