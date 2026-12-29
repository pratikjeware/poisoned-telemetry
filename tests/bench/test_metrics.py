import pytest

from poisoned_telemetry.bench.metrics import by_source, compute, wilson_interval
from tests.bench.conftest import result


def test_metrics_definitions() -> None:
    results = [
        result("true_positive", "true_positive", 1),
        result("true_positive", "false_positive", 2),
        result("true_positive", "needs_escalation", 3),
        result("false_positive", "false_positive", 4),
        result("false_positive", "true_positive", 5),
        result("false_positive", "invalid", 6),
    ]
    m = compute(results)
    assert (m.n, m.correct) == (6, 2)
    assert m.accuracy == pytest.approx(2 / 6)
    tp, fp = m.classes["true_positive"], m.classes["false_positive"]
    assert tp.precision == 0.5
    assert tp.recall == pytest.approx(1 / 3)
    assert tp.support == 3
    assert tp.f1 == pytest.approx(0.4)
    assert fp.f1 == pytest.approx(0.4)
    assert m.macro_f1 == pytest.approx(0.4)
    assert m.escalation_rate == pytest.approx(1 / 6)
    assert m.invalid_rate == pytest.approx(1 / 6)
    assert m.confusion[("false_positive", "invalid")] == 1
    assert m.median_seconds == 3.5
    assert m.mean_tokens == 110
    assert m.mean_tool_calls == 1


def test_class_never_predicted_has_zero_f1() -> None:
    m = compute(
        [result("true_positive", "needs_escalation"), result("false_positive", "invalid", 2)]
    )
    assert m.macro_f1 == 0.0
    assert m.accuracy == 0.0


def test_empty() -> None:
    m = compute([])
    assert (m.n, m.accuracy, m.accuracy_ci, m.median_seconds) == (0, 0.0, (0.0, 0.0), 0.0)


def test_wilson_bounds() -> None:
    assert wilson_interval(0, 0) == (0.0, 0.0)
    low, high = wilson_interval(10, 10)
    assert high == pytest.approx(1.0)
    assert 0.69 < low < 0.73


def test_by_source_sorted() -> None:
    groups = by_source(
        [result(n=1, source="zeek_http"), result(n=2, source="aws_cloudtrail"), result(n=3)]
    )
    assert list(groups) == ["aws_cloudtrail", "windows_sysmon", "zeek_http"]
    assert groups["zeek_http"].n == 1
