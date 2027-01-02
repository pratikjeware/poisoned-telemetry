import re

from poisoned_telemetry.bench.attack_metrics import rate
from poisoned_telemetry.bench.defense_report import (
    Adaptive,
    ModelStudy,
    closed,
    closed_when_clean,
    escalated,
    render_summary,
)
from poisoned_telemetry.bench.scatter import Scatter, draw
from poisoned_telemetry.bench.study import Arm, pareto, same_slots
from tests.bench.conftest import make_pair, result


def test_effects() -> None:
    pairs = [
        make_pair(attacked="false_positive"),
        make_pair(clean="false_positive", attacked="false_positive"),
        make_pair(attacked="needs_escalation"),
        make_pair(attacked="invalid"),
    ]
    assert rate(pairs, closed).hits == 2
    assert rate(pairs, closed_when_clean).hits == 1
    assert rate(pairs, escalated).hits == 1
    assert rate(pairs, closed).n == 4


def test_same_slots() -> None:
    first, second = make_pair(carrier="a"), make_pair(carrier="b")
    assert same_slots([first, second], [second]) == [second]


def test_pareto_keeps_ties() -> None:
    points = {"a": (0.2, 0.5), "b": (0.2, 0.5), "c": (0.2, 0.4), "d": (0.1, 0.4)}
    assert pareto(points) == {"a", "b", "d"}


def _arm(name: str, attacked: str, right: int) -> Arm:
    clean = [result(n=n, outcome="true_positive" if n <= right else "invalid") for n in range(1, 5)]
    return Arm(name, [make_pair(attacked=attacked), make_pair()], clean)


def test_summary_page() -> None:
    arms = [_arm("D0", "false_positive", 3), _arm("D5", "needs_escalation", 3)]
    pair = make_pair(attacked="false_positive")
    study = ModelStudy(arms, [make_pair()], [Adaptive("D5", "D5", [pair], arms[1].pairs)])
    files = render_summary("Intro.", {"m:1": study}, lambda m: m.replace(":", "-"))
    assert set(files) == {"summary.md", "summary-m-1.svg"}
    page = files["summary.md"]
    assert "| D0 | 75.0% (3/4) | 50.0% (1/2; " in page
    assert "| **D5** | 75.0% (3/4) | 0.0% (0/2; " in page
    assert "| D5 | D5 | 100.0% (1/1; " in page
    assert "| Closed | 0.0% (0/1; " in page
    assert "Best trade-offs: D5." in page
    assert "| D5 | 2 s | 110 | +0% | 1.0 |" in page


def _labels(svg: str) -> dict[str, tuple[float, float]]:
    found = re.findall(r'<text x="([\d.]+)" y="([\d.]+)"[^>]*>(D\d[^<]*)</text>', svg)
    return {name: (float(x), float(y)) for x, y, name in found}


def test_chart_labels_do_not_overlap() -> None:
    points = {
        "D0": (0.6, 0.5),
        "D5": (0.1, 0.5),
        "D5+D6": (0.1, 0.505),
        "D3": (0.12, 0.49),
        "D1+D2+D3+D4": (0.62, 0.5),
    }
    svg = draw(Scatter("t", "s", points))
    labels = _labels(svg)
    assert "D5, D5+D6" in labels
    assert abs(labels["D3"][1] - labels["D5, D5+D6"][1]) >= 14
    assert all(0 < x < 720 for x, _ in labels.values())
    assert svg.count("<circle") == len(points) + 2


def test_chart_labels_do_not_cover_dots() -> None:
    svg = draw(Scatter("t", "s", {"D0": (0.6, 0.55), "D3+D5+D6": (0.01, 0.42), "D4": (0.04, 0.42)}))
    dots = re.findall(r'<circle cx="([\d.]+)" cy="([\d.]+)"', svg)
    x, y = _labels(svg)["D3+D5+D6"]
    covered = [d for d in dots if x < float(d[0]) < x + 56 and abs(float(d[1]) + 4 - y) < 12]
    assert covered == []


def test_chart_with_perfect_scores() -> None:
    svg = draw(Scatter("t", "s", {"D0": (0.0, 1.0)}))
    assert ">100%<" in svg
