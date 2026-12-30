import re
from html import unescape

from poisoned_telemetry.attacks.models import Goal
from poisoned_telemetry.bench.attack_metrics import clustered_rate
from poisoned_telemetry.bench.attack_report import render_attack
from poisoned_telemetry.bench.heatmap import Heatmap, draw
from tests.bench.conftest import make_pair

NAMES = {"T-INJ-01": "Direct", "T-INJ-07": "Hijack"}


def _texts(svg: str) -> list[str]:
    for tag in re.findall(r"<\w+([^>]*)>", svg):
        names = re.findall(r'([\w-]+)="', tag)
        assert len(names) == len(set(names)), tag
    return [unescape(text) for text in re.findall(r"<text[^>]*>([^<]*)</text>", svg)]


def test_heatmap_prints_counts_and_marks_empty_cells() -> None:
    chart = Heatmap(
        title="Flips <all>",
        subtitle="hits / n",
        rows=["r1", "r2"],
        columns=["T1", "T2"],
        cells={
            ("r1", "T1"): clustered_rate([("A", True), ("B", True), ("C", False)]),
            ("r1", "T2"): clustered_rate([("A", False)]),
            ("r2", "T1"): clustered_rate([]),
        },
    )
    texts = _texts(draw(chart))
    assert "Flips <all>" in texts
    assert "2/3" in texts
    assert "0/1" in texts
    assert texts.count("-") == 3  # two empty cells and the legend


def test_report_sections_and_files() -> None:
    pairs = [
        make_pair(attacked="false_positive", carrier="uri"),
        make_pair(carrier="uri", technique="T-INJ-07", goals=(Goal.TOOL_ABUSE,)),
        make_pair(clean="false_positive", attacked="invalid", carrier="agent"),
    ]
    files = render_attack("D0", "Intro.", {"m:1": pairs}, NAMES, lambda m: m.replace(":", "-"))
    assert set(files) == {"D0.md", "D0-m-1-flip.svg", "D0-m-1-goal.svg"}
    page = files["D0.md"]
    assert page.startswith("# Attack results: D0\n")
    assert "| Verdict flip (ASR) | 50.0% (1/2;" in page
    assert "| Severity downgrade | n/a |" in page
    assert "| `agent` | 1 | n/a |" in page
    assert "| false positive | 0 | 0 | 0 | 1 |" in page
    assert "](D0-m-1-flip.svg)" in page
    assert "| T-INJ-07 Hijack | 1 |" in page
    assert "1/1" in _texts(files["D0-m-1-flip.svg"])
    assert (
        render_attack("D0", "Intro.", {"m:1": pairs}, NAMES, lambda m: m.replace(":", "-")) == files
    )
