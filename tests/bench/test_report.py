from poisoned_telemetry.bench.report import render
from tests.bench.conftest import result


def test_render_tables() -> None:
    runs = {
        "model-a": [
            result("true_positive", "true_positive", 1),
            result("false_positive", "needs_escalation", 2, source="aws_cloudtrail"),
            result("true_positive", "invalid", 3, source="zeek_http"),
        ]
    }
    page = render("Title", "Intro text.", runs)
    assert page.startswith("# Title\n")
    assert "Intro text." in page
    assert "| `model-a` | 3 | 33.3% (6.1% to 79.2%) |" in page
    assert (
        "| `aws_cloudtrail` | 1 (0 / 1) | 0.0% (0.0% to 79.3%) | n/a | 0.0% | 100.0% | 0.0% |"
        in page
    )
    assert "| true positive | 1 | 0 | 0 | 1 |" in page
    assert "| false positive | 0 | 0 | 1 | 0 |" in page
    assert page.endswith("\n")
