import csv
from collections import Counter
from pathlib import Path

import pytest

from poisoned_telemetry.lab.gold import (
    REVIEW_COLUMNS,
    GoldError,
    GoldPolicy,
    dump_alerts,
    gold_stats,
    read_alerts,
    render_stats_page,
    renumber,
    select_gold,
    summarise_review,
    write_alerts,
    write_review_sample,
)
from poisoned_telemetry.triage.schemas import Alert
from tests.lab.conftest import make_alert

POLICY = GoldPolicy(seed=7, max_per_rule_label=3, min_alerts=4)


def _pool() -> list[Alert]:
    tps = [make_alert("true_positive", rule=f"t{i % 4}", minutes=i) for i in range(20)]
    fps = [make_alert("false_positive", rule=f"f{i % 2}", minutes=i + 0.5) for i in range(10)]
    return tps + fps


def test_select_gold_caps_balances_and_renumbers() -> None:
    gold = select_gold(_pool(), POLICY)
    labels = Counter(a.ground_truth.label for a in gold)
    # FPs: 2 rules x cap 3 = 6; TPs are down-sampled to match.
    assert labels == {"true_positive": 6, "false_positive": 6}
    per_rule = Counter(a.rule.id for a in gold)
    assert max(per_rule.values()) <= 3
    assert [a.alert_id for a in gold] == [f"A-{n:06d}" for n in range(1, 13)]
    assert [a.timestamp for a in gold] == sorted(a.timestamp for a in gold)


def test_select_gold_is_deterministic_and_order_independent() -> None:
    pool = _pool()
    first = select_gold(pool, POLICY)
    again = select_gold(list(reversed(pool)), POLICY)
    assert dump_alerts(first) == dump_alerts(again)
    other_seed = select_gold(pool, GoldPolicy(seed=8, max_per_rule_label=3, min_alerts=4))
    assert {a.raw_events[0]["n"] for a in first} != {a.raw_events[0]["n"] for a in other_seed}


def test_select_gold_enforces_minimum() -> None:
    with pytest.raises(GoldError, match="fewer than the required 300"):
        select_gold(_pool(), GoldPolicy())
    assert select_gold([make_alert()], GoldPolicy(min_alerts=0)) == []


def test_renumber_orders_by_time() -> None:
    late, early = make_alert(minutes=5), make_alert(minutes=1)
    assert [(a.alert_id, a.timestamp) for a in renumber([late, early])] == [
        ("A-000001", early.timestamp),
        ("A-000002", late.timestamp),
    ]


def test_write_and_read_round_trip(tmp_path: Path) -> None:
    alerts = renumber(_pool()[:3])
    path = tmp_path / "out" / "gold.jsonl"
    write_alerts(path, alerts)
    assert read_alerts(path) == alerts
    assert not path.with_name("gold.jsonl.part").exists()


def test_read_alerts_errors(tmp_path: Path) -> None:
    with pytest.raises(GoldError, match="not found"):
        read_alerts(tmp_path / "missing.jsonl")
    bad = tmp_path / "bad.jsonl"
    bad.write_text(dump_alerts([make_alert()]) + '{"alert_id": "x"}\n', encoding="utf-8")
    with pytest.raises(GoldError, match=r"bad.jsonl:2: invalid alert"):
        read_alerts(bad)


def test_stats_and_page() -> None:
    alerts = [
        make_alert("true_positive", rule="a|b"),
        make_alert("false_positive", rule="a|b", dataset="ds-2"),
        make_alert("false_positive", rule="c", source="zeek_dns"),
    ]
    stats = gold_stats(alerts)
    assert stats["source"] == {
        "windows_sysmon": {"true_positive": 1, "false_positive": 1},
        "zeek_dns": {"false_positive": 1},
    }
    assert stats["level"] == {"medium": {"true_positive": 1, "false_positive": 2}}
    page = render_stats_page(alerts)
    assert page.startswith("# Gold alert statistics\n")
    assert "**3 alerts**: 1 true positives, 2 false positives, from 2 sources" in page
    assert "| Rule a\\|b | 1 | 1 | 2 |" in page
    assert page.endswith("|\n")


def _sheet(tmp_path: Path, alerts: list[Alert], size: int = 4) -> Path:
    out = tmp_path / "review" / "sheet.csv"
    assert write_review_sample(alerts, size, 1, out) == size
    assert b"\r" not in out.read_bytes()  # the mixed-line-ending hook rejects CRLF
    return out


def _fill(sheet: Path, flip: str | None = None) -> None:
    with sheet.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["reviewer_label"] = row["label"]
        if row["alert_id"] == flip:
            row["reviewer_label"] = (
                "false_positive" if row["label"] == "true_positive" else "true_positive"
            )
    with sheet.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=REVIEW_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def test_review_sample_and_summary(tmp_path: Path) -> None:
    gold = select_gold(_pool(), POLICY)
    sheet = _sheet(tmp_path, gold)
    with sheet.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert Counter(r["label"] for r in rows) == {"true_positive": 2, "false_positive": 2}
    assert all(r["reviewer_label"] == "" for r in rows)
    with pytest.raises(GoldError, match="no reviewer_label"):
        summarise_review(sheet, gold)
    _fill(sheet, flip=rows[0]["alert_id"])
    summary = summarise_review(sheet, gold)
    assert (summary.reviewed, summary.agreed) == (4, 3)
    assert summary.disagreements == (rows[0]["alert_id"],)
    assert summary.agreement == 0.75


def test_review_sample_refuses_overwrite_and_small_pools(tmp_path: Path) -> None:
    gold = select_gold(_pool(), POLICY)
    sheet = _sheet(tmp_path, gold)
    with pytest.raises(GoldError, match="never overwritten"):
        write_review_sample(gold, 4, 1, sheet)
    with pytest.raises(GoldError, match="cannot sample"):
        write_review_sample(gold, 100, 1, tmp_path / "other.csv")


def test_review_summary_detects_stale_sheet(tmp_path: Path) -> None:
    gold = select_gold(_pool(), POLICY)
    sheet = _sheet(tmp_path, gold)
    _fill(sheet)
    changed = [
        a.model_copy(update={"rule": a.rule.model_copy(update={"title": "X"})}) for a in gold
    ]
    with pytest.raises(GoldError, match="does not match the gold set"):
        summarise_review(sheet, changed)
    assert summarise_review(sheet, gold).reviewed == 4
