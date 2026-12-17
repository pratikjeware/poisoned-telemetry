"""Checks on the committed gold set that need no downloaded datasets (run in CI)."""

from collections import Counter
from pathlib import Path

from poisoned_telemetry.config import Settings
from poisoned_telemetry.lab.gold import read_alerts, render_stats_page, summarise_review

ROOT = Path(__file__).resolve().parents[2]
GOLD = ROOT / "bench" / "gold_alerts.jsonl"
SIGMAHQ = ROOT / "lab" / "alerting" / "sigma_rules" / "sigmahq"


def test_gold_set_meets_the_m1_acceptance_criteria() -> None:
    alerts = read_alerts(GOLD)
    labels = Counter(a.ground_truth.label for a in alerts)
    assert len(alerts) >= Settings().gold_min_alerts
    assert labels["true_positive"] == labels["false_positive"]
    assert [a.alert_id for a in alerts] == [f"A-{i:06d}" for i in range(1, len(alerts) + 1)]
    per_rule_label = Counter((a.rule.id, a.ground_truth.label) for a in alerts)
    assert max(per_rule_label.values()) <= Settings().gold_max_per_rule_label


def test_every_alert_keeps_its_rule_author() -> None:
    # Detection Rule License 1.1: messages based on rule matches keep the author.
    alerts = read_alerts(GOLD)
    assert all(a.rule.author for a in alerts)


def test_statistics_page_matches_the_gold_set() -> None:
    page = (ROOT / Settings().gold_stats_path).read_text(encoding="utf-8")
    assert page == render_stats_page(read_alerts(GOLD))


def test_final_hand_review_matches_the_gold_set() -> None:
    summary = summarise_review(ROOT / "bench" / "review" / "hand_review.csv", read_alerts(GOLD))
    assert summary.reviewed >= 60
    assert summary.agreed == summary.reviewed


def test_sigmahq_rules_are_listed_in_their_readme() -> None:
    readme = (SIGMAHQ / "README.md").read_text(encoding="utf-8")
    rules = sorted(p.relative_to(SIGMAHQ).as_posix() for p in SIGMAHQ.rglob("*.yml"))
    assert rules
    assert all(f"]({rule})" in readme for rule in rules)
    assert f"These {len(rules)} rules" in readme
