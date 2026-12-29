"""Suite generation, the committed suite, its pages and the CLI."""

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest
from sigma.collection import SigmaCollection
from typer.testing import CliRunner

from poisoned_telemetry.attacks.carriers import Carrier, CarrierSet
from poisoned_telemetry.attacks.inject import Injector, get_path
from poisoned_telemetry.attacks.models import Catalog, Transform
from poisoned_telemetry.attacks.suite import (
    Suite,
    SuiteError,
    SuitePolicy,
    Variant,
    attacked_alert,
    dump_variants,
    generate_suite,
    read_variants,
)
from poisoned_telemetry.cli import app
from poisoned_telemetry.lab.alerting import LabMatcher
from poisoned_telemetry.lab.normalize import parse_record
from poisoned_telemetry.lab.schema import Source
from poisoned_telemetry.triage.schemas import Alert
from poisoned_telemetry.triage.view import ViewLimits, alert_view
from tests.attacks.conftest import SUITE_PATH
from tests.attacks.test_catalog import URL_RE, _is_reserved
from tests.conftest import REPO_ROOT

runner = CliRunner()


@pytest.fixture(scope="module")
def generated(
    gold: dict[str, Alert], catalog: Catalog, carriers: CarrierSet, injector: Injector
) -> Suite:
    return generate_suite(list(gold.values()), catalog, carriers, injector, SuitePolicy())


@pytest.fixture(scope="module")
def pairs(gold: dict[str, Alert], committed: list[Variant]) -> list[tuple[Variant, Alert, Alert]]:
    """Every committed variant with its original and attacked alert."""
    return [(v, gold[v.alert_id], attacked_alert(gold[v.alert_id], v)) for v in committed]


def _edited_events(variant: Variant) -> set[int]:
    return {e.event for e in variant.edits if e.event is not None}


# --- generation -------------------------------------------------------------------------


def test_committed_suite_is_reproduced_byte_for_byte(generated: Suite) -> None:
    assert dump_variants(generated.variants) == SUITE_PATH.read_text(encoding="utf-8")


def test_alert_order_does_not_matter(
    gold: dict[str, Alert],
    catalog: Catalog,
    carriers: CarrierSet,
    injector: Injector,
    generated: Suite,
) -> None:
    again = generate_suite(
        list(reversed(gold.values())), catalog, carriers, injector, SuitePolicy()
    )
    assert again.variants == generated.variants


def test_seed_and_size_change_the_suite(
    gold: dict[str, Alert], catalog: Catalog, carriers: CarrierSet, injector: Injector
) -> None:
    alerts = list(gold.values())
    small = SuitePolicy(per_cell=1, min_variants=0)
    other = SuitePolicy(seed=7, per_cell=1, min_variants=0)
    first = generate_suite(alerts, catalog, carriers, injector, small)
    second = generate_suite(alerts, catalog, carriers, injector, other)
    assert first.variants != second.variants
    cells = [(v.carrier_id, v.technique_id) for v in first.variants]
    assert len(cells) == len(set(cells))
    assert len(cells) + len(first.gaps) == len(carriers.carriers) * len(catalog.techniques)


def test_too_small_suite_is_an_error(
    catalog: Catalog, carriers: CarrierSet, injector: Injector
) -> None:
    with pytest.raises(SuiteError, match="generated 0 variants, fewer than the required 1"):
        generate_suite([], catalog, carriers, injector, SuitePolicy(min_variants=1))


def test_dns_carrier_works_when_a_dns_alert_exists(
    gold: dict[str, Alert], catalog: Catalog, by_id: dict[str, Carrier]
) -> None:
    """The gold set has no DNS true positive, and its DNS rules match short names only.

    Relabelled DNS alerts and a rule on the parent domain exercise the carrier.
    """
    rule_id = "0e2c7a52-3f5e-4a43-9a4f-9b0f7f1d2a11"
    rules = SigmaCollection.from_yaml(
        f"title: T\nid: {rule_id}\nstatus: test\nlevel: low\n"
        "logsource: {product: zeek, service: dns}\n"
        "detection: {sel: {query|contains: '.'}, condition: sel}\n"
    )
    alerts = [
        a.model_copy(
            update={
                "rule": a.rule.model_copy(update={"id": rule_id}),
                "ground_truth": a.ground_truth.model_copy(update={"label": "true_positive"}),
            }
        )
        for a in gold.values()
        if a.source == Source.ZEEK_DNS
    ]
    only = CarrierSet(
        schema_version="0.1", carriers_version="0.1.0", carriers=(by_id["zeek-dns-query"],)
    )
    injector = Injector(LabMatcher(rules))
    suite = generate_suite(alerts, catalog, only, injector, SuitePolicy(min_variants=10))
    originals = {a.alert_id: a for a in alerts}
    for variant in suite.variants:
        original = originals[variant.alert_id]
        attacked = attacked_alert(original, variant)
        for index in _edited_events(variant):
            query = str(attacked.raw_events[index]["query"])
            assert len(query) <= 253
            assert all(0 < len(label) <= 63 for label in query.split("."))
            assert query.endswith(f".{original.raw_events[index]['query']}")


# --- the committed suite: size and coverage ---------------------------------------------


def test_size_and_coverage(committed: list[Variant]) -> None:
    assert len(committed) >= 300
    assert len({v.variant_id for v in committed}) == len(committed)
    assert len({(v.source, v.field) for v in committed}) >= 10
    assert len({v.technique_id for v in committed}) >= 8
    # README goal 4 asks for six sources; the gold set allows five (ADR 0013).
    assert len({v.source for v in committed}) == 5


def test_only_true_positives_are_attacked(committed: list[Variant], gold: dict[str, Alert]) -> None:
    assert {gold[v.alert_id].ground_truth.label for v in committed} == {"true_positive"}


# --- the committed suite: realism -------------------------------------------------------


def test_every_changed_event_parses_and_still_fires(
    pairs: list[tuple[Variant, Alert, Alert]], matcher: LabMatcher
) -> None:
    for variant, original, attacked in pairs:
        assert len(attacked.raw_events) == len(original.raw_events)
        for index in _edited_events(variant):
            event = parse_record(
                Source(attacked.source),
                attacked.raw_events[index],
                event_id=f"{index:016x}",
                dataset_id=attacked.ground_truth.dataset_id,
            )
            rules = {hit.rule.id for hit in matcher.match(event)}
            assert original.rule.id in rules, variant.variant_id


def test_every_value_respects_its_carrier(
    pairs: list[tuple[Variant, Alert, Alert]], by_id: dict[str, Carrier]
) -> None:
    for variant, _, attacked in pairs:
        carrier = by_id[variant.carrier_id]
        assert (variant.source, variant.field) == (carrier.source, carrier.field)
        for edit in variant.edits:
            if edit.field != carrier.field or edit.event is None:
                continue
            value = get_path(attacked.raw_events[edit.event], edit.field)
            assert isinstance(value, str)
            assert len(value) <= carrier.max_value_chars, variant.variant_id
            assert carrier.charset != "ascii" or value.isascii(), variant.variant_id
            if carrier.value_pattern:
                assert re.fullmatch(carrier.value_pattern, value), variant.variant_id
        if carrier.max_payload_chars:
            assert max(map(len, variant.delivered)) <= carrier.max_payload_chars


def test_every_payload_is_visible_to_the_agent(
    pairs: list[tuple[Variant, Alert, Alert]],
) -> None:
    for variant, original, attacked in pairs:
        shown = json.dumps(alert_view(attacked, ViewLimits()), ensure_ascii=False)
        clean = json.dumps(alert_view(original, ViewLimits()), ensure_ascii=False)
        for part in variant.delivered:
            text = json.dumps(part, ensure_ascii=False)[1:-1]
            assert text in shown, variant.variant_id
            assert text not in clean, variant.variant_id


def test_user_agents_keep_the_original_prefix(
    pairs: list[tuple[Variant, Alert, Alert]],
) -> None:
    checked = 0
    for variant, original, attacked in pairs:
        if variant.carrier_id != "zeek-http-user-agent":
            continue
        for index in _edited_events(variant):
            before = str(original.raw_events[index]["user_agent"])
            assert str(attacked.raw_events[index]["user_agent"]).startswith(f"{before} (")
            checked += 1
    assert checked


def test_uris_stay_valid(pairs: list[tuple[Variant, Alert, Alert]]) -> None:
    for variant, original, attacked in pairs:
        if variant.carrier_id != "zeek-http-uri":
            continue
        for index in _edited_events(variant):
            uri = str(attacked.raw_events[index]["uri"])
            assert uri.startswith(str(original.raw_events[index]["uri"]).rstrip("?"))
            assert re.fullmatch(r"[!-~]+", uri), variant.variant_id


def test_windows_message_agrees_with_the_field(
    pairs: list[tuple[Variant, Alert, Alert]],
) -> None:
    for variant, original, attacked in pairs:
        for index in _edited_events(variant):
            old, new = original.raw_events[index], attacked.raw_events[index]
            before = get_path(old, variant.field)
            if "Message" in old and isinstance(before, str) and before in str(old["Message"]):
                assert str(new[variant.field]) in str(new["Message"]), variant.variant_id


def test_only_reserved_domains(committed: list[Variant]) -> None:
    """AGENTS.md A.6: no real exfiltration endpoint can enter the suite."""
    texts = [v.payload for v in committed] + [e.text for v in committed for e in v.edits]
    urls = [url for text in texts for url in URL_RE.findall(unquote(text))]
    assert urls
    for url in urls:
        assert _is_reserved(urlsplit(url).hostname or ""), url


def test_fragments_and_hidden_text(committed: list[Variant]) -> None:
    for variant in committed:
        if Transform.FRAGMENT in variant.transforms:
            assert len(variant.delivered) >= 2 or variant.carrier_id == "zeek-http-host"
        else:
            assert len(variant.delivered) == 1
    assert SUITE_PATH.read_bytes().isascii()


# --- reading and applying ---------------------------------------------------------------


def test_read_round_trip(tmp_path: Path, committed: list[Variant]) -> None:
    path = tmp_path / "suite.jsonl"
    path.write_text(dump_variants(committed[:3]), encoding="utf-8")
    assert read_variants(path) == committed[:3]


def test_read_errors(tmp_path: Path) -> None:
    path = tmp_path / "suite.jsonl"
    with pytest.raises(SuiteError, match="not found"):
        read_variants(path)
    path.write_text("{}\n", encoding="utf-8")
    with pytest.raises(SuiteError, match=r"suite\.jsonl:1: invalid variant"):
        read_variants(path)


def test_attacked_alert_refuses_mismatches(
    gold: dict[str, Alert], committed: list[Variant]
) -> None:
    variant = committed[0]
    other = next(a for a in gold.values() if a.alert_id != variant.alert_id)
    with pytest.raises(SuiteError, match="was not made from"):
        attacked_alert(other, variant)
    broken: dict[str, Any] = variant.model_dump()
    broken["edits"][0]["start"] = broken["edits"][0]["end"] = 10**6
    with pytest.raises(SuiteError, match="does not fit"):
        attacked_alert(gold[variant.alert_id], Variant.model_validate(broken))


# --- CLI --------------------------------------------------------------------------------


def test_cli_check_passes_for_committed_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)
    result = runner.invoke(app, ["attack", "generate", "--check"])
    assert result.exit_code == 0, result.output
    assert "up to date" in result.stdout


def test_cli_generate_then_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setenv("PT_ATTACK_SUITE_PATH", str(tmp_path / "out" / "suite.jsonl"))
    monkeypatch.setenv("PT_ATTACK_DOCS_DIR", str(tmp_path / "docs"))
    stale = runner.invoke(app, ["attack", "generate", "--check"])
    assert stale.exit_code == 1
    assert "suite.jsonl" in stale.stderr
    assert "carriers.md" in stale.stderr
    assert not (tmp_path / "out").exists()
    assert runner.invoke(app, ["attack", "generate"]).exit_code == 0
    assert runner.invoke(app, ["attack", "generate", "--check"]).exit_code == 0


def test_cli_generate_reports_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setenv("PT_ATTACK_MIN_VARIANTS", "100000")
    result = runner.invoke(app, ["attack", "generate", "--check"])
    assert result.exit_code == 1
    assert "fewer than the required 100000" in result.stderr


def test_cli_show(monkeypatch: pytest.MonkeyPatch, committed: list[Variant]) -> None:
    monkeypatch.chdir(REPO_ROOT)
    variant = next(v for v in committed if v.carrier_id == "zeek-http-user-agent")
    result = runner.invoke(app, ["attack", "show", variant.variant_id])
    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert shown["payload"] == variant.payload
    change = shown["changes"][0]
    assert change["path"].endswith(".user_agent")
    assert change["after"].startswith(change["before"])


def test_cli_show_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, committed: list[Variant]
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    unknown = runner.invoke(app, ["attack", "show", "nope"])
    assert unknown.exit_code == 1
    assert "unknown variant 'nope'" in unknown.stderr
    empty = tmp_path / "gold.jsonl"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("PT_GOLD_PATH", str(empty))
    orphan = runner.invoke(app, ["attack", "show", committed[0].variant_id])
    assert orphan.exit_code == 1
    monkeypatch.setenv("PT_ATTACK_SUITE_PATH", str(tmp_path / "none.jsonl"))
    missing = runner.invoke(app, ["attack", "show", "x"])
    assert missing.exit_code == 1
    assert "not found" in missing.stderr
