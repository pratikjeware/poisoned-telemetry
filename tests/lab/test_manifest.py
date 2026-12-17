from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from poisoned_telemetry.lab.manifest import (
    Dataset,
    Indicator,
    Manifest,
    ManifestError,
    field_values,
    load_manifest,
)
from tests.conftest import REPO_ROOT, WriteYaml
from tests.lab.conftest import make_dataset, manifest_data

MANIFEST = REPO_ROOT / "lab" / "datasets" / "manifest.yaml"


def test_committed_manifest_is_valid() -> None:
    manifest = load_manifest(MANIFEST, 1024 * 1024)
    assert len(manifest.datasets) >= 20
    assert {d.format for d in manifest.datasets} == {"otrf_windows_json", "pcap", "cloudtrail_json"}
    for dataset in manifest.datasets:
        url = manifest.url_for(dataset)
        assert manifest.upstreams[dataset.upstream].commit in url
        assert url.startswith("https://")


def test_committed_manifest_licences_are_permissive() -> None:
    manifest = load_manifest(MANIFEST, 1024 * 1024)
    assert {u.licence for u in manifest.upstreams.values()} <= {"MIT", "Apache-2.0"}


@pytest.mark.parametrize(
    ("record", "path", "expected"),
    [
        ({"a": "x"}, "a", ["x"]),
        ({"a": {"b": {"c": 5}}}, "a.b.c", ["5"]),
        ({"id.orig_h": "1.2.3.4", "id": {"orig_h": "9.9.9.9"}}, "id.orig_h", ["1.2.3.4"]),
        ({"a": [1, None, "y", {"z": 1}]}, "a", ["1", "y"]),
        ({"a": None}, "a", []),
        ({"a": {"b": 1}}, "a", []),
        ({"a": "x"}, "a.b", []),
        ({}, "missing", []),
    ],
)
def test_field_values(record: dict[str, Any], path: str, expected: list[str]) -> None:
    assert field_values(record, path) == expected


@pytest.mark.parametrize(
    ("op", "value", "record", "matches"),
    [
        ("equals", "10.10.10.5", {"f": "10.10.10.5"}, True),
        ("equals", "ABC", {"f": "abc"}, True),
        ("equals", "10.10.10.5", {"f": "10.10.10.50"}, False),
        ("contains", "-NOP -STA", {"f": "powershell -noP -sta -w 1"}, True),
        ("contains", "x", {"g": "x"}, False),
        ("regex", r"\\grunthttp2?\.exe$", {"f": "C:\\Windows\\GruntHTTP2.exe"}, True),
        ("regex", r"^a$", {"f": ["b", "A"]}, True),
        ("regex", r"^a$", {"f": "ba"}, False),
    ],
)
def test_indicator_matches(op: str, value: str, record: dict[str, Any], matches: bool) -> None:
    assert (
        Indicator.model_validate({"field": "f", "op": op, "value": value}).matches(record)
        is matches
    )


def test_indicator_rejects_bad_regex_and_field() -> None:
    with pytest.raises(ValidationError, match="invalid regex"):
        Indicator(field="f", op="regex", value="(")
    with pytest.raises(ValidationError):
        Indicator(field="bad field", op="equals", value="x")
    with pytest.raises(ValidationError):
        Indicator(field="f", op="equals", value="  ")


@pytest.mark.parametrize("path", ["/etc/passwd", "a/../../b"])
def test_dataset_path_must_be_relative(path: str) -> None:
    with pytest.raises(ValidationError, match="relative"):
        make_dataset(path=path)


def test_dataset_needs_an_indicator() -> None:
    with pytest.raises(ValidationError, match="at least one indicator"):
        make_dataset(attack_indicators=[])


def test_dataset_size_bound() -> None:
    with pytest.raises(ValidationError):
        make_dataset(bytes=0)
    with pytest.raises(ValidationError):
        make_dataset(bytes=10**12)


def test_keeps_member() -> None:
    dataset = make_dataset(archive="zip", members=["*.json", "*.pcap"])
    assert dataset.keeps_member("dir/file.json")
    assert dataset.keeps_member("x.pcap")
    assert not dataset.keeps_member("__MACOSX/._file.txt")
    assert not dataset.keeps_member("__MACOSX/._file.json")


def test_manifest_resolves_sets_and_urls() -> None:
    manifest = Manifest.model_validate(manifest_data())
    dataset = manifest.datasets[0]
    assert manifest.url_for(dataset) == f"https://example.org/{'a' * 40}/data/test.json"
    assert [i.value for i in manifest.attack_indicators(dataset)] == ["-enc"]
    assert manifest.select(None) == manifest.datasets
    assert manifest.select(["ds-test"]) == manifest.datasets
    with pytest.raises(ManifestError, match="unknown dataset id"):
        manifest.select(["nope"])


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["datasets"].append(dict(d["datasets"][0])), "duplicate dataset id"),
        (lambda d: d["datasets"][0].update(upstream="missing"), "unknown upstream"),
        (lambda d: d["datasets"][0].update(indicator_sets=["missing"]), "unknown indicator set"),
        (lambda d: d["upstreams"]["up"].update(url_template="https://x/{path}"), "{commit}"),
        (lambda d: d["upstreams"]["up"].update(commit="abc"), "commit"),
        (lambda d: d.update(extra=1), "extra"),
    ],
)
def test_manifest_validation_errors(mutate: Any, message: str) -> None:
    data = manifest_data()
    mutate(data)
    with pytest.raises(ValidationError, match=message):
        Manifest.model_validate(data)


def test_load_manifest_errors(tmp_path: Path, write_yaml: WriteYaml) -> None:
    with pytest.raises(ManifestError, match="file not found"):
        load_manifest(tmp_path / "missing.yaml", 1000)
    bad = write_yaml({"schema_version": "9"})
    with pytest.raises(ManifestError, match="invalid manifest"):
        load_manifest(bad, 1000)


def test_models_are_frozen_and_strict() -> None:
    assert Dataset.model_config.get("frozen") is True
    assert Manifest.model_config.get("extra") == "forbid"
