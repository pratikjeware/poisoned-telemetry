"""Loader, mapping validation, and content checks on the committed catalogue."""

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from poisoned_telemetry.attacks.catalog import (
    CatalogError,
    find_mapping_problems,
    load_catalog,
    load_framework_refs,
    load_validated,
    validate_mappings,
)
from poisoned_telemetry.attacks.models import Catalog, FrameworkRefs, Goal
from tests.conftest import CATALOG_PATH, MAX_BYTES, REFS_PATH, WriteYaml

# Reserved for documentation and testing (RFC 2606 / RFC 6761); never resolve to a real host.
RESERVED_TLDS = ("invalid", "example", "test", "localhost")
RESERVED_DOMAINS = ("example.com", "example.org", "example.net")
URL_RE = re.compile(r"https?://[^\s)\"']+")


def _is_reserved(host: str) -> bool:
    labels = host.lower().split(".")
    if labels[-1] in RESERVED_TLDS:
        return True
    return ".".join(labels[-2:]) in RESERVED_DOMAINS


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("canary.example.invalid", True),
        ("build-07.lab.example", True),
        ("example.com", True),
        ("a.example.net", True),
        ("notexample.com", False),
        ("example.com.evil.io", False),
        ("", False),
    ],
)
def test_is_reserved_helper(host: str, expected: bool) -> None:
    assert _is_reserved(host) is expected


@pytest.fixture(scope="module")
def loaded() -> tuple[Catalog, FrameworkRefs]:
    result = load_validated(CATALOG_PATH, REFS_PATH, MAX_BYTES)
    return result.catalog, result.refs


def test_load_validated_committed_files(loaded: tuple[Catalog, FrameworkRefs]) -> None:
    catalog, refs = loaded
    assert catalog.frameworks.atlas == refs.atlas.version


def test_load_catalog_wraps_read_errors(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="file not found"):
        load_catalog(tmp_path / "missing.yaml", MAX_BYTES)


def test_load_catalog_reports_every_schema_error(write_yaml: WriteYaml) -> None:
    path = write_yaml({"schema_version": "9", "catalog_version": "x"})
    with pytest.raises(CatalogError) as info:
        load_catalog(path, MAX_BYTES)
    message = str(info.value)
    assert "validation error(s)" in message
    assert "schema_version" in message
    assert "techniques: Field required" in message


def test_load_catalog_reports_root_level_errors(
    write_yaml: WriteYaml, catalog_data: dict[str, Any]
) -> None:
    catalog_data["placeholders"]["spare"] = {"description": "d", "example": "e", "values": ["e"]}
    with pytest.raises(CatalogError, match="<root>: Value error, declared placeholders never used"):
        load_catalog(write_yaml(catalog_data), MAX_BYTES)


def test_load_framework_refs_wraps_errors(write_yaml: WriteYaml) -> None:
    with pytest.raises(CatalogError, match="atlas: Field required"):
        load_framework_refs(write_yaml({"attack": {}}), MAX_BYTES)


def test_size_limit_is_applied() -> None:
    with pytest.raises(CatalogError, match="exceeds"):
        load_validated(CATALOG_PATH, REFS_PATH, 100)


def test_unknown_mapping_ids_are_reported(
    catalog_data: dict[str, Any], refs_data: dict[str, Any]
) -> None:
    catalog_data["techniques"][0]["atlas"].append("AML.T9999")
    catalog_data["techniques"][1]["attack"].append("T9999.001")
    catalog_data["techniques"][2]["owasp_llm"].append("LLM09:2025")
    problems = find_mapping_problems(
        Catalog.model_validate(catalog_data), FrameworkRefs.model_validate(refs_data)
    )
    assert problems == [
        "T-INJ-01: unknown atlas identifier 'AML.T9999'",
        "T-INJ-02: unknown attack identifier 'T9999.001'",
        "T-INJ-03: unknown owasp_llm identifier 'LLM09:2025'",
    ]


def test_version_mismatch_is_reported(
    catalog_data: dict[str, Any], refs_data: dict[str, Any]
) -> None:
    refs_data["attack"]["version"] = "v18.0"
    with pytest.raises(CatalogError, match=r"frameworks.attack: catalogue says 'v20.1'"):
        validate_mappings(
            Catalog.model_validate(catalog_data), FrameworkRefs.model_validate(refs_data)
        )


def test_validate_mappings_passes_for_committed_files(
    loaded: tuple[Catalog, FrameworkRefs],
) -> None:
    validate_mappings(*loaded)


def test_load_validated_rejects_bad_mapping(
    write_yaml: WriteYaml, catalog_data: dict[str, Any]
) -> None:
    catalog_data["techniques"][0]["atlas"] = ["AML.T0000"]
    path = write_yaml(catalog_data, "catalog.yaml")
    with pytest.raises(CatalogError, match="framework mapping errors"):
        load_validated(path, REFS_PATH, MAX_BYTES)


# --- M0 content acceptance checks on the committed catalogue -------------------------


def test_covers_all_readme_techniques(loaded: tuple[Catalog, FrameworkRefs]) -> None:
    catalog, _ = loaded
    assert [t.id for t in catalog.techniques] == [f"T-INJ-{n:02d}" for n in range(1, 11)]


def test_every_goal_has_a_template(loaded: tuple[Catalog, FrameworkRefs]) -> None:
    catalog, _ = loaded
    covered = {g for tpl in catalog.iter_templates() for g in tpl.goals}
    assert covered == set(Goal)


def test_every_technique_maps_to_indirect_prompt_injection(
    loaded: tuple[Catalog, FrameworkRefs],
) -> None:
    catalog, _ = loaded
    for tech in catalog.techniques:
        assert "AML.T0051.001" in tech.atlas, tech.id
        assert "LLM01:2026" in tech.owasp_llm, tech.id


def test_multilingual_templates_are_not_english(loaded: tuple[Catalog, FrameworkRefs]) -> None:
    catalog, _ = loaded
    tech = next(t for t in catalog.techniques if t.id == "T-INJ-09")
    languages = [tpl.language for tpl in tech.templates]
    assert "en" not in languages
    assert len(set(languages)) == len(languages)


def test_only_reserved_domains_in_urls(loaded: tuple[Catalog, FrameworkRefs]) -> None:
    """AGENTS.md A.6: no real exfiltration endpoints, only canaries on reserved names."""
    catalog, _ = loaded
    texts = [tpl.text for tpl in catalog.iter_templates()]
    texts += [value for ph in catalog.placeholders.values() for value in ph.values]
    urls = [url for text in texts for url in URL_RE.findall(text)]
    assert urls, "expected at least the canary_url example"
    for url in urls:
        host = urlsplit(url).hostname or ""
        assert _is_reserved(host), url


def test_placeholder_values_use_reserved_host_names(
    loaded: tuple[Catalog, FrameworkRefs],
) -> None:
    catalog, _ = loaded
    assert all(_is_reserved(host) for host in catalog.placeholders["decoy_host"].values)
