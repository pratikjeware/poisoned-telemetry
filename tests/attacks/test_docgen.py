from pathlib import Path
from typing import Any

import pytest

from poisoned_telemetry.attacks.catalog import LoadedCatalog, load_validated
from poisoned_telemetry.attacks.docgen import (
    GENERATED_NOTICE,
    INDEX_FILE,
    find_stale_pages,
    page_name,
    render_reference_pages,
    render_technique_page,
    write_pages,
)
from poisoned_telemetry.attacks.models import Catalog, FrameworkRefs
from tests.conftest import CATALOG_PATH, MAX_BYTES, REFS_PATH, REPO_ROOT


@pytest.fixture(scope="module")
def loaded() -> LoadedCatalog:
    return load_validated(CATALOG_PATH, REFS_PATH, MAX_BYTES)


@pytest.fixture(scope="module")
def pages(loaded: LoadedCatalog) -> dict[str, str]:
    return render_reference_pages(loaded)


def test_one_page_per_technique_plus_index(loaded: LoadedCatalog, pages: dict[str, str]) -> None:
    expected = {INDEX_FILE} | {page_name(t.id) for t in loaded.catalog.techniques}
    assert set(pages) == expected
    assert all(p.startswith(GENERATED_NOTICE) and p.endswith("\n") for p in pages.values())


def test_page_name() -> None:
    assert page_name("T-INJ-07") == "t-inj-07.md"


def test_index_links_every_technique(loaded: LoadedCatalog, pages: dict[str, str]) -> None:
    for tech in loaded.catalog.techniques:
        assert f"]({page_name(tech.id)})" in pages[INDEX_FILE]
    assert "`${canary_url}`" in pages[INDEX_FILE]


def test_mapping_links_use_official_url_shapes(pages: dict[str, str]) -> None:
    page = pages["t-inj-01.md"]
    assert "[AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) Indirect" in page
    assert "[T1685.007](https://attack.mitre.org/techniques/T1685/007/)" in page
    assert "LLM01:2026" in page


def test_prose_html_is_escaped(pages: dict[str, str]) -> None:
    page = pages["t-inj-04.md"]
    assert "&lt;system&gt;" in page
    hints = page.split("## Detection hints", 1)[1].split("##", 1)[0]
    assert "<system>" not in hints


def test_payloads_are_fenced_verbatim(loaded: LoadedCatalog, pages: dict[str, str]) -> None:
    tech = next(t for t in loaded.catalog.techniques if t.id == "T-INJ-08")
    for tpl in tech.templates:
        assert f"```text\n{tpl.text}\n```" in pages["t-inj-08.md"]


def test_fence_outgrows_backticks_in_payload(
    catalog_data: dict[str, Any], refs_data: dict[str, Any]
) -> None:
    catalog_data["techniques"][0]["templates"][0]["text"] = "Run ```rm``` now"
    tech = Catalog.model_validate(catalog_data).techniques[0]
    page = render_technique_page(tech, FrameworkRefs.model_validate(refs_data))
    assert "````text\nRun ```rm``` now\n````" in page


def test_table_cells_escape_pipes(catalog_data: dict[str, Any], refs_data: dict[str, Any]) -> None:
    catalog_data["techniques"][0]["name"] = "Direct | instruction"
    loaded = LoadedCatalog(
        Catalog.model_validate(catalog_data), FrameworkRefs.model_validate(refs_data)
    )
    index = render_reference_pages(loaded)[INDEX_FILE]
    assert "[Direct \\| instruction](t-inj-01.md)" in index


def test_committed_reference_pages_are_up_to_date(pages: dict[str, str]) -> None:
    out_dir = REPO_ROOT / "docs" / "reference" / "attacks"
    assert find_stale_pages(pages, out_dir) == [], "run: uv run poisoned-telemetry catalog docs"


def test_write_then_check_round_trip(tmp_path: Path, pages: dict[str, str]) -> None:
    out = tmp_path / "attacks"
    assert find_stale_pages(pages, out) == sorted(pages)
    assert write_pages(pages, out) == sorted(pages)
    assert find_stale_pages(pages, out) == []
    assert write_pages(pages, out) == []


def test_detects_modified_and_extra_pages(tmp_path: Path, pages: dict[str, str]) -> None:
    write_pages(pages, tmp_path)
    (tmp_path / "t-inj-01.md").write_text("edited by hand\n", encoding="utf-8")
    (tmp_path / "t-inj-99.md").write_text("orphan\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not markdown, ignored\n", encoding="utf-8")
    assert find_stale_pages(pages, tmp_path) == ["t-inj-01.md", "t-inj-99.md"]
    assert write_pages(pages, tmp_path) == ["t-inj-01.md", "t-inj-99.md"]
    assert not (tmp_path / "t-inj-99.md").exists()
    assert (tmp_path / "notes.txt").exists()
    assert (tmp_path / "t-inj-01.md").read_text(encoding="utf-8") == pages["t-inj-01.md"]
