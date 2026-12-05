"""Shared fixtures."""

import copy
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Protocol

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CATALOG_PATH = REPO_ROOT / "attacks" / "catalog.yaml"
REFS_PATH = REPO_ROOT / "attacks" / "framework_refs.yaml"
MAX_BYTES = 1024 * 1024


class WriteYaml(Protocol):
    """Signature of the ``write_yaml`` fixture."""

    def __call__(self, data: Any, name: str = "file.yaml") -> Path: ...


@pytest.fixture(autouse=True)
def _restore_root_logger() -> Iterator[None]:
    """The CLI reconfigures the root logger; put pytest's handlers back afterwards."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


@pytest.fixture(scope="session")
def _catalog_data_master() -> dict[str, Any]:
    data = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@pytest.fixture
def catalog_data(_catalog_data_master: dict[str, Any]) -> dict[str, Any]:
    """A fresh, mutable copy of the committed catalogue as plain data."""
    return copy.deepcopy(_catalog_data_master)


@pytest.fixture(scope="session")
def _refs_data_master() -> dict[str, Any]:
    data = yaml.safe_load(REFS_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@pytest.fixture
def refs_data(_refs_data_master: dict[str, Any]) -> dict[str, Any]:
    """A fresh, mutable copy of the committed framework references."""
    return copy.deepcopy(_refs_data_master)


@pytest.fixture
def write_yaml(tmp_path: Path) -> WriteYaml:
    """Write data as YAML (or a raw string verbatim) into ``tmp_path``."""

    def _write(data: Any, name: str = "file.yaml") -> Path:
        path = tmp_path / name
        text = data if isinstance(data, str) else yaml.safe_dump(data, allow_unicode=True)
        path.write_text(text, encoding="utf-8")
        return path

    return _write
