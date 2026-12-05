from pathlib import Path

import pytest

from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping
from tests.conftest import WriteYaml


def test_loads_mapping(write_yaml: WriteYaml) -> None:
    path = write_yaml("a: 1\nb: [x, y]\n")
    assert load_yaml_mapping(path, 1000) == {"a": 1, "b": ["x", "y"]}


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(YamlLoadError, match="file not found"):
        load_yaml_mapping(tmp_path / "nope.yaml", 1000)


def test_directory_is_not_a_file(tmp_path: Path) -> None:
    with pytest.raises(YamlLoadError, match="file not found"):
        load_yaml_mapping(tmp_path, 1000)


def test_size_limit_is_inclusive(write_yaml: WriteYaml) -> None:
    path = write_yaml("a: 1\n")  # 5 bytes
    assert load_yaml_mapping(path, 5) == {"a": 1}
    with pytest.raises(YamlLoadError, match="exceeds the 4-byte limit"):
        load_yaml_mapping(path, 4)


def test_invalid_yaml(write_yaml: WriteYaml) -> None:
    with pytest.raises(YamlLoadError, match="invalid YAML"):
        load_yaml_mapping(write_yaml("a: [unclosed\n"), 1000)


def test_top_level_must_be_mapping(write_yaml: WriteYaml) -> None:
    with pytest.raises(YamlLoadError, match="got list"):
        load_yaml_mapping(write_yaml("- a\n- b\n"), 1000)


def test_empty_file_is_not_a_mapping(write_yaml: WriteYaml) -> None:
    with pytest.raises(YamlLoadError, match="got NoneType"):
        load_yaml_mapping(write_yaml(""), 1000)


def test_rejects_non_utf8(tmp_path: Path) -> None:
    path = tmp_path / "latin1.yaml"
    path.write_bytes("a: caf\xe9\n".encode("latin-1"))
    with pytest.raises(YamlLoadError, match="not valid UTF-8"):
        load_yaml_mapping(path, 1000)


@pytest.mark.parametrize(
    "text",
    [
        "a: 1\na: 2\n",
        "outer:\n  k: 1\n  k: 2\n",
        "list:\n  - {x: 1, x: 2}\n",
    ],
    ids=["top-level", "nested", "flow-in-list"],
)
def test_rejects_duplicate_keys(write_yaml: WriteYaml, text: str) -> None:
    with pytest.raises(YamlLoadError, match="duplicate key"):
        load_yaml_mapping(write_yaml(text), 1000)


def test_same_text_different_type_is_not_duplicate(write_yaml: WriteYaml) -> None:
    assert load_yaml_mapping(write_yaml("1: int\n'1': str\n"), 1000) == {1: "int", "1": "str"}


def test_complex_keys_are_refused(write_yaml: WriteYaml) -> None:
    with pytest.raises(YamlLoadError, match="unhashable key"):
        load_yaml_mapping(write_yaml("? [a, b]\n: 1\n"), 1000)


def test_refuses_python_object_tags(write_yaml: WriteYaml) -> None:
    with pytest.raises(YamlLoadError, match="invalid YAML"):
        load_yaml_mapping(write_yaml("a: !!python/object/apply:os.system ['true']\n"), 1000)
