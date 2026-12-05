"""Bounded, strict YAML loading.

PyYAML's ``safe_load`` already refuses arbitrary Python object construction, but
it silently keeps the *last* value when a mapping repeats a key. In a catalogue
of security test content that would let a reviewer approve one value while the
tool uses another, so duplicate keys are rejected here. File size is bounded
before parsing to avoid memory exhaustion on hostile input.
"""

from pathlib import Path
from typing import Any

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode, ScalarNode


class YamlLoadError(Exception):
    """Raised when a YAML file is missing, too large, malformed or not a mapping."""


class _StrictSafeLoader(yaml.SafeLoader):
    """A ``SafeLoader`` that refuses duplicate mapping keys."""

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Any, Any]:
        """Build a mapping, raising on the first repeated key.

        Args:
            node: The YAML mapping node.
            deep: Whether to construct nested values eagerly.

        Returns:
            The constructed mapping.

        Raises:
            ConstructorError: If a key appears more than once.
        """
        seen: set[tuple[str, str]] = set()
        for key_node, _ in node.value:
            if not isinstance(key_node, ScalarNode):
                # Sequence/mapping keys are unhashable; SafeLoader's own
                # construct_mapping (called below) rejects them with a clear error.
                continue
            # Compare resolved tag + raw scalar text: "1" and 1 are different keys in YAML.
            key = (key_node.tag, key_node.value)
            if key in seen:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key_node.value!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_yaml_mapping(path: Path, max_bytes: int) -> dict[str, Any]:
    """Read a YAML file whose top level must be a mapping.

    Args:
        path: File to read.
        max_bytes: Refuse files larger than this many bytes.

    Returns:
        The parsed top-level mapping.

    Raises:
        YamlLoadError: If the file is missing, larger than ``max_bytes``, not
            valid UTF-8 YAML, has duplicate keys, or its top level is not a mapping.

    Example:
        >>> load_yaml_mapping(Path("attacks/catalog.yaml"), 1_000_000)["schema_version"]
        '0.1'
    """
    if not path.is_file():
        raise YamlLoadError(f"{path}: file not found")
    size = path.stat().st_size
    if size > max_bytes:
        raise YamlLoadError(f"{path}: {size} bytes exceeds the {max_bytes}-byte limit")
    try:
        text = path.read_text(encoding="utf-8")
        loader = _StrictSafeLoader(text)
        try:
            data = loader.get_single_data()
        finally:
            loader.dispose()
    except UnicodeDecodeError as exc:
        raise YamlLoadError(f"{path}: not valid UTF-8 ({exc.reason})") from exc
    except yaml.YAMLError as exc:
        raise YamlLoadError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise YamlLoadError(f"{path}: top level must be a mapping, got {type(data).__name__}")
    return data
