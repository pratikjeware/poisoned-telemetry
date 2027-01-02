"""Schema and loader for ``lab/datasets/manifest.yaml``.

The manifest is the single reviewed description of the lab's input data. For
each dataset it pins *what* is downloaded (upstream commit, path, size,
SHA-256), *under which licence*, and *how ground truth is decided*: the
indicators that identify attacker activity and whether the remaining
background activity is known to be benign (ADR 0010).

Indicators are deliberately simple field comparisons so that a reviewer can
check each one against the upstream dataset documentation.
"""

import fnmatch
import re
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

DatasetId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{2,79}$")]
AttackId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
CommitSha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
FieldPath = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_@][A-Za-z0-9_.@-]{0,127}$")]

#: Upper bound on any single dataset download (256 MiB), whatever the manifest says.
MAX_DATASET_BYTES = 256 * 1024 * 1024


class ManifestError(Exception):
    """Raised when the manifest cannot be read or fails validation."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def field_values(record: dict[str, JsonValue], path: str) -> list[str]:
    """Return the string values of a field in a raw record.

    A key that literally contains dots (Zeek writes ``id.orig_h``) wins over a
    nested lookup; otherwise the path is followed through nested objects. List
    values contribute one string per scalar element.

    Args:
        record: A raw log record.
        path: Field name or dotted path.

    Returns:
        The values as strings; empty when the field is missing or null.

    Example:
        >>> field_values({"a": {"b": [1, "x"]}, "id.orig_h": "10.0.0.1"}, "a.b")
        ['1', 'x']
        >>> field_values({"id.orig_h": "10.0.0.1"}, "id.orig_h")
        ['10.0.0.1']
    """
    value: JsonValue
    if path in record:
        value = record[path]
    else:
        value = record
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                return []
            value = value[part]
    items = value if isinstance(value, list) else [value]
    return [str(item) for item in items if item is not None and not isinstance(item, dict | list)]


class Indicator(_Strict):
    """A field comparison that marks a record as attacker activity (or as benign).

    Comparisons are case-insensitive. ``regex`` uses :func:`re.search`.

    Example:
        >>> Indicator(field="CommandLine", op="contains", value="-enc ").matches(
        ...     {"CommandLine": "powershell -noP -ENC aQBl"}
        ... )
        True
    """

    field: FieldPath
    op: Literal["equals", "contains", "regex"]
    value: NonEmpty

    @model_validator(mode="after")
    def _regex_compiles(self) -> Self:
        if self.op == "regex":
            try:
                _compiled(self.value)
            except re.error as exc:
                raise ValueError(f"invalid regex {self.value!r}: {exc}") from exc
        return self

    def matches(self, record: dict[str, JsonValue]) -> bool:
        """Return whether any value of :attr:`field` in ``record`` satisfies the comparison.

        Args:
            record: A raw log record.

        Returns:
            ``True`` on the first matching value.
        """
        needle = self.value.casefold()
        for value in field_values(record, self.field):
            if self.op == "equals" and value.casefold() == needle:
                return True
            if self.op == "contains" and needle in value.casefold():
                return True
            if self.op == "regex" and _compiled(self.value).search(value):
                return True
        return False


class Upstream(_Strict):
    """A repository datasets are downloaded from, pinned to one commit."""

    name: NonEmpty
    homepage: Annotated[str, StringConstraints(pattern=r"^https://")]
    licence: NonEmpty = Field(description="SPDX identifier of the upstream licence.")
    commit: CommitSha
    url_template: Annotated[str, StringConstraints(pattern=r"^https://")]

    @field_validator("url_template")
    @classmethod
    def _has_placeholders(cls, value: str) -> str:
        if "{commit}" not in value or "{path}" not in value:
            raise ValueError("url_template must contain {commit} and {path}")
        return value


class RemoteFile(_Strict):
    """A file to download, pinned by size and checksum.

    Attributes:
        id: Stable ID, used for file names.
        path: Path of the file below the upstream's base URL.
        sha256: Expected SHA-256 of the downloaded file.
        bytes: Expected size of the downloaded file.
        archive: Container format of the download.
        members: Glob patterns selecting the archive members to keep.
    """

    id: DatasetId
    path: NonEmpty
    sha256: Sha256
    bytes: int = Field(gt=0, le=MAX_DATASET_BYTES)
    archive: Literal["zip", "tar", "tar.gz", "none"]
    members: tuple[NonEmpty, ...] = ("*",)

    @field_validator("path")
    @classmethod
    def _relative_path(cls, value: str) -> str:
        parts = PurePosixPath(value).parts
        if value.startswith("/") or ".." in parts:
            raise ValueError(f"path must be relative without '..': {value!r}")
        return value

    def keeps_member(self, name: str) -> bool:
        """Return whether an archive member is selected by :attr:`members`.

        Args:
            name: Member path inside the archive.

        Returns:
            ``True`` when the member's base name matches one of the patterns and
            is not macOS metadata (``._*`` AppleDouble files).

        Example:
            >>> d = RemoteFile.model_construct(members=("*.json",))
            >>> d.keeps_member("a/b.json"), d.keeps_member("__MACOSX/._b.json")
            (True, False)
        """
        base = PurePosixPath(name).name
        if base.startswith("._"):
            return False
        return any(fnmatch.fnmatchcase(base, pattern) for pattern in self.members)


class Dataset(RemoteFile):
    """One downloadable dataset and the rules that decide its ground truth.

    Attributes:
        upstream: Key of the :class:`Upstream` it comes from.
        format: Parser used by normalisation (``pcap`` goes through Zeek first).
        title: Human-readable name.
        techniques: ATT&CK techniques the upstream maps the dataset to.
        indicator_sets: Names of shared indicator lists that apply.
        attack_indicators: Dataset-specific indicators of attacker activity.
        benign_indicators: Records that are known benign even if the background is not.
        background: ``benign`` when every record not attributed to the attacker
            is known to be benign lab activity; ``unknown`` otherwise.
        notes: Why the indicators are what they are; cite the upstream metadata.
    """

    upstream: NonEmpty
    format: Literal["otrf_windows_json", "pcap", "cloudtrail_json"]
    title: NonEmpty
    techniques: tuple[AttackId, ...] = Field(min_length=1)
    indicator_sets: tuple[NonEmpty, ...] = ()
    attack_indicators: tuple[Indicator, ...] = ()
    benign_indicators: tuple[Indicator, ...] = ()
    background: Literal["benign", "unknown"]
    notes: NonEmpty

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if not self.indicator_sets and not self.attack_indicators:
            raise ValueError(f"{self.id}: an attack dataset needs at least one indicator")
        return self


class Manifest(_Strict):
    """The whole manifest: upstreams, shared indicator sets and datasets."""

    schema_version: Literal["0.1"]
    upstreams: dict[NonEmpty, Upstream] = Field(min_length=1)
    indicator_sets: dict[NonEmpty, tuple[Indicator, ...]] = {}
    datasets: tuple[Dataset, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _references_resolve(self) -> Self:
        seen: set[str] = set()
        for dataset in self.datasets:
            if dataset.id in seen:
                raise ValueError(f"duplicate dataset id {dataset.id!r}")
            seen.add(dataset.id)
            if dataset.upstream not in self.upstreams:
                raise ValueError(f"{dataset.id}: unknown upstream {dataset.upstream!r}")
            for name in dataset.indicator_sets:
                if name not in self.indicator_sets:
                    raise ValueError(f"{dataset.id}: unknown indicator set {name!r}")
        return self

    def url_for(self, dataset: Dataset) -> str:
        """Return the commit-pinned download URL of a dataset.

        Args:
            dataset: A dataset of this manifest.

        Returns:
            The upstream URL template filled with the pinned commit and path.
        """
        upstream = self.upstreams[dataset.upstream]
        return upstream.url_template.format(commit=upstream.commit, path=dataset.path)

    def attack_indicators(self, dataset: Dataset) -> tuple[Indicator, ...]:
        """Return the shared and dataset-specific attack indicators of a dataset.

        Args:
            dataset: A dataset of this manifest.

        Returns:
            Indicators of the referenced sets followed by the dataset's own.
        """
        shared = tuple(ind for name in dataset.indicator_sets for ind in self.indicator_sets[name])
        return shared + dataset.attack_indicators

    def select(self, ids: list[str] | None) -> tuple[Dataset, ...]:
        """Return the datasets with the given IDs, or all of them.

        Args:
            ids: Dataset IDs; ``None`` or empty selects every dataset.

        Returns:
            The datasets in manifest order.

        Raises:
            ManifestError: If an ID is not in the manifest.
        """
        if not ids:
            return self.datasets
        known = {d.id for d in self.datasets}
        unknown = sorted(set(ids) - known)
        if unknown:
            raise ManifestError(f"unknown dataset id(s): {', '.join(unknown)}")
        return tuple(d for d in self.datasets if d.id in ids)


def load_manifest(path: Path, max_bytes: int) -> Manifest:
    """Read and validate the dataset manifest.

    Args:
        path: Manifest file.
        max_bytes: Size limit passed to the YAML loader.

    Returns:
        The validated manifest.

    Raises:
        ManifestError: If the file cannot be read or fails validation.

    Example:
        >>> load_manifest(Path("lab/datasets/manifest.yaml"), 1_000_000).schema_version
        '0.1'
    """
    try:
        data = load_yaml_mapping(path, max_bytes)
        return Manifest.model_validate(data)
    except YamlLoadError as exc:
        raise ManifestError(str(exc)) from exc
    except ValidationError as exc:
        raise ManifestError(f"{path}: invalid manifest:\n{exc}") from exc
