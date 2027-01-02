"""The recorded logs that false positives are measured on: ``detections/logs.yaml``."""

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from poisoned_telemetry.detections.cases import DetectionError
from poisoned_telemetry.detections.readers import LogFile, LogFormat, find_logs
from poisoned_telemetry.lab.download import ExtractLimits, HttpSession, download, extract
from poisoned_telemetry.lab.manifest import DatasetId, RemoteFile
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
HttpsUrl = Annotated[str, StringConstraints(pattern=r"^https://[^\s]+/$")]

_LIMITS = ExtractLimits(
    max_members=32, max_member_bytes=1024 * 1024 * 1024, max_total_bytes=1536 * 1024 * 1024
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LogSet(_Strict):
    """Logs of one publisher.

    Attributes:
        about: What they are, for the reference page.
        licence: Terms of use, as far as the publisher states them.
        homepage: Where the publisher describes them.
        format: How to read them.
        base_url: Downloads are below this address; none for the lab's own events.
        files: The downloads.
    """

    about: NonEmpty
    licence: NonEmpty
    homepage: Annotated[str, StringConstraints(pattern=r"^https://")]
    format: LogFormat
    base_url: HttpsUrl | None = None
    files: tuple[RemoteFile, ...] = ()

    @model_validator(mode="after")
    def _downloads_have_an_address(self) -> Self:
        if (self.base_url is None) != (not self.files):
            raise ValueError("base_url and files belong together")
        if len({file.id for file in self.files}) < len(self.files):
            raise ValueError("two files have the same id")
        return self


class LogManifest(_Strict):
    """All sets of logs by name."""

    schema_version: Literal["0.1"]
    sets: dict[DatasetId, LogSet] = Field(min_length=1)

    def select(self, names: list[str]) -> dict[str, LogSet]:
        """Return the sets with these names, or all of them.

        Args:
            names: Names; empty selects every set.

        Returns:
            Sets by name.

        Raises:
            DetectionError: If a name is unknown.
        """
        unknown = sorted(set(names) - set(self.sets))
        if unknown:
            raise DetectionError(f"unknown set of logs: {', '.join(unknown)}")
        return {name: logs for name, logs in self.sets.items() if not names or name in names}


@dataclass(frozen=True)
class LogStore:
    """Where logs are kept.

    Attributes:
        root: Working directory, outside version control.
        lab_events: The lab's own normalised events, for sets without downloads.
    """

    root: Path
    lab_events: Path

    def fetch(self, name: str, logs: LogSet, session: HttpSession, timeout: float) -> int:
        """Download and unpack the files of a set that are not there yet.

        Args:
            name: Name of the set.
            logs: The set.
            session: HTTP session.
            timeout: Seconds per request.

        Returns:
            Number of files downloaded.

        Raises:
            DownloadError: If a download or archive fails a check.
        """
        new = 0
        for file in logs.files:
            archive = self.root / "downloads" / name / file.id
            new += download(file, f"{logs.base_url}{file.path}", archive, session, timeout)
            extract(file, archive, self.root / name / file.id, _LIMITS)
        return new

    def files(self, name: str, logs: LogSet) -> list[LogFile]:
        """List the files of a set.

        Args:
            name: Name of the set.
            logs: The set.

        Returns:
            The files.

        Raises:
            DetectionError: If files are missing.
        """
        if not logs.files:
            found = find_logs(self.lab_events, logs.format)
            hint = "lab build"
        else:
            directories = [self.root / name / file.id for file in logs.files]
            per_file = [find_logs(directory, logs.format) for directory in directories]
            found = [log for part in per_file for log in part] if all(per_file) else []
            hint = f"detection fetch --set {name}"
        if not found:
            raise DetectionError(f"{name}: logs are missing. Run: poisoned-telemetry {hint}")
        return found


def load_log_manifest(path: Path, max_bytes: int) -> LogManifest:
    """Read and validate the list of logs.

    Args:
        path: The YAML file.
        max_bytes: Refuse files larger than this.

    Returns:
        The list.

    Raises:
        DetectionError: If the file is invalid.
    """
    try:
        return LogManifest.model_validate(load_yaml_mapping(path, max_bytes))
    except YamlLoadError as exc:
        raise DetectionError(str(exc)) from exc
    except ValidationError as exc:
        raise DetectionError(f"{path}: {exc}") from exc
