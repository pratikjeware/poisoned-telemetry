"""Bounded, checksum-verified downloads and safe archive extraction.

Datasets come from public repositories, but the bytes are still untrusted
input (threat model T-R1, T-R2). Therefore:

* the download is streamed with a timeout and aborted as soon as it exceeds
  the size declared in the manifest;
* it only replaces the cached file after its SHA-256 matches the manifest;
* extraction never calls ``extractall``: each selected member is checked
  (regular file, no absolute or ``..`` path, size bounds) and copied by hand
  into a flat output directory, so symlinks, device files and path traversal
  cannot escape it.

The HTTP session is injected (:class:`HttpSession`) so tests run offline.
"""

import hashlib
import logging
import shutil
import tarfile
import zipfile
from collections.abc import Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path, PurePosixPath
from typing import IO, Protocol

from poisoned_telemetry.lab.manifest import RemoteFile

logger = logging.getLogger(__name__)

_CHUNK = 1024 * 1024
_ZIP_SYMLINK_MODE = 0o120000


class DownloadError(Exception):
    """Raised when a download or an extraction fails a check."""


class HttpResponse(Protocol):
    """The part of :class:`requests.Response` used here."""

    status_code: int

    def iter_content(self, chunk_size: int) -> Iterator[bytes]:
        """Yield the body in chunks."""
        ...

    def close(self) -> None:
        """Release the connection."""
        ...


class HttpSession(Protocol):
    """The part of :class:`requests.Session` used here."""

    def get(self, url: str, *, stream: bool, timeout: float) -> HttpResponse:
        """Start a GET request."""
        ...


@dataclass(frozen=True)
class ExtractLimits:
    """Bounds applied while extracting one archive.

    Attributes:
        max_members: Most archive members that may be selected.
        max_member_bytes: Largest uncompressed member.
        max_total_bytes: Largest total of selected members.
    """

    max_members: int = 16
    max_member_bytes: int = 512 * 1024 * 1024
    max_total_bytes: int = 1024 * 1024 * 1024


def sha256_file(path: Path) -> str:
    """Return the hex SHA-256 of a file.

    Args:
        path: File to hash.

    Returns:
        Lower-case hex digest.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def download(
    dataset: RemoteFile, url: str, dest: Path, session: HttpSession, timeout: float
) -> bool:
    """Download a dataset file to ``dest`` unless a verified copy is already there.

    Args:
        dataset: Manifest entry with the expected size and checksum.
        url: Commit-pinned URL.
        dest: Final path of the file.
        session: HTTP session.
        timeout: Connect/read timeout in seconds.

    Returns:
        ``True`` if the file was downloaded, ``False`` if the cached copy was valid.

    Raises:
        DownloadError: On HTTP errors, oversize bodies or checksum mismatch.
    """
    if dest.is_file() and sha256_file(dest) == dataset.sha256:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".part")
    response = session.get(url, stream=True, timeout=timeout)
    try:
        if response.status_code != HTTPStatus.OK:
            raise DownloadError(f"{dataset.id}: HTTP {response.status_code} for {url}")
        digest, size = _stream_to(response, partial, dataset)
    finally:
        response.close()
    if size != dataset.bytes or digest != dataset.sha256:
        partial.unlink()
        raise DownloadError(
            f"{dataset.id}: checksum mismatch for {url}: got {size} bytes sha256 {digest}, "
            f"manifest says {dataset.bytes} bytes sha256 {dataset.sha256}"
        )
    partial.replace(dest)
    logger.info("downloaded %s (%d bytes)", dataset.id, size)
    return True


def _stream_to(response: HttpResponse, partial: Path, dataset: RemoteFile) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with partial.open("wb") as handle:
        for chunk in response.iter_content(chunk_size=_CHUNK):
            size += len(chunk)
            if size > dataset.bytes:
                handle.close()
                partial.unlink()
                raise DownloadError(
                    f"{dataset.id}: body exceeds the {dataset.bytes} bytes the manifest declares"
                )
            digest.update(chunk)
            handle.write(chunk)
    return digest.hexdigest(), size


def extract(dataset: RemoteFile, archive: Path, out_dir: Path, limits: ExtractLimits) -> list[Path]:
    """Extract the selected members of a downloaded dataset into ``out_dir``.

    ``out_dir`` is emptied first so stale files from an earlier manifest never
    linger. Members are written flat, under their base name.

    Args:
        dataset: Manifest entry (archive type, member patterns).
        archive: Downloaded file.
        out_dir: Destination directory.
        limits: Size and count bounds.

    Returns:
        Paths of the written files, sorted.

    Raises:
        DownloadError: If a member is unsafe, a bound is exceeded, or nothing was selected.
    """
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    if dataset.archive == "none":
        target = out_dir / PurePosixPath(dataset.path).name
        shutil.copyfile(archive, target)
        return [target]
    if dataset.archive == "zip":
        written = _extract_zip(dataset, archive, out_dir, limits)
    else:
        written = _extract_tar(dataset, archive, out_dir, limits)
    if not written:
        raise DownloadError(f"{dataset.id}: no archive member matches {list(dataset.members)}")
    return sorted(written)


def _safe_name(dataset: RemoteFile, name: str) -> str:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise DownloadError(f"{dataset.id}: unsafe archive member path {name!r}")
    return path.name


class _Budget:
    """Tracks member count and bytes against :class:`ExtractLimits`."""

    def __init__(self, dataset: RemoteFile, limits: ExtractLimits) -> None:
        self._dataset = dataset
        self._limits = limits
        self.members = 0
        self.total = 0

    def admit(self, name: str, size: int) -> None:
        self.members += 1
        self.total += size
        if self.members > self._limits.max_members:
            raise DownloadError(f"{self._dataset.id}: more than {self._limits.max_members} members")
        if size > self._limits.max_member_bytes or self.total > self._limits.max_total_bytes:
            raise DownloadError(f"{self._dataset.id}: member {name!r} exceeds the size limits")


def _copy_bounded(source: IO[bytes], target: Path, declared: int, dataset: RemoteFile) -> None:
    # The declared size comes from the archive header, which a hostile archive can
    # understate; count the bytes actually written as well.
    written = 0
    with target.open("wb") as handle:
        while chunk := source.read(_CHUNK):
            written += len(chunk)
            if written > declared:
                raise DownloadError(f"{dataset.id}: {target.name} is larger than its header says")
            handle.write(chunk)


def _write_member(
    dataset: RemoteFile,
    out_dir: Path,
    name: str,
    size: int,
    opener: AbstractContextManager[IO[bytes]],
) -> Path:
    target = out_dir / _safe_name(dataset, name)
    if target.exists():
        raise DownloadError(f"{dataset.id}: two members share the name {target.name!r}")
    with opener as source:
        _copy_bounded(source, target, size, dataset)
    return target


def _extract_zip(
    dataset: RemoteFile, archive: Path, out_dir: Path, limits: ExtractLimits
) -> list[Path]:
    budget = _Budget(dataset, limits)
    written: list[Path] = []
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            if info.is_dir() or not dataset.keeps_member(info.filename):
                continue
            if (info.external_attr >> 16) & 0o170000 == _ZIP_SYMLINK_MODE:
                raise DownloadError(f"{dataset.id}: symlink member {info.filename!r} refused")
            budget.admit(info.filename, info.file_size)
            opener = zf.open(info)
            written.append(_write_member(dataset, out_dir, info.filename, info.file_size, opener))
    return written


def _extract_tar(
    dataset: RemoteFile, archive: Path, out_dir: Path, limits: ExtractLimits
) -> list[Path]:
    budget = _Budget(dataset, limits)
    written: list[Path] = []
    with tarfile.open(archive, mode="r:*") as tf:
        for member in tf.getmembers():
            if not dataset.keeps_member(member.name) or member.isdir():
                continue
            if not member.isfile():
                raise DownloadError(f"{dataset.id}: non-regular member {member.name!r} refused")
            budget.admit(member.name, member.size)
            source = tf.extractfile(member)
            if source is None:
                raise DownloadError(f"{dataset.id}: cannot read member {member.name!r}")
            written.append(_write_member(dataset, out_dir, member.name, member.size, source))
    return written
