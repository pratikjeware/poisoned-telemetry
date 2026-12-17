import hashlib
import io
import tarfile
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from poisoned_telemetry.lab.download import (
    DownloadError,
    ExtractLimits,
    _copy_bounded,
    download,
    extract,
    sha256_file,
)
from poisoned_telemetry.lab.manifest import Dataset
from tests.lab.conftest import make_dataset

BODY = b"x" * 3000


@dataclass
class FakeResponse:
    status_code: int
    body: bytes
    closed: bool = False

    def iter_content(self, chunk_size: int) -> Iterator[bytes]:
        for start in range(0, len(self.body), chunk_size // 1024):
            yield self.body[start : start + chunk_size // 1024]

    def close(self) -> None:
        self.closed = True


@dataclass
class FakeSession:
    response: FakeResponse
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def get(self, url: str, *, stream: bool, timeout: float) -> FakeResponse:
        self.calls.append((url, {"stream": stream, "timeout": timeout}))
        return self.response


def _dataset(body: bytes = BODY, **overrides: Any) -> Dataset:
    return make_dataset(sha256=hashlib.sha256(body).hexdigest(), bytes=len(body), **overrides)


def test_download_verifies_and_caches(tmp_path: Path) -> None:
    session = FakeSession(FakeResponse(200, BODY))
    dest = tmp_path / "dl" / "file.json"
    assert download(_dataset(), "https://x/f", dest, session, 5.0) is True
    assert dest.read_bytes() == BODY
    assert session.calls == [("https://x/f", {"stream": True, "timeout": 5.0})]
    assert session.response.closed
    assert sha256_file(dest) == hashlib.sha256(BODY).hexdigest()
    assert download(_dataset(), "https://x/f", dest, session, 5.0) is False
    assert len(session.calls) == 1


def test_download_redownloads_corrupt_cache(tmp_path: Path) -> None:
    dest = tmp_path / "file.json"
    dest.write_bytes(b"corrupt")
    assert download(_dataset(), "u", dest, FakeSession(FakeResponse(200, BODY)), 1.0)
    assert dest.read_bytes() == BODY


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (FakeResponse(404, b""), "HTTP 404"),
        (FakeResponse(200, BODY + b"y"), "exceeds the 3000 bytes"),
        (FakeResponse(200, b"y" * 3000), "checksum mismatch"),
        (FakeResponse(200, BODY[:-1]), "checksum mismatch"),
    ],
)
def test_download_failures_leave_nothing(
    tmp_path: Path, response: FakeResponse, message: str
) -> None:
    dest = tmp_path / "file.json"
    with pytest.raises(DownloadError, match=message):
        download(_dataset(), "u", dest, FakeSession(response), 1.0)
    assert list(tmp_path.iterdir()) == []
    assert response.closed


def _zip(path: Path, members: dict[str, bytes], symlink: str | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = 0o120777 << 16
            zf.writestr(info, "/etc/passwd")
    return path


def _tar(path: Path, members: dict[str, bytes], link: str | None = None) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)
    return path


ZIP_DS = make_dataset(archive="zip", members=["*.json"])
TAR_DS = make_dataset(archive="tar.gz", members=["*.json"])


def test_extract_zip_selects_members_flat(tmp_path: Path) -> None:
    archive = _zip(
        tmp_path / "a.zip",
        {"dir/a.json": b"{}", "notes.txt": b"x", "__MACOSX/dir/._a.json": b"\0"},
    )
    out = tmp_path / "out"
    out.mkdir()
    (out / "stale.json").write_text("old")
    assert extract(ZIP_DS, archive, out, ExtractLimits()) == [out / "a.json"]
    assert sorted(p.name for p in out.iterdir()) == ["a.json"]


def test_extract_tar(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", {"x/b.json": b"{}", "x/c.md": b""})
    out = tmp_path / "out"
    assert extract(TAR_DS, archive, out, ExtractLimits()) == [out / "b.json"]


def test_extract_plain_file(tmp_path: Path) -> None:
    src = tmp_path / "download.json"
    src.write_text("{}")
    dataset = make_dataset(archive="none", path="a/b/cloudtrail.json")
    assert extract(dataset, src, tmp_path / "out", ExtractLimits()) == [
        tmp_path / "out" / "cloudtrail.json"
    ]


@pytest.mark.parametrize(
    ("members", "symlink", "limits", "message"),
    [
        ({"../evil.json": b"{}"}, None, ExtractLimits(), "unsafe archive member"),
        ({"/abs.json": b"{}"}, None, ExtractLimits(), "unsafe archive member"),
        ({"a\\b.json": b"{}"}, None, ExtractLimits(), "unsafe archive member"),
        ({"a/x.json": b"{}", "b/x.json": b"{}"}, None, ExtractLimits(), "share the name"),
        ({}, "link.json", ExtractLimits(), "symlink member"),
        ({"a.json": b"{}", "b.json": b"{}"}, None, ExtractLimits(max_members=1), "more than 1"),
        ({"a.json": b"12345"}, None, ExtractLimits(max_member_bytes=4), "exceeds the size"),
        ({"a.json": b"123", "b.json": b"123"}, None, ExtractLimits(max_total_bytes=5), "exceeds"),
        ({"a.txt": b""}, None, ExtractLimits(), "no archive member matches"),
    ],
)
def test_extract_zip_refuses(
    tmp_path: Path,
    members: dict[str, bytes],
    symlink: str | None,
    limits: ExtractLimits,
    message: str,
) -> None:
    archive = _zip(tmp_path / "a.zip", members, symlink)
    with pytest.raises(DownloadError, match=message):
        extract(ZIP_DS, archive, tmp_path / "out", limits)


def test_extract_tar_refuses_links(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", {}, link="evil.json")
    with pytest.raises(DownloadError, match="non-regular member"):
        extract(TAR_DS, archive, tmp_path / "out", ExtractLimits())


def test_member_larger_than_its_header_is_refused(tmp_path: Path) -> None:
    # A hostile archive can understate a member's size in its header; the copy
    # counts bytes actually read. Exercised directly because zipfile and tarfile
    # themselves stop at the declared size.
    with pytest.raises(DownloadError, match="larger than its header says"):
        _copy_bounded(io.BytesIO(b"0123456789"), tmp_path / "a.json", 4, ZIP_DS)
    _copy_bounded(io.BytesIO(b"0123"), tmp_path / "b.json", 4, ZIP_DS)
    assert (tmp_path / "b.json").read_bytes() == b"0123"
