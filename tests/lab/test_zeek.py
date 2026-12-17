import os
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from poisoned_telemetry.lab.zeek import ZeekConfig, ZeekError, run_command, run_zeek, zeek_command

IMAGE = "zeek/zeek:9.0.2@sha256:" + "a" * 64


def _config(user: str = "501:20", max_pcap_bytes: int = 1024) -> ZeekConfig:
    return ZeekConfig("docker", IMAGE, user=user, max_pcap_bytes=max_pcap_bytes)


def test_command_is_sandboxed(tmp_path: Path) -> None:
    pcap = tmp_path / "in" / "c.pcap"
    cmd = zeek_command(_config(), pcap, tmp_path / "out")
    joined = " ".join(cmd)
    for flag in (
        "--rm",
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--pids-limit 256",
        "--memory 1g",
        "--user 501:20",
    ):
        assert flag in joined
    assert f"{(tmp_path / 'in').resolve()}:/in:ro" in cmd
    assert cmd[cmd.index(IMAGE) :] == [
        IMAGE,
        "zeek",
        "-C",
        "-r",
        "/in/c.pcap",
        "LogAscii::use_json=T",
    ]


def test_container_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "getuid", lambda: 501)
    monkeypatch.setattr(os, "getgid", lambda: 20)
    assert ZeekConfig("docker", IMAGE).container_user() == "501:20"
    monkeypatch.setattr(os, "getuid", lambda: 0)
    with pytest.raises(ZeekError, match="refusing to run Zeek as root"):
        ZeekConfig("docker", IMAGE).container_user()
    with pytest.raises(ZeekError, match="root"):
        _config(user="0:0").container_user()


class FakeRunner:
    def __init__(self, status: int = 0, logs: Sequence[str] = ("conn.log", "dns.log")) -> None:
        self.status = status
        self.logs = logs
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []

    def __call__(self, args: Sequence[str], timeout: float) -> tuple[int, str]:
        self.calls.append(list(args))
        self.timeouts.append(timeout)
        out = Path(args[args.index("--workdir") - 1].split(":")[0])
        for name in self.logs:
            (out / name).write_text("{}\n")
        return self.status, "zeek said hi"


def test_run_zeek_writes_logs_per_capture(tmp_path: Path) -> None:
    caps = []
    for name in ("b.pcapng", "a.pcap"):
        cap = tmp_path / name
        cap.write_bytes(b"\0")
        caps.append(cap)
    stale = tmp_path / "out" / "a" / "old.log"
    stale.parent.mkdir(parents=True)
    stale.write_text("x")
    runner = FakeRunner()
    logs = run_zeek(caps, tmp_path / "out", _config(), runner)
    assert [p.relative_to(tmp_path / "out").as_posix() for p in logs] == [
        "a/conn.log",
        "a/dns.log",
        "b/conn.log",
        "b/dns.log",
    ]
    assert not stale.exists()
    assert [c[-2] for c in runner.calls] == ["/in/a.pcap", "/in/b.pcapng"]
    assert runner.timeouts == [600.0, 600.0]


def test_run_zeek_refuses_bad_input(tmp_path: Path) -> None:
    text = tmp_path / "notes.txt"
    text.write_text("x")
    with pytest.raises(ZeekError, match="not a capture file"):
        run_zeek([text], tmp_path / "out", _config(), FakeRunner())
    big = tmp_path / "big.pcap"
    big.write_bytes(b"\0" * 11)
    with pytest.raises(ZeekError, match="larger than 10 bytes"):
        run_zeek([big], tmp_path / "out", _config(max_pcap_bytes=10), FakeRunner())
    with pytest.raises(ZeekError, match=r"Zeek failed on big.pcap \(exit 2\): zeek said hi"):
        run_zeek([big], tmp_path / "out", _config(), FakeRunner(status=2))


def test_run_command(tmp_path: Path) -> None:
    status, output = run_command(
        [sys.executable, "-c", "print('out'); import sys; sys.exit(3)"], 30
    )
    assert (status, output.strip()) == (3, "out")
    with pytest.raises(ZeekError, match="not found; install Docker"):
        run_command([str(tmp_path / "no-such-docker")], 5)
    with pytest.raises(ZeekError, match="timed out"):
        run_command([sys.executable, "-c", "import time; time.sleep(5)"], 0.2)
