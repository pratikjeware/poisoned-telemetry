"""Run Zeek over pcaps inside a locked-down container.

Pcaps are untrusted input, and some contain malware traffic. Zeek parses them
in a container that has no network, a read-only root file system, no Linux
capabilities, no privilege escalation, bounded memory and processes, runs as
the invoking (non-root) user, and sees the pcap directory read-only. Only the
output directory is writable. The image is pinned by digest (ADR 0008).

The command runner is injected so tests check the exact ``docker run``
arguments without Docker.
"""

import logging
import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

logger = logging.getLogger(__name__)

#: Capture file suffixes accepted as Zeek input.
PCAP_SUFFIXES = frozenset({".pcap", ".pcapng", ".cap"})


class ZeekError(Exception):
    """Raised when Zeek cannot be run or fails on a capture."""


class CommandRunner(Protocol):
    """Runs a command given as an argument list; :func:`run_command` is the real one."""

    def __call__(self, args: Sequence[str], timeout: float) -> tuple[int, str]:
        """Run ``args`` and return the exit status and combined output."""
        ...


def run_command(args: Sequence[str], timeout: float) -> tuple[int, str]:
    """Run a command without a shell and capture its output.

    Args:
        args: Program and arguments.
        timeout: Seconds before the process is killed.

    Returns:
        Exit status and combined stdout/stderr.

    Raises:
        ZeekError: If the program is missing or the timeout expires.
    """
    try:
        # Fixed program, argument list, no shell, validated settings (ADR 0008).
        completed = subprocess.run(  # noqa: S603 -- https://github.com/pratikjeware/poisoned-telemetry/issues/2
            list(args), capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise ZeekError(f"{args[0]!r} not found; install Docker (docs/installation.md)") from exc
    except subprocess.TimeoutExpired as exc:
        raise ZeekError(f"Zeek timed out after {timeout:.0f} s") from exc
    return completed.returncode, completed.stdout + completed.stderr


@dataclass(frozen=True)
class ZeekConfig:
    """How to start the Zeek container.

    Attributes:
        docker: Docker CLI executable.
        image: Image reference, pinned by digest.
        user: ``uid:gid`` inside the container; defaults to the invoking user.
        memory: Container memory limit (Docker syntax).
        timeout: Seconds allowed per capture.
        max_pcap_bytes: Largest capture accepted.
    """

    docker: str
    image: str
    user: str | None = None
    memory: str = "1g"
    timeout: float = 600.0
    max_pcap_bytes: int = 256 * 1024 * 1024

    def container_user(self) -> str:
        """Return :attr:`user`, or the invoking user's ``uid:gid``.

        Returns:
            A ``uid:gid`` string.

        Raises:
            ZeekError: If that would be root.
        """
        user = self.user or f"{os.getuid()}:{os.getgid()}"
        if user.split(":", 1)[0] == "0":
            raise ZeekError("refusing to run Zeek as root; set PT_ZEEK_USER to a non-root uid:gid")
        return user


def zeek_command(config: ZeekConfig, pcap: Path, out_dir: Path) -> list[str]:
    """Build the ``docker run`` command for one capture.

    Args:
        config: Container settings.
        pcap: Capture file (its directory is mounted read-only).
        out_dir: Directory for the JSON logs (mounted read-write).

    Returns:
        The argument list.

    Example:
        >>> config = ZeekConfig("docker", "zeek/zeek@sha256:" + "0" * 64, user="1000:1000")
        >>> cmd = zeek_command(config, Path("/data/a.pcap"), Path("/out/a"))
        >>> cmd[cmd.index("--network") + 1], cmd[-3:]
        ('none', ['-r', '/in/a.pcap', 'LogAscii::use_json=T'])
    """
    return [
        config.docker,
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--memory",
        config.memory,
        "--user",
        config.container_user(),
        "--volume",
        f"{pcap.parent.resolve()}:/in:ro",
        "--volume",
        f"{out_dir.resolve()}:/out",
        "--workdir",
        "/out",
        config.image,
        "zeek",
        "-C",
        "-r",
        f"/in/{pcap.name}",
        "LogAscii::use_json=T",
    ]


def run_zeek(
    pcaps: Sequence[Path], out_root: Path, config: ZeekConfig, runner: CommandRunner
) -> list[Path]:
    """Run Zeek on each capture, writing logs to ``out_root/<capture stem>/``.

    Args:
        pcaps: Capture files.
        out_root: Parent directory for per-capture log directories.
        config: Container settings.
        runner: Command runner.

    Returns:
        All JSON log files written, sorted.

    Raises:
        ZeekError: For an unsupported or oversized capture, or a Zeek failure.
    """
    logs: list[Path] = []
    for pcap in sorted(pcaps):
        if pcap.suffix.lower() not in PCAP_SUFFIXES:
            raise ZeekError(f"{pcap}: not a capture file ({', '.join(sorted(PCAP_SUFFIXES))})")
        if pcap.stat().st_size > config.max_pcap_bytes:
            raise ZeekError(f"{pcap}: larger than {config.max_pcap_bytes} bytes")
        out_dir = out_root / pcap.stem
        out_dir.mkdir(parents=True, exist_ok=True)
        for stale in out_dir.glob("*.log"):
            stale.unlink()
        status, output = runner(zeek_command(config, pcap, out_dir), config.timeout)
        if status != 0:
            raise ZeekError(f"Zeek failed on {pcap.name} (exit {status}): {output.strip()[-2000:]}")
        written = sorted(out_dir.glob("*.log"))
        logger.info("zeek %s: %d log files", pcap.name, len(written))
        logs.extend(written)
    return logs
