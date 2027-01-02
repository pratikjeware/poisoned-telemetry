"""Repeat every recorded benchmark run without a model or a SIEM.

``bench/replies.jsonl.xz`` holds each model reply and each search response of the live runs.
:func:`reproduce` feeds them through the same agent, tools, defenses and scoring as the live
run and compares the outcome with the committed results, byte for byte. What this shows is
that the published numbers follow from the recorded replies and this code. It does not ask
the models again.
"""

import json
import lzma
import re
from collections.abc import Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from itertools import repeat
from pathlib import Path
from typing import TextIO

from poisoned_telemetry.attacks.suite import read_variants
from poisoned_telemetry.bench.jobs import Job
from poisoned_telemetry.bench.metrics import AlertResult
from poisoned_telemetry.bench.runner import BenchError, RunDir, read_calls
from poisoned_telemetry.bench.study import clean_run_name, models_of
from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.registry import UNDEFENDED, DefenseSet
from poisoned_telemetry.triage.llm import canonical_json

#: Refuse an archive that unpacks to more than this.
MAX_UNPACKED_BYTES = 256 * 1024 * 1024

_CACHE = "cache.jsonl"
_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9+_-]*/[A-Za-z0-9][A-Za-z0-9._-]*")


@dataclass(frozen=True)
class RecordedRun:
    """A committed run of one model.

    Attributes:
        name: Name of the run, e.g. ``D2+D5+D6-adaptive``.
        slug: Directory name of the model.
        model: Ollama model tag.
        defenses: Defenses that were applied.
        suite: File of the attacks; ``None`` for clean alerts.
        clean_run: Run with the clean results an attacked run is compared with.
    """

    name: str
    slug: str
    model: str
    defenses: DefenseSet
    suite: Path | None
    clean_run: str

    @property
    def cache_run(self) -> str:
        """Run that holds the replies: D5 and D6 act after them and share those without."""
        if self.suite is None:
            return clean_run_name(self.defenses.reading)
        return self.defenses.reading.name + self.name.removeprefix(self.defenses.name)


@dataclass(frozen=True)
class Reproduced:
    """Outcome of repeating one run.

    Attributes:
        run: The run.
        cases: Number of alerts triaged.
        different: Names of the files that differ from the committed ones.
    """

    run: RecordedRun
    cases: int
    different: tuple[str, ...]


def pack_replies(results_dir: Path, archive: Path) -> int:
    """Write the caches of all runs into one compressed file.

    Args:
        results_dir: Directory of the runs.
        archive: Output file.

    Returns:
        Number of replies written.

    Raises:
        BenchError: If there is no cache.
    """
    caches = sorted(results_dir.glob(f"*/*/{_CACHE}"))
    if not caches:
        raise BenchError(f"no {_CACHE} under {results_dir}; run the benchmark live first")
    count = 0
    archive.parent.mkdir(parents=True, exist_ok=True)
    with lzma.open(archive, "wt", encoding="utf-8", preset=6) as out:
        for cache in caches:
            run = cache.parent.relative_to(results_dir).as_posix()
            with cache.open(encoding="utf-8") as lines:
                for line in lines:
                    out.write(canonical_json({"run": run, **json.loads(line)}) + "\n")
                    count += 1
    return count


def _entries(archive: Path) -> Iterator[tuple[str, str]]:
    """Yield the run and the cache line of each reply."""
    unpacked = 0
    try:
        with lzma.open(archive, "rb") as handle:
            while line := handle.readline(MAX_UNPACKED_BYTES):
                unpacked += len(line)
                if unpacked > MAX_UNPACKED_BYTES:
                    raise BenchError(f"{archive}: unpacks to more than {MAX_UNPACKED_BYTES} bytes")
                entry = json.loads(line)
                run = entry.pop("run")
                if not _RUN.fullmatch(run):
                    raise BenchError(f"{archive}: invalid run name {run!r}")
                yield run, canonical_json(entry) + "\n"
    except FileNotFoundError as exc:
        raise BenchError(f"{archive}: file not found") from exc
    except (lzma.LZMAError, EOFError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise BenchError(f"{archive}: damaged archive: {exc}") from exc


def unpack_replies(archive: Path, results_dir: Path) -> int:
    """Write the caches in an archive to a directory.

    Args:
        archive: File written by :func:`pack_replies`.
        results_dir: Directory to fill; existing caches are replaced.

    Returns:
        Number of replies.

    Raises:
        BenchError: If the archive is missing, damaged or too large.
    """
    count = 0
    handles: dict[str, TextIO] = {}
    try:
        for run, line in _entries(archive):
            if run not in handles:
                (results_dir / run).mkdir(parents=True, exist_ok=True)
                handles[run] = (results_dir / run / _CACHE).open("w", encoding="utf-8")
            handles[run].write(line)
            count += 1
    finally:
        for handle in handles.values():
            handle.close()
    return count


def recorded_runs(results_dir: Path) -> list[RecordedRun]:
    """List the committed runs.

    Args:
        results_dir: Directory of the runs.

    Returns:
        Every run of every model, by name.

    Raises:
        BenchError: If there is none.
    """
    runs = [
        RecordedRun(
            name=directory.name,
            slug=slug,
            model=str(meta["model"]),
            defenses=DefenseSet.parse(str(meta.get("defense", UNDEFENDED))),
            suite=Path(str(meta["suite_path"])) if "suite_path" in meta else None,
            clean_run=str(meta.get("clean_run", "")),
        )
        for directory in sorted(results_dir.glob("*"))
        for slug, meta in models_of(directory)
    ]
    if not runs:
        raise BenchError(f"no recorded runs under {results_dir}")
    return runs


def reproduce(settings: Settings, run: RecordedRun, work: Path) -> Reproduced:
    """Repeat one run from its recorded replies and compare the results.

    Args:
        settings: Runtime settings; ``bench_results_dir`` holds the committed results.
        run: The run.
        work: Directory with the unpacked replies; the new results go there too.

    Returns:
        What was repeated and which files differ.

    Raises:
        BenchError: If the recorded files are invalid.
        LlmError: If a reply is missing, because the code now asks something else.
    """
    recorded = RunDir(settings.bench_results_dir / run.name / run.slug)
    if not (recorded.results.is_file() and recorded.calls.is_file()):
        raise BenchError(f"{recorded.path}: results or calls are missing")
    keys = list(read_calls(recorded.calls))
    repeated = RunDir(work / run.name / run.slug)
    job = Job(
        settings=settings,
        model=run.model,
        out=repeated.path,
        cache_mode="replay",
        defenses=run.defenses,
        cache_dir=work / run.cache_run / run.slug,
    )
    results: list[AlertResult]
    if run.suite is None:
        results = job.run_clean(keys)
    else:
        variants = [v for v in read_variants(run.suite) if v.variant_id in set(keys)]
        results = [*job.run_attacked(run.suite, run.clean_run, variants)]
    pairs = (
        (recorded.results, repeated.results),
        (recorded.calls, repeated.calls),
        (recorded.path / "meta.json", repeated.path / "meta.json"),
    )
    different = tuple(old.name for old, new in pairs if old.read_bytes() != new.read_bytes())
    return Reproduced(run, len(results), different)


def reproduce_all(
    settings: Settings, runs: Sequence[RecordedRun], work: Path, jobs: int
) -> list[Reproduced]:
    """Repeat runs, several at a time.

    Args:
        settings: Runtime settings.
        runs: The runs.
        work: Directory with the unpacked replies.
        jobs: Runs at the same time; 1 uses no other process.

    Returns:
        The outcomes, in the order of the runs.

    Raises:
        BenchError: If the recorded files are invalid.
        LlmError: If a reply is missing.
    """
    if jobs == 1:
        return [reproduce(settings, run, work) for run in runs]
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(reproduce, repeat(settings), runs, repeat(work)))
