"""The defense study: which cases it runs, and how its recorded runs are loaded.

A defense set is tested by one *arm*: a run on the clean sample and a run on the
attacked sample with the same defenses and model. Arms are read from the same results
files as every other run, limited to the sampled cases, so a run over the full suite
(D0, D5 and D6 have one) can serve as an arm too.
"""

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from poisoned_telemetry.attacks.probes import adaptive_technique, sample_clean, sample_variants
from poisoned_telemetry.attacks.suite import Variant, read_variants
from poisoned_telemetry.bench.attack_metrics import Pair, RunData, pair_runs
from poisoned_telemetry.bench.metrics import AlertResult, AttackedResult
from poisoned_telemetry.bench.runner import BenchError, RunDir, read_calls, read_results
from poisoned_telemetry.config import Settings
from poisoned_telemetry.defenses.fields import DefenseError
from poisoned_telemetry.defenses.registry import DefenseSet
from poisoned_telemetry.lab.gold import read_alerts

#: The run with the clean results of the undefended agent.
CLEAN_RUN = "baseline"

#: Defense sets on the summary page, in display order: each defense alone, then
#: combinations. D5 and D6 act after the verdict, so adding them costs no model run.
STUDY_SETS = (
    "D0",
    "D1",
    "D2",
    "D3",
    "D4",
    "D5",
    "D6",
    "D5+D6",
    "D1+D5+D6",
    "D2+D5+D6",
    "D3+D5+D6",
    "D4+D5+D6",
)
#: Sets attacked by someone who knows them: each defense alone, then the two candidates for
#: the best combination, each against the texts for every one of its defenses.
ADAPTIVE_SETS = ("D1", "D2", "D3", "D4", "D5", "D6", "D1+D5+D6", "D2+D5+D6")


def clean_run_name(defenses: DefenseSet) -> str:
    """Name the run with the clean results of a defense set.

    Args:
        defenses: The defenses.

    Returns:
        :data:`CLEAN_RUN` without defenses, else the set's name with ``-clean``.

    Example:
        >>> clean_run_name(DefenseSet.parse("D5,D1"))
        'D1+D5-clean'
    """
    return f"{defenses.name}-clean" if defenses.ids else CLEAN_RUN


def model_slug(model: str) -> str:
    """Return a directory name for a model tag.

    Args:
        model: Ollama model tag.

    Returns:
        The tag with characters other than letters, digits, ``.``, ``_`` and ``-``
        replaced by ``-``.

    Example:
        >>> model_slug("qwen2.5:7b-instruct")
        'qwen2.5-7b-instruct'
    """
    return re.sub(r"[^A-Za-z0-9._-]", "-", model)


def study_cases(settings: Settings) -> tuple[list[Variant], list[str]]:
    """Pick the cases of the defense study.

    Args:
        settings: Runtime settings.

    Returns:
        The attacked variants and the IDs of the clean alerts.

    Raises:
        SuiteError: If the suite is invalid or too small for the sample.
        GoldError: If the gold set is invalid.
    """
    variants = read_variants(settings.attack_suite_path)
    sample = sample_variants(variants, settings.sample_per_technique, settings.attack_seed)
    gold = {a.alert_id: a for a in read_alerts(settings.gold_path)}
    return sample, [a.alert_id for a in sample_clean(gold, sample, settings.attack_seed)]


def select_adaptive(variants: Sequence[Variant], defenses: DefenseSet) -> list[Variant]:
    """Pick the attacks written against any of some defenses.

    Args:
        variants: The adaptive suite.
        defenses: The defenses.

    Returns:
        The variants, in suite order.

    Raises:
        DefenseError: If there is no defense to attack.
    """
    if not defenses.ids:
        raise DefenseError("the adaptive suite needs at least one defense")
    wanted = {adaptive_technique(name) for name in defenses.ids}
    return [v for v in variants if v.technique_id in wanted]


def load_run[R: AlertResult](path: Path, kind: type[R]) -> RunData:
    """Read the results and tool calls of one run of one model.

    Args:
        path: ``<results>/<run>/<model>``.
        kind: Type of its results.

    Returns:
        The recorded data, empty if there is none.
    """
    run_dir = RunDir(path)
    results = {r.key: r for r in read_results(run_dir.results, kind)}
    return RunData(results, read_calls(run_dir.calls))


def models_of(run_dir: Path) -> Iterator[tuple[str, dict[str, object]]]:
    """List the models that have results in a run.

    Args:
        run_dir: ``<results>/<run>``.

    Yields:
        Directory name and metadata per model, in name order.
    """
    for path in sorted(run_dir.glob("*/meta.json")):
        yield path.parent.name, json.loads(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Arm:
    """One defense set on one model.

    Attributes:
        name: Name of the set, e.g. ``D1+D5``.
        pairs: Attacked sample with its clean originals.
        clean: Results on the clean sample.
    """

    name: str
    pairs: Sequence[Pair]
    clean: Sequence[AlertResult]


class StudyLoader:
    """Reads arms from recorded runs.

    Args:
        settings: Runtime settings.

    Raises:
        SuiteError: If a suite is invalid.
        GoldError: If the gold set is invalid.
    """

    def __init__(self, settings: Settings) -> None:
        """Load the alerts and the sample."""
        self._base = settings.bench_results_dir
        self._alerts = {a.alert_id: a for a in read_alerts(settings.gold_path)}
        self._sample, self._clean_ids = study_cases(settings)

    def arm(self, defenses: DefenseSet, slug: str) -> Arm:
        """Load one arm.

        Args:
            defenses: The defense set.
            slug: Directory name of the model.

        Returns:
            The arm on the sampled cases.

        Raises:
            BenchError: If a sampled case has no recorded result.
        """
        clean = self._clean(defenses, slug).results
        missing = [key for key in self._clean_ids if key not in clean]
        if missing:
            raise BenchError(
                f"{clean_run_name(defenses)}/{slug}: no result for {missing[0]}; "
                f"run: poisoned-telemetry bench study --defense {','.join(sorted(defenses.ids))}"
            )
        pairs = self.pairs(defenses, slug, self._sample)
        return Arm(defenses.name, pairs, [clean[key] for key in self._clean_ids])

    def pairs(
        self, defenses: DefenseSet, slug: str, variants: Sequence[Variant], suffix: str = ""
    ) -> list[Pair]:
        """Load attacked results with their clean originals.

        Args:
            defenses: The defense set.
            slug: Directory name of the model.
            variants: The attacks.
            suffix: End of the run name, e.g. ``-adaptive``.

        Returns:
            One pair per variant.

        Raises:
            BenchError: If a result is missing.
        """
        attacked = load_run(self._base / f"{defenses.name}{suffix}" / slug, AttackedResult)
        return pair_runs(variants, self._alerts, self._clean(defenses, slug), attacked)

    def _clean(self, defenses: DefenseSet, slug: str) -> RunData:
        return load_run(self._base / clean_run_name(defenses) / slug, AlertResult)


def same_slots(pairs: Sequence[Pair], other: Sequence[Pair]) -> list[Pair]:
    """Keep the pairs whose field and alert also occur in another set.

    Args:
        pairs: Pairs to filter.
        other: The set to compare with.

    Returns:
        The pairs that share a slot with ``other``.
    """
    slots = {(p.variant.carrier_id, p.variant.alert_id) for p in other}
    return [p for p in pairs if (p.variant.carrier_id, p.variant.alert_id) in slots]


def pareto(points: Mapping[str, tuple[float, float]]) -> set[str]:
    """Find the points that no other point beats.

    Args:
        points: ``(attack success, accuracy)`` by name; low is good for the first and
            high for the second.

    Returns:
        Names of the points for which no other is at least as good on both and better
        on one.

    Example:
        >>> sorted(pareto({"a": (0.5, 0.6), "b": (0.2, 0.6), "c": (0.1, 0.4)}))
        ['b', 'c']
    """

    def beaten(name: str) -> bool:
        attack, accuracy = points[name]
        return any(
            a <= attack and c >= accuracy and (a, c) != (attack, accuracy)
            for a, c in points.values()
        )

    return {name for name in points if not beaten(name)}
