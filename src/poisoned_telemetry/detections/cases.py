"""Positive and negative test events of the Sigma rules in ``detections/rules``.

Every rule has a file of the same name in ``detections/tests`` with events that
must match it and ordinary events that must not (ADR 0016). The events are raw
records as the log source writes them; they go through the same parser and
matcher as lab data, so a rule with a wrong field name or log source fails.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    ValidationError,
    model_validator,
)

from poisoned_telemetry.lab.alerting import LabMatcher, RuleRef
from poisoned_telemetry.lab.normalize import NormalizeError, parse_record
from poisoned_telemetry.lab.schema import LogEvent, Source
from poisoned_telemetry.yaml_io import YamlLoadError, load_yaml_mapping

#: Fewest events per rule that must match, and that must not.
MIN_CASES = 3

Record = dict[str, JsonValue]
NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class DetectionError(Exception):
    """Raised when rules, test events or measurements are invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Case(_Strict):
    """One test event.

    Attributes:
        name: What the event shows.
        set: Fields that differ from the base record; objects are merged.
    """

    name: NonEmpty
    set: Record = Field(min_length=1)


class CaseFile(_Strict):
    """The test events of one rule.

    Attributes:
        rule: ID of the rule.
        source: Log source of the events.
        base: Raw record shared by all events.
        match: Events the rule must detect.
        no_match: Ordinary events the rule must not detect.
    """

    rule: NonEmpty
    source: Source
    base: Record
    match: tuple[Case, ...] = Field(min_length=MIN_CASES)
    no_match: tuple[Case, ...] = Field(min_length=MIN_CASES)

    @model_validator(mode="after")
    def _names_are_unique(self) -> Self:
        names = [case.name for case in self.match + self.no_match]
        if len(set(names)) < len(names):
            raise ValueError("two test events have the same name")
        return self

    def event(self, case: Case) -> LogEvent:
        """Build the event of a case.

        Args:
            case: A case of this file.

        Returns:
            The parsed event.

        Raises:
            DetectionError: If the record is not valid for the log source.
        """
        record = _merged(self.base, case.set)
        try:
            return parse_record(self.source, record, "0" * 16, "detection-test")
        except NormalizeError as exc:
            raise DetectionError(f"{case.name}: {exc}") from exc


@dataclass(frozen=True)
class CaseReport:
    """Outcome of all test events.

    Attributes:
        passed: Number of events with the expected outcome.
        failures: One line per event with another outcome, or per missing file.
    """

    passed: int
    failures: tuple[str, ...]


def _merged(base: Record, changes: Record) -> Record:
    merged = dict(base)
    for key, value in changes.items():
        old = merged.get(key)
        if isinstance(old, dict) and isinstance(value, dict):
            merged[key] = _merged(old, value)
        else:
            merged[key] = value
    return merged


def load_case_files(tests_dir: Path, max_bytes: int) -> dict[str, CaseFile]:
    """Read every ``*.yml`` test file below a directory.

    Args:
        tests_dir: Directory of test files.
        max_bytes: Refuse files larger than this.

    Returns:
        Test files by rule ID.

    Raises:
        DetectionError: If a file is invalid or two files name the same rule.
    """
    found: dict[str, CaseFile] = {}
    for path in sorted(tests_dir.rglob("*.yml")):
        try:
            cases = CaseFile.model_validate(load_yaml_mapping(path, max_bytes))
        except YamlLoadError as exc:
            raise DetectionError(str(exc)) from exc
        except ValidationError as exc:
            raise DetectionError(f"{path}: {exc}") from exc
        if cases.rule in found:
            raise DetectionError(f"{path}: another file already tests rule {cases.rule}")
        found[cases.rule] = cases
    return found


def run_cases(
    matcher: LabMatcher, rules: tuple[RuleRef, ...], files: dict[str, CaseFile]
) -> CaseReport:
    """Check every test event against its rule.

    Args:
        matcher: Matcher that holds the rules.
        rules: The rules that need tests.
        files: Test files by rule ID.

    Returns:
        The outcome.

    Raises:
        DetectionError: If a test event is not valid for its log source.
    """
    titles = {rule.id: rule.title for rule in rules}
    failures = [f"{titles[ident]}: no test events" for ident in sorted(titles.keys() - files)]
    failures += [
        f"{ident}: no such rule, but test events" for ident in sorted(files.keys() - titles)
    ]
    passed = 0
    for ident in sorted(titles.keys() & files):
        cases = files[ident]
        for case in cases.match + cases.no_match:
            hit = ident in {h.rule.id for h in matcher.match(cases.event(case))}
            if hit == (case in cases.match):
                passed += 1
            else:
                outcome = "matched" if hit else "did not match"
                failures.append(f"{titles[ident]}: {outcome}: {case.name}")
    return CaseReport(passed, tuple(failures))
