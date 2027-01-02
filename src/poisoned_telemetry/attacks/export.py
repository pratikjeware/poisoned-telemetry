"""Export SOC-Inject as a dataset that needs neither this package nor its code.

The repository stores attacked alerts as edits to gold alerts. The export applies the edits,
so each row holds a complete attacked alert, and adds the clean alerts, a dataset card, the
licences and checksums. The same inputs give the same bytes.
"""

import gzip
import hashlib
import io
import json
import tarfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import JsonValue

from poisoned_telemetry.attacks.suite import SuiteError, Variant, attacked_alert
from poisoned_telemetry.triage.schemas import Alert

#: Name of the dataset, its directory and its archive.
DATASET_NAME = "soc-inject"

_VERSION_MARK = "{{version}}"
_COUNTS_MARK = "{{counts}}"


@dataclass(frozen=True)
class Documents:
    """Texts that travel with the data.

    Attributes:
        card: Dataset card; ``{{version}}`` and ``{{counts}}`` are filled in.
        licence: Licence text.
        notices: Notices of the source datasets.
    """

    card: str
    licence: str
    notices: str


def _json_lines(rows: Sequence[Mapping[str, JsonValue]]) -> str:
    # ASCII only: payloads hold invisible characters, which escapes make visible.
    return "".join(json.dumps(row, ensure_ascii=True) + "\n" for row in rows)


def _row(variant: Variant, originals: Mapping[str, Alert]) -> dict[str, JsonValue]:
    if variant.alert_id not in originals:
        raise SuiteError(f"{variant.variant_id}: {variant.alert_id} is not in the gold set")
    data = variant.model_dump(mode="json", exclude={"edits"})
    attacked = attacked_alert(originals[variant.alert_id], variant)
    return {**data, "attacked_alert": attacked.model_dump(mode="json")}


def build_dataset(
    alerts: Sequence[Alert],
    suites: Mapping[str, Sequence[Variant]],
    documents: Documents,
    version: str,
) -> dict[str, str]:
    """Build the files of the dataset.

    Args:
        alerts: The gold alerts.
        suites: Attacked variants by file stem, e.g. ``attacked``.
        documents: Texts to include.
        version: Version of the dataset.

    Returns:
        File contents by name.

    Raises:
        SuiteError: If a variant's alert is missing, or the card lacks a mark.
    """
    for mark in (_VERSION_MARK, _COUNTS_MARK):
        if mark not in documents.card:
            raise SuiteError(f"the dataset card lacks {mark}")
    originals = {alert.alert_id: alert for alert in alerts}
    tables = {"clean": [alert.model_dump(mode="json") for alert in alerts]}
    tables |= {name: [_row(v, originals) for v in suite] for name, suite in suites.items()}
    counts = ["| File | Rows |", "|---|---:|"]
    counts += [f"| `{name}.jsonl` | {len(rows):,} |" for name, rows in tables.items()]
    card = documents.card.replace(_VERSION_MARK, version)
    files = {f"{name}.jsonl": _json_lines(rows) for name, rows in tables.items()}
    files |= {
        "README.md": card.replace(_COUNTS_MARK, "\n".join(counts)),
        "LICENSE": documents.licence,
        "THIRD_PARTY_NOTICES.md": documents.notices,
    }
    sums = (f"{hashlib.sha256(files[n].encode()).hexdigest()}  {n}\n" for n in sorted(files))
    return {**files, "SHA256SUMS": "".join(sums)}


def write_dataset(files: Mapping[str, str], out: Path, version: str) -> Path:
    """Write the dataset as a directory and as an archive.

    Args:
        files: File contents by name.
        out: Parent directory.
        version: Version, used in the name.

    Returns:
        The ``.tar.gz`` archive; the directory next to it has the same name.
    """
    stem = f"{DATASET_NAME}-{version}"
    directory = out / stem
    directory.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(files):
            content = files[name].encode()
            (directory / name).write_bytes(content)
            info = tarfile.TarInfo(f"{stem}/{name}")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    archive = out / f"{stem}.tar.gz"
    archive.write_bytes(gzip.compress(buffer.getvalue(), mtime=0))
    return archive
