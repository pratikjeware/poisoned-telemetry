"""Logging configuration with an optional structured JSON output.

Diagnostics always go through :mod:`logging` (never ``print``). The JSON format
writes one object per line so that logs can be ingested by the same tooling the
project studies.
"""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import TextIO, override

from poisoned_telemetry.config import LogFormat, LogLevel

_RESERVED_RECORD_KEYS = frozenset(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects.

    Extra attributes passed through ``logger.info(..., extra={...})`` are kept as
    top-level keys, so callers can attach structured context.
    """

    @override
    def format(self, record: logging.LogRecord) -> str:
        """Serialise ``record`` to a JSON string.

        Args:
            record: The log record to format.

        Returns:
            A JSON object with ``ts``, ``level``, ``logger``, ``message`` and any extras.
        """
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED_RECORD_KEYS:
                payload[key] = value
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(
    level: LogLevel = "INFO", fmt: LogFormat = "text", stream: TextIO | None = None
) -> None:
    """Configure the root logger for the CLI.

    Calling it again replaces the previous handler, so tests and repeated CLI
    invocations in one process do not duplicate output.

    Args:
        level: Minimum level to emit.
        fmt: ``text`` or ``json``.
        stream: Destination stream; defaults to ``sys.stderr`` so stdout stays
            free for command output.

    Example:
        Emit JSON lines at DEBUG level to stderr::

            configure_logging("DEBUG", "json")
    """
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)
    # httpx (used by the Ollama client) logs every request at INFO; one line per
    # model call would bury the benchmark's progress lines.
    logging.getLogger("httpx").setLevel(max(logging.getLevelName(level), logging.WARNING))
