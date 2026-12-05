import io
import json
import logging
import sys

from poisoned_telemetry.logging_setup import JsonFormatter, configure_logging


def _record(**extra: object) -> logging.LogRecord:
    record = logging.makeLogRecord(
        {"name": "t", "levelname": "INFO", "msg": "hello %s", "args": ("x",)}
    )
    record.__dict__.update(extra)
    return record


def test_json_formatter_basic_fields() -> None:
    payload = json.loads(JsonFormatter().format(_record()))
    assert payload["message"] == "hello x"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "t"
    assert payload["ts"].endswith("+00:00")


def test_json_formatter_keeps_extras_and_serialises_unknown_types() -> None:
    payload = json.loads(JsonFormatter().format(_record(count=3, obj=object())))
    assert payload["count"] == 3
    assert payload["obj"].startswith("<object object")


def _fail() -> None:
    raise ValueError("boom")


def test_json_formatter_includes_exception() -> None:
    try:
        _fail()
    except ValueError:
        record = logging.LogRecord("t", logging.ERROR, __file__, 1, "failed", None, sys.exc_info())
    payload = json.loads(JsonFormatter().format(record))
    assert "ValueError: boom" in payload["exc_info"]


def test_configure_logging_replaces_handlers() -> None:
    first, second = io.StringIO(), io.StringIO()
    configure_logging("INFO", "text", first)
    configure_logging("WARNING", "json", second)
    log = logging.getLogger("poisoned_telemetry.test")
    log.info("dropped")
    log.warning("kept")
    assert first.getvalue() == ""
    lines = second.getvalue().strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["message"] == "kept"
    assert len(logging.getLogger().handlers) == 1


def test_text_format() -> None:
    stream = io.StringIO()
    configure_logging("DEBUG", "text", stream)
    logging.getLogger("x").debug("detail")
    assert stream.getvalue() == "DEBUG x: detail\n"
