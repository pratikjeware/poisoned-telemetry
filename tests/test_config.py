from pathlib import Path

import pytest
from pydantic import ValidationError

from poisoned_telemetry.config import MAX_YAML_BYTES_CEILING, Settings


def test_safe_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)  # no .env here
    settings = Settings()
    assert settings.log_level == "INFO"
    assert settings.log_format == "text"
    assert settings.catalog_path == Path("attacks/catalog.yaml")
    assert settings.max_yaml_bytes == 1024 * 1024


def test_environment_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PT_LOG_FORMAT", "json")
    monkeypatch.setenv("PT_MAX_YAML_BYTES", "2048")
    settings = Settings()
    assert settings.log_format == "json"
    assert settings.max_yaml_bytes == 2048


def test_dotenv_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("PT_LOG_LEVEL=DEBUG\n", encoding="utf-8")
    assert Settings().log_level == "DEBUG"


@pytest.mark.parametrize("value", [0, -1, MAX_YAML_BYTES_CEILING + 1])
def test_size_limit_is_bounded(value: int) -> None:
    with pytest.raises(ValidationError):
        Settings(max_yaml_bytes=value)


def test_ignores_unrelated_dotenv_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("OTHER_TOOL_TOKEN=x\nPT_LOG_FORMAT=json\n", encoding="utf-8")
    assert Settings().log_format == "json"


def test_invalid_dotenv_value_is_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("PT_MAX_YAML_BYTES=lots\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        Settings()


def test_rejects_unknown_log_level() -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({"log_level": "LOUD"})
