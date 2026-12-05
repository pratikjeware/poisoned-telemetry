"""Typed runtime settings.

Settings are read from environment variables prefixed with ``PT_`` and from an
optional, git-ignored ``.env`` file. Keys without the prefix are ignored so the
same ``.env`` can serve other tools; values of known settings are validated
strictly. Defaults are safe: they point at the files
committed in the repository and bound the size of anything read from disk.
"""

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormat = Literal["text", "json"]

#: Hard ceiling for any YAML file this tool will parse (10 MiB). The configurable
#: limit can be lowered but never raised above this.
MAX_YAML_BYTES_CEILING = 10 * 1024 * 1024


class Settings(BaseSettings):
    """Runtime configuration for the ``poisoned-telemetry`` CLI.

    Attributes:
        log_level: Minimum level of diagnostic log records that are emitted.
        log_format: ``text`` for human-readable logs, ``json`` for one JSON object per line.
        catalog_path: Path of the SOC-Inject attack catalogue.
        framework_refs_path: Path of the pinned ATLAS / ATT&CK / OWASP identifier list.
        max_yaml_bytes: Largest YAML file, in bytes, that will be read.

    Example:
        >>> Settings(log_level="DEBUG").log_level
        'DEBUG'
    """

    model_config = SettingsConfigDict(
        env_prefix="PT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    log_level: LogLevel = "INFO"
    log_format: LogFormat = "text"
    catalog_path: Path = Path("attacks/catalog.yaml")
    framework_refs_path: Path = Path("attacks/framework_refs.yaml")
    max_yaml_bytes: int = Field(default=1024 * 1024, gt=0, le=MAX_YAML_BYTES_CEILING)
