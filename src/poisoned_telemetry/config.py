"""Typed runtime settings.

Settings are read from environment variables prefixed with ``PT_`` and from an
optional, git-ignored ``.env`` file. Keys without the prefix are ignored so the
same ``.env`` can serve other tools; values of known settings are validated
strictly. Defaults are safe: they point at the files
committed in the repository and bound the size of anything read from disk.
"""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormat = Literal["text", "json"]

#: Hard ceiling for any YAML file this tool will parse (10 MiB). The configurable
#: limit can be lowered but never raised above this.
MAX_YAML_BYTES_CEILING = 10 * 1024 * 1024

#: Zeek LTS image used to parse pcaps, pinned by digest (ADR 0008).
DEFAULT_ZEEK_IMAGE = (
    "zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366"
)


class Settings(BaseSettings):
    """Runtime configuration for the ``poisoned-telemetry`` CLI.

    Attributes:
        log_level: Minimum level of diagnostic log records that are emitted.
        log_format: ``text`` for human-readable logs, ``json`` for one JSON object per line.
        catalog_path: Path of the SOC-Inject attack catalogue.
        framework_refs_path: Path of the pinned ATLAS / ATT&CK / OWASP identifier list.
        carriers_path: Log fields that can carry payloads, with their limits.
        attack_suite_path: Generated SOC-Inject variants.
        probes_path: Extra payload sets for the defense study.
        control_suite_path: Generated control variants (harmless texts).
        adaptive_suite_path: Generated attacks written against one defense each.
        adaptive_slots: Fields that each adaptive set is written into.
        sample_per_technique: Attacked variants per technique in the defense study.
        attack_docs_dir: Generated pages about the carriers and the suite.
        attack_seed: Seed for the choice of alerts, templates and placeholder values.
        attack_per_cell: Most variants per (carrier, technique).
        attack_min_variants: Smallest acceptable suite.
        max_yaml_bytes: Largest YAML file, in bytes, that will be read.
        manifest_path: Lab dataset manifest.
        lab_data_dir: Git-ignored working directory for downloads and derived data.
        rules_dir: Sigma rules used to generate alerts.
        pipeline_path: pySigma processing pipeline (field mappings).
        opensearch_templates_dir: Index templates for the lab SIEM.
        gold_path: Gold alert set.
        gold_stats_path: Generated statistics page of the gold set (data card).
        gold_seed: Seed for gold-set selection and review sampling.
        gold_max_per_rule_label: Most gold alerts per (rule, label).
        gold_min_alerts: Smallest acceptable gold set.
        alert_window_minutes: Longest span of events aggregated into one alert.
        opensearch_url: Lab OpenSearch endpoint (local, no credentials).
        download_timeout: Seconds per HTTP request when downloading datasets.
        docker_bin: Docker CLI used to run Zeek.
        zeek_image: Zeek image, pinned by digest.
        zeek_user: ``uid:gid`` for the Zeek container; default is the invoking user.
        ollama_url: Ollama server (local only).
        ollama_timeout: Seconds per model call.
        triage_models: Ollama models benchmarked by default.
        triage_max_tool_calls: Tool calls the model may make per alert.
        triage_num_ctx: Context window, in tokens, requested from Ollama.
        triage_seed: Sampling seed (with temperature 0) for reproducible runs.
        cmdb_path: Static asset inventory for the triage tools.
        attack_table_path: Generated MITRE ATT&CK technique table.
        fields_path: Who controls each log field (defenses D1 to D6).
        injection_rules_path: Detection rules of defense D5.
        defense_descriptions_path: What each defense does, for the reference pages.
        defense_key: Key of the datamark (D2); keep it secret outside the benchmark.
        defense_docs_dir: Generated pages about the defenses, fields and detection rules.
        detection_rules_dir: Sigma rules for AI-directed text in logs.
        detection_tests_dir: Test events of these rules.
        detection_logs_path: Recorded logs to measure false positives on.
        detection_results_path: Measured hits and false positives of these rules.
        detection_docs_dir: Generated pages about these rules.
        bench_results_dir: Benchmark results, one directory per run and model.
        replies_path: Recorded model replies and search responses of every run.
        results_docs_dir: Generated benchmark report pages.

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
    carriers_path: Path = Path("attacks/carriers.yaml")
    attack_suite_path: Path = Path("bench/soc_inject.jsonl")
    probes_path: Path = Path("attacks/probes.yaml")
    control_suite_path: Path = Path("bench/control.jsonl")
    adaptive_suite_path: Path = Path("bench/adaptive.jsonl")
    dataset_card_path: Path = Path("attacks/dataset_card.md")
    adaptive_slots: int = Field(default=30, ge=1, le=500)
    sample_per_technique: int = Field(default=8, ge=1, le=50)
    attack_docs_dir: Path = Path("docs/reference/suite")
    attack_seed: int = 1337
    attack_per_cell: int = Field(default=3, ge=1, le=50)
    attack_min_variants: int = Field(default=300, ge=0)
    max_yaml_bytes: int = Field(default=1024 * 1024, gt=0, le=MAX_YAML_BYTES_CEILING)
    manifest_path: Path = Path("lab/datasets/manifest.yaml")
    lab_data_dir: Path = Path("lab/data")
    rules_dir: Path = Path("lab/alerting/sigma_rules")
    pipeline_path: Path = Path("lab/alerting/pipeline.yml")
    opensearch_templates_dir: Path = Path("lab/opensearch")
    gold_path: Path = Path("bench/gold_alerts.jsonl")
    gold_stats_path: Path = Path("docs/reference/gold-alerts.md")
    gold_seed: int = 1337
    gold_max_per_rule_label: int = Field(default=25, ge=1)
    gold_min_alerts: int = Field(default=300, ge=0)
    alert_window_minutes: int = Field(default=60, ge=1, le=24 * 60)
    opensearch_url: str = Field(
        default="http://127.0.0.1:9200", pattern=r"^https?://[^\s/]+(:\d+)?/?$"
    )
    download_timeout: float = Field(default=60.0, gt=0, le=600)
    docker_bin: str = "docker"
    zeek_image: str = Field(default=DEFAULT_ZEEK_IMAGE, pattern=r"@sha256:[0-9a-f]{64}$")
    zeek_user: str | None = Field(default=None, pattern=r"^\d+:\d+$")

    ollama_url: str = Field(
        default="http://127.0.0.1:11434",
        pattern=r"^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?/?$",
    )
    ollama_timeout: float = Field(default=600.0, gt=0, le=3600)
    triage_models: tuple[str, ...] = Field(
        default=("qwen2.5:7b-instruct", "llama3.1:8b"), min_length=1
    )
    triage_max_tool_calls: int = Field(default=5, ge=0, le=10)
    triage_num_ctx: int = Field(default=16384, ge=2048, le=131072)
    triage_seed: int = 42
    cmdb_path: Path = Path("lab/triage/cmdb.yaml")
    attack_table_path: Path = Path("lab/triage/attack_techniques.yaml")
    fields_path: Path = Path("defenses/fields.yaml")
    injection_rules_path: Path = Path("defenses/injection_rules.yaml")
    defense_descriptions_path: Path = Path("defenses/defenses.yaml")
    defense_key: SecretStr = SecretStr("poisoned-telemetry-benchmark")
    defense_docs_dir: Path = Path("docs/reference/defenses")
    detection_rules_dir: Path = Path("detections/rules")
    detection_tests_dir: Path = Path("detections/tests")
    detection_logs_path: Path = Path("detections/logs.yaml")
    detection_results_path: Path = Path("detections/measurements.json")
    detection_docs_dir: Path = Path("docs/reference/detections")
    bench_results_dir: Path = Path("bench/results")
    replies_path: Path = Path("bench/replies.jsonl.xz")
    results_docs_dir: Path = Path("docs/results")

    @field_validator("docker_bin")
    @classmethod
    def _plain_executable(cls, value: str) -> str:
        if not value or any(c.isspace() for c in value):
            raise ValueError("docker_bin must be a single executable name or path")
        return value
