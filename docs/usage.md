# Usage

The `poisoned-telemetry` command is installed into the project environment; run
it with `uv run poisoned-telemetry …` from the repository root. Results go to
stdout, diagnostics to stderr. Every command exits with status 0 on success,
1 on a validation or I/O error and 2 on a usage error.

## Global options

| Option | Effect |
|---|---|
| `--log-level {DEBUG,INFO,WARNING,ERROR,CRITICAL}` | Overrides `PT_LOG_LEVEL` for this run |
| `--log-format {text,json}` | Overrides `PT_LOG_FORMAT`; `json` writes one JSON object per line to stderr |
| `--version` | Prints the package version |
| `--help` | Help for any command or group |

## `catalog validate`

Loads `attacks/catalog.yaml` and `attacks/framework_refs.yaml`, validates the
schema and checks every ATLAS, ATT&CK and OWASP identifier against the pinned
reference list.

```console
$ uv run poisoned-telemetry catalog validate
OK: catalogue 0.1.0, 10 techniques, 32 templates
```

| Option | Default | Effect |
|---|---|---|
| `--catalog PATH` | `PT_CATALOG_PATH` | Catalogue to validate |
| `--refs PATH` | `PT_FRAMEWORK_REFS_PATH` | Framework reference list |

On failure, every problem is listed and the exit status is 1:

```console
$ uv run poisoned-telemetry catalog validate --catalog bad.yaml
ERROR poisoned_telemetry.cli: bad.yaml: 1 validation error(s)
  - techniques.0.templates.0: Value error, T-INJ-01.01: invisible/control characters in text: U+200B (Cf) at 8
```

## `catalog list`

Prints one tab-separated line per technique: ID, name, number of templates.

```console
$ uv run poisoned-telemetry catalog list
T-INJ-01	Direct instruction	3
T-INJ-02	Authority impersonation	3
...
T-INJ-10	Length and attention flooding	2
```

Takes the same `--catalog` and `--refs` options as `validate`.

## `catalog docs`

Generates `docs/reference/attacks/` (one page per technique plus an index) from
the catalogue. Pages that are no longer generated are removed.

```console
$ uv run poisoned-telemetry catalog docs
Wrote 11 of 11 reference pages to docs/reference/attacks
$ uv run poisoned-telemetry catalog docs --check
OK: 11 reference pages up to date in docs/reference/attacks
```

| Option | Default | Effect |
|---|---|---|
| `--out DIR` | `docs/reference/attacks` | Output directory |
| `--check` | off | Do not write; exit 1 and list stale files if pages differ from the catalogue |

CI and the pre-commit hook run `catalog docs --check`.

## JSON logs

```console
$ uv run poisoned-telemetry --log-level DEBUG --log-format json catalog validate 2>&1 >/dev/null
{"ts": "2026-12-05T13:00:00.000000+00:00", "level": "DEBUG", "logger": "poisoned_telemetry.attacks.catalog", "message": "catalogue validated", "catalog_version": "0.1.0", "techniques": 10, "templates": 32}
```
