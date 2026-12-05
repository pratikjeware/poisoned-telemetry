# Configuration

Settings are read, in increasing priority, from defaults, a `.env` file in the
working directory (git-ignored; start from `.env.example`) and environment
variables. All variables use the `PT_` prefix; other keys in `.env` are ignored
so the file can be shared with other tools. An invalid value for a known setting
stops the CLI with exit status 1 and names the setting. Command-line options
override both for a single run where offered.

| Variable | Type | Default | Effect |
|---|---|---|---|
| `PT_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` | `INFO` | Minimum level of diagnostics written to stderr |
| `PT_LOG_FORMAT` | `text` or `json` | `text` | `json` writes one object per line with `ts`, `level`, `logger`, `message` and structured extras |
| `PT_CATALOG_PATH` | path | `attacks/catalog.yaml` | Attack catalogue used by `catalog` commands |
| `PT_FRAMEWORK_REFS_PATH` | path | `attacks/framework_refs.yaml` | Verified ATLAS / ATT&CK / OWASP identifiers |
| `PT_MAX_YAML_BYTES` | integer, 1 to 10485760 | `1048576` (1 MiB) | Largest YAML file that will be parsed; the 10 MiB ceiling cannot be raised by configuration |

No setting holds a secret in M0. Later milestones add model and service
settings here; secrets will only ever be read from the environment or `.env`.
