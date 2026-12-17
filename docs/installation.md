# Installation

## Prerequisites

| Tool | Version | Why |
|---|---|---|
| Python | 3.12.x | Required by `pyproject.toml` (`==3.12.*`); uv can install it for you |
| [uv](https://docs.astral.sh/uv/) | 0.11 or newer | Creates the environment from `uv.lock` |
| git | any recent | Clone and pre-commit hooks |
| make | GNU make | Convenience targets (optional) |
| [gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | Only for `make secrets`; the pre-commit hook installs its own copy |
| Docker with Compose v2 | Docker Engine 25+ or Docker Desktop | Only for the lab (M1): Zeek and the OpenSearch SIEM. Give it at least 4 GB of memory |

The gold alert set is committed, so using it needs neither Docker nor the
datasets; only rebuilding the lab does. Ollama is not needed until M2.

## Install

```bash
git clone https://github.com/pratikjeware/poisoned-telemetry.git
cd poisoned-telemetry
uv sync --frozen                    # creates .venv with locked versions
uv run poisoned-telemetry --version # prints 0.2.0
```

For development, also install the git hooks:

```bash
make install
```

### macOS

```bash
brew install uv gitleaks
```

uv downloads a Python 3.12 build automatically if none is installed.

### Linux

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Inspect the script before running it if your policy requires; distribution
packages of uv also work. For gitleaks, download the release archive and verify
its checksum against `gitleaks_8.30.1_checksums.txt` from the same release.

## Verify the install

```bash
uv run poisoned-telemetry catalog validate
```

Expected output:

```text
OK: catalogue 0.1.0, 10 techniques, 32 templates
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `error: The lockfile at uv.lock needs to be updated` | `pyproject.toml` changed without relocking. Run `uv lock` and commit `uv.lock`. |
| `No interpreter found for Python ==3.12.*` | Run `uv python install 3.12`. |
| TLS errors behind a corporate proxy | Set `UV_SYSTEM_CERTS=1` so uv uses the system trust store. |
| `ERROR ... file not found` from the CLI | Run commands from the repository root, or set `PT_CATALOG_PATH` and `PT_FRAMEWORK_REFS_PATH` ([configuration](configuration.md)). |
| pre-commit `gitleaks` hook fails to install | It builds with Go; install Go 1.22+ or skip that hook locally with `SKIP=gitleaks git commit` (CI still runs it). |
