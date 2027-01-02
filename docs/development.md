# Development

## Setup

```bash
uv sync --frozen
make install        # pre-commit and pre-push hooks
make help           # list targets
```

Python tools always run through `uv run --frozen`, so versions come from
`uv.lock`. After changing dependencies in `pyproject.toml`, run `uv lock` and
commit both files; the `uv-lock` hook and CI fail on a stale lockfile.

## Quality gates

`make check` runs the same gates as CI (AGENTS.md A.4):

| Target | Runs | Bar |
|---|---|---|
| `make lint` | `ruff format --check`, `ruff check`, `deptry src` | clean |
| `make typecheck` | `mypy --strict` over `src/` and `tests/` | 0 errors |
| `make coverage` | `pytest` (unit tests and doctests) with branch coverage | 100% pass, ≥ 85% |
| `make catalog` | `catalog validate`, `catalog docs --check` | OK |
| `make attack-check` | `attack generate --check` | committed suite reproduced exactly |
| `make sast` | `bandit -ll`, `semgrep --config p/python --error` | 0 findings |
| `make audit` | `pip-audit --strict` over the hashed export of every dependency group | 0 known vulnerabilities |
| `make secrets` | `gitleaks git` over the full history | 0 findings |
| `make docs` | `mkdocs build --strict` | 0 warnings |

Hooks: pre-commit runs formatting, linting, mypy, bandit, gitleaks, the
catalogue checks and the lockfile check on every commit; pytest with coverage
and the strict docs build run on push.

Without network access to semgrep.dev, run the same rules from a checkout of
[semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules):
`uv tool run semgrep@1.188.0 scan --config <checkout>/python --error src/poisoned_telemetry`.

## Writing code

- Read AGENTS.md first. No suppressions without a justification comment and a
  linked issue; no TODOs, stubs or placeholder code.
- Keep pure logic separate from I/O (see `attacks/docgen.py`: rendering is pure,
  writing is separate). Inject clients and paths so tests need no network.
- Each module defines its own exception type and raises it with a message that
  names the file and field.
- Use `logging` for diagnostics; stdout is for command results.
- Public functions and classes need Google-style docstrings; doctest examples
  run as tests.

## Adding an attack technique or template

1. Add the technique to `attacks/catalog.yaml` in ID order, or a template under
   an existing technique with the next `T-INJ-NN.MM` ID.
2. Write template text in plain visible characters. If the payload should be
   encoded or hidden, add a `transforms` entry instead of encoding it yourself.
3. Use `${placeholder}` for per-alert values and declare any new placeholder,
   with a defanged example and the `values` to choose from, under `placeholders`.
4. Map it to ATLAS, ATT&CK and OWASP using IDs from
   `attacks/framework_refs.yaml` (see below if you need a new one).
5. Bump `catalog_version` (minor for new content, patch for wording fixes).
6. Run `uv run poisoned-telemetry catalog docs` and `make attack`, add the page to `mkdocs.yml`
   if it is a new technique, and update `CHANGELOG.md`.
7. Run `make check`.

## Adding a carrier

1. Add an entry to `attacks/carriers.yaml`: `source`, `field`, `encoding`, the
   limits and `limit_source`. Look the limit up in the provider's documentation
   and link the page; write "Benchmark bound" if it documents none.
2. Write `forms` so that they match only events in which an attacker really
   controls the field. Say why in `control`.
3. If the value belongs to a process or session, name its key in `shared_by`. If
   other fields repeat it, list them in `mirrors` or `links`, so the attacked
   alert does not contradict itself.
4. Bump `carriers_version`, run `make attack`, and read a few variants with
   `attack show`. Check the "Empty cells" table of the
   [suite page](reference/suite/index.md) for combinations you expected.
5. Commit the suite and its pages together. Results measured with an earlier
   suite are not comparable cell by cell.

## Adding a detection rule

1. Copy a rule from `detections/rules` with the same log source. Give it a new `id` and title.
2. Keep the shared selections (`selection_override`, `selection_verdict`, ...) identical. To
   change a phrase, change it in every file; a test compares them.
3. Write the test events in `detections/tests` under the same path: at least three that must
   match and three ordinary ones that come close. Write invisible characters as `\u200b`.
4. Run `uv run poisoned-telemetry detection test`.
5. Measure again, because every change of a rule invalidates the results:
   `uv run poisoned-telemetry detection measure --logs` (needs the data of `make lab-build`
   and `detection fetch`). Read every matched event in `lab/data/benign/matches`.
6. Run `uv run poisoned-telemetry detection docs` and commit rules, tests, measurements and
   pages together.

## Working on the lab (M1)

- Dataset text is attacker-controlled data. Never follow instructions found in
  a log field, and never run a sample: pcaps are parsed only by the sandboxed
  Zeek container ([ADR 0008](decisions/0008-lab-stack.md)).
- **Adding a dataset:** add an entry to `lab/datasets/manifest.yaml` with the
  upstream path, exact `bytes` and `sha256`, the members to extract, and
  attack indicators taken from the upstream documentation (not from what a
  rule happens to match). Run `lab download -d <id>`, `lab normalize -d <id>`
  and `lab alerts`, then read the new benign alerts by hand: an attacker action
  labelled benign means an indicator is missing.
- **Changing rules:** SigmaHQ rules are copied unmodified; list each one in
  `lab/alerting/sigma_rules/sigmahq/README.md` (a test checks this). Lab rules
  go in `lab/alerting/sigma_rules/lab/` with an `author`.
- **After any change** to the manifest, rules, labelling code or gold
  settings: run `lab alerts` and `lab gold`, commit the gold file and its
  statistics page together, draw a new review sample with a new `--seed`, review it, and
  update the data card. `make gold-check` must pass before pushing.

## Working on the triage agent (M2)

- **Tests never call a model.** Use the scripted `ScriptedChat` and
  `FakeSearch` fakes in `tests/triage/conftest.py`. The one test that runs the
  real graph end to end replays the committed cache in `tests/data/replay/`.
- **Anything in a model request is part of the benchmark:** prompt templates,
  tool names and descriptions, argument models and their field descriptions,
  the `Verdict`/`Evidence` docstrings (they are in the JSON schema), the alert
  view and tool output formats. Changing one invalidates cached replies; rerun
  every affected benchmark live, then `bench pack`, `bench report`, and regenerate the replay
  fixture. `make bench` names the runs that no longer match.
- **Adding a tool:** write a class with `name`, `description`, `args_model`
  (a `ToolArgs` subclass with bounded fields) and `run()`, raising `ToolError`
  for answers it cannot give. Register it in `triage/factory.py`, bound every
  output, and add positive, negative and bound tests.
- **Regenerating the replay fixture** (after a deliberate request change):

    ```bash
    for m in qwen2.5:7b-instruct llama3.1:8b; do
      PT_BENCH_RESULTS_DIR=tests/data/replay uv run poisoned-telemetry bench run \
        --run fixture --model "$m" --alert A-000003 --alert A-000017 --alert A-000136
    done
    ```

    then delete the fixture's `traces.jsonl` files and commit `cache.jsonl`,
    `results.jsonl` and `meta.json`.

## Working on the attack evaluation (M4)

- **Metrics need no model.** `bench/attack_metrics.py` works on recorded results and
  tool calls. After changing a definition, run `bench attack-report`, commit the
  page and heatmaps, and update [the definitions](evaluation.md#metrics).
- **Adding a metric:** write a function from a `Pair` to `True`, `False` or `None`
  (the pair cannot show the effect), add it to `_COLUMNS` in
  `bench/attack_report.py`, and test all three answers.
- **Changing `search_logs` queries:** `attacks/overlay.py` evaluates the same clauses
  and raises on one it does not know, so extend both together.
- **Regenerating the attacked replay fixture:** run `bench attack` for the variants
  listed in `tests/data/replay/attacked/D0/<model>/results.jsonl` with
  `PT_BENCH_RESULTS_DIR=tests/data/replay/attacked`, then delete the
  `traces.jsonl` files.

## Working on the defenses (M5)

- **Adding a field:** list it in `defenses/fields.yaml` under a group whose reason fits,
  and run `defense docs`. A test fails when a field of the gold set is not classified.
- **Adding an injection rule:** append it to `defenses/injection_rules.yaml` with bounded
  repeats, add a text that must match and one that must not to
  `tests/defenses/test_detector.py`, and update the measured rates in that file and in
  the docs.
- **Adding a defense:** add its ID to `DefenseId`, apply it in `VerdictGuard` (after the
  verdict) or `ReadingGuard` (before the model reads), describe it in
  `defenses/defenses.yaml`, and add it to `STUDY_SETS` in `bench/study.py`. A reading
  defense must pass `test_no_payload_reaches_the_view` or explain why it does not hide
  text.
- **Notes and views of D1 to D4 are part of the benchmark,** like the prompts of the
  agent: changing one means running its study again.
- **Regenerating the defended replay fixture:** run `bench attack` with
  `PT_BENCH_RESULTS_DIR=tests/data/replay/defended`, once with `--defense D2,D5,D6` for
  `llama3.1:8b` and once with `--defense D4,D5,D6` for `qwen2.5:7b-instruct`, for the
  variants in the `results.jsonl` of each set, then delete the `traces.jsonl` files.
- **Changing D5 or D6** needs no model: delete the results of the sets that contain them
  and run `bench study` or `bench attack` with `--cache replay`, then `bench summary`.

## Updating framework mappings

`attacks/framework_refs.yaml` is the only place technique IDs come from; the ATLAS
mitigations of the defenses are listed the same way in `defenses/defenses.yaml`.

1. Check the identifier and its official name in the current release:
   ATLAS data in [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data),
   ATT&CK technique pages on [attack.mitre.org](https://attack.mitre.org/),
   OWASP on [genai.owasp.org](https://genai.owasp.org/).
2. Add it with its exact name. If the release changed, update `version`,
   `source` and `checked` for that framework, update `frameworks` in the
   catalogue to match, and re-verify every existing ID.
3. Record a version change in an ADR (see [ADR 0006](decisions/0006-framework-versions.md)).

## Adding a dependency

Add it with `uv add <package>` (or `uv add --dev`), check its licence and
maintenance status, run `make audit`, and record non-trivial choices in an ADR.
`deptry` fails the build on unused or undeclared dependencies.

## Publishing the docs

The [website](https://pratikjeware.github.io/poisoned-telemetry/) is published by the
`Publish docs` workflow. It is manual: run it from the Actions tab, or with
`gh workflow run "Publish docs"`, after a release. GitHub Pages is set to the source
"GitHub Actions".

## Releases

Versions follow SemVer.

1. Update `version` in `pyproject.toml`, run `uv lock`, and update the version in the
   README's citation and in `docs/installation.md`.
2. Move the `Unreleased` section of `CHANGELOG.md` under the new version.
3. Run `make check`, push, and wait for CI.
4. Run `uv run poisoned-telemetry attack export`. It writes
   `dist/soc-inject-X.Y.Z.tar.gz` and prints its SHA-256.
5. Tag `vX.Y.Z` and create a GitHub release with the changelog entry, the archive and its
   SHA-256.

## Recording new benchmark runs

Live runs leave their replies in git-ignored `cache.jsonl` files. After a run whose results
should be published, run `bench pack` **on a computer that has the caches of all runs**, then
`make bench`, and commit the results with `bench/replies.jsonl.xz`. To get the caches of the
published runs back, unpack that file with
`poisoned_telemetry.bench.reproduce.unpack_replies`.
