# Contributing

Thanks for helping. This is a security research project, so the bar for
correctness, tests and documentation is high.

## Before you start

1. Read [AGENTS.md](AGENTS.md) (it applies to humans too) and the
   [project plan](docs/project-plan.md).
2. Pick one milestone task. Open an issue first for anything non-trivial.
3. Never add real credentials, real malware or real exfiltration endpoints.
   Use canary values on reserved domains (`.invalid`, `example.com`).

## Workflow

```bash
uv sync --frozen
make install          # git hooks
# write tests first, then code
make check            # every quality gate, as in CI
```

- One logical change per pull request, ideally under 400 changed lines.
- Commit messages and PR titles follow
  [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`,
  `docs:`, `test:`, `refactor:`, `chore:`).
- Restate the acceptance criteria in the PR description and show the evidence.
- Update the docs you touch, `CHANGELOG.md`, and add an ADR for any design decision.
- No suppressions (`# noqa`, `# type: ignore`, skips) without a one-line
  justification and a linked issue; no TODOs or stub code on `main`.

Development details: [docs/development.md](docs/development.md).

## Licence

By contributing you agree that your contributions are licensed under the
Apache License 2.0, the licence of this repository.
