# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/pratikjeware/poisoned-telemetry/security/advisories/new)
("Report a vulnerability" on the repository's Security tab). Do not open a
public issue for a suspected vulnerability.

Include what you found, how to reproduce it, the affected version or commit and
the impact you expect. You should receive an acknowledgement within 7 days.
Fixes are released as soon as practical and credited unless you prefer
otherwise.

## Scope

In scope: the code, CI configuration and generated artefacts in this
repository, for example unsafe parsing, command execution, secrets exposure,
or a payload in the catalogue that escapes its documented handling.

Out of scope:

- The intentional prompt-injection payloads in `attacks/` and
  `docs/reference/attacks/`. They are research test content. A report that a
  payload *works against a model* is a research finding, welcome as a normal
  issue.
- Vulnerabilities in third-party AI SOC products. This project does not test
  vendor products; report those to the vendor.

## Supported versions

Only the latest release and `main` receive security fixes during pre-1.0
development.
