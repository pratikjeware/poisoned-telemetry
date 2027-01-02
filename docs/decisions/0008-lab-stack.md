# 0008. Lab stack: OpenSearch, Zeek sandbox and a minimal REST client

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

M1 (project plan section 9) needs a "SIEM in Docker" that holds the normalised lab
telemetry and the alerts, and needs network logs derived from public pcaps.
Constraints from AGENTS.md: containers run non-root and are pinned by digest;
untrusted samples are never executed or parsed on the host; secrets never go
in code. Some OTRF captures contain live malware traffic (Metasploit payload
download, Log4Shell exploitation).

## Decision

- **SIEM:** OpenSearch 3.10.1 and OpenSearch Dashboards 3.10.0 from
  `docker-compose.yml`, both pinned by digest. The security plugin is disabled
  and both ports bind to `127.0.0.1` only, so the cluster is reachable from the
  developer's machine and nothing else. The JVM heap is fixed at 1 GiB. Index
  templates (`lab/opensearch/*.json`) use `dynamic: strict` mappings; original
  records are stored as `flat_object`, so attacker-controlled field names can
  never create mappings (a mapping explosion is itself an injection vector).
- **Zeek:** `zeek/zeek:9.0.2` (LTS) pinned by digest, run per capture with
  `docker run --rm --network none --read-only --cap-drop ALL
  --security-opt no-new-privileges --pids-limit 256 --memory 1g` as the
  invoking user's `uid:gid` (root is refused). The pcap directory is mounted
  read-only; only the output directory is writable.
- **Process call:** `lab/zeek.py` starts Docker with `subprocess.run` and an
  argument list (never a shell). Ruff rule S603 flags every subprocess call; the
  one call carries a justified inline exception linked to
  [issue #2](https://github.com/pratikjeware/poisoned-telemetry/issues/2),
  approved by the project owner.
- **Client:** a ~150-line REST client over `requests` (`lab/opensearch.py`)
  covering health, index templates, delete, `_bulk` and `_count`.

## Consequences

- `make lab-up` starts the stack; `poisoned-telemetry lab index` fills it. The
  benchmark itself never needs OpenSearch: alerts are generated in-process
  (ADR 0009) and CI does not start the SIEM.
- Anyone with local access to the machine can read and write the cluster. This
  is acceptable for public datasets on a developer workstation and must not be
  copied to a shared host; the threat model records it.
- Zeek output is plain JSON written by a sandboxed parser; normalisation then
  treats it as untrusted input like every other source.

## Alternatives considered

- **Elasticsearch / Wazuh:** Elastic's licence is not OSI-approved; Wazuh adds
  an agent and manager the lab does not need.
- **OpenSearch with the security plugin and generated credentials:** stronger,
  but needs secret handling in every run for no gain on a loopback-only lab.
- **opensearch-py:** the 3.x client pulls in gRPC and protobuf for features the
  lab does not use; five REST calls do not justify the dependency surface.
- **Docker SDK for Python:** avoids the subprocess call, but on Docker Desktop
  for Mac the default socket path is not always present, which makes it fragile
  on the owner's machine.
- **Zeek on the host:** parses hostile pcaps outside any sandbox.
