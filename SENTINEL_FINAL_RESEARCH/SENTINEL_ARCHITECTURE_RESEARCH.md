# SENTINEL ARCHITECTURE RESEARCH (NON-FINALIZED)

**Date:** 2026-12-21  
*Research comparison only — no architecture has been finalized and no Sentinel code has been written.*

## 1. Architectural Styles Compared

| Approach | Pros | Cons | Best Fit For Sentinel |
|---|---|---|---|
| **Modular Monolith** | Fastest iteration, single deployment, easy debugging, low RAM/cost (ideal for local desktop/Docker). | Shared process blast radius unless scanner workers are isolated; harder independent scaling later. | **Strong Phase 1 candidate** (API + UI + DB + isolated subprocess/worker runner). |
| **Microservices** | Independent scaling, fault isolation, language freedom (Go scanners, Python AI, Node UI). | High ops complexity, distributed tracing, heavy RAM footprint (seen in `OpenCTI`, `OpenVAS`, `Security Onion`!). | Too heavy for solo/small-team Phase 1 local installs; consider later for cloud SaaS. |
| **Hybrid (Modular Core + Isolated Scanner Workers)** | Keeps control plane simple while isolating heavy/untrusted scanners (`ZAP` 1 GB JVM, `Nuclei`, `Trivy`, `Semgrep`, `Nmap`) into separate bounded workers. | Requires clean job-queue/artifact contract between core and workers. | **Most balanced long-term evolution path.** |

## 2. Supporting Technical Options
- **Plugin / Adapter Model:** Abstract every scanner behind a versioned adapter contract (`validate_target` → `build_safe_cmd` → `run_isolated` → `parse_output` → `redact_secrets` → `normalize_finding`).
- **Databases:**
  - *Local/Phase 1:* **SQLite** (zero-ops single file) or **PostgreSQL** (`JSONB` for flexible raw evidence + relational joins for projects/assets/findings).
  - *High-Scale Search/Graph Later:* **OpenSearch** (Apache 2.0, like Wazuh/OpenCTI) — defer until telemetry volume justifies its RAM cost.
- **Queues:** Start lightweight (in-process/DB-backed worker queue or Redis) before heavier brokers like RabbitMQ (`OpenCTI`).
- **API-First Design:** REST/OpenAPI (or GraphQL for graph queries later) so both the web UI and CI/CD pipelines drive the same backend.
- **Unified Findings Model (Concept — Not Finalized):**
  - Normalize **SARIF** (`Trivy`, `Semgrep`, `ZAP`, `Nuclei`), **JSON/JSONL** (`Nuclei`, `ZAP`, `Trivy`, `Semgrep`), **XML** (`Nmap -oX`, `.nessus`, `Burp`), and **STIX 2.1** (`OpenCTI`, `MISP`).
  - Core fields: `id`, `source_tool`, `rule_id`, `title`, `description`, `severity` (`Critical`/`High`/`Medium`/`Low`/`Info`), `confidence` (`Verified`/`High`/`Medium`/`Low`), `proof_status` (`Confirmed`/`Heuristic`/`Informational`), `asset_id` (`host`/`port`/`url`/`file:line`/`package`), `cwe`/`cve`, `fingerprint` (dedup key), `redacted_evidence`, `remediation`, `status` (`Open`/`Triaged`/`False Positive`/`Fixed`), `first_seen`/`last_seen`.
