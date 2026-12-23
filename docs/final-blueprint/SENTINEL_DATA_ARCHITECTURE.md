# Sentinel — Data Architecture

**Version:** 0.2-proposal  
**Status:** Conceptual model for project-owner review; physical schema not finalized  
**Related:** `SENTINEL_SRS.md` (`SRS-DATA-*`, `SRS-FIND-*`, `SRS-EVID-*`), `SENTINEL_SECURITY_SPECIFICATION.md`

---

## 1. Design Goals

Unify findings and assets across multiple specialist scanners without erasing original source meaning or provenance. Support local-first SQLite storage, future multi-user PostgreSQL deployments, traceable redacted evidence, replayable deduplication, historical comparison, and secure retention.

## 2. Conceptual Domain Entities

| Entity | Purpose | Key Relationships |
|---|---|---|
| User / Principal | Identity for remote/multi-user mode | Roles, memberships, audit events |
| Organization / Tenant | Isolation boundary for Profile B/C hosted deployments | Users, projects |
| Project | Primary workspace and policy boundary | Assets, scopes, scans, findings |
| Scope | Authorized targets, exclusions, attestation, and policy | Project, scan jobs |
| Asset | Domain, URL, host, IP, port, service, repo, file, package, container, cloud resource | Project, observations, findings |
| Asset Observation | Time-bound discovery from an adapter | Asset, scan job, adapter |
| Scan Profile | Reusable scanner/policy configuration | Project, scan job |
| Scan Job | Single execution record, provenance, and lifecycle state | Scope, profile, adapter, artifacts |
| Tool / Adapter | Integration identity, version, license metadata, capabilities | Scan jobs, source findings |
| Source Finding | Original redacted scanner observation (enables replay) | Tool, scan job, normalized finding |
| Finding | Unified normalized security issue | Asset(s), evidence, history, risk |
| Evidence Artifact | Stored redacted artifact/metadata + SHA-256 hash | Scan job, finding(s) |
| Finding History | Immutable-style status/severity/triage transitions | Finding, actor |
| Risk Assessment | Contextual risk calculation preserving raw inputs | Finding, asset |
| Report | Generated export metadata and provenance | Project, scan job, findings |
| Integration Credential | External API/BYOK secret reference (encrypted) | User/tenant, integration |
| Audit Event | Append-oriented security/policy event record | Actor, project, job, resource |

## 3. Unified Finding Model (Aligned with `SENTINEL_SRS.md`)

- Stable internal ID (`finding_id`), `project_id`, and one or more affected `asset_id`s.
- Source metadata: `source_tool` (`adapter_id`), `adapter_version`, `tool_version`, `source_rule_id`.
- `title`, `description`, `technical_details`, `remediation`, references.
- **Severity** (normalized + original `source_severity`): `Critical`, `High`, `Medium`, `Low`, `Informational`.
- **Confidence:** `Verified`, `High`, `Medium`, `Low`, `Unknown`.
- **Proof status:** `Confirmed`, `Heuristic`, `Informational`, `Not assessed`. *(AI output may add advisory label `AI-Suggested`, never overwrite `Confirmed`.)*
- Taxonomy references: CWE, CVE, OWASP, etc. (where available).
- `fingerprint` (stable deduplication key).
- Redacted evidence artifact references.
- **Status (aligned with `SRS-FIND-005`):** `Open`, `Triaged`, `False Positive`, `Accepted Risk`, `Fixed`, `Reopened`.
- Timestamps: `first_seen`, `last_seen`, `created_at`, `updated_at`.
- `parser_version` and `schema_version`.

Do **not** collapse severity, confidence, and proof status into one opaque score.

## 4. Deduplication and Correlation

- Fingerprint combines source/normalized identity, affected asset, endpoint/path, parameter, package/version, or code location (`file:line`).
- `[Tested]` Semgrep CE double-fired a `pattern` rule and a `taint` rule on the exact same line (`eval(user_expr)` line 24). Cross-rule correlation links both `Source Finding` records to one `Finding` (or correlated cluster) while preserving both rule IDs.
- Re-running an identical scan updates `last_seen` and links a new `Source Finding` rather than inflating duplicate open findings.
- Never deduplicate solely by title or severity, and never merge across projects/tenants without explicit authorized cross-project policy.

## 5. Asset Identity

- **Domain:** canonicalized lowercase hostname.
- **URL:** normalized scheme, host, port, path (explicit query-handling policy).
- **Host/IP:** normalized IPv4/IPv6; DNS mappings stored as time-bound observations.
- **Service:** host + port + protocol + detected service identity.
- **Repository:** canonical repo identity + revision/commit hash.
- **File:** repository + relative path + revision.
- **Package:** ecosystem + package name + version + lockfile/source.
- **Container:** immutable image digest rather than mutable tag alone.

## 6. Evidence and Artifact Storage

- Metadata, hash (`sha256`), MIME type, size, source, timestamp, parser version, and redaction status live in the relational DB.
- Artifact payloads live in a controlled filesystem directory (Profile A) or object store (Profile C) outside any web root and executable path.
- Default policy: **redacted artifacts only**; raw unredacted retention is an `[Open decision]` requiring explicit opt-in encryption.
- Enforce per-artifact and aggregate disk caps (critical given `12.05 GB` free `C:` on research host `[Tested]`).
- Apply deletion/retention consistently across DB rows, artifact files, exports, and backups.

## 7. Risk Model `[Open decision]`

Future composite risk scoring may combine source severity, confidence/proof status, asset exposure/criticality, exploitability evidence, known-exploitation intelligence, age, and remediation state. Preserve raw inputs and scoring version. AI must not silently determine risk scores.

## 8. Database Strategy

- `[Recommended]` **Profile A (Local):** SQLite (zero-ops single file) with versioned migrations.
- `[Recommended]` **Profiles B/C (Self-hosted/Cloud):** PostgreSQL.
- Avoid SQLite-only SQL inside domain services to prevent costly rewrite later.
- Defer OpenSearch and graph databases until measured scale justifies RAM/ops overhead (`[Documented]`).

## 9. Data Lifecycle

`request → scope_validation → job_record → isolated_execution → bounded_capture → defensive_parse → central_redaction → source_finding_persist → normalize_and_dedup → hash_and_store_evidence → triage_and_report → retention_backup_or_delete`

## 10. Privacy and Tenant Isolation

Local storage is the default; telemetry is disabled by default. Remote profiles enforce `tenant_id` / `project_id` scoping on every DB query, artifact path, API endpoint, and worker job.

## 11. Open Data Decisions

`[Open decision]` Exact physical table schema, ID strategy (UUIDv7 vs. integer/ULID), soft-delete policy, retention defaults, encryption/key-management model, optional unredacted evidence mode, migration tool (e.g., Alembic), and composite risk formula.
