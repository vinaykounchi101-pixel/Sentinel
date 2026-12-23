# Sentinel — Data Architecture

**Version:** 0.3.1-proposal  
**Status:** Conceptual model for project-owner review; physical schema not finalized  
**Related:** `SENTINEL_SRS.md` (`SRS-DATA-*`, `SRS-FIND-*`, `SRS-EVID-*`), `SENTINEL_SECURITY_SPECIFICATION.md` §6, `ADR-0007`

---

## 1. Design Goals

Unify findings and assets across specialist scanners (both initial `0.1.0` domains and future integrations) without erasing source meaning or provenance. Support local-first SQLite storage, future multi-user PostgreSQL, replayable deduplication, unambiguous three-tier evidence handling, and secure retention.

## 2. Conceptual Domain Entities

User/Principal, Organization/Tenant, Project, Scope, Asset, Asset Observation, Scan Profile, Scan Job, Tool/Adapter, Source Finding, **Normalized Finding**, **Evidence Artifact** (explicitly tagged with `evidence_tier` and `redaction_status`), Finding History, Risk Assessment, Report, Integration Credential (encrypted), and Audit Event.

## 3. Unified Finding Model (**Normalized Findings**, Aligned with `SRS-FIND-005`)

- Stable internal ID (`finding_id`), `project_id`, affected `asset_id`s.
- Source metadata: `source_tool` (`adapter_id`), `adapter_version`, `tool_version`, `source_rule_id`.
- `title`, `description`, `technical_details`, `remediation`, references.
- **Severity** (normalized + original `source_severity`): `Critical`, `High`, `Medium`, `Low`, `Informational`.
- **Confidence:** `Verified`, `High`, `Medium`, `Low`, `Unknown`.
- **Proof status:** `Confirmed`, `Heuristic`, `Informational`, `Not assessed` *(AI suggestions tagged separately as `AI-Suggested`, never overwriting `Confirmed`).*
- Taxonomy refs (CWE, CVE, OWASP), stable `fingerprint`, evidence artifact refs.
- **Status:** `Open`, `Triaged`, `False Positive`, `Accepted Risk`, `Fixed`, `Reopened`.
- Timestamps: `first_seen`, `last_seen`, `created_at`, `updated_at`; `parser_version`, `schema_version`.

Never collapse severity, confidence, and proof status into a single opaque score.

## 4. Deduplication and Correlation

- Fingerprint combines source/normalized identity, affected asset, endpoint/path, parameter, package/version, or `file:line`.
- `[Tested]` Semgrep CE double-fired `pattern` + `taint` on `eval(user_expr)` (line 24). Cross-rule correlation links both `Source Finding` rows to one `Normalized Finding` while preserving both rule IDs.
- Re-running an identical scan updates `last_seen` and attaches a new `Source Finding` observation rather than inflating duplicates.
- Never deduplicate solely by title/severity or across projects/tenants without authorized cross-project policy.

## 5. Asset Identity

Canonicalized domain hostname; normalized URL (scheme/host/port/path + query policy); normalized IPv4/IPv6 (DNS as time-bound observation); service (`host+port+protocol+service`); repo (`canonical identity+revision`); file (`repo+path+revision`); package (`ecosystem+name+version+source`); container (`image digest`).

## 6. Three-Tier Evidence & Artifact Storage Architecture

Sentinel uses precise, non-overlapping terminology across all documents, APIs, UI labels, and schemas:

| Tier | Name | Default Status | Contents | Storage & Controls |
|---|---|---|---|---|
| **Tier 1** | **Redacted Original-Format Scanner Output** | **ON (Default)** | Original tool output format (JSON, JSONL, SARIF, XML) **with secrets recursively redacted prior to disk persistence** (incl. `extracted-results`). | Controlled local FS / object store outside web root & executable dirs; non-executable ACL; SHA-256 hash, MIME, size, `evidence_tier="redacted_original"`, `redaction_status="redacted"` stored in DB. |
| **Tier 2** | **Normalized Findings** | **ON (Default)** | Structured Sentinel schema rows (`Finding` + `Source Finding` observations + redacted snippets/refs). | Relational DB (SQLite local / PostgreSQL remote); supports dedup, replay, diffing, triage, reporting. |
| **Tier 3** | **Optional Encrypted Unredacted Forensic Evidence** | **OFF (Not Enabled — `[Open decision]`)** | Unredacted raw bytes/output retained *only* if explicitly opted in by user/policy for approved forensic scenarios. | Not implemented by default. Requires `ADR-0007` owner approval, envelope encryption, dedicated key management, separate access control, mandatory audit events, short retention, and explicit export warning. |

**Invariant:** **Redacted-only remains the default.** Redaction occurs **before persistent storage** — across scanner output, `extracted-results`, structured findings, logs, reports, exceptions, crash reports, diagnostic bundles, and AI prompts. Never persist unredacted scanner output to disk unless Tier 3 is explicitly designed, approved, and opted in.

### 6.1 Operational Capture Modes & Temporary Workspace Lifecycle
- **Stdout-streaming scanners (preferred):** Capture stdout/stderr into a **bounded in-memory buffer** (capped by configured byte limit, `encoding="utf-8", errors="replace"`), execute central recursive redaction in memory, then write only **Tier 1 Redacted Original-Format Scanner Output**.
- **File-writing scanners (tools requiring output files):** Write strictly to a unique per-job controlled temporary workspace off `C:` with current-user-only DACL and no execute permissions (never in web root, repo dir, or shared `%TEMP%`).
- **Retention, Cleanup & Crash Recovery:** Temporary unredacted files are parsed, redacted, and **immediately deleted** inside a `finally` block after Tier 1 persistence. On startup, Sentinel purges any orphaned per-job temporary directories left by a prior crash or power loss before accepting new jobs.
- **No Unredacted Diagnostic Leakage:** Debug logs, exception tracebacks, crash reports, and diagnostic bundles must use redacting formatters and omit raw request/response bodies, credentials, cookies, and tokens by default.

Enforce disk caps (critical given `12.05 GB` free `C:` on research host `[Tested]`).

## 7. Risk Model `[Open decision]`, Database Strategy & Lifecycle

- Risk scoring formula remains `[Open decision]`; preserve raw inputs and scoring version; AI never silently sets risk scores.
- `[Recommended]` SQLite (Profile A) / PostgreSQL (Profiles B/C) via ORM + versioned migrations; avoid SQLite-only SQL in domain repositories; defer OpenSearch/graph DBs until scale justifies cost.
- Lifecycle: `request → scope_validation → job_record → isolated_execution → bounded_capture → defensive_parse → central_redaction → persist_tier1_redacted_original → persist_tier2_normalized_findings → hash_verify → triage_and_report → retention_backup_or_delete` *(Tier 3 bypassed unless approved & opted in).*

## 8. Open Data Decisions

`[Open decision]` Physical table schema, ID strategy, soft-delete policy, retention periods, encryption/key management, whether Tier 3 optional encrypted unredacted forensic evidence is ever required (`ADR-0007`), migration tool, and risk formula.
