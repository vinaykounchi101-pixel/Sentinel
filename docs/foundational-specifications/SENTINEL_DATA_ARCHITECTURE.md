# Sentinel — Data Architecture

**Version:** 0.1-draft | **Status:** Conceptual model for review; physical schema not finalized

## 1. Design goals

The data model must unify multiple scanners without erasing their original meaning. It must support local-first storage, later multi-user deployment, traceable evidence, deduplication, historical comparison and secure retention.

## 2. Proposed domain entities

| Entity | Purpose | Key relationships |
|---|---|---|
| User / Principal | Identity for remote or future multi-user mode | Roles, memberships, audit events |
| Organization / Tenant | Isolation boundary for hosted deployments | Users, projects |
| Project | Work container and policy boundary | Assets, scopes, scans, findings |
| Scope | Authorized targets, exclusions and policy | Project, scan jobs |
| Asset | Domain, URL, host, IP, port, repo, file, package, container, cloud resource | Project, observations, findings |
| Asset Observation | Time-bound discovery from a source | Asset, scan, adapter |
| Scan Profile | Reusable scanner/policy configuration | Project, scan job |
| Scan Job | One execution request and lifecycle | Scope, profile, adapter, artifacts |
| Tool / Adapter | Integration identity and capability metadata | Scan jobs, source findings |
| Source Finding | Original scanner observation | Tool, scan, normalized finding |
| Finding | Unified security issue | Asset, evidence, history, remediation |
| Evidence Artifact | Redacted request/response, snippet, output or report | Scan, finding |
| Finding History | State/severity changes over time | Finding, actor |
| Risk Assessment | Normalized and contextual risk calculation | Finding, asset |
| Report | Generated project/scan output | Project, scan, findings |
| Integration Credential | External API or BYOK secret reference | User/tenant, integration |
| Audit Event | Security-relevant action record | Actor, project, job, resource |

## 3. Finding model

Proposed normalized fields:
- Stable internal ID.
- Project and one or more affected asset IDs.
- Source tool, adapter version, source rule/template ID.
- Title, description and technical details.
- Severity: Critical, High, Medium, Low, Informational.
- Confidence: Verified, High, Medium, Low, Unknown.
- Proof status: Confirmed, Heuristic, Informational, Not assessed.
- CWE/CVE and other taxonomy references where available.
- Fingerprint for deduplication.
- Redacted evidence references.
- Remediation guidance and references.
- Status: Open, Triaged, False Positive, Accepted Risk, Fixed, Reopened.
- First seen, last seen, created and updated timestamps.
- Provenance and parser/schema version.

Do not collapse severity, confidence and proof status into one score. Preserve original source severity alongside Sentinel's normalized assessment.

## 4. Deduplication and correlation

Deduplication should consider source rule, affected asset, endpoint/path, parameter, package/version, code location and stable evidence features. A single finding may have multiple source observations. Keep source records so a normalization or fingerprinting change can be replayed.

Do not deduplicate solely by title or severity. Avoid merging findings across projects or tenants unless explicitly supported by a secure cross-project model.

## 5. Asset identity

Asset identity is type-specific. Examples:
- Domain: canonicalized hostname.
- URL: normalized scheme/host/port/path with query handling policy.
- Host/IP: normalized address and DNS observation.
- Service: host + port + protocol + service identity.
- Repository: canonical repository identity and revision.
- File: repository + path + revision.
- Package: ecosystem + package name + version + source.
- Container: image digest rather than mutable tag alone.

Store aliases and observations rather than overwriting historical values. DNS results are time-sensitive observations, not permanent identity facts.

## 6. Evidence and artifact storage

- Keep relational metadata in the database.
- Store large raw artifacts in a controlled filesystem/object store.
- Separate raw source artifact, redacted artifact and normalized finding evidence.
- Compute cryptographic hashes for integrity and provenance.
- Store MIME/type, size, source, timestamp, parser version and redaction status.
- Enforce per-artifact and aggregate storage limits.
- Encrypt sensitive evidence at rest where supported.
- Apply retention and deletion consistently to database rows, artifact files, exports and backups.
- Never assume scanner output has already been sanitized.

## 7. Risk model

A future risk engine may combine:
- Source severity.
- Confidence/proof status.
- Asset exposure and business criticality.
- Exploitability evidence.
- Known exploitation/intelligence context.
- Age and remediation state.

The exact formula is **Open**. Preserve the raw inputs and scoring version so a score can be reproduced. AI must not silently determine risk scores.

## 8. Database strategy

**Proposed:** SQLite for initial local single-user operation; PostgreSQL for self-hosted/cloud multi-user deployment. Use migrations and avoid database-specific assumptions in domain services. Evaluate PostgreSQL compatibility early enough to prevent a costly later rewrite.

OpenSearch or graph databases are deferred until measured query volume and relationship complexity justify their operational cost.

## 9. Data lifecycle

1. Request and scope validation.
2. Job metadata creation.
3. Worker execution.
4. Raw output capture with size limits.
5. Defensive parsing.
6. Redaction.
7. Source observation persistence.
8. Normalization and deduplication.
9. Evidence hashing/storage.
10. Triage, reporting and retention.
11. Export/deletion/backup lifecycle.

## 10. Privacy and tenant isolation

Local mode stores data locally by default. Telemetry is disabled by default. Remote mode must enforce tenant/project isolation in every query, API operation, artifact path and background job. Integration credentials must be encrypted and scoped to the smallest required permission.

## 11. Open data decisions

Exact table/collection schema, IDs, soft-delete policy, retention periods, encryption/key management, artifact layout, migration tool, multi-tenant partitioning and risk formula require detailed design and review.
