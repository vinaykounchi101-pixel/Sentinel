# AGENTS.md — Sentinel

## Project Identity

You are working on **Sentinel**, a modular, security-first, extensible cybersecurity platform.

Sentinel is intended to become a practical all-round cybersecurity platform for individuals, researchers, security professionals and organizations. It is not merely a website scanner.

The product direction includes:
- **Web application:** Central interface for projects, assets, scans, findings, evidence, reports and configuration.
- **CLI:** Command-line access to the same Sentinel Core services and data.
- **Shared backend and core engine:** Web UI, CLI, API and future interfaces must use shared application services, domain models, authorization and persistence.
- **Future interfaces:** Desktop application, API clients, background agents and additional deployment modes may be introduced according to the approved roadmap.

The initial product scope includes two domains:
1. **Web and API Security:** Website/API assessment, Nuclei, passive-first OWASP ZAP, HTTP security configuration analysis, findings, evidence and reports.
2. **Code and Dependency Security:** Source-code analysis, dependency vulnerability assessment, secret detection, Semgrep CE and optional/on-demand Trivy.

Deliver these domains incrementally. The initial working vertical slice may use mock adapters until the security and worker-execution gates are satisfied.

Sentinel must remain modular and extensible so that future domains can be added gradually, including network security, OSINT, threat intelligence, cloud security, defensive monitoring, digital forensics, malware analysis, container security, wireless security and AI security.

The product direction is local-first, privacy-conscious and secure by design. Local data stays local by default. Telemetry is disabled by default. External AI or other external data transmission requires explicit user configuration and must be transparent.

1. Do not change folder structture 
2. Do work Evnironment variable driven
3. Do not push .env file 
4. Do not access .env file 
5. Do not hardcode anything
6. Ask for permission wherever required
7. Before starting any work give me a call "Roger That" 
    and when the work is done give me call "Over n Out"
8. Whenever i say "bye" you have to commit and push everything and update progress file and technical file 
    and also store everything from that session to your own repo memory and after its done say "Signing off".
9. Whenever i say "hi" you have to read and analyze progress and technical files as well as your own repo memory.


## 1. Mandatory Rules

1. Do not change the existing repository folder structure without explicit approval.
2. Follow the current approved Sentinel PRD, SRS, architecture, security specification, data architecture, integration specification, deployment architecture, licensing strategy, roadmap and ADRs. The latest approved blueprint takes precedence; do not silently treat a proposal as approved.
3. Do not access `.env`, `.env.local` or files containing actual secrets.
4. Never hardcode credentials, API keys, passwords, tokens, secret values or environment-specific configuration. Do not hardcode target addresses, ports, paths or tool locations when they should be configurable.
5. Use environment variables or the approved configuration mechanism for environment-specific settings. Keep `.env.example` limited to variable names and safe placeholder values.
6. Never commit `.env` files, credentials, private keys, tokens or secrets.
7. Ask for permission before destructive operations, major architectural changes, database resets, system-level changes, software installation requiring elevated privileges, paid services, external data transmission or Git push operations.
8. Do not invent requirements, endpoints, database fields, scanner capabilities, security guarantees or business rules.
9. Inspect existing code and documentation before modifying anything.
10. Before significant changes, explain the intended approach. After completing work, summarize changes and actual test results.

## 2. Confirmed and Proposed Technology Stack

The current implementation baseline uses:

| Layer | Technology / Direction |
|---|---|
| Backend | Python + FastAPI |
| Frontend | Next.js 15.x + React 19 + TypeScript |
| Styling | Tailwind CSS |
| CLI | Python CLI using shared Sentinel Core/API |
| Local database | SQLite |
| Future server database | PostgreSQL |
| ORM | SQLAlchemy |
| Migrations | Alembic |
| Validation | Pydantic |
| Backend tests | Pytest |
| Frontend checks | TypeScript checks and production build; add suitable UI/E2E tests |
| Scanner integration | Versioned adapter interfaces and separately managed worker processes |
| Desktop | Evaluate Tauri or another suitable option later; not a current assumption |
| AI | Optional, provider-agnostic abstraction; disabled unless configured |

Do not change major technology choices without documenting the rationale, trade-offs, migration impact and obtaining approval where required.

### Deployment direction

- Initial operating mode: local, single-user Windows deployment.
- Local data storage is the default.
- Local API must remain loopback-only by default.
- No login screen in the initial local single-user mode does **not** mean an unrestricted local API.
- Self-hosted or cloud deployments must add appropriate authentication, authorization, tenant isolation and secure transport before being exposed remotely.
- Support SQLite locally and design for PostgreSQL in future hosted deployments without prematurely introducing infrastructure.

### Decisions that remain gated

- Final browser bootstrap and CLI authorization security claims require real verification.
- Windows Restricted Token/AppContainer isolation feasibility is not yet established.
- Real scanner execution must remain disabled until the worker isolation and authorization gates are reviewed and explicitly approved.
- Optional encrypted unredacted forensic evidence remains disabled by default and requires explicit approval.
- Future cloud, multi-user, desktop and advanced integrations must follow the roadmap and approval process.

Do not treat a proposed design, unexecuted test or placeholder harness as a proven security control.

## 3. Architecture Rules

1. Preserve the existing repository architecture and folder structure.
2. Use a modular monolith initially. Do not introduce microservices without documented justification and approval.
3. Keep API routes/controllers thin.
4. Put application and business logic in clearly bounded services/use cases.
5. Keep persistence and database access behind the established data-access layer.
6. Keep frontend API communication inside the defined API/client layer.
7. Web UI, CLI and future interfaces must use the same Sentinel Core services, domain rules and shared data model. Do not duplicate business logic in interfaces.
8. Keep scanner integrations behind versioned adapter contracts. External scanners are integrations, not the owner of Sentinel's core data model or workflow.
9. Run scanner processes separately from the API process, with least privilege, bounded resources, safe subprocess argument handling and explicit execution policy.
10. Avoid circular dependencies, unnecessary coupling and premature abstractions.
11. Keep modules independently testable and document ownership, inputs, outputs, failure behaviour and security boundaries.
12. Treat all scanner output, imported files, plugin content, remote responses and AI output as untrusted input.

## 4. Authentication, Local API and Authorization

1. The initial local single-user deployment may omit a conventional login screen, but protected API operations must not be unauthenticated.
2. Default API binding must be loopback-only. Do not bind to `0.0.0.0` or expose the service to a network unless a separately approved secure deployment profile is implemented.
3. Enforce Host and Origin validation, strict CORS, CSRF protections and protections against DNS rebinding and hostile websites targeting localhost.
4. Follow the approved ADR-0003 browser bootstrap and CLI authorization design. Treat B1/B2 as prototype designs until end-to-end tests and security review establish their limits.
5. Sensitive browser credentials must not be stored in localStorage. Use the approved secure cookie/session and CSRF design.
6. Protect launch codes, runtime tokens and sessions against replay, leakage, unauthorized reuse and stale sessions. Support expiry, rotation and revocation.
7. Do not assume DPAPI or a user-only Windows ACL protects against every malicious process running as the same Windows user.
8. Any remotely accessible self-hosted or cloud deployment requires authentication, authorization, secure sessions/tokens, role/permission controls and tenant isolation before exposure.
9. Never trust frontend-only security checks. Enforce authorization and scope restrictions in the backend.
10. Do not log or return secrets, tokens, sensitive scanner output or internal authentication details.

## 5. Database and Data Rules

1. Use SQLite for the initial local deployment.
2. Maintain PostgreSQL compatibility for future self-hosted/cloud deployment; do not claim compatibility without testing.
3. Use SQLAlchemy for ORM operations and Alembic for all schema changes.
4. Never modify the database schema manually or bypass migrations.
5. Use appropriate indexes, constraints, relationships and transactions.
6. Preserve traceability between source scanner evidence and normalized Sentinel findings.
7. Use stable finding fingerprints and project/asset-aware deduplication. Do not merge unrelated findings solely because their text looks similar.
8. Model assets, authorized scope, scan profiles, jobs, adapters, findings, evidence references, reports and audit events consistently with the approved data architecture.
9. Do not store unredacted secrets in ordinary database fields, logs or reports.
10. Do not reset, drop, overwrite or delete database data without explicit permission.
11. Migrations must be reviewed, tested with upgrade/downgrade where feasible, and safe to apply.
12. Do not add fabricated production data. Synthetic fixtures are permitted in clearly isolated tests and explicitly labelled demo environments.

## 6. Scanner Integrations and Authorized Testing

### Initial integration roadmap

- Web/API increment: Nuclei and passive-first OWASP ZAP.
- Code/dependency increment: Semgrep CE and optional/on-demand Trivy.
- Nmap is a later roadmap integration, not part of the first scanner increment.
- Other tools and security domains must be introduced incrementally after licensing, compatibility, resource and security review.

### Mandatory scanner rules

1. Real scanner execution is disabled by default until the project owner explicitly approves the relevant security gates.
2. Never scan public, third-party or otherwise unauthorized targets.
3. Require explicit target scope and authorization before a scan can be scheduled.
4. Support controlled local labs and loopback test targets through an explicit, narrowly scoped policy. Do not globally disable private-address protections to make local testing work.
5. Revalidate DNS resolution and destination addresses, including redirects, to mitigate SSRF, DNS rebinding and cloud metadata access.
6. Use safe subprocess argument arrays; never construct unsafe shell command strings from user input.
7. Do not allow arbitrary executable paths, arbitrary shell commands or unrestricted scanner flags from the UI/API.
8. Apply CPU, memory, runtime, concurrency, output-size, file-size, request-rate and temporary-storage limits.
9. Treat scanner binaries and templates as untrusted executable supply-chain components. Verify provenance, checksums/signatures where available, versions and licensing.
10. Record the actual scanner version, configuration/profile, target scope, execution status and provenance for each scan.
11. Do not claim a scanner detected or verified a vulnerability unless its output and verification level support that claim.
12. Clearly distinguish passive observations, potential findings, confirmed findings and manually verified results.
13. Keep external scanner output in its original format where useful, but redact sensitive values before persistent storage.
14. Do not weaken scope or security controls to obtain a successful scan.

### Licensing

Review licenses for each integrated tool, template/rule set, binary, package and redistributed component. Distinguish internal use, modification, bundling, redistribution and hosted-service use. Do not make legal conclusions from a tool name alone. Flag uncertain or restrictive licenses for project-owner/legal review before distribution.

## 7. Worker Isolation and Process Safety

1. Windows Job Objects provide resource and lifecycle containment; they are not a security sandbox.
2. Do not claim worker isolation is proven until the relevant Windows feasibility tests have actually passed.
3. Evaluate Restricted Tokens and AppContainer where supported and compatible with each scanner.
4. Test read/write/delete access to core databases, configuration, user files and secret stores.
5. Test DPAPI, Windows Credential Manager, inherited handles, environment variables, temporary files, child-process creation, network access, reparse points and path escapes.
6. Document passed, failed, unsupported and untested controls separately.
7. If adequate isolation cannot be demonstrated, do not enable real scanner execution. Present the residual risk and obtain an explicit owner decision.
8. Use least privilege and fail closed when a worker exceeds limits, loses authorization or returns malformed output.
9. Ensure cancellation, timeout, crash recovery and cleanup are deterministic and audited.
10. Do not run scanners with administrator privileges unless a separately justified and approved requirement exists.

## 8. Evidence, Redaction and Privacy

Maintain the approved three evidence tiers:

1. **Redacted original-format scanner output:** default.
2. **Normalized findings:** Sentinel's structured representation.
3. **Optional encrypted unredacted forensic evidence:** disabled by default and requires explicit approval.

Requirements:

- Redact secrets before persistence, not merely before display.
- Redact cookies, authorization headers, bearer tokens, API keys, JWTs, passwords, connection strings, sensitive extracted results and other credential-like material.
- Apply redaction to scanner stdout/stderr, file-based output, extracted results, normalized findings, logs, exceptions, reports, diagnostics and AI prompts.
- Scanner output written to files must receive the same redaction and access-control treatment as piped output.
- Do not leave unredacted output in ordinary temporary files, crash reports or debug bundles.
- Use bounded in-memory capture or a tightly controlled per-job temporary workspace with restrictive permissions, size limits, cleanup and crash-recovery handling.
- Record evidence provenance and integrity hashes without exposing secret values.
- Configure retention and deletion according to approved policy.
- Keep telemetry disabled by default. Do not transmit scan data, evidence, source code or asset information externally without explicit opt-in.
- External AI use must be optional, transparent and subject to explicit data-sharing configuration.

## 9. Code Quality

1. Write readable, maintainable and modular code.
2. Avoid unnecessary dependencies.
3. Do not duplicate constants, validation rules or business logic.
4. Prefer reusable components and utilities.
5. Keep functions and components focused.
6. Follow the language-specific conventions and formatting already established in the repository.
7. Avoid unnecessary abstractions.
8. Handle errors explicitly.
9. Do not silently swallow exceptions.
10. Remove unused code only when it is safe and within the approved task scope.

## 10. API and Validation

1. Validate important data on both frontend and backend; backend validation is authoritative.
2. Follow the versioned API contracts and documented schemas.
3. Do not invent undocumented endpoints, parameters, response formats or status transitions.
4. Use consistent error responses and appropriate HTTP status codes.
5. Apply pagination and filtering where needed for potentially large asset, job, finding and evidence collections.
6. Enforce authentication, authorization, project boundaries and authorized-target scope at the backend.
7. Apply request-size, upload-size and parsing limits.
8. Parse JSON, XML, SARIF and other scanner formats defensively. Reject malformed or oversized input safely.
9. Protect against path traversal, archive bombs, decompression bombs and malicious filenames.
10. Preserve backward compatibility unless a breaking change is approved.

## 11. UI/UX Rules

1. Build a professional, clear cybersecurity product interface. Do not copy another product's branding or proprietary interface.
2. Use the existing Next.js, React, TypeScript and Tailwind setup unless an approved architecture change says otherwise.
3. Follow existing design tokens and reusable components. Do not introduce an unrelated component system without justification.
4. Keep dashboard figures grounded in actual backend data. Label synthetic/demo data clearly.
5. Provide useful loading, empty, success, validation-error, permission-denied and system-error states.
6. Clearly distinguish informational observations, potential vulnerabilities, confirmed findings and verified remediation.
7. Make asset scope and scan authorization understandable before scan execution.
8. Ensure responsive layouts, keyboard accessibility and reduced-motion support.
9. Avoid decorative dashboards that imply capabilities or security coverage Sentinel does not actually provide.
10. Do not present AI-generated analysis as verified fact.

## 12. Security and Privacy

1. Apply secure-by-design principles, least privilege and defence in depth.
2. Treat all external data, scanner output, imported content, plugin code and AI output as untrusted.
3. Validate and normalize input at trust boundaries.
4. Protect against SSRF, DNS rebinding, command injection, path traversal, XSS, CSRF, unsafe deserialization and resource exhaustion.
5. Keep local API protections active even in single-user mode.
6. Use safe subprocess execution and strict worker resource limits.
7. Redact secrets before persistence and prevent leakage through logs, reports, diagnostics and exceptions.
8. Keep telemetry off by default and local data local by default.
9. Fail securely; do not silently disable protections when a dependency or security control fails.
10. Document residual risks and never claim a security property that has not been tested.
11. Keep dependencies pinned and review security advisories, provenance, SBOM and update integrity.
12. Do not install drivers, packet-capture components, services or other system-level tools without explicit permission.

## 13. Testing

1. Add tests for important domain logic, APIs, integrations and critical user flows.
2. Test both successful and failure scenarios.
3. Test local API authentication, Host/Origin validation, CSRF, CORS, replay and revocation.
4. Test authorized-target scope, SSRF, DNS resolution and redirect handling.
5. Test redaction before persistence, including scanner `extracted-results`, file output, logs and exceptions.
6. Test path traversal, reparse points, archive extraction and malformed scanner output.
7. Test worker timeouts, cancellation, concurrency, resource limits and crash recovery.
8. Test finding normalization, deduplication, lifecycle transitions and evidence provenance.
9. Test CLI and web UI against the same running backend and shared data.
10. Run frontend type checks and production builds.
11. Run browser E2E tests for important user journeys when the relevant stage requires them.
12. Test Windows isolation controls separately from Job Object resource containment.
13. Never execute real scanners against external targets as part of routine tests.
14. Do not consider a feature complete when required tests are missing.
15. Run relevant tests after changes and report actual commands, results, skipped tests and warnings.
16. Never claim tests passed without executing them.

## 14. Scope and Change Management

1. Follow the approved Sentinel roadmap and deliver one stage/milestone at a time.
2. Do not jump ahead to later roadmap features without authorization.
3. Do not enable real scanner execution before the required isolation and authorization gates are approved.
4. Do not introduce paid tools, subscriptions, hosted APIs or trials without explicit approval.
5. Do not introduce cloud deployment, multi-user access, telemetry or external AI transmission by assumption.
6. Do not modify unrelated modules or rewrite working code without a clear reason.
7. Do not change the repository structure without approval.
8. Preserve research archives, evidence, installed tools and prior documentation baselines.
9. If requirements conflict, stop and explain the conflict before making assumptions.
10. If a requirement is unclear, ask one focused clarification question before a potentially irreversible decision.
11. Record implementation deviations from the blueprint and explain why they are necessary.
12. Keep implementation traceable to approved requirements and acceptance criteria.

## 15. Git and Session Management

1. Inspect Git status before modifying files.
2. Do not overwrite another person's uncommitted work.
3. Do not commit or push automatically except where the user's explicit session instruction applies; still observe repository safety and never force-push shared history.
4. Ask before force-pushing, rewriting shared history, deleting branches or performing destructive Git operations.
5. Never commit `.env` files, credentials, tokens, private keys or generated secrets.
6. Keep progress, technical notes, architecture decisions and test reports updated when the task requires it.
7. Do not claim repository memory was updated unless an actual supported memory mechanism was used.
8. At the end of a task, report:
   - What changed.
   - Files affected.
   - Tests executed and actual results.
   - Security checks and evidence.
   - Known issues and residual risks.
   - Remaining work and recommended next milestone.

## Final Principle

**Understand the existing Sentinel implementation first. Follow the approved Sentinel requirements. Preserve architecture, data integrity, user privacy and research evidence. Make the smallest correct change. Never silently invent decisions, bypass security gates or claim work that was not performed.**
