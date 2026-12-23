# Sentinel — Deployment Architecture

**Version:** 0.1-draft | **Status:** Staged deployment proposal

## 1. Deployment goals

The product should share one core codebase and domain model across local, self-hosted and cloud profiles. Deployment differences should be configuration and infrastructure choices, not separate product implementations.

## 2. Profile A — Local workstation (initial target)

Proposed characteristics:
- Windows-first initial development and validation.
- Single-user workflow; no interactive login screen initially.
- Core API bound to loopback only.
- Secure local API bootstrap/access token and browser-origin protections.
- SQLite database and local artifact directory.
- Scanner workers launched as restricted child processes.
- Optional scanner binaries discovered at configured paths.
- Local-first data; telemetry off by default.
- No Docker requirement for core operation.
- Clear disk/cache controls, especially for Trivy.

The no-login experience must not be confused with an unauthenticated local API. Local websites can attempt to reach localhost services; CSRF, Origin, Host and DNS-rebinding defenses are mandatory.

## 3. Profile B — Self-hosted

For teams and advanced users:
- Authenticated multi-user service.
- PostgreSQL supported.
- Role-based access control and project membership.
- Isolated worker processes or worker hosts.
- TLS termination and secure reverse-proxy guidance.
- Encrypted secrets and backup/restore procedures.
- Configurable retention, audit and quotas.
- Explicit network egress policy for workers.
- Administrative health and update operations.

Docker/Compose may be offered as an optional deployment path after resource and security validation; it is not a prerequisite for local MVP.

## 4. Profile C — Cloud-hosted

Future profile requiring:
- Strong tenant isolation across API, database, artifact store, workers, caches and queues.
- Per-tenant quotas and rate limits.
- Secure identity, authorization and audit.
- Dedicated or strongly isolated worker execution.
- Controlled outbound network access and SSRF protection.
- Secret management, encryption, backup, recovery and key rotation.
- Monitoring, incident response, availability and disaster recovery.
- Data residency and privacy commitments.
- Explicit policies for customer-supplied targets, credentials and scan evidence.

Cloud deployment is a future architecture target, not an initial implementation commitment.

## 5. Resource considerations

The research workstation had approximately 15.32 GB total RAM and about 12 GB free on C: at final inspection. The tested tool footprint on D: was about 3.75 GB, including Trivy's approximately 1.93 GB cache. WSL2 existed but Docker was absent. Heavy local stacks were deferred.

Research-based estimates indicated:
- OpenVAS/GVM: roughly 4–8 GB RAM and 20–60 GB disk.
- Wazuh server/indexer: roughly 8 GB RAM and 50–120 GB disk.
- MISP: roughly 4–16 GB RAM and 80+ GB SSD.
- OpenCTI: roughly 8–16+ GB RAM and 50–100 GB disk.
- Security Onion: roughly 24 GB RAM minimum and 200+ GB SSD.

These are planning estimates from the research package, not guaranteed vendor minimums. Validate current official requirements before deployment.

## 6. Configuration and operations

- Keep deployment configuration separate from project scan configuration.
- Support health checks and readiness checks.
- Provide explicit paths and limits for cache, temporary data and artifacts.
- Define backup/restore and migration workflows.
- Avoid writing large caches to a nearly full system drive.
- Keep logs structured and secret-free.
- Document network ports, binding behavior and outbound dependencies.
- Provide safe update and rollback procedures.

## 7. Upgrade and migration strategy

- Version database migrations.
- Back up before schema upgrades.
- Verify artifact compatibility and hashes.
- Preserve job and finding history.
- Support rollback where technically safe; otherwise document restore procedure.
- Keep tool versions independent from Sentinel application version.

## 8. Open deployment decisions

Supported Windows versions, Linux support, macOS support, installer format, service lifecycle, worker sandbox technology, remote worker protocol, PostgreSQL minimum version, cloud provider and availability objectives remain open.
