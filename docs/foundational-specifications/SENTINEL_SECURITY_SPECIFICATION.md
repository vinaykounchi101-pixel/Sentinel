# Sentinel — Security Specification and Threat Model

**Version:** 0.1-draft | **Status:** Mandatory design constraints; detailed threat analysis to be expanded

## 1. Security objectives

Sentinel executes tools that make network requests, parse untrusted content and may access sensitive repositories or evidence. A compromised target, malicious response, unsafe template, plugin or imported file must not compromise the Sentinel control plane or the user's machine.

Security is a product requirement, not a later hardening phase.

## 2. Threat actors and trust boundaries

Consider:
- Malicious or compromised target services.
- Malicious web pages, redirects, DNS responses and repositories.
- Malicious scanner output, templates, rules, archives and plugins.
- Local websites attempting to abuse a localhost Sentinel API.
- Malicious or compromised users in remote multi-user deployments.
- Compromised third-party tools, dependencies, update channels or AI providers.

Trust boundaries:
1. Browser/UI to local API.
2. Remote client to hosted API.
3. Core process to scanner worker.
4. Worker to target network.
5. Worker output to parser and evidence store.
6. Plugin/integration to core.
7. Sentinel to external AI/provider.
8. User data to backup/export.

## 3. Local API protection without an interactive login

The initial local mode may omit a login screen, but it MUST NOT expose an unauthenticated privileged API.

Mandatory controls:
- Bind to loopback by default; do not listen on all interfaces unless explicitly configured.
- Validate `Host` and `Origin` headers against expected local origins.
- Use strict CORS allowlists; never wildcard credentialed access.
- Implement CSRF defenses for browser-authenticated state-changing requests.
- Defend against DNS rebinding and hostile websites targeting localhost.
- Use a secure local bootstrap token or equivalent proof-of-possession mechanism for privileged API calls.
- Protect the token from browser-readable storage where feasible; rotate/revoke it and avoid logging it.
- Reject unexpected content types and enforce request-size limits.
- Require explicit configuration and strong authentication before remote binding.

The exact token/bootstrap mechanism is an open design decision and must be threat-modelled before implementation.

## 4. Remote deployment security

Any self-hosted or cloud deployment reachable beyond loopback MUST provide:
- Authentication and session/token lifecycle controls.
- Authorization on every project, asset, scan, evidence and administration operation.
- Role-based permissions and tenant isolation.
- Secure password/session handling or a supported external identity provider.
- Rate limiting, abuse detection and administrative audit.
- Secure transport, secret storage, backup and restore controls.
- Separation of worker identities and project data.

## 5. Target authorization, SSRF and network safety

- Only scan owned or explicitly authorized targets.
- Require an explicit scope and record the user's authorization attestation.
- Deny loopback, private, link-local, multicast, unspecified and cloud metadata destinations by default for ordinary remote-target profiles.
- Allow private/local lab ranges only through an explicit local-lab profile with clear confirmation.
- Resolve DNS at execution time; validate all resolved addresses and pin or revalidate at connection time.
- Revalidate every redirect destination against scope and IP policy.
- Protect against DNS rebinding, IPv4/IPv6 representation tricks, alternate encodings and proxy bypass.
- Prevent scanners from following out-of-scope links or redirects.
- Apply per-target rate limits, concurrency limits and timeouts.
- Default to passive/non-destructive profiles; active checks require explicit user selection and suitable authorization.
- Never provide an unrestricted arbitrary-target proxy through the local service.

## 6. Worker and subprocess isolation

- Run scanners outside the core process.
- Use least privilege, restricted working directories and narrowly scoped filesystem access.
- Use argument arrays with `shell=False`; never interpolate user input into shell command strings.
- Apply CPU, memory, wall-clock, process-count, disk, output-size and network limits.
- Terminate process trees reliably on cancellation and timeout.
- Avoid inheriting unnecessary environment variables, credentials or handles.
- Treat templates and rules as executable/untrusted configuration; permit only trusted or reviewed sources under policy.
- Do not assume containers are available on the initial Windows workstation; design an isolation abstraction and validate the actual Windows enforcement mechanism.
- Decode Windows subprocess output robustly, e.g. UTF-8 with replacement handling, while preserving raw bytes when required for forensic accuracy.

## 7. Secret and evidence protection

Mandatory redaction must cover every field and artifact path, not just obvious response bodies. Tested Nuclei output redacted a cookie in `response` but exposed it in `extracted-results`.

Sensitive values include:
- `Authorization`, `Cookie`, `Set-Cookie`.
- Bearer tokens, API keys, passwords and session identifiers.
- Private keys, cloud credentials and connection strings.
- Secrets extracted from source code, environment files or scanner output.

Controls:
- Redact before persistence, UI display, export, logging, indexing or AI submission.
- Use structured parsing plus conservative pattern-based redaction; do not rely solely on scanner-side redaction.
- Keep raw unredacted artifacts only if an explicitly approved, encrypted and access-controlled evidence mode is designed.
- Record evidence hashes and provenance.
- Define retention, deletion and backup policies.
- Never place secrets in error messages or telemetry.

## 8. Parser, archive and import security

- Validate JSON, JSONL, XML, SARIF and other input against size and schema limits.
- Disable unsafe XML external entity processing and external resource resolution.
- Protect against archive traversal, symlink abuse, decompression bombs and excessive file counts.
- Store imported content outside executable directories.
- Treat filenames, paths, branch names and metadata as untrusted.
- Quarantine malformed or suspicious artifacts.

## 9. Plugin and supply-chain security

- Prefer a narrow adapter API over arbitrary in-process plugins.
- Require explicit permissions for filesystem, network, secrets and process execution.
- Verify tool downloads using official sources and published checksums/signatures where available.
- Pin tested versions and record version provenance.
- Maintain dependency inventory/SBOM and vulnerability review.
- Define update verification and rollback.
- Review licenses and notices before redistribution or commercial use.

## 10. AI security and privacy

- AI is advisory, not authoritative.
- Redact secrets and minimize context before submission.
- External AI calls are opt-in and clearly disclosed.
- Treat model output as untrusted; validate suggested commands and code.
- Never allow prompt-injected scan content to override system policy.
- Require human approval before consequential actions.
- Keep provider credentials separate and encrypted.

## 11. Audit and incident response

Audit events should record actor, project, scope, action, adapter/tool version, policy profile, time, job ID, result status and artifact hashes. Do not record secret values. Logs should be append-oriented and access-controlled. Define a process for vulnerability disclosure, security updates and incident investigation before public release.

## 12. Minimum security verification

Test at least:
- SSRF, redirects, DNS rebinding, IPv4/IPv6 and metadata IP blocking.
- Localhost API CSRF, CORS, Host and Origin validation.
- Command injection and argument handling.
- Worker escape, resource exhaustion and process-tree cancellation.
- Malicious/malformed JSON, XML, SARIF and archives.
- Secret leakage across all output fields, logs, reports and AI prompts.
- Path traversal and unsafe filenames.
- Cross-project and cross-tenant access.
- Plugin permission boundaries and dependency/update integrity.

Release is blocked by any unresolved critical/high-severity security defect affecting these boundaries.
