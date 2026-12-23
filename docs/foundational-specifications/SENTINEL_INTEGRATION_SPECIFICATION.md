# Sentinel — Integration and Plugin Specification

**Version:** 0.1-draft | **Status:** Proposed integration contract

## 1. Purpose

Sentinel integrates specialist tools while retaining ownership of orchestration, policy, assets, findings, evidence, reporting and user experience. External tools are replaceable capabilities, not the Sentinel core.

## 2. Integration principles

- Prefer documented CLI/API interfaces and structured output.
- Keep each tool behind a versioned adapter.
- Never let an adapter bypass target authorization, rate limits or redaction.
- Isolate scanner execution from the core.
- Record exact tool, ruleset and database versions.
- Make optional tools truly optional; core startup must not depend on every integration.
- Preserve raw provenance while normalizing results.
- Review licensing before bundling, redistributing or offering hosted access.

## 3. Standard adapter lifecycle

`discover → preflight → validate_scope → validate_options → build_argument_array → execute_isolated → collect_bounded_output → parse → validate_schema → redact → normalize → persist → report`

Every adapter must define:
- Stable adapter ID and semantic version.
- Supported tool versions and platforms.
- Tool installation/discovery rules.
- Supported target types and capabilities.
- Required permissions and network access.
- Safe defaults and disallowed options.
- Resource profile and timeout behavior.
- Output formats and parser version.
- Error taxonomy and remediation messages.
- License metadata and distribution constraints.
- Automated adapter test suite.

## 4. Initial tool integration candidates

### Nuclei
- Role: template-driven web/network vulnerability detection.
- Tested version: v3.11.1.
- License observed in research: MIT.
- Proposed use: initial web assessment integration.
- Required controls: pinned/reviewed templates, update behavior explicit, passive/safe profiles, strict target scope, request limits.
- Critical test finding: cookie value was redacted in `response` but leaked in `extracted-results`; central redaction must inspect every field.

### OWASP ZAP
- Role: web application security testing; passive-first initial profile.
- Tested version: v2.17.1.
- License observed: Apache 2.0.
- Required controls: bounded JVM memory, spider depth/duration, passive wait, safe active-scan opt-in, structured output parsing.
- Critical test finding: Windows output included CP1252 byte `0x97`; result collection must tolerate encoding variation.

### Semgrep
- Role: source-code static analysis and supported taint analysis.
- Tested version: 1.190.0 Community Edition.
- Engine license observed: LGPL-2.1.
- Rule licensing: Semgrep Rules License v1.0 restrictions apply to certain registry rules; Sentinel should use its own or permissively licensed rules after review.
- Tested behavior: single-file `mode: taint` worked in CE; registry rules missed some synthetic patterns that custom rules caught.
- Adapter must record ruleset provenance and avoid silently bundling restricted rule packs.

### Trivy
- Role: dependency, container, IaC, secret and SBOM-related scanning.
- Tested version: v0.77.0.
- License observed: Apache 2.0.
- Required controls: optional/on-demand initially; expose DB cache size/update status; bounded cache and output handling.
- Tested cache: approximately 1.93 GB, materially affecting local disk budget.

### Nmap
- Role: network discovery and service assessment.
- Tested version: portable 7.92 without Npcap.
- License observed: NPSL; OEM terms may apply to embedding/redistribution.
- Proposed pattern: user-installed/BYO external adapter until legal and packaging review.
- Tested TCP-connect scan and XML output on localhost; advanced packet features may require Npcap/admin and are not assumed.

## 5. Later integration candidates

- Shodan and Censys: optional BYOK enrichment; comply with API plans, rate limits and terms.
- OpenCTI and MISP: external threat-intelligence connectors; evaluate STIX 2.1 and documented APIs.
- Wazuh and Security Onion: ingest alerts/events rather than embed heavy stacks initially.
- OpenVAS/GVM: external connector, likely GMP/XML; defer local stack.
- Burp Suite and other commercial tools: import interoperability only where permitted; no bypass of licensing or authentication.

## 6. Plugin architecture

Initial design should prefer trusted first-party adapters over arbitrary third-party in-process plugins. Future plugins should:
- Declare capabilities and permissions.
- Run out of process or in an equivalent sandbox.
- Have signed/verified packages where feasible.
- Be versioned and compatibility-checked.
- Receive only scoped project data and credentials.
- Be unable to access unrelated projects or secrets.
- Be disabled/revoked centrally.
- Pass security and compatibility tests before activation.

## 7. Output and normalization

Support structured JSON/JSONL, SARIF and XML where available. Parsers must enforce size, depth, schema and time limits. Raw output must be treated as untrusted. The adapter must not infer exploitability beyond source evidence.

## 8. Tool lifecycle

- Pin tested versions for reproducible operation.
- Check official source, checksum/signature and license.
- Record installation path and detected version.
- Separate tool updates from Sentinel updates.
- Support compatibility checks and graceful disablement.
- Preserve prior scan metadata after a tool upgrade.
- Do not automatically update templates/rules in a way that changes scan behavior without recording the change.

## 9. Integration acceptance criteria

An adapter is not production-ready until it passes scope enforcement, command injection, timeout/cancellation, resource-limit, malformed-output, secret-redaction, provenance, compatibility and regression tests.
