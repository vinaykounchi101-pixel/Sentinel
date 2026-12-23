# Sentinel — Product Requirements Document (PRD)

**Version:** 0.3.1-proposal  
**Status:** For project-owner review; NOT implementation authorization  
**Basis:** VK101 project discussions, `v0.1-draft`, `v0.2-proposal`, `v0.3-proposal`, and `SENTINEL_FINAL_RESEARCH/` (2026-12-21)

---

## 1. Purpose

Defines Sentinel's product vision, intended users, boundaries, strategic direction, and aligned initial scope. It is the product-level authority for `SENTINEL_SRS.md` and the accompanying technical specifications. Evidence tags follow `README.md` (`[Tested]`, `[Documented]`, `[Recommended]`, `[Assumption]`, `[Open decision]`).

## 2. Product Vision

`[Recommended]` Sentinel is an extensible, all-round cybersecurity platform uniting multiple security workflows in one coherent environment without pretending one scanner replaces every specialist tool.

`[Recommended]` Multiple interfaces—web application, CLI, desktop experience (later), API, and background agent (later)—operate over one shared core engine, common data model, job orchestration, and security policy layer. A task started through one interface must be visible and manageable through the others, subject to permissions.

`[Documented]` Research confirmed no single open-source platform unifies offensive assessment, developer/supply-chain security, network/cloud security, threat intelligence, defensive monitoring, and AI triage (`FINAL_EXECUTIVE_SUMMARY.md`). Sentinel will expand incrementally rather than attempting all domains at once.

## 3. Strategic Product Decisions

| Area | Current Direction | Status Tag |
|---|---|---|
| Product category | Broad, integrated cybersecurity platform | `[Recommended]` Agreed direction |
| Initial product domains | **Both** Web/API security and Code/Dependency security, delivered incrementally | `[Recommended]` Aligned v0.3 direction |
| First working slice | Controlled mock adapter across API, minimal Web UI, CLI, DB, and redacted evidence | `[Recommended]` Stage 2 milestone (distinct from full `0.1.0`) |
| Interfaces | Web, CLI, desktop (later), API, and background agent (later) | `[Recommended]` Agreed direction |
| Shared capabilities | One core engine, shared assets, jobs, findings, configuration, and permissions | `[Recommended]` Agreed direction |
| Deployment ambition | Local, self-hosted, and cloud-hosted (staged) | `[Recommended]` Agreed direction |
| Initial user experience | Local single-user Windows use; no interactive login screen initially | `[Open decision]` Exact token/auth mechanism in `ADR-0003` |
| Local API security | Loopback-only + Host/Origin/CORS/CSRF + concrete bootstrap token defense | `[Recommended]` Mandatory security boundary |
| Remote access | Authentication, authorization, and tenant isolation required | `[Recommended]` Mandatory security boundary |
| Licensing | Open-source core; optional commercial capabilities considered later | `[Open decision]` Exact license, distribution & legal review open |
| AI | Optional, replaceable, privacy-conscious assistant; no autonomous consequential actions | `[Recommended]` Agreed direction |
| Cost | Prefer legitimate free/open-source tools; no paid trials or purchases without approval | `[Recommended]` Agreed constraint |
| Implementation gate | No code until blueprint is approved by project owner | **Active Gate** |

## 4. Target Users

Beginners, cybersecurity enthusiasts/independent researchers, developers/AppSec teams, security professionals/consultants, SMBs, and later larger organizations. Beginner-friendly presets and explanations must coexist with expert controls, redacted original-format evidence, and reproducible scan settings.

## 5. Product Goals (PRD-G)

- **PRD-G1:** Provide a unified workspace for security assets, assessments, findings, evidence, and reports.
- **PRD-G2:** Orchestrate established tools through secure, versioned adapters rather than reimplementing every scanner.
- **PRD-G3:** Normalize findings into a common model while preserving source provenance and redacted original-format scanner output.
- **PRD-G4:** Support repeatable scans, comparison over time, deduplication, triage, and remediation tracking.
- **PRD-G5:** Make safe defaults, explicit authorization, honest isolation boundaries, and strict secret redaction central to all scanning workflows.
- **PRD-G6:** Operate locally first on modest Windows hardware, with a clean path to self-hosted and cloud deployment.
- **PRD-G7:** Offer consistent workflows across web, CLI, desktop, API, and background execution.
- **PRD-G8:** Keep the core extensible through documented adapters and carefully controlled plugins.
- **PRD-G9:** Support optional AI assistance without making AI a security authority or silently transmitting private data.
- **PRD-G10:** Remain free/open-source at the core and avoid mandatory paid APIs for essential local workflows.

## 6. Non-Goals and Boundaries (Initial Release)

Sentinel is **not** intended initially to:
- Replace every specialist commercial security product.
- Bundle every third-party tool or database (`[Tested]` Trivy's cache alone is `1,925.76 MB` / `~1.88 GiB` / `~1.93 GB` decimal).
- Run heavyweight SIEM, CTI, or VM stacks on the initial Windows workstation (`[Documented]` deferred due to `15.32 GB` RAM and `12.05 GB` free `C:` disk).
- Perform destructive or intrusive tests by default.
- Scan arbitrary public/private targets without explicit scope and authorization.
- Execute arbitrary user-supplied shell commands or untrusted plugins inside the core process.
- Require paid APIs, subscriptions, or cloud services for essential local workflows.
- Claim a scanner alert is a confirmed exploitable vulnerability without appropriate verification.
- Claim Windows Job Objects provide filesystem or secret-store isolation (see `SENTINEL_SECURITY_SPECIFICATION.md` §4).
- Use AI to autonomously launch high-impact scans, exploit targets, modify production systems, or close findings.

## 7. Product Domains and Aligned Incremental `0.1.0` Scope

### 7.1 Intended `0.1.0` Scope (Two Initial Domains, Delivered Incrementally)

To distinguish product ambition from engineering sequencing, Sentinel defines **one working vertical slice** followed by **two incremental initial domains**:

1. **First Working Vertical Slice (Stage 2 — NOT full `0.1.0`):**
   - Projects, scope/attestation, assets, scan job lifecycle, worker supervisor, central recursive redaction, normalized findings + redacted original-format evidence store, JSON/HTML reporting, minimal Web UI, CLI, and `/api/v1` using a **controlled mock adapter**.
2. **Initial Domain A — Web and API Security Assessment (Stage 3, `0.1.0` Increment A):**
   - Passive-first web assessment, HTTP security config analysis, SSRF/DNS/redirect controls.
   - **Nuclei** adapter (`[Tested]` `v3.11.1`, MIT engine — *subject to license/notice obligations per distribution model*).
   - **OWASP ZAP** adapter (`[Tested]` `v2.17.1`, Apache 2.0 — *subject to notice/NOTICE obligations per distribution model*).
3. **Initial Domain B — Code and Dependency Security (Stage 4, `0.1.0` Increment B):**
   - Source-code static analysis, dependency/misconfig/secret assessment, SARIF normalization.
   - **Semgrep CE** adapter (`[Tested]` `1.190.0`, LGPL-2.1 engine; Sentinel-owned or explicitly permissive rules only — *do not bundle restricted Semgrep Rules License v1.0 packs*).
   - **Trivy** adapter (`[Tested]` `v0.77.0`, Apache 2.0, **optional/on-demand** with configurable cache off `C:` due to `1.93 GB` decimal / `1.88 GiB` binary cache).

*`[Open decision]` If the project owner prefers to tag an earlier public preview after Increment A (Web/API only), that release boundary can be confirmed at the Stage 3 exit gate without changing the intended `0.1.0` dual-domain architecture.*

### 7.2 Subsequent Expansion Candidates `[Recommended]`

- Network discovery: **Nmap** BYO external adapter (`[Tested]` `7.92` portable, NPSL; no Npcap assumed; legal review required before any bundling/redistribution).
- Container, IaC, and SBOM expansion (Trivy).
- OSINT/external exposure: **Shodan** (`[Tested]` public search) / **Censys** (`[Documented]` search blocked 403) BYOK connectors.
- Threat intel: **MISP** (AGPLv3) / **OpenCTI CE** (Apache 2.0) external connectors.
- Defensive monitoring: **Wazuh** (GPLv2/Apache 2.0) / **Security Onion 2.4** (ELv2) alert ingestion.
- Vulnerability management: **OpenVAS/GVM** (`GMP` XML) external connector.
- Cloud security, DFIR, malware analysis, password/wireless security, AI security.

## 8. Product Experience

- Central workspace for projects, authorized targets, assets, scans, findings, and reports across Web UI, CLI, and API.
- Findings preserve original scanner identifiers, severity, confidence, proof status, redacted evidence references, and tool versions.
- Repeated scan comparison and triage tracking (including `Reopened`).
- Beginner safe presets coexist with expert configuration controls.
- Export formats: JSON, HTML, SARIF, and XML where supported.

## 9. Success Measures

- `[Recommended]` User can create a project, declare authorized scope, and run both passive web assessment (Increment A) and local repo code/dependency analysis (Increment B).
- `[Recommended]` Results appear in a common findings workspace with source provenance intact.
- `[Recommended]` Secret-bearing evidence is redacted across **every** field (including Nuclei `extracted-results`) prior to persistence, display, export, or AI submission. Default storage is redacted-only.
- `[Recommended]` Same job and findings are accessible via Web UI, CLI, and API.
- `[Recommended]` Failed, malformed, or timed-out workers cannot crash the core service.
- `[Assumption]` Practical local use on a `16 GB` RAM Windows 11 workstation without Docker, Npcap, or admin privileges. *(Numerical performance targets are `[Open decision]` pending Stage 1 prototype measurement.)*

## 10. Product Constraints

- `[Tested]` Research workstation: Windows 11 Home (`10.0.26300`), AMD Ryzen 7 170 (8C/16T), `15.32 GB` total RAM (`~4.94–5.14 GB` free during desktop use), `12.05 GB` free on `C:`, `88.59 GB` free on `D:`, `23.78 GB` free on `E:`.
- `[Tested]` No Docker, no Hyper-V Manager, no Npcap, no admin/UAC privileges assumed.
- `[Tested]` Total lab footprint on `D:\sentinel_lab\`: `3,745.56 MB` (`~3.66 GiB` / `~3.75 GB` decimal); `0.00 GB` bloat on `C:`.

## 11. Product Decisions Requiring Project-Owner Approval

1. `[Open decision]` Exact core open-source license (MIT vs. Apache 2.0 vs. other), contribution policy (DCO/CLA), and legal review timing before redistribution/SaaS.
2. `[Open decision]` Confirm whether `0.1.0` releases after both Increment A + B (default v0.3 plan) or whether Increment A ships as an earlier preview (e.g., `0.1.0-alpha`).
3. `[Open decision]` Whether an interactive HTTP Repeater/workbench belongs in `0.1.x` or a later stage.
4. `[Open decision]` Desktop packaging technology (e.g., Tauri candidate) and release timing (Stage 5).
5. `[Open decision]` Exact local API bootstrap-token architecture (`ADR-0003`: Option `B1`, `B2`, or hybrid with `B3`).
6. `[Open decision]` Whether optional encrypted unredacted forensic evidence mode is ever required (`ADR-0007`; default remains redacted-only).
7. `[Open decision]` Initial supported OS versions (Windows 11 primary; Linux/macOS timing) and commercial feature boundary.
