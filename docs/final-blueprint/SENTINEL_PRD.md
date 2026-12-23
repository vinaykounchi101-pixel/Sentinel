# Sentinel — Product Requirements Document (PRD)

**Version:** 0.2-proposal  
**Status:** For project-owner review; NOT implementation authorization  
**Basis:** VK101 project discussions, `SENTINEL_FOUNDATIONAL_DOCUMENTATION_v0.1_DRAFT_WITH_STRUCTURE (1).zip`, and `SENTINEL_FINAL_RESEARCH/` (2026-12-21)

---

## 1. Purpose

This PRD defines Sentinel's product vision, intended users, product boundaries, strategic direction, and staged feature scope. It is the product-level authority for `SENTINEL_SRS.md` and the accompanying technical specifications. Evidence tags follow the legend in `README.md` (`[Tested]`, `[Documented]`, `[Recommended]`, `[Assumption]`, `[Open decision]`).

## 2. Product Vision

`[Recommended]` Sentinel is intended to become an extensible, all-round cybersecurity platform that brings multiple security workflows into one coherent environment. It makes specialist capabilities easier to access without pretending that one scanner replaces every specialist tool.

`[Recommended]` Sentinel will provide multiple interfaces—web application, command-line interface (CLI), desktop experience, API, and background agent—over a shared core engine, common data model, job orchestration, and security policy layer. A task started through one interface must be visible and manageable through the others, subject to permissions.

`[Documented]` Research confirmed that no single open-source platform unifies offensive assessment, developer/supply-chain security, network and cloud security, threat intelligence, defensive monitoring, and AI triage (`FINAL_EXECUTIVE_SUMMARY.md`). Sentinel will **not** attempt to deliver all domains in its first release.

## 3. Strategic Product Decisions

| Area | Current Direction | Status Tag |
|---|---|---|
| Product category | Broad, integrated cybersecurity platform | `[Recommended]` Agreed direction |
| Initial approach | Focus on a small initial wedge; expand gradually | `[Recommended]` Agreed direction |
| Interfaces | Web, CLI, desktop, API, and background agent | `[Recommended]` Agreed direction |
| Shared capabilities | One core engine, shared assets, jobs, findings, configuration, and permissions | `[Recommended]` Agreed direction |
| Deployment ambition | Local, self-hosted, and cloud-hosted (staged) | `[Recommended]` Agreed direction |
| Initial user experience | Local single-user Windows use; no interactive login screen initially | `[Open decision]` Direction agreed; bootstrap mechanism open |
| Local API security | Loopback-only + Host/Origin/CORS/CSRF/token defenses despite no login screen | `[Recommended]` Mandatory security boundary |
| Remote access | Authentication, authorization, and tenant isolation required | `[Recommended]` Mandatory security boundary |
| Licensing | Open-source core; optional commercial capabilities considered later | `[Open decision]` Exact license & boundary open |
| AI | Optional, replaceable, privacy-conscious assistant; no autonomous consequential actions | `[Recommended]` Agreed direction |
| Cost | Prefer legitimate free/open-source tools; no paid trials or purchases without approval | `[Recommended]` Agreed constraint |
| Implementation gate | No code until foundational blueprint is approved by project owner | **Active Gate** |

## 4. Target Users

- Beginners learning security assessment and remediation.
- Cybersecurity enthusiasts and independent researchers.
- Developers and application-security teams.
- Security professionals and consultants.
- Small and medium-sized businesses.
- Larger organizations (through later multi-user deployment, RBAC, and operational features).

`[Recommended]` Beginner-friendly presets and plain-language explanations must coexist with expert controls, raw redacted evidence, and reproducible scan settings.

## 5. Product Goals (PRD-G)

- **PRD-G1:** Provide a unified workspace for security assets, assessments, findings, evidence, and reports.
- **PRD-G2:** Orchestrate established tools through secure, versioned adapters rather than reimplementing every scanner.
- **PRD-G3:** Normalize findings from different tools into a common model while preserving source provenance and raw evidence references.
- **PRD-G4:** Support repeatable scans, comparison over time, deduplication, triage, and remediation tracking.
- **PRD-G5:** Make safe defaults, explicit authorization, and strict secret redaction central to all scanning workflows.
- **PRD-G6:** Operate locally first on modest Windows hardware, with an architectural path to self-hosted and cloud deployment.
- **PRD-G7:** Offer consistent workflows across web, CLI, desktop, API, and background execution.
- **PRD-G8:** Keep the core extensible through documented adapters and carefully controlled plugins.
- **PRD-G9:** Support optional AI assistance without making AI a security authority or silently transmitting private data.
- **PRD-G10:** Remain free/open-source at the core and avoid mandatory paid APIs for essential local workflows.

## 6. Non-Goals and Boundaries (Initial Release)

For the initial release, Sentinel is **not** intended to:
- Replace every specialist commercial security product.
- Bundle every third-party tool or database (`[Tested]` Trivy's cache alone is `1,925.76 MB` / `~1.88 GiB` / `~1.93 GB` decimal).
- Run heavyweight SIEM, threat-intelligence, or vulnerability-management stacks on the initial Windows workstation (`[Documented]` deferred due to `15.32 GB` RAM and `12.05 GB` free `C:` disk).
- Perform destructive or intrusive tests by default.
- Scan arbitrary public or private targets without explicit scope and authorization.
- Execute arbitrary user-supplied shell commands or untrusted plugins inside the core process.
- Require paid APIs, subscriptions, or cloud services for essential local workflows.
- Claim that a scanner alert is a confirmed exploitable vulnerability without appropriate verification.
- Use AI to autonomously launch high-impact scans, exploit targets, modify production systems, or close findings.

## 7. Product Domains and Staged Scope

### 7.1 Initial Product Wedge — Proposed MVP `[Open decision]`

**Web and API Security Assessment (`[Recommended]` primary wedge)**
- Target and scope management with authorization attestation.
- Safe, passive-first web assessment.
- **Nuclei** adapter (`[Tested]` `v3.11.1`, MIT, `0.21s` localhost passive run).
- **OWASP ZAP** adapter (`[Tested]` `v2.17.1`, Apache 2.0, 11 passive alert types).
- HTTP security configuration analysis.
- Unified findings, redacted evidence, triage, and JSON/HTML/SARIF reporting.

**Code and Dependency Security (`[Open decision]` whether bundled in MVP or Stage 4)**
- Source-code static analysis via **Semgrep** CE (`[Tested]` `1.190.0`, LGPL-2.1 engine; Sentinel-owned/permissive rules only).
- Dependency/misconfig/secret assessment via **Trivy** (`[Tested]` `v0.77.0`, Apache 2.0, optional/on-demand due to `1.93 GB` decimal / `1.88 GiB` binary cache).

### 7.2 Subsequent Expansion Candidates `[Recommended]`

- Network discovery and service assessment: **Nmap** BYO external adapter (`[Tested]` `7.92` portable, NPSL; no Npcap assumed).
- Container, IaC, and SBOM workflows (Trivy expansion).
- OSINT and external exposure enrichment: **Shodan** (`[Tested]` public search) / **Censys** (`[Documented]` search blocked 403) BYOK connectors.
- Threat intelligence: **MISP** (AGPLv3) / **OpenCTI** CE (Apache 2.0) external connectors.
- Defensive monitoring: **Wazuh** / **Security Onion** (ELv2) alert ingestion.
- Vulnerability management: **OpenVAS/GVM** (`GMP` XML) external connector.
- Cloud security, DFIR, malware analysis, password/wireless security, AI security.

## 8. Product Experience

- A central workspace organizes projects, authorized targets, assets, scans, findings, and reports.
- Users can launch the same supported job from the web UI or CLI.
- Scan status, logs, and normalized results are visible across interfaces.
- Findings retain original scanner identifiers, severity, confidence, proof status, evidence references, and tool versions.
- Users can compare repeated assessments and track remediation (including `Reopened` findings).
- Beginner presets use safe settings; advanced users can inspect and configure supported scanner options.
- Import/export uses documented formats where practical: JSON, SARIF, XML, and HTML.

## 9. Success Measures

- `[Recommended]` A user can create a project, declare authorized scope, and execute a passive web assessment.
- `[Recommended]` Results from different scanners appear in a common findings workspace without losing source provenance.
- `[Recommended]` Secret-bearing evidence is redacted across **every** field (including Nuclei `extracted-results`) before persistence, display, export, or AI submission.
- `[Recommended]` The same job and findings are accessible through web UI, CLI, and API.
- `[Recommended]` A failed, malformed, or timed-out scanner cannot crash or compromise the core service.
- `[Recommended]` A user can reproduce a scan using recorded tool, template/rule, and configuration versions.
- `[Assumption]` Installation and routine use remain practical on a `16 GB` RAM Windows 11 workstation without Docker or admin privileges. *(Numerical performance/latency targets are `[Open decision]` until prototyped in Stage 1.)*

## 10. Product Constraints

- `[Tested]` Research workstation profile: Windows 11 Home Single Language (`10.0.26300`), AMD Ryzen 7 170 (8C/16T), `15.32 GB` total RAM (`~4.94–5.14 GB` free during normal desktop use), `12.05 GB` free on `C:`, `88.59 GB` free on `D:`, `23.78 GB` free on `E:`.
- `[Tested]` No Docker, no Hyper-V Manager, no Npcap, and no UAC/admin privileges were used or assumed.
- `[Tested]` Total lab footprint on `D:\sentinel_lab\` was `3,745.56 MB` (`~3.66 GiB` / `~3.75 GB` decimal) with `0.00 GB` bloat on `C:`.

## 11. Product Decisions Requiring Project-Owner Approval

1. `[Open decision]` Exact core open-source license (MIT vs. Apache 2.0 vs. other) and contribution policy (DCO/CLA).
2. `[Open decision]` MVP scope: Web/API only (Nuclei + ZAP) vs. Web/API + Code/Dependency (Semgrep + Trivy).
3. `[Open decision]` Whether an interactive HTTP Repeater/workbench belongs in MVP or a later stage.
4. `[Open decision]` Desktop packaging technology (e.g., Tauri candidate) and release timing.
5. `[Open decision]` Exact local API authentication/bootstrap mechanism for no-login single-user mode.
6. `[Open decision]` Initial supported OS versions (Windows 11 primary; Linux/macOS timing).
7. `[Open decision]` Commercial feature boundary, if any.
8. `[Open decision]` Release versioning, support policy, and numerical SLA/performance targets.
