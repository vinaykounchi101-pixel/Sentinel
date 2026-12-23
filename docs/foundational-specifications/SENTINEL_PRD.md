# Sentinel — Product Requirements Document (PRD)

**Version:** 0.1-draft  
**Status:** For project-owner review; not implementation authorization  
**Basis:** VK101 project discussions and the Sentinel Final Research Package (2026-12-21)

## 1. Purpose

This PRD defines Sentinel's product vision, intended users, product boundaries, strategic direction and staged feature scope. It is the product-level authority for the accompanying SRS and technical specifications. Where a decision has not yet been made, it is explicitly marked **Proposed** or **Open**.

## 2. Product vision

Sentinel is intended to become an extensible, all-round cybersecurity platform that brings multiple security workflows into one coherent environment. It should make specialist capabilities easier to access without pretending that one scanner can replace every specialist tool.

Sentinel will provide multiple interfaces—web application, command-line interface (CLI), desktop experience, API and background agent—over a shared core engine, common data model, job orchestration and security policy layer. A task started through one interface should be visible and manageable through the others, subject to permissions.

The long-term ambition spans offensive assessment, developer and supply-chain security, network and cloud security, threat intelligence, defensive monitoring, digital forensics and other domains. The product will not attempt to deliver all domains in its first release.

## 3. Strategic product decisions

| Area | Current direction | Status |
|---|---|---|
| Product category | Broad, integrated cybersecurity platform | Agreed direction |
| Initial approach | Focus on a small number of domains; expand gradually | Agreed |
| Interfaces | Web, CLI, desktop, API and background agent | Agreed direction |
| Shared capabilities | One core engine, shared assets, jobs, findings, configuration and permissions | Agreed |
| Deployment ambition | Local, self-hosted and cloud-hosted | Agreed direction; staged |
| Initial user experience | Local single-user Windows use; no interactive login screen initially | Agreed |
| Local API security | Must still be protected despite no login screen | Mandatory |
| Remote access | Authentication and authorization required | Mandatory |
| Licensing | Open-source core; optional commercial capabilities may be considered later | Agreed direction; exact license open |
| AI | Optional, replaceable, privacy-conscious assistant; no autonomous consequential actions | Agreed direction |
| Cost | Prefer legitimate free/open-source tools; no paid trials or purchases without approval | Agreed constraint |
| Implementation | No code until foundational documents are reviewed and approved | Current project gate |

## 4. Target users

Sentinel should ultimately serve:
- Beginners learning security assessment and remediation.
- Cybersecurity enthusiasts and independent researchers.
- Developers and application-security teams.
- Security professionals and consultants.
- Small and medium-sized businesses.
- Larger organizations through suitable deployment, access-control and operational features.

The initial experience should be approachable without hiding technical detail. Beginner-friendly presets and explanations should coexist with expert controls, raw evidence and reproducible scan settings.

## 5. Product goals

1. Provide a unified workspace for security assets, assessments, findings, evidence and reports.
2. Orchestrate established tools through secure, versioned integrations rather than reimplementing every scanner.
3. Normalize findings from different tools into a common model while preserving source provenance and raw evidence.
4. Support repeatable scans, comparison over time, deduplication, triage and remediation tracking.
5. Make safe defaults and explicit authorization central to scanning workflows.
6. Work locally first, with a path to self-hosted and cloud deployment.
7. Offer consistent workflows across web, CLI, desktop, API and background execution.
8. Keep the core extensible through documented adapters and carefully controlled plugins.
9. Support optional AI assistance without making AI a security authority or silently transmitting private data.
10. Remain usable on modest hardware for the initial local release.

## 6. Non-goals and boundaries

For the initial release, Sentinel is not intended to:
- Replace every specialist commercial security product.
- Bundle every third-party tool or database.
- Run heavyweight SIEM, threat-intelligence or vulnerability-management stacks on the initial Windows workstation.
- Perform destructive or intrusive tests by default.
- Scan arbitrary public or private targets without explicit scope and authorization.
- Execute arbitrary user-supplied shell commands or untrusted plugins inside the core process.
- Require paid APIs, subscriptions or cloud services for essential local workflows.
- Claim that a scanner alert is a confirmed exploitable vulnerability without appropriate verification.
- Use AI to autonomously launch high-impact scans, exploit targets, modify production systems or close findings.

## 7. Product domains and staged scope

### 7.1 Initial product wedge — proposed MVP

**Web and API security assessment**
- Target and scope management.
- Safe, passive-first web assessment.
- Nuclei adapter.
- OWASP ZAP adapter.
- HTTP security configuration analysis.
- Unified findings, evidence, triage and reporting.
- Authorization and target-safety controls.

**Code and dependency security**
- Source-code analysis.
- Dependency and vulnerability assessment.
- Secret detection.
- Semgrep adapter, using suitable Sentinel-authored or permissively licensed rules.
- Trivy adapter, enabled on demand because its tested database cache was approximately 1.93 GB.

These domains are the proposed first focus based on research, not a final locked feature list.

### 7.2 Subsequent expansion candidates

- Network discovery and assessment: Nmap adapter.
- Container, IaC and SBOM workflows: Trivy expansion.
- OSINT and external exposure enrichment: Shodan and Censys connectors, subject to account/API terms.
- Threat intelligence: MISP and OpenCTI connectors.
- Defensive monitoring: Wazuh and Security Onion data ingestion.
- Vulnerability management: OpenVAS/GVM connector.
- Cloud security.
- Digital forensics and incident response.
- Malware analysis.
- Password and wireless security.
- AI security.

Each domain requires a separate scope, risk, licensing and operational feasibility review before inclusion.

## 8. Product experience

- A central workspace organizes projects, authorized targets, assets, scans, findings and reports.
- Users can launch the same supported job from the web UI or CLI.
- Scan status, logs and normalized results are visible across interfaces.
- Findings retain original scanner identifiers, severity, confidence, evidence references and tool versions.
- Users can compare repeated assessments and track remediation.
- Beginner presets use safe settings; advanced users can inspect and configure supported scanner options.
- Import/export should use documented formats where practical, including JSON, SARIF, XML and HTML reports where supported.

## 9. Success measures

Proposed measures:
- A user can create a project, define authorized scope and run a passive web assessment.
- Results from different scanners appear in a common findings workspace without losing source provenance.
- Secret-bearing evidence is redacted before persistence, display, export or AI use according to policy.
- The same job and findings are accessible through supported interfaces.
- A failed or interrupted scanner cannot crash or compromise the core service.
- A user can reproduce a scan using recorded tool, template/rule and configuration versions.
- Installation and routine use remain practical on the supported local hardware profile.

Numerical targets are **Open** until measured in implementation and usability testing.

## 10. Product constraints

The research workstation was Windows 11 with 15.32 GB RAM and limited free space on C:. Five tools were locally tested on D:; heavy platforms were deferred. The initial product should avoid requiring Docker, a large local cluster or a high-memory search stack.

## 11. Product decisions still required

- Exact core open-source license.
- MVP boundary between automated assessment and interactive HTTP workbench.
- Whether the first public release includes both web/API and code/dependency workflows or stages them separately.
- Desktop packaging technology and timing.
- Authentication approach for local single-user mode.
- Initial supported Windows versions and later Linux/macOS support.
- Commercial feature boundary, if any.
- Release/versioning and support policy.

## 12. Acceptance of this PRD

This PRD is accepted only when the project owner approves the scope and open decisions. Approval does not itself authorize implementation; the SRS and technical specifications must also be reviewed.
