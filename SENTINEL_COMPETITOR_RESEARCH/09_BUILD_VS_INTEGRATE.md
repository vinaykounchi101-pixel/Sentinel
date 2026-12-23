# 09 — BUILD VS. INTEGRATE RECOMMENDATIONS

**Research Date:** 2026-12-21  

Classification Key:
- **BUILD:** Develop internally as Sentinel's core IP/differentiator.
- **INTEGRATE:** Use existing external tool/API directly via normalized adapters.
- **HYBRID:** Build Sentinel's UI, orchestration, correlation, and AI layer around an external engine.
- **DEFER:** Consider in later phases after initial Web Security Assessment wedge.
- **EXCLUDE:** Not worth pursuing/rebuilding.

| Capability / Component | Recommendation | Rationale |
|---|---|---|
| **Unified Web UI, Asset Graph & Finding Schema** | **BUILD** | Sentinel's core value is unifying fragmented tools into one clean, search-first + pivot-capable workspace. |
| **Composite Risk Scoring (TruRisk-inspired)** | **BUILD** | Combining CVSS + CISA KEV/EPSS + Proof status + Asset criticality is core differentiator IP. |
| **AI Triage, Deduplication & Remediation Assistant** | **BUILD** | High-leverage differentiator across all integrated scanners; no OSS tool does this well end-to-end. |
| **Web Security Workbench (HTTP Repeater/History/OAST)** | **BUILD / HYBRID** | Web-native collaborative alternative to Burp's desktop Repeater + built-in OAST callback listener. |
| **Web CVE & Misconfig Scanning (`Nuclei`)** | **HYBRID** | **MIT** license, fast Go engine, huge YAML community; wrap with Sentinel's UI, rate-limit guardrails, and AI triage. |
| **Full DAST / SPA Crawling (`OWASP ZAP`)** | **HYBRID** | **Apache 2.0**; wrap headless ZAP Docker/Automation Framework for deep active DAST while hiding JVM/Swing UX. |
| **Proof-Based Finding Verification** | **BUILD** | Adopt Invicti's *Confirmed vs. Potential* verification model for top web vulns (SQLi, XSS, SSRF) to kill false positives. |
| **Active Port/Service Discovery (`Nmap`)** | **INTEGRATE** | Ground-truth discovery via `-oX` XML; note **NPSL** OEM license if Sentinel ever ships a closed-source commercial product. |
| **Container, SBOM, IaC & Secrets (`Trivy`)** | **INTEGRATE** | **Apache 2.0**, single Go binary, native SARIF/CycloneDX/SPDX; zero reason to rebuild. |
| **SAST & Reachable Code Analysis (`Semgrep`)** | **INTEGRATE** | **LGPL-2.1** CLI with SARIF output; integrate for source-code security phase. |
| **Passive OSINT & Cert Intel (`Shodan`, `Censys`)** | **INTEGRATE** | BYOK REST API adapters for passive IP/port/certificate enrichment. |
| **Threat Intel Management (`OpenCTI`, `MISP`)** | **INTEGRATE** | Bi-directional STIX/GraphQL/PyMISP connectors for IOC enrichment rather than rebuilding a full TIP. |
| **Heavy Network CVE Scanning (`OpenVAS/GVM`)** | **DEFER / INTEGRATE** | Multi-daemon stack is heavy for Phase 1; integrate later via `GMP` for deep internal network CVE audits. |
| **Endpoint XDR / SIEM (`Wazuh`) & Full PCAP NSM (`Security Onion`)** | **DEFER / INTEGRATE** | Massive defensive domains; integrate alerts via API/webhooks in later defensive monitoring phases rather than rebuilding agents/Suricata. |
| **Closed Commercial Scanners (`Rapid7`, `Invicti`, `Qualys`, `Nessus`, `Burp Pro`)** | **EXCLUDE (Import Only)** | Closed/expensive; only support optional `.nessus` / Burp XML / CSV report import for migrating users. |
