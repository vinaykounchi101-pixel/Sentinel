# SENTINEL FEATURE GAP ANALYSIS

**Date:** 2026-12-21  

## 1. Key Market & Workflow Gaps
- **Fragmentation Tax:** Open-source teams juggle 5–8 separate CLIs/UIs (`ZAP`, `Nuclei`, `Nmap`, `Trivy`, `Semgrep`, `Wazuh`, `MISP`) with incompatible outputs and zero shared asset graph.
- **Enterprise Paywall Features:** Proof-Based Verification (`Invicti`), Composite Risk Scoring (`Qualys TruRisk`), Structured Unified Search (`QQL`), and Cross-Domain Exposure Correlation (`Rapid7`) are locked behind expensive annual enterprise contracts.
- **Manual Web UX Gap:** Best manual HTTP testing remains trapped in a single-user desktop Java app (`Burp Pro`).
- **Noise & Alert Fatigue:** Raw CVSS lists without exploitability, proof status, or deduplication overwhelm both beginners and pros.

## 2. Proposed Feature Classification

| Tier | Features |
|---|---|
| **Essential (MVP)** | Target intake + strict SSRF validation; orchestrated **Nuclei** + **OWASP ZAP** passive/safe scans; unified findings table with **Evidence + Secret Redaction**; Severity + Confidence normalization; JSON/SARIF/HTML/PDF export; beginner-friendly preset profiles. |
| **High Priority** | Web-native HTTP history & Repeater workbench; **Finding Deduplication** (cross-tool by asset/route/CWE/sink); **Composite Risk Score** (CVSS + KEV/EPSS + Proof + Asset criticality); **Trivy** (SCA/IaC/Container) & **Semgrep** (custom-rule SAST) optional modules; **Nmap** XML asset import/discovery. |
| **Useful** | Structured `field:value` query bar (QQL-style); OAST callback service (`Interactsh`-style); AI finding explanations & framework-specific remediation hints; **Shodan**/**Censys** BYOK enrichment. |
| **Advanced** | Proof-Based non-destructive verification probes; cross-domain asset/finding graph; **OpenCTI**/**MISP**/**Wazuh** connectors; multi-user RBAC & CI/CD build gates. |
| **Experimental** | Human-in-the-loop agentic multi-step web testing; natural-language-to-YAML template builder with live test sandbox (Semgrep Playground-style). |
| **Not Recommended** | Rebuilding a full endpoint XDR agent (compete with Wazuh), rebuilding Suricata/Zeek/PCAP NSM (compete with Security Onion), or bundling commercial registry rules (`Semgrep Rules v1.0`). |
