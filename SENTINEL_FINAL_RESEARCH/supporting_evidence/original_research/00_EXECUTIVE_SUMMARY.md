# 00 — EXECUTIVE SUMMARY

**Project:** Sentinel — Comprehensive Competitor Research  
**Research Date:** 2026-12-21  
**Scope:** 17 cybersecurity platforms and tools across 5 categories  

---

## 1. Research Overview
This report synthesizes evidence-based competitive research across **17 cybersecurity products** spanning All-in-One Platforms (Wazuh, Security Onion, Rapid7), Web Application Security (Burp Suite, OWASP ZAP, Invicti, Nuclei), Network Security & Vulnerability Assessment (Nessus, OpenVAS, Qualys VMDR), Threat Intelligence & OSINT (OpenCTI, MISP, Shodan, Censys), and Core Integration Engines (Nmap, Semgrep, Trivy).

All 17 products were investigated via Playwright browser inspection of official websites, documentation, and public/live interfaces, supplemented by targeted technical research. **3 products** (Wazuh CTI Explorer, Shodan Public Search, Semgrep Playground) were **verified through live hands-on testing**; **2 products** (ProjectDiscovery Cloud / Nuclei UI, OpenCTI Demo Login) were **observed in official demonstrations**; and the remaining **12 products** were researched via **official vendor documentation and independent technical sources** (due to commercial paywalls, bot-protection filters on `search.censys.io`, and strict project boundaries prohibiting unapproved local software installation).

---

## 2. Major Findings
1. **No Single Open-Source Platform Unifies Offensive + Defensive + AI Workflows:**
   - **Wazuh** and **Security Onion** excel at defensive telemetry (SIEM/XDR/NSM), but lack web DAST or SAST/container scanning.
   - **Burp Suite** and **OWASP ZAP** excel at web testing, but lack threat intelligence graphs, network CVE management, or endpoint telemetry.
   - **Commercial platforms** (**Rapid7 Command Platform**, **Invicti**, **Qualys VMDR**) are moving rapidly toward unified "Exposure Management" and "ASPM" with AI prioritization, but lock capabilities behind expensive per-asset/per-FQDN/per-contributor enterprise contracts.
2. **Permissive Open-Source Engines Are Ready for Orchestration:**
   - **Nuclei** (MIT), **Trivy** (Apache 2.0), and **OWASP ZAP** (Apache 2.0) provide world-class scanning engines with machine-readable outputs (JSONL, SARIF, CycloneDX/SPDX) and zero commercial embedding friction.
   - By contrast, **Nmap** (NPSL) and **Security Onion 2.4** (ELv2) restrict commercial/SaaS redistribution, and **Semgrep** (LGPL-2.1) gates cross-file taint behind its commercial Pro Engine.
3. **Trust & Triage Are the Primary UX Bottlenecks:**
   - Security teams suffer from **alert fatigue** and **fragmented tools**. The strongest differentiators observed are **Invicti's Proof-Based Scanning** (separating *Confirmed* from *Potential* findings), **Qualys TruRisk** (contextualizing CVSS with KEV/exploitability + asset criticality), **Security Onion's Alert -> Hunt -> Case -> PCAP pivot**, and **ProjectDiscovery Cloud's clean scan-launcher UX**.

---

## 3. Strategic Opportunity for Sentinel
Sentinel can carve out a distinct, high-value position by launching with **Web Security Assessment** as its initial wedge, built around:
1. **A Modern Web-Native Workbench:** Combining a Burp-inspired HTTP Interceptor/Repeater with automated **Nuclei** + **ZAP/Custom DAST** orchestration.
2. **Proof-Based & AI-Assisted Triage:** Automatically validating findings (non-destructive PoC verification + AI correlation) and scoring them with a **TruRisk-style composite risk score** rather than raw CVSS.
3. **Open-Core Composable Architecture:** Integrating best-in-class open-source engines (**Nuclei**, **Trivy**, **Semgrep**, **Nmap**) behind a unified, graph-backed UI and API, while leaving heavy defensive SIEM/NSM (**Wazuh**, **Security Onion**) and CTI (**OpenCTI**, **MISP**) as optional bi-directional integrations.
