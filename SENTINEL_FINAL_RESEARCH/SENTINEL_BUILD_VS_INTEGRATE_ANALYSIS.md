# SENTINEL BUILD VS. INTEGRATE ANALYSIS

**Date:** 2026-12-21  

| Capability | Recommendation | Technical & Commercial Rationale |
|---|---|---|
| **Unified UI, Asset Graph, Workspace & Projects** | **BUILD** | Core Sentinel product IP; solves fragmentation across tools. |
| **Unified Finding Schema, Deduplication & Evidence Store** | **BUILD** | Essential glue across SARIF/JSON/XML/STIX; enforces secret redaction. |
| **Composite Risk Scoring (`TruRisk`-like) & Proof Badges** | **BUILD** | High-value differentiator addressing alert fatigue without commercial licensing. |
| **Secure Worker Orchestrator & SSRF Guardrails** | **BUILD** | Mandatory security boundary before running any external scanner. |
| **AI Triage, Deduplication & Remediation Layer** | **BUILD** | Cross-tool AI synthesis cannot be delegated to single-purpose CLI scanners. |
| **Fast Web CVE / Template Scanning (`Nuclei`)** | **HYBRID** | **MIT**, `0.21s` verified performance, wraps cleanly via CLI/JSONL. |
| **Full Web DAST / Spider (`OWASP ZAP`)** | **HYBRID** | **Apache 2.0**, 11/11 passive checks verified; hide JVM/Swing complexity behind Sentinel UI. |
| **Container, SCA, IaC & SBOM (`Trivy`)** | **INTEGRATE (Optional)** | **Apache 2.0**, native SARIF/CycloneDX/SPDX; keep DB cache (`1.93 GB`) shared & optional. |
| **SAST (`Semgrep` Engine)** | **INTEGRATE (Optional)** | **LGPL-2.1** engine, verified single-file taint; use **Sentinel/permissive custom rules** (avoid commercial bundling of `Rules v1.0`). |
| **Port / Service Discovery (`Nmap`)** | **INTEGRATE (BYO / OEM)** | Clean `-oX` XML verified (`7.00s` without Npcap). Keep as external BYO binary unless purchasing **Nmap OEM** for proprietary distribution. |
| **Passive OSINT (`Shodan`, `Censys`)** | **INTEGRATE (BYOK)** | REST APIs; let users supply their own keys to avoid credit-resale liability. |
| **Heavy Network CVE Mgmt (`OpenVAS / GVM`)** | **DEFER** | Multi-daemon + 20–60 GB feed; integrate later via `GMP` XML on dedicated Linux hosts. |
| **SIEM/XDR (`Wazuh`), CTI (`OpenCTI`, `MISP`)** | **DEFER / INTEGRATE** | Massive defensive domains; integrate via REST/GraphQL/STIX connectors later. |
| **Full PCAP NSM (`Security Onion 2.4`)** | **DEFER / EXCLUDE** | Requires 24+ GB RAM / 200+ GB SSD; **ELv2** forbids commercial SaaS/MSP resale. |
| **Closed Commercial Scanners (`Rapid7`, `Invicti`, `Qualys`, `Nessus`, `Burp Pro`)** | **EXCLUDE (Import Only)** | Support optional `.nessus` / Burp XML / CSV report import for migrating users. |
