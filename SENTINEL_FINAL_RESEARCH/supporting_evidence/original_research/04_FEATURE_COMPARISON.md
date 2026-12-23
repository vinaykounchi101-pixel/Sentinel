# 04 — FEATURE COMPARISON

**Research Date:** 2026-12-21  
*Note: Entries reflect verified documentation and independent technical sources. Absence of a checkmark indicates the capability is not a primary documented feature or was not verified, not necessarily that no workaround exists.*

## 1. Functional Capabilities Matrix

| Product | Web DAST | Network / Port Scan | Host / CVE Vuln Mgmt | SIEM / Log / NSM | Threat Intel / OSINT | SAST / Code | Container / IaC / SBOM |
|---|---|---|---|---|---|---|---|
| **Wazuh** | No | No | Yes (Agent inventory + CTI) | Yes (SIEM/XDR/FIM) | Partial (CTI Portal) | No | Partial (Container/CSPM) |
| **Security Onion** | No | Passive/NSM | No | Yes (Suricata/Zeek/PCAP) | Partial (Playbook/Intel) | No | No |
| **Rapid7** | Yes (InsightAppSec) | Yes (InsightVM) | Yes (InsightVM/Exposure) | Yes (InsightIDR) | Yes (Surface Cmd/Intel) | No | Yes (InsightCloudSec) |
| **Burp Suite** | Yes (Core) | No | No | No | No | No | No |
| **OWASP ZAP** | Yes (Core) | No | No | No | No | No | No |
| **Invicti** | Yes (Proof-Based + IAST) | No | No | No | Partial (ASM) | Yes (Platform) | Yes (Platform) |
| **Nuclei** | Yes (HTTP/Headless) | Partial (TCP/UDP/DNS/TLS) | Yes (CVE Templates) | No | No | Partial (Code/File) | Partial (Cloud/IaC templates) |
| **Nessus** | Partial (Expert WAS) | Yes (Host/Port/Service) | Yes (Core NASL) | No | Partial (Expert EASM) | No | Partial (Image/Config) |
| **OpenVAS** | Partial (HTTP NVTs) | Yes (Port/Service) | Yes (Core GVM/NVT) | No | No | No | No |
| **Qualys VMDR** | Add-on (WAS) | Yes (Scanners) | Yes (Core VMDR + Agent) | Add-on (EDR/FIM) | Yes (TruRisk/KEV) | No | Add-on (Container/CSPM) |
| **OpenCTI** | No | No | Partial (CVE entities) | No | Yes (Core STIX 2.1) | No | No |
| **MISP** | No | No | Partial (CVE/Vuln objs) | No | Yes (Core IOC sharing) | No | No |
| **Shodan** | No | Passive Internet Index | Partial (`vuln:` paid) | No | Yes (Core OSINT) | No | No |
| **Censys** | No | Passive Internet Index | Partial (ASM) | No | Yes (Core OSINT/Certs) | No | No |
| **Nmap** | Partial (NSE HTTP) | Yes (Core Raw-Socket) | Partial (NSE `vuln`) | No | No | No | No |
| **Semgrep** | No | No | No | No | No | Yes (Core SAST/SCA/Secrets) | Partial (Dockerfile/YAML) |
| **Trivy** | No | No | Yes (OS/App CVEs) | No | No | Yes (Secrets/IaC) | Yes (Core Container/SBOM) |

---

## 2. Scanning, Reporting, Automation, AI & Licensing Comparison

| Product | Primary Output / Reporting | API / Automation | AI Capabilities | Licensing / Starting Price |
|---|---|---|---|---|
| **Wazuh** | OpenSearch Dashboards, PDF/CSV | REST API (`55000`), OpenSearch (`9200`), Active Response | Not native in core OSS | GPLv2 / Apache 2.0 ($0); Wazuh Cloud (paid) |
| **Security Onion** | SOC UI, Kibana, PCAP, Cases | SaltStack, Elasticsearch API | Not native | ELv2 ($0 internal); Pro (commercial) |
| **Rapid7** | Cloud Executive/Asset Reports | REST APIs, InsightConnect SOAR, CI/CD | Adversary-Aware AI | Commercial (~$1.62/asset VM; ~$2,100+/mo IDR) |
| **Burp Suite** | HTML/XML (Pro), Compliance (DAST) | Montoya API (Desktop), GraphQL (DAST) | Burp AI (Pro credits) | Community ($0); Pro ($499/user/yr); DAST (Quote) |
| **OWASP ZAP** | HTML, JSON, XML, MD, SARIF | REST API, YAML Automation Framework, Docker | Not native | Apache 2.0 ($0) |
| **Invicti** | Proof-verified PDF/HTML/Compliance | REST API, CI/CD, Jira/ServiceNow | AI DAST & Agentic Pentesting | Commercial Quote (~$7k–$100k+/yr per FQDN) |
| **Nuclei** | JSONL, SARIF, Markdown, PDCP UI | CLI pipes, PDCP OpenAPI | AI YAML Template Gen (PDCP) | MIT ($0); PDCP ($0 Free / $100/seat/mo / Enterprise) |
| **Nessus** | `.nessus` XML, PDF, HTML, CSV | REST API (`8834`) | Not native in standalone | Essentials ($0, 5 IPs); Pro (~$4,790/yr); Expert (~$6,790/yr) |
| **OpenVAS** | PDF, XML, CSV, ITG | GMP (XML API), `python-gvm`, `gvm-tools` | Not native | GPLv2+ ($0 Community Feed); Enterprise Feed (paid) |
| **Qualys VMDR** | Async PDF, CSV, XML, Dashboards | REST/XML APIs, QQL | TruRisk ML/Threat Scoring | Commercial Per-Asset / QLU |
| **OpenCTI** | STIX 2.1, PDF, CSV, Graph UI | GraphQL API, Python Connectors | Enterprise AI features | Apache 2.0 ($0); Enterprise Edition (paid) |
| **MISP** | STIX, Suricata, Zeek, YARA, JSON/CSV | REST API, PyMISP, TAXII | Not native | AGPLv3 ($0) |
| **Shodan** | Web Report, JSON, CSV, XML | REST API, Streaming API, Python CLI | Not native | Free; $49 one-time; $69–$1,099+/mo |
| **Censys** | JSON, PEM, ASM Reports | REST API, SIEM/SOAR connectors | Not native | Free (250/mo); Paid Starter/Pro/Enterprise |
| **Nmap** | XML (`-oX`), Grepable (`-oG`), Text | CLI + Lua NSE | Not native | NPSL ($0 internal; OEM license for commercial embed) |
| **Semgrep** | JSON, SARIF, GitLab SAST, PR Comments | CLI, Docker, GitHub/GitLab CI | AI Triage & Autofix (Platform) | LGPL-2.1 ($0 CLI); Team (~$30–$40/dev/mo) |
| **Trivy** | Table, JSON, SARIF, CycloneDX/SPDX | CLI, `trivy server`, K8s Operator | Not native | Apache 2.0 ($0) |
