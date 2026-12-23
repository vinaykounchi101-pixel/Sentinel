# COMPLETE COMPETITOR COMPARISON (20 PRODUCTS)

**Date:** 2026-12-21  
*Covers all 17 core researched products plus 3 commercial SIEM benchmarks added in Phase 5.*

| # | Product | Type | Domain | Target Audience | Deployment | License / Pricing (Verified/Documented) | API / Integration | Reporting | AI Features | Evidence Level | Sentinel Role |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | **Nuclei** | OSS + SaaS | Web/Multi CVE Scan | Pentesters, AppSec | Single Go binary / PDCP | **MIT** ($0 CLI); PDCP $0 / $100/seat/mo | CLI, Go SDK, PDCP OpenAPI | JSONL, SARIF, MD | AI template gen (PDCP) | **L4/L5 Local** | **HYBRID (Core)** |
| 2 | **OWASP ZAP** | OSS | Web DAST / Proxy | Devs, QA, AppSec | Java 17+ / Docker | **Apache 2.0** ($0) | REST API, YAML AF, CLI | HTML, JSON, XML, SARIF | None native | **L4/L5 Local** | **HYBRID (Core)** |
| 3 | **Trivy** | OSS | Container/SCA/IaC/SBOM | DevSecOps, Cloud | Single Go binary / K8s | **Apache 2.0** ($0) | CLI, `trivy server`, CRDs | Table, JSON, SARIF, CycloneDX/SPDX | None native | **L4/L5 Local** | **INTEGRATE** |
| 4 | **Semgrep** | OSS + Commercial | SAST / SCA / Secrets | Devs, AppSec | Python/OCaml CLI / SaaS | **LGPL-2.1** engine + **Rules v1.0**; Team ~$30–$40/dev/mo | CLI, CI plugins | JSON, SARIF, PR comments | AI triage/autofix (paid) | **L4/L5 Local** | **INTEGRATE (Custom rules)** |
| 5 | **Nmap** | Source-Avail | Network Discovery | Admins, Pentesters | Native / Portable / Linux | **NPSL** (OEM for commercial embed) | CLI, Lua NSE | Text, `-oG`, DTD XML (`-oX`) | None | **L4/L5 Local** | **INTEGRATE (BYO/OEM)** |
| 6 | **OpenVAS / GVM** | OSS + Paid Feed | Network Vuln Mgmt | SecOps, SMBs | Docker / Linux | **GPLv2+ / AGPLv3** ($0 Comm. Feed) | GMP XML (`python-gvm`) | PDF, XML, CSV, ITG | None | L1 (Deferred) | **DEFER / INTEGRATE** |
| 7 | **Wazuh** | OSS + Cloud | XDR / SIEM / FIM | SOC, Sysadmins | Agent + Server + OpenSearch | **GPLv2** + **Apache 2.0** ($0) | REST (`55000`), OpenSearch (`9200`) | Dashboards, PDF, CSV | None in core | L2 CTI / L1 SIEM | **DEFER / INTEGRATE** |
| 8 | **MISP** | OSS | IOC Threat Sharing | CERTs, SOCs, ISACs | Linux / Docker | **AGPLv3** ($0) | REST API, `PyMISP`, TAXII | STIX, Suricata, Zeek, YARA | None | L1 (Deferred) | **DEFER / INTEGRATE** |
| 9 | **OpenCTI** | Open-Core | CTI Knowledge Graph | CTI Analysts, SOC | Linux / Docker / K8s | **Apache 2.0** CE + Filigran EE | **GraphQL**, Connectors | STIX 2.1, PDF, CSV | EE AI features | L1 (Auth Gate) | **DEFER / INTEGRATE** |
| 10 | **Security Onion 2.4** | Source-Avail | NSM / PCAP / Hunting | Blue Teams, Hunters | x86-64 ISO / VM | **ELv2** ($0 internal; no SaaS resale) | Elastic API, SaltStack | SOC UI, Kibana, Cases | None | L1 (Deferred) | **DEFER** |
| 11 | **Rapid7** | Commercial | Exposure / SIEM / DAST | Mid-Market / Enterprise | SaaS + Local Engines | Per-asset/app (Quote; VM ~$1.62/asset/mo*) | REST APIs, SOAR | Executive / Asset | Adversary-Aware AI | L1 | **EXCLUDE (Import)** |
| 12 | **Burp Suite Pro** | Commercial | Manual Web / DAST | Pentesters, AppSec | Desktop Java / DAST Server | **$499/user/yr** (Pro); DAST Quote | Montoya (Desktop), GraphQL | HTML, XML | Burp AI credits | L1 | **EXCLUDE (Import XML)** |
| 13 | **Invicti** | Commercial | Proof-Based DAST/ASPM | Enterprise AppSec | SaaS + On-Prem Agents | Quote-based (~$7k–$100k+/yr*) | REST API, CI/CD | Proof-verified PDF/HTML | AI DAST, Agentic Pentest | L1 | **LEARN (Proof concept)** |
| 14 | **Nessus Pro** | Commercial | Network Vuln Scanner | Consultants, IT | Local / Docker | **$4,790/yr** (Pro); **$6,790/yr** (Expert) | REST (`8834`) | `.nessus` XML, PDF, HTML | None standalone | L1 | **EXCLUDE (Import XML)** |
| 15 | **Qualys VMDR** | Commercial | Cloud VM + TruRisk | Enterprise SecOps | Multi-tenant SaaS + Agent | Per-asset / QLU (Quote) | REST/XML, QQL | Async PDF/CSV/XML | TruRisk ML Scoring | L1 | **LEARN (TruRisk/QQL)** |
| 16 | **Shodan** | Commercial | Internet Banner OSINT | Researchers, SOC | SaaS + Crawlers | Free basic; $49; $69–$1,099+/mo* | REST, Streaming API | Report, JSON, CSV | None | **L2/L3 Public** | **INTEGRATE (BYOK)** |
| 17 | **Censys** | Commercial | Cert/Host OSINT & ASM | CTI, EASM | SaaS (ZMap/LZR OSS) | Free (250/mo); Paid tiers* | REST API | JSON, PEM, ASM | None | L1 (403 block) | **INTEGRATE (BYOK)** |
| 18 | **Microsoft Sentinel** | Commercial | Cloud-Native SIEM | Enterprises (Azure) | Azure SaaS | ~$4.30/GB PAYG* (tiers lower) | REST, KQL, Logic Apps | Workbooks, PDF | Security Copilot | L1 (Phase 5) | **Benchmark only** |
| 19 | **Splunk ES** | Commercial | Enterprise SIEM | Large Enterprises | Hybrid / Cloud | Ingest / SVC / Activity (Quote) | REST, SPL | Dashboards, PDF | AI Assistant | L1 (Phase 5) | **Benchmark only** |
| 20 | **CrowdStrike Falcon NG-SIEM** | Commercial | EDR + LogScale SIEM | Enterprise SOC | Cloud-Native SaaS | 3rd-party GB/day + retention (Flex) | REST, LogScale API | Unified Console | Charlotte AI | L1 (Phase 5) | **Benchmark only** |

*\*Pricing marked with `*` includes figures reported by secondary industry sources where direct public vendor calculators were quote-gated; see `RESEARCH_LIMITATIONS_AND_UNVERIFIED_CLAIMS.md`.*
