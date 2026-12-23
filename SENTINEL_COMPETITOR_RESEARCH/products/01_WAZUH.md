# 01 — Wazuh

**Research Date:** 2026-12-21  
**Batch:** 1 — All-in-One Cybersecurity Platforms  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` — Directly tested in a live environment or interactive public tool.
- `[Observed in an official demonstration]` — Observed in a vendor-hosted demo or interactive UI.
- `[Documented by the vendor]` — Verified in official vendor documentation or product pages.
- `[Reported by an independent source]` — Reported by independent analysts, benchmarks, or community sources.
- `[Not verified]` — Not independently tested or confirmed.

---

## 1. Product Identification
- **Product Name:** Wazuh (currently v5.0 / 4.x series) `[Documented by the vendor]`
- **Official Website:** https://wazuh.com/
- **Documentation:** https://documentation.wazuh.com/current/index.html
- **Public CTI Portal:** https://cti.wazuh.com/
- **Product Category:** All-in-One Open-Source XDR & SIEM Platform `[Documented by the vendor]`
- **Vendor / Maintainer:** Wazuh, Inc. (commercial entity & open-source community) `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Open Source — Wazuh core/server/agent under **GNU General Public License v2 (GPLv2)**; Wazuh Indexer & Dashboard (OpenSearch-based) under **Apache 2.0 License** `[Reported by an independent source]` / `[Documented by the vendor]`. Managed SaaS (**Wazuh Cloud**) is proprietary/commercial `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** Unified Extended Detection and Response (XDR) and Security Information and Event Management (SIEM) protecting endpoints, cloud workloads, and containers from a single agent and platform architecture `[Documented by the vendor]`.
- **Problems It Solves:**
  - Eliminates fragmented point tools by combining log data analysis, File Integrity Monitoring (FIM), vulnerability detection, Security Configuration Assessment (SCA), malware detection, and active response in one stack `[Documented by the vendor]`.
  - Removes per-GB/day and per-EPS licensing bottlenecks common in commercial SIEMs `[Reported by an independent source]`.
- **Intended Audience:** SOC teams, system administrators, MSSPs, DevSecOps teams, and enterprises seeking zero-license-cost SIEM/XDR `[Documented by the vendor]`.
- **Primary Specialization:** Endpoint-centric XDR + SIEM telemetry collection, rule-based correlation, compliance reporting (PCI DSS, GDPR, HIPAA), and vulnerability detection `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **Endpoint Security & Log Data Analysis:** Cross-platform agent (Linux, Windows, macOS, containers) collecting OS, application, and syslog events, decoded and matched against XML rule-sets.
- **File Integrity Monitoring (FIM):** Real-time monitoring of file creation, modification, deletion, permissions, and hashes (`syscheck`).
- **Vulnerability Detection:** Correlates installed software inventory from agents against Wazuh CTI feeds (CVE database) to surface vulnerable packages.
- **Security Configuration Assessment (SCA):** Evaluates endpoint hardening against CIS benchmarks and custom policies.
- **Malware & Rootkit Detection:** Signature/heuristic scanning, YARA integration, and rootcheck anomaly detection.
- **Active Response:** Automated on-device remediation (e.g., blocking IPs, killing processes, quarantining files) triggered by alert rules.

### Secondary Features `[Documented by the vendor]`
- **Cloud Security & CSPM:** Connectors for AWS, Microsoft Azure, GCP, and GitHub audit logs.
- **Container Security:** Docker/Kubernetes runtime and workload visibility.
- **Regulatory Compliance Dashboards:** Out-of-the-box mappings for PCI DSS, GDPR, HIPAA, NIST 800-53, and TSC.
- **Wazuh CTI Portal:** Publicly accessible CVE & IOC explorer (`https://cti.wazuh.com/`) `[Verified through hands-on testing]`.

### Unique Capabilities
- Single lightweight agent handling both telemetry collection and active response execution `[Documented by the vendor]`.
- Zero artificial ingestion or agent-count caps in the self-hosted open-source edition `[Reported by an independent source]`.
- Built-in public CTI Vulnerability Explorer indexing 449,470+ CVEs across 192,926+ products `[Verified through hands-on testing]`.

### Important Limitations `[Reported by an independent source]` / `[Documented by the vendor]`
- **No Native DAST/Web App Scanner or Deep Network Packet Capture (PCAP):** Focuses on endpoint/log telemetry rather than active web crawling or full-packet NSM.
- **Indexer Resource Intensity:** OpenSearch-based Wazuh Indexer requires substantial RAM, CPU, and high-IOPS storage at scale.
- **XML Decoder/Rule Learning Curve:** Writing custom decoders and correlation rules in XML is less ergonomic than modern YAML/Sigma or SQL-like SIEM query languages.
- **Rate Limits on APIs:** Server API (`55000`) enforces request-rate limits to protect stability.

---

## 4. Interface Analysis
- **Dashboard Structure:** Built on **OpenSearch Dashboards** (`Wazuh Dashboard`), providing a unified web console with modular views for Security Events, Integrity Monitoring, Threat Hunting, Vulnerability Detection, MITRE ATT&CK, and Regulatory Compliance `[Documented by the vendor]`.
- **Navigation:** Top-level module switcher + left-hand navigation tree for Endpoint Management, Threat Intelligence, Security Operations, Cloud Security, and Server Management `[Documented by the vendor]`.
- **User Workflows:**
  1. Enroll agents via Wazuh Server -> Group assignment -> Centralized configuration push (`agent.conf`).
  2. Ingested events flow through decoders/rules -> Indexed in OpenSearch -> Triaged in Threat Hunting / Security Events dashboards.
  3. Vulnerability Explorer (`https://cti.wazuh.com/`): Searchable by keyword, Min CVSS Score (1–10), Min CVSS Severity (Low/Medium/High/Critical), Date, and Sort Order `[Verified through hands-on testing]`.
- **Result Presentation & Reporting:** Interactive time-series charts, severity breakdowns, MITRE ATT&CK matrices, and exportable PDF/CSV compliance reports `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/wazuh/01_wazuh_homepage.png` — Official Wazuh 5.0 homepage showing XDR/SIEM positioning and core use cases.
- `screenshots/wazuh/02_wazuh_docs.png` — Official Wazuh 5.0 documentation portal navigation.
- `screenshots/wazuh/03_wazuh_architecture.png` — Official architecture documentation page detailing All-in-one, Single-node, and Multi-node deployments.
- `screenshots/wazuh/04_wazuh_dashboard_docs.png` — Wazuh Dashboard user manual overview.
- `screenshots/wazuh/05_wazuh_cti_explorer.png` — Live interactive capture of `https://cti.wazuh.com/` Vulnerability Explorer (449,470 CVEs, CVSS filters, OS quick-filters).

---

## 5. Technical Analysis
- **Architecture:** Four-tier modular architecture `[Documented by the vendor]`:
  1. **Wazuh Agent:** Cross-platform C/C++ endpoint daemon communicating over encrypted TCP/UDP (`1514`/`1515`).
  2. **Wazuh Server (Manager):** Central analysis engine (decoders, rules, agent enrollment, cluster coordination).
  3. **Wazuh Indexer:** Distributed search and analytics store based on **OpenSearch** (`9200`/`9300`).
  4. **Wazuh Dashboard:** Web UI based on **OpenSearch Dashboards** (`443`).
- **Deployment Models:** All-in-one (single host for labs), Single-node (each component on its own host), Multi-node cluster (HA/distributed) via Linux packages, Docker, VM/OVA, AMI, or Wazuh Cloud `[Documented by the vendor]`.
- **APIs:**
  - **Wazuh Server REST API (Port `55000`):** JWT-authenticated management API for agents, groups, rules, and cluster status `[Documented by the vendor]`.
  - **Wazuh Indexer API (Port `9200`):** OpenSearch REST API for querying alerts, logs, and index management `[Documented by the vendor]`.
- **Integration Mechanisms:** Python/bash active-response scripts, Syslog/Webhook integrations (Slack, PagerDuty, Jira, Shuffle SOAR, VirusTotal, AbuseIPDB), and OpenSearch API `[Documented by the vendor]`.

---

## 6. Commercial Analysis
- **Free Edition:** Full-featured self-hosted open-source platform (GPLv2 / Apache 2.0) with no agent or ingestion caps `[Documented by the vendor]`.
- **Paid Edition:** **Wazuh Cloud** (managed SaaS, free trial available at `console.cloud.wazuh.com`) plus commercial **Professional Support**, **Consulting Services**, and **Training Courses** `[Documented by the vendor]`.
- **Feature Restrictions:** Self-hosted edition has no artificial feature paywalls; commercial value is managed hosting, SLA support, and consulting `[Documented by the vendor]`.

---

## 7. Testing Results
- **What Was Tested:**
  1. Browser inspection of `wazuh.com`, `documentation.wazuh.com` (v5.0), and architecture/dashboard manuals via Playwright.
  2. Live inspection of the public **Wazuh CTI Vulnerability Explorer** (`https://cti.wazuh.com/`).
  3. Local agent/server deployment was **not** performed (software installation requires project owner approval).
- **Expected vs. Actual Behaviour:** All 5 target pages loaded with HTTP 200; `cti.wazuh.com` rendered live CVE counts (449,470 CVEs, 192,926 products) and interactive filter dropdowns.
- **Limitations:** Endpoint agent enrollment, live alert generation, and OpenSearch Dashboard triage workflows were not hands-on tested `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - Single-agent multi-capability design (telemetry + FIM + SCA + vulnerability inventory + active response).
  - Decoupled REST APIs: separating control-plane (`55000`) from data/search-plane (`9200`).
  - Public CTI Explorer UX with clean CVSS/severity/OS quick-filters.
- **Build vs. Integrate:**
  - **Integrate / Hybrid:** Sentinel should integrate with Wazuh via its REST APIs (`55000` + `9200`) for organizations already running Wazuh for endpoint/SIEM telemetry, rather than rebuilding a full cross-platform endpoint agent from scratch in Phase 1.
- **Potential Improvements for Sentinel:**
  - Replace XML decoder/rule authoring with AI-assisted rule generation and natural-language alert correlation.
  - Unify endpoint alerts with web/network offensive findings (which Wazuh lacks) into a single attack-surface graph.
