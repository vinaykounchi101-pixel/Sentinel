# 02 — PRODUCT ANALYSIS (CONSOLIDATED)

**Research Date:** 2026-12-21  
*Note: Complete, full-length individual dossiers with screenshot inventories and source classifications are maintained in `products/01_WAZUH.md` through `products/17_TRIVY.md`. This document provides a structured cross-batch technical synthesis of all 17 products.*

---

## Category A — All-in-One Cybersecurity Platforms

### 1. Wazuh (`products/01_WAZUH.md`)
- **What it does:** Unified open-source XDR + SIEM (GPLv2 / Apache 2.0) combining a cross-platform endpoint agent, XML decoder/rule server, OpenSearch Indexer, and OpenSearch Dashboards UI.
- **Strengths:** Zero per-GB/EPS or agent-count licensing caps; single agent covers FIM, SCA, malware, and active response; live public CTI Vulnerability Explorer (`cti.wazuh.com`, 449k+ CVEs).
- **Weaknesses:** No native web DAST or PCAP NSM; OpenSearch indexer is resource-heavy; XML rule authoring has a steep learning curve.

### 2. Security Onion (`products/02_SECURITY_ONION.md`)
- **What it does:** Turnkey NSM, intrusion detection, full PCAP, and threat-hunting platform (ELv2) uniting Suricata, Zeek, Strelka, Elasticsearch, Kibana, Elastic Fleet, Osquery, CyberChef, and ATT&CK Navigator inside the Security Onion Console (SOC).
- **Strengths:** Best-in-class analyst pivot workflow (`Alerts -> Hunt -> Cases -> PCAP -> CyberChef`); dedicated `Import` node for offline PCAP/EVTX forensics.
- **Weaknesses:** High hardware footprint; ELv2 prohibits offering it as a commercial SaaS/MSSP without a license; defensive-only (no DAST/SAST).

### 3. Rapid7 (`products/03_RAPID7.md`)
- **What it does:** Commercial cloud-native Command Platform unifying InsightVM/Exposure Command (VM), InsightIDR (SIEM/UEBA/EDR), InsightAppSec (DAST), and Surface Command (EASM).
- **Strengths:** Connects internal CVEs with external reachability and AI prioritization; shared Insight Agent across VM and IDR.
- **Weaknesses:** High annual cost with minimums (e.g., InsightIDR 500-asset minimum); rigid custom SIEM query language compared to Splunk; sales-gated trial access.

---

## Category B — Web Application Security

### 4. Burp Suite (`products/04_BURP_SUITE.md`)
- **What it does:** Industry-standard intercepting HTTP/WebSocket proxy, manual testing workbench (Repeater, Intruder, Collaborator OAST), and automated DAST (Pro & Enterprise/DAST).
- **Strengths:** Unmatched manual pentester workflow; Montoya Java/Kotlin extension API; built-in Collaborator OAST.
- **Weaknesses:** Pro ($499/yr) is desktop-bound and single-user; Community strips Scanner/Collaborator and throttles Intruder; Montoya extensions don't run on Enterprise DAST agents.

### 5. OWASP ZAP (`products/05_OWASP_ZAP.md`)
- **What it does:** Free, Apache 2.0 open-source DAST scanner and intercepting proxy with headless daemon mode, REST API, Docker images, and YAML Automation Framework.
- **Strengths:** Zero licensing cost; declarative YAML CI/CD pipeline (`zap.yaml`) with pass/fail assertions; SARIF/JSON reporting.
- **Weaknesses:** Heavy JVM + headless Chromium memory footprint in Docker; embedded HSQLDB bottleneck on massive apps; dated desktop Swing UI; brittle auth in headless CI.

### 6. Invicti (`products/06_INVICTI.md`)
- **What it does:** Enterprise AppSec/ASPM platform combining DAST, AI DAST, Proof-Based Scanning, IAST (`Invicti Shark`), Agentic Pentesting, SAST, SCA, Secrets, and Container security.
- **Strengths:** Proof-Based Scanning safely proves exploitability to achieve ~99.98% accuracy and eliminate false-positive noise; Shark IAST maps hidden backend routes.
- **Weaknesses:** Expensive per-FQDN quote-gated pricing ($7k–$100k+/yr); long deep-scan durations; IAST requires staging runtime agent deployment.

### 7. Nuclei (`products/07_NUCLEI.md`)
- **What it does:** High-concurrency Go vulnerability scanner (MIT) driven by decoupled YAML templates across HTTP, DNS, TCP/UDP, TLS, WebSockets, Headless, and `Interactsh` OOB, paired with ProjectDiscovery Cloud Platform (PDCP).
- **Strengths:** Rapid community CVE coverage via YAML; pipes cleanly with `subfinder`/`httpx`/`naabu`/`katana`; clean PDCP scan-launcher UI.
- **Weaknesses:** Community template quality varies; complex stateful multi-step auth flows are awkward in YAML; uncapped concurrency can DoS fragile targets.

---

## Category C — Network Security and Vulnerability Assessment

### 8. Nessus (`products/08_NESSUS.md`)
- **What it does:** Commercial NASL-plugin network and compliance scanner (`nessusd` + port `8834` UI/REST API) in Essentials (5 IPs free), Pro (~$4,790/yr), and Expert (~$6,790/yr, adds WAS + EASM).
- **Strengths:** Gold-standard NASL plugin coverage, credentialed patch/CIS/STIG audits, and `.nessus` XML interchange format.
- **Weaknesses:** 5-IP cap on free Essentials; standalone Pro/Expert lacks centralized multi-scanner aggregation; closed NASL ecosystem.

### 9. OpenVAS (`products/09_OPENVAS.md`)
- **What it does:** Open-source Greenbone Vulnerability Management (GVM / GPLv2+) stack (`GSA` React UI + `gsad` + `gvmd` + PostgreSQL + `ospd-openvas` + `openvas-scanner` + Redis) executing NASL NVTs.
- **Strengths:** Free unlimited-IP network CVE scanning; Quality of Detection (QoD) reliability scoring; built-in false-positive overrides with expiration.
- **Weaknesses:** Complex multi-daemon architecture; hours-long initial NVT/SCAP/CERT feed syncs; high CPU/RAM/IOPS demand; enterprise zero-day feed requires paid subscription.

### 10. Qualys VMDR (`products/10_QUALYS_VMDR.md`)
- **What it does:** Cloud-native continuous vulnerability management combining Cloud Agents, Scanner Appliances, Cloud Connectors, TruRisk scoring, and Qualys Query Language (QQL).
- **Strengths:** TruRisk / QDS prioritizes the ~5% of CVEs that matter using KEV, active exploits, asset criticality, and compensating controls; QQL enables instant `field:value` filtering.
- **Weaknesses:** Module silos (Patch Management, WAS, FIM, EDR cost extra); cloud API rate/concurrency limits (~2,000 calls/hr, ~10 concurrent); fragmented legacy UI across modules.

---

## Category D — Threat Intelligence and OSINT

### 11. OpenCTI (`products/11_OPENCTI.md`)
- **What it does:** Open-source (Apache 2.0) STIX 2.1 knowledge graph platform backed by GraphQL, Elasticsearch/OpenSearch, RabbitMQ, Redis, MinIO, and Python workers/connectors.
- **Strengths:** Native STIX 2.1 entity-relationship modeling; async microservice connectors for external feeds and enrichment.
- **Weaknesses:** Heavy multi-service infrastructure footprint; enterprise RBAC/multi-tenancy/playbooks gated behind commercial EE.

### 12. MISP (`products/12_MISP.md`)
- **What it does:** Open-source (AGPLv3) event-centric IOC sharing and automated correlation platform (PHP/CakePHP + MySQL/MariaDB + PyMISP).
- **Strengths:** Unmatched community/CERT sharing, TLP governance, sightings, and one-click exports to Suricata/Zeek/YARA/STIX.
- **Weaknesses:** PHP monolith + relational MySQL correlation bottlenecks at billion-attribute scale; semantic friction translating MISP events to STIX 2.x; dated UI.

### 13. Shodan (`products/13_SHODAN.md`)
- **What it does:** Internet-wide service banner, port, and IoT/ICS search engine with REST API, Streaming API, and Shodan Monitor.
- **Strengths:** Instant passive exposure visibility without active scanning; clean faceted UI (Top Countries, Top Ports, Top Orgs, raw banners).
- **Weaknesses:** Credit-metered API; key filters (`vuln:`, `tag:`) gated behind $359–$1,099/mo tiers; periodic crawl latency.

### 14. Censys (`products/14_CENSYS.md`)
- **What it does:** Internet intelligence and ASM platform powered by open-source ZMap (L4), LZR (protocol shim on non-standard ports), and ZGrab2 (L7 + X.509 certificates).
- **Strengths:** Deepest X.509 certificate transparency and non-standard-port protocol discovery (`LZR`); strong enterprise ASM.
- **Weaknesses:** Strict free-tier throttling (~250 calls/mo, 1 call/2.5s); aggressive bot/WAF blocking (`403 Forbidden` on `search.censys.io` in headless browser).

---

## Category E — Security Tool Integrations

### 15. Nmap (`products/15_NMAP.md`)
- **What it does:** C/C++ raw-socket network discovery, port/service/OS fingerprinting engine with embedded Lua NSE scripting and DTD-validated XML (`-oX`).
- **Strengths:** Ground-truth network topology and service detection; huge NSE script library; clean XML output.
- **Weaknesses:** NPSL license forbids commercial proprietary embedding without an Nmap OEM License; raw socket scans require root/admin privileges.

### 16. Semgrep (`products/16_SEMGREP.md`)
- **What it does:** OCaml-powered AST/CST SAST, reachable SCA, and secrets scanner with code-like YAML rules and interactive Playground.
- **Strengths:** Fast structural matching; low-friction rule syntax; live browser Playground; reachable SCA reduces dependency noise.
- **Weaknesses:** Cross-file taint analysis (Pro Engine) is closed-source/commercial; per-contributor pricing scales with dev headcount.

### 17. Trivy (`products/17_TRIVY.md`)
- **What it does:** Single-binary Go scanner (Apache 2.0) for container CVEs, IaC misconfigurations (Rego), secrets, licenses, and CycloneDX/SPDX SBOMs with SARIF output.
- **Strengths:** Zero-dependency binary; OCI-distributed DB caches (`trivy-db`); permissive Apache 2.0 license; clean Target × Scanner architecture.
- **Weaknesses:** Stateless point-in-time only (no historical UI); static dependency false positives; air-gapped environments need DB mirrors.
