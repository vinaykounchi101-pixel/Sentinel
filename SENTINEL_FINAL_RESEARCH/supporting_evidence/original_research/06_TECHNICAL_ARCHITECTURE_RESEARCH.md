# 06 — TECHNICAL ARCHITECTURE RESEARCH

**Research Date:** 2026-12-21  
*All architectural facts below are derived from official vendor documentation and cited independent technical sources; unverified assumptions are explicitly avoided.*

---

## 1. Dominant Architectural Patterns Observed
1. **Decoupled Control Plane + Worker/Agent Execution (`Wazuh`, `Security Onion`, `Rapid7`, `Qualys`, `OpenCTI`, `Burp DAST`):**
   - Heavy scanning, log collection, or feed enrichment runs on distributed **Agents / Sensors / Workers** communicating asynchronously (via REST, gRPC, RabbitMQ, or outbound HTTPS/443) back to a central control plane.
2. **Decoupled Binary + External Rule/DB Artifacts (`Nuclei`, `Trivy`, `Nessus`, `OpenVAS`):**
   - Detection logic (YAML templates, OCI-cached `trivy-db`, NASL feeds) updates independently of the scanner binary, enabling rapid zero-day coverage without software upgrades.
3. **Target × Scanner Matrix (`Trivy`, `ZAP Automation Framework`):**
   - Clean separation between *what* is scanned (URL, Container, Repo, IP) and *which checks* run (Vuln, Misconfig, Secret, SBOM), outputting normalized **SARIF / JSON / XML**.

---

## 2. Technology Stacks Across Competitors

| Layer | Technologies Observed (Verified / Documented) |
|---|---|
| **Frontend UI** | React SPA (`OpenVAS GSA`, `OpenCTI`), OpenSearch Dashboards (`Wazuh`), Kibana + Custom SOC (`Security Onion`), Java Swing (`Burp Desktop`, `OWASP ZAP Desktop`) |
| **Backend / Core Engines** | **Go** (`Nuclei`, `Trivy`), **C/C++ + Lua** (`Nmap`), **OCaml** (`Semgrep`), **Java/JVM** (`Burp`, `OWASP ZAP`), **Python** (`OpenCTI Workers`, `ospd-openvas`, `PyMISP`), **PHP/CakePHP** (`MISP`) |
| **Search & Analytics Stores** | **OpenSearch / Elasticsearch** (`Wazuh`, `Security Onion`, `OpenCTI`, `Censys`), **Google BigQuery** (`Censys` historical) |
| **Relational & Embedded DBs** | **PostgreSQL** (`OpenVAS gvmd`), **MySQL/MariaDB** (`MISP`), **HSQLDB** (`OWASP ZAP` session), **InfluxDB** (`Security Onion` metrics) |
| **Queues & Caching** | **RabbitMQ** (`OpenCTI`), **Redis** (`Security Onion`, `OpenCTI`, `OpenVAS`, `MISP`, `Trivy` distributed cache) |
| **APIs** | **REST/JSON** (most products), **GraphQL** (`OpenCTI`, `Burp Suite DAST`), **XML/GMP** (`OpenVAS`), **Streaming Firehose** (`Shodan`) |

---

## 3. Scalability & Bottleneck Lessons for Sentinel
- **Avoid PHP/MySQL Monoliths for Graph Correlation (`MISP`):** Relational correlation across millions of IOCs/findings causes index bloat and IOPS bottlenecks; use a document/search store (OpenSearch/Postgres+JSONB) + async queues.
- **Avoid Heavy JVM/Desktop Coupling (`ZAP` / `Burp Pro`):** Headless browser/JVM scanners must run in isolated, memory-bounded worker containers so a single large crawl cannot OOM the control plane.
- **Use OCI/Artifact-Based Rule Distribution (`Trivy` / `Nuclei`):** Distributing vulnerability/rule DBs as versioned artifacts avoids hours-long `gvmd`-style feed sync locks.
