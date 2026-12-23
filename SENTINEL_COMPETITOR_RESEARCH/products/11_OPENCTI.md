# 11 — OpenCTI

**Research Date:** 2026-12-21  
**Batch:** 4 — Threat Intelligence and OSINT  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** OpenCTI (Open Cyber Threat Intelligence) `[Documented by the vendor]`
- **Official Website:** https://filigran.io/solutions/opencti/
- **Documentation:** https://docs.opencti.io/latest/
- **Public Demo Portal:** https://demo.opencti.io/ (requires Filigran account registration)
- **Product Category:** Open-Source Cyber Threat Intelligence (CTI) & Knowledge Management Platform `[Documented by the vendor]`
- **Vendor / Maintainer:** Filigran `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Open-Source Community Edition (**Apache License 2.0**) + Commercial **Enterprise Edition (EE)** `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Collect, store, structure, correlate, visualize, and share cyber threat intelligence (strategic, operational, and tactical) using the **STIX 2.1** standard `[Documented by the vendor]` / `[Reported by an independent source]`.
- **Problems It Solves:** Eliminates disconnected spreadsheets and flat IOC lists by modeling threat actors, campaigns, TTPs (MITRE ATT&CK), malware, vulnerabilities, and technical observables as a connected knowledge graph `[Reported by an independent source]`.
- **Intended Audience:** CTI analysts, SOC teams, threat hunters, incident responders, and CERTs `[Documented by the vendor]`.
- **Primary Specialization:** STIX 2.1 knowledge graph modeling, connector-based feed ingestion/enrichment, and relationship visualization `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **STIX 2.1 Native Knowledge Graph:** Entities (Threat Actors, Intrusion Sets, Malware, Campaigns, Vulnerabilities, Indicators, Observables) linked by typed relationships.
- **Modular Connector Ecosystem:** Independent microservices for *External Import* (MITRE, MISP, AlienVault OTX, RSS), *Internal Enrichment* (VirusTotal, Shodan, AbuseIPDB), *Internal Import/Export* (PDF/STIX/CSV), and *Stream* (real-time SIEM/SOAR push).
- **GraphQL API:** Full GraphQL schema powering the React UI, workers, and external automations.
- **Dashboards & Investigations:** Custom CTI dashboards, link-analysis graph workspaces, and MITRE ATT&CK coverage matrices.

### Important Limitations `[Reported by an independent source]`
- **Heavy Infrastructure Stack:** Requires **Elasticsearch/OpenSearch**, **RabbitMQ**, **Redis**, **MinIO/S3**, plus Python **Workers** and **Connectors**.
- **Enterprise-Gated Governance:** Advanced multi-tenancy, granular RBAC/data-marking, and certain playbooks/connectors are restricted to the commercial Enterprise Edition.
- **Demo Access Gate:** `demo.opencti.io` requires creating a Filigran account to view the internal workspace `[Observed in an official demonstration]`.

---

## 4. Interface Analysis
- **Dashboard Structure:** Modern dark-mode-capable React SPA backed by GraphQL, with left navigation for `Analysis` (Reports, Groupings, Notes), `Events`, `Observations` (Observables, Artifacts, Indicators), `Threats` (Threat Actors, Intrusion Sets, Campaigns), `Arsenal` (Malware, Attack Patterns, Tools, Vulnerabilities), and `Data` (Connectors, Ingestion, Taxii/Feeds) `[Documented by the vendor]`.
- **Reporting:** Exports STIX 2.1 bundles, CSV, and PDF intelligence reports `[Reported by an independent source]`.

### Captured Screenshots
- `screenshots/opencti/01_opencti_homepage.png` — Filigran OpenCTI official product page.
- `screenshots/opencti/02_opencti_docs.png` — OpenCTI XTM documentation portal.
- `screenshots/opencti/03_opencti_demo.png` — Public OpenCTI demonstration login screen (`demo.opencti.io`, gated behind Filigran account login).

---

## 5. Technical Analysis
- **Architecture:** Stateless Node.js/React Platform (GraphQL API) + **Elasticsearch/OpenSearch** (primary graph/search store) + **RabbitMQ** (async ingestion queue) + **Redis** (cache & worker heartbeats) + **S3/MinIO** (object storage) + Python **Workers** & **Connectors** `[Reported by an independent source]`.
- **Deployment Model:** Docker Compose, Kubernetes (Helm), or Filigran Cloud SaaS `[Documented by the vendor]`.

---

## 6. Commercial Analysis
- **Free Edition:** Community Edition (Apache 2.0, $0) `[Reported by an independent source]`.
- **Paid Edition:** OpenCTI Enterprise Edition (EE) & Filigran Cloud SaaS (custom enterprise pricing) `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `filigran.io/solutions/opencti/`, `docs.opencti.io/latest/`, and `demo.opencti.io/`.
- **Expected vs. Actual Behaviour:** `demo.opencti.io` loaded cleanly (HTTP 200) and displayed the login gate requiring Filigran account registration (no account was created per boundary rules).
- **Limitations:** Internal graph workspace, connector ingestion, and GraphQL queries are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **STIX 2.1 Entity-Relationship Graph:** Modeling assets, vulnerabilities, IOCs, and threat actors in a unified graph rather than flat tables.
  - **Async Connector + Queue Pattern:** Decoupling external enrichment/feeds via message queues so slow third-party APIs never block the UI.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate OpenCTI via its GraphQL/STIX connectors for teams needing deep CTI management, rather than rebuilding a full STIX 2.1 platform.
