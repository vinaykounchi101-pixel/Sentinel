# 12 — MISP (Malware Information Sharing Platform)

**Research Date:** 2026-12-21  
**Batch:** 4 — Threat Intelligence and OSINT  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** MISP (Malware Information Sharing Platform & Threat Sharing) `[Documented by the vendor]`
- **Official Website:** https://www.misp-project.org/
- **Documentation:** https://www.circl.lu/doc/misp/
- **Repository:** https://github.com/MISP/MISP
- **Product Category:** Open-Source Threat Intelligence Sharing Platform `[Documented by the vendor]`
- **Vendor / Maintainer:** MISP Project / CIRCL (Computer Incident Response Center Luxembourg) `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Open Source — **AGPLv3** (core) and permissive licenses for PyMISP/taxonomies `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** Gather, store, correlate, and share structured IoCs (Indicators of Compromise), malware attributes, and threat intelligence across communities, CERTs, SOCs, and organizations `[Documented by the vendor]`.
- **Problems It Solves:** Standardizes bi-directional threat sharing (push/pull sync between trusted communities) with built-in automated attribute correlation and sighting tracking `[Reported by an independent source]`.
- **Intended Audience:** CERTs/CSIRTs, SOCs, government/defense teams, ISACs, and threat researchers `[Reported by an independent source]`.
- **Primary Specialization:** Event-centric IOC sharing, automated cross-event correlation, and community taxonomies/galaxies `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Event & Attribute Data Model:** Organizes threat data into **Events** containing **Attributes** (IPs, domains, hashes, URLs, YARA/Sigma rules) and composite **Objects**.
- **Automated Correlation Engine:** Automatically links matching attributes across historical events.
- **Taxonomies & Galaxies:** Rich classification tags (TLP, PAP, MITRE ATT&CK, threat actor galaxies).
- **Distributed Sharing & Sync:** Server-to-server push/pull synchronization, feed ingestion, and IDS export (Suricata, Snort, Zeek, YARA, STIX/TAXII).
- **PyMISP:** Official Python SDK for REST API automation.

### Important Limitations `[Reported by an independent source]`
- **PHP / CakePHP Monolith Overhead:** Legacy request-response PHP architecture can hit memory/worker bottlenecks during massive feed ingestions or large STIX exports.
- **MySQL / MariaDB Scaling:** Relational correlation across billions of attributes causes index bloat and heavy disk IOPS pressure.
- **MISP <-> STIX Semantic Friction:** Mapping MISP's flexible Event/Attribute/Taxonomy model to rigid STIX 2.x graphs can cause semantic loss or brittle TAXII syncs.
- **Dated UI:** Functional and dense, but visually dated compared to modern React/GraphQL platforms like OpenCTI.

---

## 4. Interface Analysis
- **Dashboard Structure:** Classic PHP/CakePHP web UI with top navigation for `Event Actions`, `Sync Actions`, `Galaxies`, `Taxonomies`, `Input Filters`, and `Administration` `[Documented by the vendor]`.
- **User Workflows:** Create/Import Event -> Add Attributes/Objects -> View automated `Related Events` correlations -> Set `Distribution` & `TLP` tags -> Publish to trigger sync/IDS exports `[Documented by the vendor]`.
- **Reporting / Exports:** Exports CSV, JSON, XML, STIX 1.x/2.x, Suricata/Snort rules, Zeek Intel, RPZ, and OpenIOC `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/misp/01_misp_homepage.png` — Official `misp-project.org` homepage.
- `screenshots/misp/02_misp_docs.png` — Official CIRCL MISP documentation portal.
- `screenshots/misp/03_misp_github.png` — Official `MISP/MISP` GitHub repository.

---

## 5. Technical Analysis
- **Architecture:** **PHP (CakePHP)** MVC web app + **MySQL/MariaDB** relational DB + **Redis** caching/background workers + Python **misp-modules** (enrichment/import/export) `[Reported by an independent source]`.
- **APIs & SDKs:** Comprehensive REST API (`JSON`/`XML`) + **PyMISP** Python library + TAXII server integrations `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** 100% free and open-source (AGPLv3) `[Documented by the vendor]`.
- **Paid Edition:** No official proprietary edition (third-party commercial hosting/support available via partners/MSSPs).

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `misp-project.org`, `circl.lu/doc/misp/`, and `github.com/MISP/MISP`.
- **Limitations:** Local MISP instance was not deployed; live event correlation and PyMISP execution are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **TLP/Sharing Governance & Sightings:** Marking every IOC with Traffic Light Protocol (TLP) and tracking real-world sightings.
  - **Multi-Format Detection Export:** One-click export of IOCs to Suricata/Zeek/YARA/STIX.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate MISP feeds/events via PyMISP/REST API for IOC enrichment and threat-sharing interoperability.
