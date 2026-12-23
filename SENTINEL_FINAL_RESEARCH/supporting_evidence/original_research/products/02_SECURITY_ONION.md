# 02 — Security Onion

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
- **Product Name:** Security Onion (v2.4 series) `[Documented by the vendor]`
- **Official Website:** https://securityonionsolutions.com/
- **Documentation:** https://docs.securityonion.net/en/2.4/
- **Product Category:** All-in-One Network Security Monitoring (NSM), Threat Hunting & Enterprise Security Monitoring Platform `[Documented by the vendor]`
- **Vendor / Maintainer:** Security Onion Solutions, LLC `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Source-available under **Elastic License 2.0 (ELv2)** for Security Onion 2.4 core and integrated Elastic Stack components (free for internal use; commercial SaaS/MSP hosting restricted) `[Documented by the vendor]`. Paid **Security Onion Pro** adds enterprise license features `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** Turnkey Linux-based platform for intrusion detection, enterprise security monitoring, full packet capture (PCAP), log management, and threat hunting `[Documented by the vendor]`.
- **Problems It Solves:** Eliminates the complex manual integration of Suricata, Zeek, Elasticsearch, Kibana, Osquery, Strelka, and CyberChef into a cohesive SOC workflow `[Documented by the vendor]`.
- **Intended Audience:** Blue teams, SOC analysts, threat hunters, and incident responders `[Documented by the vendor]`.
- **Primary Specialization:** Deep network visibility (NIDS + protocol metadata + PCAP) combined with host telemetry and native case management `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **Security Onion Console (SOC):** Purpose-built web UI uniting **Alerts**, **Dashboards**, **Hunt**, **Cases**, **Detections**, **PCAP**, **Grid**, and **Administration**.
- **Network Intrusion Detection (Suricata):** Signature-based NIDS generating EVE JSON alerts and Community ID flow correlation.
- **Network Metadata (Zeek):** Passive protocol analysis (`conn.log`, `dns.log`, `http.log`, `ssl.log`, etc.).
- **Full Packet Capture (PCAP):** Local sensor packet capture with on-demand PCAP pivot from SOC alerts/hunt.
- **File Extraction & Analysis (Strelka):** Real-time file extraction from network streams with modular YARA/scanner pipelines.
- **Host Visibility:** Elastic Agent + Elastic Fleet + Osquery Manager for endpoint telemetry.

### Secondary Features `[Documented by the vendor]`
- **Integrated Analyst Tools:** Built-in **CyberChef** (data decoding), **MITRE ATT&CK Navigator**, **Playbook** (Sigma-based detection management), and **InfluxDB** (grid health metrics).
- **Kibana Integration:** Direct pivot to Kibana for custom visualizations alongside native SOC UI.

### Unique Capabilities
- Seamless pivot from a high-level alert -> Zeek connection log -> full PCAP -> CyberChef decoding in one browser session `[Documented by the vendor]`.
- Multiple deployment topologies including an **Import** node (air-gapped/offline PCAP & EVTX forensic ingestion) `[Documented by the vendor]`.

### Important Limitations `[Documented by the vendor]` / `[Reported by an independent source]`
- **High Hardware Requirements:** Full-stack NSM + Elasticsearch + PCAP demands significant RAM, CPU, and fast disk storage.
- **ELv2 License Restriction:** Cannot be repackaged or hosted as a commercial multi-tenant SaaS/MSSP offering without a commercial agreement `[Documented by the vendor]`.
- **Defensive-Only Focus:** Not designed for offensive web/network vulnerability scanning (DAST/SAST).

---

## 4. Interface Analysis
- **Dashboard Structure:** **Security Onion Console (SOC)** acts as the primary analyst workspace (HTTPS/443), recommended for Chromium-based browsers `[Documented by the vendor]`.
- **Navigation:** Left-hand sidebar grouping analyst workflows (`Alerts`, `Dashboards`, `Hunt`, `Cases`, `Detections`, `PCAP`), infrastructure (`Grid`, `Downloads`, `Administration`), and embedded tools (`Kibana`, `Elastic Fleet`, `Osquery Manager`, `InfluxDB`, `CyberChef`, `ATT&CK Navigator`) `[Documented by the vendor]`.
- **User Workflows:**
  - **Alerts:** Triage Suricata/Sigma/YARA alerts, escalate to **Cases**, or pivot to **Hunt**.
  - **Hunt:** Focused threat-hunting query interface aggregating multiple fields into single tables for anomaly discovery (as opposed to Dashboards' separate overview tables) `[Documented by the vendor]`.
  - **Cases:** Built-in incident case management with observables and timelines.
- **Result Presentation & Reporting:** Aggregated tables, time-series histograms, PCAP packet trees, and Kibana dashboards `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/security-onion/01_security_onion_homepage.png` — Security Onion Solutions official homepage.
- `screenshots/security-onion/02_security_onion_docs.png` — Security Onion 2.4 official documentation portal.
- `screenshots/security-onion/03_security_onion_architecture.png` — Architecture documentation covering Import, Evaluation, Standalone, Desktop, and Distributed topologies.
- `screenshots/security-onion/04_security_onion_soc_ui.png` — SOC documentation page including the official Analyst Interfaces architecture diagram (SOC, Kibana, InfluxDB, Fleet, Playbook, CyberChef, Navigator).
- `screenshots/security-onion/05_security_onion_hunt.png` — Documentation detailing the Hunt interface and how it differs from Dashboards.

---

## 5. Technical Analysis
- **Architecture:** Distributed Manager-Sensor-Search grid orchestrated by **SaltStack** and containerized services `[Documented by the vendor]` / `[Reported by an independent source]`.
  - **Node Types:** `Import`, `Evaluation`, `Standalone`, `Desktop`, and `Distributed Grid` (**Manager**, **Forward/Sensor**, **Search** nodes) `[Documented by the vendor]`.
- **Data Store & Pipelines:** **Elasticsearch** for indexed logs/alerts, **Redis** queues for ingestion buffering, local disk PCAP ring buffers on sensors, and **InfluxDB** for telemetry metrics `[Documented by the vendor]` / `[Reported by an independent source]`.
- **Deployment Model:** Bare-metal/VM ISO installer, Cloud images (AWS, Azure, GCP), and air-gapped installation `[Documented by the vendor]`.
- **Integration Mechanisms:** Elastic Beats/Agent, Syslog, Suricata/Sigma/YARA rules, and Elasticsearch APIs `[Documented by the vendor]`.

---

## 6. Commercial Analysis
- **Free Edition:** Security Onion 2.4 (ELv2) is free for internal organizational use `[Documented by the vendor]`.
- **Paid Edition:** **Security Onion Pro** (enterprise support, additional enterprise features) plus commercial training and hardware appliances `[Documented by the vendor]`.
- **Licensing Restrictions:** ELv2 prohibits offering Security Onion as a managed service or SaaS to third parties `[Documented by the vendor]`.

---

## 7. Testing Results
- **What Was Tested:** Browser-based inspection of `securityonionsolutions.com` and `docs.securityonion.net/en/2.4/` (Architecture, SOC, Hunt).
- **Expected vs. Actual Behaviour:** All 5 pages loaded cleanly (HTTP 200), revealing full module navigation, node topology specs, and analyst workflow diagrams.
- **Limitations:** No local VM/ISO installation was performed (requires approval and dedicated VM resources); live SOC triage and PCAP pivoting are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Unified Analyst Pivot Workflow:** Alert -> Hunt -> Case -> Raw Artifact (PCAP/Log) -> Decoder (CyberChef) in one interface is a gold-standard SOC UX pattern.
  - **Hunt vs. Dashboards Separation:** Providing a dedicated multi-field aggregation view for active hunting alongside high-level overview dashboards.
  - **Offline/Import Mode:** Supporting forensic PCAP/EVTX import without full cluster deployment.
- **Build vs. Integrate:**
  - **Integrate:** Sentinel should ingest alerts/logs from Security Onion (or Elasticsearch) rather than rebuilding a Suricata/Zeek/PCAP NSM stack.
