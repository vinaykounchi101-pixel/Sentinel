# 10 — Qualys VMDR

**Research Date:** 2026-12-21  
**Batch:** 3 — Network Security and Vulnerability Assessment  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Qualys VMDR (Vulnerability Management, Detection, and Response) with TruRisk™ `[Documented by the vendor]`
- **Official Website:** https://www.qualys.com/apps/vulnerability-management-detection-response/
- **Documentation:** https://www.qualys.com/documentation/
- **Product Category:** Commercial Cloud-Native Vulnerability Management & Risk Prioritization Platform `[Documented by the vendor]`
- **Vendor / Maintainer:** Qualys, Inc. `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Proprietary Commercial SaaS `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** Continuous, cloud-native asset discovery, vulnerability assessment, risk-based prioritization (`TruRisk`), and integrated patch/remediation orchestration `[Documented by the vendor]`.
- **Problems It Solves:** Replaces periodic point-in-time network scans with continuous Cloud Agent telemetry + internal scanner appliances, prioritizing the ~5% of CVEs that pose real business risk `[Reported by an independent source]`.
- **Intended Audience:** Mid-market to global enterprise security and IT operations teams `[Documented by the vendor]`.
- **Primary Specialization:** Large-scale hybrid asset inventory, continuous CVE detection, and threat-contextualized risk scoring (`TruRisk` / `QDS`) `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Multi-Sensor Telemetry:** Combines **Qualys Cloud Agent** (endpoints/servers/containers), **Scanner Appliances** (unmanaged/IoT/OT/internal IPs), **Passive Network Sensors**, and **Cloud Connectors** (AWS/Azure/GCP).
- **TruRisk™ & Qualys Detection Score (QDS):** Combines CVSS + real-world threat intel (CISA KEV, active exploits, malware) + asset criticality + compensating controls.
- **Qualys Query Language (QQL):** Fast `token:value` search syntax powering dynamic asset tagging, dashboards, and API filters.
- **Integrated Remediation (TruRisk FixIT / Patch Management):** Bridges detection to patch deployment (often add-on licensed).

### Important Limitations `[Reported by an independent source]`
- **Module Silos & Add-On Costs:** Capabilities like Patch Management, WAS (Web App Scanning), FIM, and EDR require separate module licenses or Qualys Units (QLU).
- **API Rate & Concurrency Caps:** Multi-tenant cloud APIs enforce rate limits (typically ~2,000 calls/hr per API type and ~10 concurrent connections) and require async report APIs for large exports.
- **Legacy-Feeling Multi-Module UI:** Navigating between older Qualys modules (VM, WAS, AssetView, VMDR) can feel fragmented.

---

## 4. Interface Analysis
- **Dashboard Structure:** Cloud SaaS portal featuring QQL search bar at top, customizable widget dashboards (TruRisk scorecards, KEV exposure, asset inventory), and dynamic tag trees `[Documented by the vendor]` / `[Reported by an independent source]`.
- **User Workflows:** Deploy Cloud Agents / Scanners -> Auto-tag assets via QQL -> Prioritize via TruRisk / QDS -> Export or trigger Patch/ITSM workflows `[Reported by an independent source]`.
- **Reporting:** Scheduled/async PDF, CSV, XML, and dashboard reports `[Reported by an independent source]`.

### Captured Screenshots
- `screenshots/qualys/01_qualys_vmdr_product.png` — Official Qualys VMDR product page.
- `screenshots/qualys/02_qualys_docs.png` — Qualys documentation portal (`qualys.com/documentation/`).
- `screenshots/qualys/03_qualys_trurisk.png` — Qualys VMDR TruRisk overview page.

---

## 5. Technical Analysis
- **Architecture:** Centralized multi-tenant **Qualys Cloud Platform** receiving outbound HTTPS (`443`) delta telemetry from **Cloud Agents** and active scan results from on-prem/virtual **Scanner Appliances** `[Reported by an independent source]`.
- **APIs:** REST/XML APIs (`/api/2.0/fo/...` and newer JSON APIs) supporting QQL filtering and asynchronous report generation `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** None (sales-gated trials; SMB packages advertised via `Try It Now` lead forms).
- **Paid Edition:** Annual per-asset / **Qualys Unit (QLU)** subscriptions with separate add-on licensing for WAS, Patch Management, FIM, and EDR `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `qualys.com` VMDR, TruRisk, and Documentation pages (`docs.qualys.com` had an SSL CN mismatch, so `qualys.com/documentation/` was used).
- **Limitations:** Live Qualys Cloud Platform requires commercial tenant credentials; dashboards, QQL, and scanning are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **TruRisk / Multi-Factor Risk Scoring:** Never rank vulnerabilities by CVSS alone—combine CVSS + KEV/exploitability + asset criticality + compensating controls.
  - **QQL (Structured Search Language):** A clean `field:value` query bar across all findings and assets is a huge productivity multiplier.
- **Build vs. Integrate:**
  - **Build (Concept in Sentinel):** Sentinel should build a TruRisk-like composite risk scoring engine and a QQL-like unified query bar across all security domains.
