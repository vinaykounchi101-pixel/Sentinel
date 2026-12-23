# 08 — Tenable Nessus

**Research Date:** 2026-12-21  
**Batch:** 3 — Network Security and Vulnerability Assessment  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Tenable Nessus (v10.12.x — Essentials, Professional, Expert) `[Documented by the vendor]`
- **Official Website:** https://www.tenable.com/products/nessus
- **Documentation:** https://docs.tenable.com/nessus/
- **Product Category:** Network Vulnerability Scanner `[Documented by the vendor]`
- **Vendor / Maintainer:** Tenable, Inc. `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Proprietary Commercial (Nessus Essentials is freeware for up to 5 IPs; Pro & Expert are paid subscriptions) `[Documented by the vendor]` / `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** High-accuracy point-in-time vulnerability, configuration, and compliance scanner for networks, servers, and endpoints `[Documented by the vendor]`.
- **Problems It Solves:** Automates discovery of missing patches, CVEs, weak credentials, and CIS/DISA STIG misconfigurations across heterogeneous IT infrastructure `[Reported by an independent source]`.
- **Intended Audience:** Penetration testers, security consultants, IT administrators, and vulnerability assessment teams `[Reported by an independent source]`.
- **Primary Specialization:** NASL-plugin-driven network/host vulnerability assessment and compliance auditing `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Host & Port Discovery:** TCP/UDP port sweeping and service fingerprinting.
- **Credentialed & Uncredentialed Scanning:** Local patch/package inspection via SSH/WinRM/SMB or remote banner/exploit checks.
- **NASL Plugin Library:** Tens of thousands of plugins written in Nessus Attack Scripting Language (NASL), updated continuously by Tenable Research.
- **Compliance & Configuration Audits:** Pre-built templates for CIS benchmarks, DISA STIGs, PCI DSS, HIPAA.
- **Nessus Expert Additions:** Built-in Web Application Scanning (WAS, up to 5 concurrent domains) and External Attack Surface Discovery (EASM) `[Reported by an independent source]`.

### Important Limitations `[Reported by an independent source]`
- **Essentials 5-IP Cap:** Free tier is strictly limited to 5 IPs and non-commercial use.
- **Standalone Instance Siloing:** Standalone Nessus Pro/Expert lacks native multi-scanner centralized aggregation (requires Tenable Security Center or Tenable Vulnerability Management).
- **Proprietary NASL Ecosystem:** Cannot freely author/share open community plugins in the same frictionless way as Nuclei YAML templates.

---

## 4. Interface Analysis
- **Dashboard Structure:** Local HTTPS web console (default port `8834`) with `Scans`, `Policies`, `Plugin Rules`, `Settings`, and `Resources` `[Reported by an independent source]`.
- **User Workflows:** Create Scan -> Choose Policy Template (Basic Network Scan, Advanced Scan, Malware Scan, Web App Scan in Expert) -> Configure Targets & Credentials -> Launch -> Triage findings grouped by host/plugin/CVSS/VPR `[Documented by the vendor]`.
- **Reporting:** Exports HTML, PDF, CSV, and `.nessus` (XML) files `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/nessus/01_nessus_product.png` — Official Tenable Nessus product page.
- `screenshots/nessus/02_nessus_docs.png` — Tenable Nessus 10.12.x official documentation portal.
- `screenshots/nessus/03_nessus_essentials.png` — Nessus Essentials free edition page.

---

## 5. Technical Analysis
- **Architecture:** Client-server daemon (`nessusd`) executing C-like **NASL** plugins, paired with a local web server (`8834`) and REST API (`X-ApiKeys` header) `[Reported by an independent source]`.
- **Deployment Model:** Local OS packages (Windows, macOS, Linux), Docker, or cloud marketplace images `[Documented by the vendor]`.
- **APIs:** Built-in REST API (`8834`) for scan creation, launch, status polling, and export (hardware-bound concurrency) `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** **Nessus Essentials** ($0, capped at 5 IPs, non-commercial) `[Reported by an independent source]`.
- **Paid Editions:** **Nessus Professional** (~$4,790/yr, unlimited IPs) and **Nessus Expert** (~$6,790/yr, adds WAS + EASM) `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `tenable.com/products/nessus`, `nessus-essentials`, and `docs.tenable.com/nessus/`.
- **Limitations:** Local installation was not performed; live scanning and `8834` Web UI are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Pre-built Scan Policy Templates:** Guided wizard templates (Basic Network, Credentialed Patch Audit, Compliance) make complex scanning approachable.
  - **`.nessus` XML Export Standard:** Widely supported interchange format across pentest tools.
- **Build vs. Integrate:**
  - **Optional Import / Connector:** Sentinel should support importing `.nessus` XML reports for teams that already run Nessus, while using OpenVAS/Nuclei/Nmap for built-in open-source scanning.
