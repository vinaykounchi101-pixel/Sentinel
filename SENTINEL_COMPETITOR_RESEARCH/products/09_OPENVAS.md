# 09 — OpenVAS / Greenbone Vulnerability Management (GVM)

**Research Date:** 2026-12-21  
**Batch:** 3 — Network Security and Vulnerability Assessment  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** OpenVAS / Greenbone Vulnerability Management (GVM / GOS 24.10) `[Documented by the vendor]`
- **Official Website:** https://www.openvas.org/
- **Documentation:** https://docs.greenbone.net/GSM-Manual/gos-24.10/en/index.html and https://greenbone.github.io/docs/latest/
- **Product Category:** Open-Source Network Vulnerability Assessment System `[Documented by the vendor]`
- **Vendor / Maintainer:** Greenbone AG & open-source community `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Open Source (**GPLv2+** for core GVM/OpenVAS components) with **Greenbone Community Feed** (free) and commercial **Greenbone Enterprise Feed / Appliances** `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Comprehensive open-source network vulnerability scanner and management framework `[Documented by the vendor]`.
- **Problems It Solves:** Delivers enterprise-style credentialed/uncredentialed CVE scanning, scan scheduling, asset tracking, and override management without per-IP commercial fees `[Reported by an independent source]`.
- **Intended Audience:** Security teams, sysadmins, and organizations needing an open-source Nessus alternative `[Reported by an independent source]`.
- **Primary Specialization:** Full-featured network vulnerability management powered by NASL Network Vulnerability Tests (NVTs) `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **OpenVAS Scanner (`openvas-scanner` / `openvasd`):** Executes tens of thousands of NASL NVTs against target hosts.
- **Asset & Task Management (`gvmd`):** Target definitions, port lists, credentials (SSH/SMB/SNMP), scan schedules, alerts, and false-positive overrides/notes.
- **Greenbone Security Assistant (`GSA`):** React-based web UI for scan orchestration, vulnerability triage, and SecInfo browsing (CVEs, CPEs, NVTs, CERT advisories).
- **Greenbone Management Protocol (`GMP`):** XML-based API for programmatic automation (`gvm-tools` / `python-gvm`).

### Important Limitations `[Reported by an independent source]`
- **Multi-Daemon Operational Complexity:** Requires coordinating `gvmd`, `gsad`, `ospd-openvas`, `openvas-scanner`, `Redis`, and `PostgreSQL`, making troubleshooting harder than single-binary scanners.
- **Heavy Feed Sync Delays:** Initial sync of NVT, SCAP, and CERT feeds can take hours before scans can run.
- **High Resource Footprint:** Large concurrent scans + PostgreSQL state storage demand substantial CPU, RAM, and disk IOPS.
- **Community vs. Enterprise Feed Gap:** Zero-day/enterprise-specific checks and SLAs require the paid Greenbone Enterprise Feed.

---

## 4. Interface Analysis
- **Dashboard Structure:** **GSA (Greenbone Security Assistant)** React SPA served by `gsad`, featuring top-level menus for `Dashboards`, `Scans` (Tasks, Reports, Results, Vulnerabilities, Notes, Overrides), `Assets`, `SecInfo`, and `Configuration` `[Documented by the vendor]` / `[Reported by an independent source]`.
- **User Workflows:** Create Target + Port List -> Create Task -> Start Scan -> Monitor progress -> Review Report (filterable by QoD [Quality of Detection] and Severity) -> Create Overrides for accepted risks `[Documented by the vendor]`.
- **Reporting:** Exports PDF, XML, CSV, and ITG formats `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/openvas/01_openvas_homepage.png` — Official `openvas.org` homepage.
- `screenshots/openvas/02_greenbone_docs.png` — Official OPENVAS SCAN GOS 24.10.12 User Manual.
- `screenshots/openvas/03_greenbone_community_docs.png` — Greenbone Community Documentation portal.

---

## 5. Technical Analysis
- **Architecture:** Multi-tier service-oriented architecture `[Reported by an independent source]`:
  - `GSA` (React Web UI) <-> `gsad` (HTTP/S) <-> `GMP` (XML) <-> `gvmd` (Central Daemon + **PostgreSQL** DB) <-> `OSP` (Unix Socket) <-> `ospd-openvas` (Python wrapper) <-> `OpenVAS Scanner` (C/NASL) + `Redis` cache.
- **Deployment Models:** Greenbone Community Containers (Docker Compose), Linux source/packages, or Greenbone Security Manager (GSM) virtual/hardware appliances `[Documented by the vendor]`.
- **APIs:** `GMP` (XML over Unix socket/TLS) via `python-gvm` and `gvm-tools` `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** OpenVAS / Greenbone Community Edition + Community Feed ($0, GPL) `[Reported by an independent source]`.
- **Paid Edition:** Greenbone Security Manager (GSM) appliances & **Greenbone Enterprise Feed** (commercial subscription) `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `openvas.org`, `docs.greenbone.net` (GOS 24.10.12 manual), and `greenbone.github.io/docs/latest/`.
- **Limitations:** Local Docker/GVM stack was not deployed; live scanning and GSA UI are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Quality of Detection (QoD) Metric:** Scoring each finding by detection reliability (e.g., 100% authenticated package check vs. 30% banner guess) helps analysts filter noise.
  - **Notes & Overrides System:** Allowing analysts to annotate or adjust severity with expiration dates.
- **Build vs. Integrate:**
  - **INTEGRATE (Optional Network Scanner):** Sentinel can integrate GVM via `python-gvm` / `GMP` as a heavy-duty network CVE engine, while shielding users from GVM's multi-daemon setup complexity.
