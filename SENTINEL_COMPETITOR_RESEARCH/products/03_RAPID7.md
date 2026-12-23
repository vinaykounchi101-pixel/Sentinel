# 03 — Rapid7 (Insight / Command Platform)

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
- **Product Name:** Rapid7 Command Platform (formerly Insight Platform, encompassing **InsightVM / Exposure Command**, **InsightIDR**, **InsightAppSec**, **Surface Command**) `[Documented by the vendor]`
- **Official Website:** https://www.rapid7.com/
- **Documentation:** https://docs.rapid7.com/
- **Product Category:** Commercial Enterprise Cloud Security Platform (Exposure Management, SIEM/XDR, DAST, ASM) `[Documented by the vendor]`
- **Vendor / Maintainer:** Rapid7, Inc. `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Proprietary Commercial SaaS & Hybrid Software `[Documented by the vendor]`. (Rapid7 also sponsors open-source Metasploit, separate from the commercial Command Platform).

---

## 2. Purpose
- **Main Purpose:** Unified cloud-native security operations and exposure management platform combining attack surface visibility, vulnerability management, SIEM/XDR, and dynamic application testing `[Documented by the vendor]`.
- **Problems It Solves:** Connects external attack surface context (`Surface Command`) with internal vulnerability scanning (`InsightVM`), application security (`InsightAppSec`), and threat detection/response (`InsightIDR`) so teams prioritize reachable, exploitable risk `[Documented by the vendor]`.
- **Intended Audience:** Mid-market and enterprise security teams, SOCs, and vulnerability management programs `[Documented by the vendor]`.
- **Primary Specialization:** Risk-prioritized vulnerability management, cloud SIEM/UEBA, and managed detection and response (MDR) `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **InsightVM / Exposure Command:** Hybrid agent + network scan engine vulnerability assessment with live risk scoring and remediation tracking.
- **InsightIDR:** Cloud SIEM + UEBA + EDR via Insight Agent and on-prem Collectors, featuring out-of-the-box detections and attack-behavior analytics.
- **InsightAppSec:** Dynamic Application Security Testing (DAST) with "Universal Translator" for modern SPAs (React/Angular/Vue) and REST/GraphQL APIs `[Reported by an independent source]`.
- **Surface Command:** External Attack Surface Management (EASM) and asset correlation.
- **Adversary-Aware AI & Rapid7 Intelligence:** AI-assisted risk prioritization and threat intelligence enrichment `[Documented by the vendor]`.

### Secondary Features `[Documented by the vendor]`
- **InsightConnect:** SOAR workflow automation with hundreds of third-party plugins.
- **Cloud Security (InsightCloudSec):** CSPM/CNAPP for multi-cloud environments.

### Important Limitations `[Reported by an independent source]`
- **High Commercial Cost & Minimums:** Per-asset and per-application licensing with annual commitments (e.g., InsightIDR starting ~$2,100+/mo with 500-asset minimum; InsightAppSec ~$175/mo per app).
- **Rigid Custom SIEM Querying:** InsightIDR relies heavily on built-in behavioral detections and has less flexible low-level custom query/rule syntax than Splunk.
- **Authenticated DAST Maintenance:** Complex multi-step web auth flows in InsightAppSec can break when UI elements change.
- **API Rate Limits & Multi-Console Friction:** Rate limits apply to high-frequency log/scan polling, and large multi-console InsightVM setups require custom scripting.

---

## 4. Interface Analysis
- **Dashboard Structure:** Cloud-hosted **Command Platform** unifying Exposure Command, Detection & Response, and Application Security views `[Documented by the vendor]`.
- **Navigation:** Product-module switcher across Attack Surface, Vulnerability Management, SIEM/IDR, AppSec, and Automation `[Documented by the vendor]`.
- **User Workflows:**
  - *Exposure Management:* Deploy Insight Agents / Scan Engines -> Correlate internal CVEs with Surface Command external reachability -> Assign remediation tickets.
  - *AppSec:* Configure app URL + auth -> Run cloud or local Scan Engine -> Review validated findings -> Trigger CI/CD build gates via REST API.
- **Result Presentation & Reporting:** Executive risk scorecards, asset-centric vulnerability views, compliance reports, and attack timelines `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/rapid7/01_rapid7_homepage.png` — Official Rapid7 homepage.
- `screenshots/rapid7/02_rapid7_docs.png` — Rapid7 centralized documentation hub (`docs.rapid7.com`).
- `screenshots/rapid7/03_rapid7_insight_platform.png` — Rapid7 Command Platform product overview page.
- `screenshots/rapid7/04_rapid7_insightvm.png` — InsightVM / Exposure Command product page explaining how vulnerability scanning connects with attack surface context.

---

## 5. Technical Analysis
- **Architecture:** Hybrid SaaS Control Plane + Distributed Local Collectors/Engines `[Documented by the vendor]` / `[Reported by an independent source]`:
  - **Cloud Control Plane:** Hosts the Command Platform UI, log indexing/UEBA (InsightIDR), and exposure correlation.
  - **Insight Agent:** Lightweight endpoint agent shared across InsightVM and InsightIDR.
  - **On-Premises Scan Engines & Collectors:** Deployed behind corporate firewalls to scan internal networks/apps and forward normalized telemetry to the cloud.
- **Deployment Model:** Multi-tenant SaaS with optional on-prem Security Console (InsightVM) and local Scan Engines/Collectors `[Reported by an independent source]`.
- **APIs & Integrations:** RESTful APIs per module (`InsightVM`, `InsightIDR`, `InsightAppSec`, `Command Platform`), CI/CD plugins (GitHub Actions, GitLab, Jenkins), and SOAR (`InsightConnect`) `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** None for the Command/Insight Platform (gated behind sales-assisted demos/trials).
- **Paid Edition:** Modular/tiered annual SaaS subscriptions `[Reported by an independent source]`:
  - **InsightVM:** Per active asset (starting ~$1.62/asset/month, often ~$15k/yr entry packages).
  - **InsightIDR:** Per asset/endpoint (starting ~$2,100+/month, 500-asset minimum).
  - **InsightAppSec:** Per application (starting ~$175/month per app).
- **Licensing Enforcement:** Exceeding licensed active-asset counts triggers enforcement requiring stale asset purging or tier upgrades `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser-based inspection of `rapid7.com`, `docs.rapid7.com`, Command Platform, and InsightVM pages via Playwright.
- **Expected vs. Actual Behaviour:** All 4 public pages returned HTTP 200. Live product UI is gated behind commercial login/sales demo (`Request Demo`), which was not requested or bypassed.
- **Limitations:** Actual InsightVM/InsightIDR/InsightAppSec dashboards, scan execution, and reporting UIs are `[Not verified]` due to commercial paywall.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Unified Agent + Exposure Correlation:** Combining "inside scan" (agent/network CVEs) with "outside view" (external attack surface reachability) to prioritize what attackers can actually chain.
  - **Local Scan Engine + Cloud Control Plane:** Allowing a SaaS/central UI to orchestrate scanners running inside private networks.
- **Build vs. Integrate:**
  - **Exclude / Optional Enterprise Connector:** Sentinel should not replicate Rapid7's closed commercial model, and only consider read-only API ingestion for enterprise customers migrating from or coexisting with Rapid7.
- **Competitive Opportunity for Sentinel:** Deliver Rapid7-style cross-domain correlation (Web + Network + Cloud + AI prioritization) at an accessible open-source/transparent cost without 500-asset minimums or rigid per-app pricing.
