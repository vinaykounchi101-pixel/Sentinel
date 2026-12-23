# 05 — OWASP ZAP (Zed Attack Proxy)

**Research Date:** 2026-12-21  
**Batch:** 2 — Web Application Security  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** ZAP (Zed Attack Proxy, "ZAP by Checkmarx") `[Documented by the vendor]`
- **Official Website:** https://www.zaproxy.org/
- **Documentation:** https://www.zaproxy.org/docs/desktop/ and https://www.zaproxy.org/docs/api/
- **Product Category:** Open-Source Web Application Security Scanner (DAST & Intercepting Proxy) `[Documented by the vendor]`
- **Vendor / Maintainer:** ZAP Project (maintained by Checkmarx-sponsored core team & open-source community) `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Open Source — **Apache License 2.0** `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** Free, open-source web application vulnerability scanner and intercepting proxy usable both interactively (Desktop) and headlessly in CI/CD pipelines `[Documented by the vendor]`.
- **Problems It Solves:** Provides zero-cost DAST automation, passive/active scanning, and SPA crawling without per-user or per-app licensing fees `[Documented by the vendor]`.
- **Intended Audience:** Developers, QA engineers, DevSecOps pipelines, and penetration testers `[Documented by the vendor]`.
- **Primary Specialization:** Automated CI/CD DAST via Docker + Automation Framework + REST API `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **Intercepting Proxy & HUD (Heads Up Display):** Allows inspecting/modifying traffic directly in the browser via ZAP HUD overlay.
- **Traditional Spider & AJAX Spider:** Crawls standard HTML links and JS-heavy SPAs using headless browsers (Selenium/ChromeDriver).
- **Passive & Active Scanners:** Rule-based detection for OWASP Top 10 (XSS, SQLi, CSRF, security headers, cookie flags, TLS/SSL issues).
- **Automation Framework (AF):** Declarative YAML-driven scan pipelines (`passiveScan-config`, `spider`, `spiderAjax`, `activeScan`, `report`, and pass/fail tests).
- **Add-on Marketplace:** Dynamically installable extensions (OpenAPI/GraphQL/SOAP importers, OAST support, authentication scripts).

### Important Limitations `[Reported by an independent source]`
- **JVM Memory & Resource Overhead:** Running ZAP + headless Chromium in Docker requires careful `-Xmx` JVM heap tuning; large scans can OOM or exhaust container storage.
- **Embedded HSQLDB Bottleneck:** Session state stored in local HSQLDB can degrade on massive applications.
- **Container `localhost` Pitfall & Auth Fragility:** Complex multi-step OAuth/JWT flows require custom scripting and are brittle in headless CI runs.
- **Dated Desktop Swing UI:** Less polished than commercial tools like Burp Pro or modern web-native UIs.

---

## 4. Interface Analysis
- **Dashboard / UI:** Java Swing Desktop GUI (`Sites` tree, `Request/Response` workspace, bottom `History`/`Alerts`/`Active Scan` tabs) plus browser-overlay **HUD** `[Documented by the vendor]`.
- **Headless / API Mode:** `zap.sh -daemon` exposes a full REST API (`JSON`/`XML`/`HTML`) secured by an API key `[Documented by the vendor]`.
- **Reporting:** Built-in HTML, JSON, Markdown, XML, and SARIF report generation via `report` Automation Framework job `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/owasp-zap/01_zap_homepage.png` — Official `zaproxy.org` homepage.
- `screenshots/owasp-zap/02_zap_desktop_docs.png` — ZAP Desktop User Guide documentation.
- `screenshots/owasp-zap/03_zap_api_docs.png` — ZAP REST API reference documentation.

---

## 5. Technical Analysis
- **Architecture:** Modular Java/JVM core (derived from Paros Proxy) with dynamic add-on loader and embedded HSQLDB session database `[Reported by an independent source]`.
- **Deployment Models:** Desktop installer (Windows/macOS/Linux), headless daemon (`-daemon`), and official Docker images (`zaproxy/zap-stable`, `zaproxy/zap-weekly`) `[Documented by the vendor]`.
- **APIs & Integrations:** Full REST API, Python/Node/Java client libraries, GitHub Actions, GitLab CI, Jenkins, and YAML Automation Framework `[Documented by the vendor]`.

---

## 6. Commercial Analysis
- **Free Edition:** 100% free and open-source (Apache 2.0) with no feature paywalls `[Documented by the vendor]`.
- **Paid Edition:** None (Checkmarx sponsors development and offers separate commercial Checkmarx DAST/ASPM products).

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `zaproxy.org`, Desktop User Guide, and API Reference.
- **Limitations:** Local Docker/Desktop execution was not performed (not pre-installed); live DAST scanning is `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **YAML Automation Framework:** Declarative scan jobs + built-in pass/fail assertions (`alertFilter`, thresholds) are ideal for CI/CD.
  - **SARIF / JSON Standardized Output:** Clean integration into developer workflows.
- **Build vs. Integrate:**
  - **Hybrid / Integrate:** Sentinel can wrap ZAP's headless Docker/REST API (or Nuclei) as an optional DAST engine while providing a vastly superior web-native UI, AI triage, and unified finding correlation.
