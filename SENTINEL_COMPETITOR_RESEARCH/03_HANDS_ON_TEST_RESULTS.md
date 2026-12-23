# 03 — HANDS-ON TEST RESULTS

**Research Date:** 2026-12-21  

---

## 1. Testing Scope & Policy Compliance
Per Section 5 & Section 16 of the research brief:
- **No unapproved local software installation** was performed (`docker`, `nmap`, `nuclei`, `semgrep`, `trivy`, etc. were not installed).
- **No unauthorized accounts, paid subscriptions, or auth/WAF bypasses** were performed.
- Hands-on testing was therefore conducted against **legitimate, publicly accessible interactive product interfaces** using Playwright Chromium (`1440×900` viewport).

---

## 2. Executed Hands-On Tests

### Test 1: Wazuh CTI Vulnerability Explorer (`https://cti.wazuh.com/`)
- **Product:** Wazuh
- **Environment:** Public web application via Playwright Chromium
- **Objective:** Verify live CVE search, filtering controls, and data presentation in Wazuh's public CTI portal.
- **Procedure:** Navigated to `https://cti.wazuh.com/`, waited 3,000ms for hydration, inspected DOM text and controls, and captured `screenshots/wazuh/05_wazuh_cti_explorer.png`.
- **Expected Results:** Interactive CVE database with severity/score/OS filters.
- **Actual Results:** HTTP 200. Rendered **449,470 CVEs**, **192,926 Products**, and **19,911,031 Affected** records, with working dropdowns for `Min CVSS Score` (1–10), `Min CVSS Severity` (Low/Medium/High/Critical), `Date` (Last Week/Month/Year), `Order by`, and OS quick-filter pills (`Linux`, `MacOS`, `Windows`).
- **Conclusion:** `[Verified through hands-on testing]` — Clean, fast public CTI interface; agent/SIEM dashboard remains `[Not verified]`.

### Test 2: Shodan Public Search (`https://www.shodan.io/search?query=apache`)
- **Product:** Shodan
- **Environment:** Public Shodan web search via Playwright Chromium (unauthenticated)
- **Objective:** Verify live search execution, faceted aggregations, and banner presentation.
- **Procedure:** Navigated to `https://www.shodan.io/search?query=apache`, waited 3,000ms, captured `screenshots/shodan/02_shodan_public_search.png`.
- **Expected Results:** Live internet-wide banner results with country/port/org facets.
- **Actual Results:** HTTP 200. Returned **13,424,407** total results with live timestamps (`2026-12-21`), choropleth `Top Countries` map, `Top Ports` (`80`, `443`, `8080`, `5006`, `8081`), `Top Organizations`, view tabs (`View Report`, `Browse Images`, `View on Map`, `Advanced Search`), and raw HTTP response banners.
- **Limitations:** Pagination beyond page 1, `vuln:`/`tag:` filters, and REST API calls require paid/API credentials `[Not verified]`.
- **Conclusion:** `[Verified through hands-on testing]` — Faceted sidebar + raw banner cards are immediately actionable.

### Test 3: Semgrep Playground (`https://semgrep.dev/playground`)
- **Product:** Semgrep
- **Environment:** Public Semgrep Playground web IDE via Playwright Chromium (unauthenticated)
- **Objective:** Execute a live SAST rule against sample Python code and verify match output.
- **Procedure:** Navigated to `https://semgrep.dev/playground`, waited 4,000ms, clicked `button:has-text('Run')`, waited 4,000ms, and captured `screenshots/semgrep/03_semgrep_playground.png` and `04_semgrep_playground_run.png`.
- **Expected Results:** Rule engine runs in-browser/cloud and highlights matching lines in the `Test code` pane.
- **Actual Results:** HTTP 200. Executed `Semgrep v1.190.0` in **0.6s**, reporting `Valid rule | 2 matches` and highlighting `Line 1` and `Line 4` in the `Matches` panel for pattern `print("...")` while ignoring `print(not_a_string)` and commented lines.
- **Limitations:** Cross-file taint (`Semgrep Pro`) and local CLI repo scanning were not tested `[Not verified]`.
- **Conclusion:** `[Verified through hands-on testing]` — Instant rule-authoring feedback loop is a standout UX pattern.

---

## 3. Observed Official Demos & Blocked Access
- **ProjectDiscovery Cloud (`https://cloud.projectdiscovery.io/`):** `[Observed in an official demonstration]` — Unauthenticated preview rendered the full scan launcher (`"What do you want to scan?"`), sidebar navigation, and 9 cloud integration cards (`02_projectdiscovery_cloud.png`).
- **OpenCTI Demo (`https://demo.opencti.io/`):** `[Observed in an official demonstration]` — Rendered login gate requiring Filigran account creation (`03_opencti_demo.png`); internal graph workspace `[Not verified]`.
- **Censys Search (`https://search.censys.io/`):** Returned **HTTP 403 Forbidden** (`Access denied`) to headless Playwright (`02_censys_search.png`); not bypassed.

---

## 4. Untested Features Summary
Local CLI execution (`nmap`, `nuclei`, `semgrep`, `trivy`), local server/agent deployments (`Wazuh`, `Security Onion`, `OpenVAS`, `MISP`, `OWASP ZAP`, `Burp Suite`, `Nessus`), and commercial SaaS tenants (`Rapid7`, `Invicti`, `Qualys VMDR`) were **not** hands-on tested and are explicitly marked `[Not verified]` / `[Documented by the vendor]` / `[Reported by an independent source]` in all profiles.
