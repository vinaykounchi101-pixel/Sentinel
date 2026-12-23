# PHASE 1 — PREVIOUS RESEARCH AUDIT (`RESEARCH_AUDIT.md`)

**Audit Date:** 2026-12-21  
**Audited Directory:** `SENTINEL_COMPETITOR_RESEARCH/` (original files preserved untouched)  
**Original Archive:** `SENTINEL_COMPETITOR_RESEARCH.zip` (88 files, 11,035,789 bytes)  
**Auditor Role:** Independent Senior Cybersecurity Research & QA Auditor  

---

## 1. Executive Audit Verdict

The previous research package is **structurally complete** (all 17 products present, 14 root/tracking documents, 17 product dossiers, 57 non-empty PNG screenshots, zero duplicates, valid ZIP) and **transparently avoids fabricating local installations or paid-account tests**.

However, **evidence depth is heavily skewed toward documentation and marketing pages rather than actual hands-on security testing**:
- **0 of 17** products achieved **Level 4 (Local Testing)** or **Level 5 (Security Functionality Testing)**.
- Only **1 product** (**Semgrep**) achieved genuine **Level 3 (Functional Testing)** in a public web playground (`Run` button clicked, rule executed in 0.6s, 2 matches returned).
- Only **2 additional products** (**Wazuh CTI Explorer**, **Shodan Public Search**) accessed real, unauthenticated product search interfaces (**Level 2 / partial Level 3** — direct URL load without clicking filters, pagination, or detail views).
- **1 product** (**Nuclei / ProjectDiscovery Cloud**) showed an unauthenticated preview of the real SaaS UI (**Level 2**).
- **1 product** (**OpenCTI**) showed only a login gate (**BLOCKED BY AUTHENTICATION**).
- **1 product** (**Censys**) was blocked on its search portal (`403 Forbidden`), with only homepage and docs captured (**Level 1**).
- **11 products** have **zero live application screenshots** — only marketing, documentation, or GitHub repository pages (**Level 1**).
- **All Playwright browser sessions ran in `headless=True` mode** (invisible to the project owner's desktop).

---

## 2. Per-Product Evidence Level Audit (17 Products)

| # | Product | Previous Claim | Audited Evidence Level | Actual Interface Accessed? | Real Product UI Screenshots | Findings / Audit Notes |
|---|---|---|---|---|---|---|
| 1 | **Wazuh** | "Hands-on tested (CTI Explorer)" | **Level 2 (CTI Portal)** / **Level 1 (SIEM/XDR)** | Partial (`cti.wazuh.com/vulnerabilities/cves`) | `05_wazuh_cti_explorer.png` (live public CVE portal) | **Overstated claim found:** `03_HANDS_ON_TEST_RESULTS.md` described dropdowns as "working dropdowns," but `pw_research.py` never clicked or interacted with any filter on `cti.wazuh.com`. Actual Wazuh Agent/Server/Dashboard was NOT tested. |
| 2 | **Security Onion** | Documented only | **Level 1** | No | None (5 docs/marketing/diagram pages) | Accurate status. `04_security_onion_soc_ui.png` shows an embedded documentation architecture diagram, not a live SOC console. |
| 3 | **Rapid7** | Documented only | **Level 1** (`INACCESSIBLE WITHOUT PAYMENT`) | No (sales-gated) | None (4 marketing/docs pages) | Accurate status. Note silent redirects: `docs.rapid7.com` → `documentation.rapid7.com/home/home.htm`; `/products/insight-platform/` → `/platform/`. |
| 4 | **Burp Suite** | Documented only | **Level 1** | No | None (3 marketing/docs pages; `03_burp_pro_features.png` contains vendor-embedded UI mockup graphics) | Accurate status. Free Community Edition was not installed or tested locally. |
| 5 | **OWASP ZAP** | Documented only | **Level 1** | No | None (3 website/docs pages) | Accurate status. Open-source Docker/Desktop tool was not installed or tested locally. |
| 6 | **Invicti** | Documented only | **Level 1** (`INACCESSIBLE WITHOUT PAYMENT`) | No (login-gated) | None (`02_invicti_platform_overview.png` is a marketing hero with video button) | Accurate status. Two earlier 404 URLs were properly removed and replaced; however, `/platform-overview` and `/product/dast` are marketing pages only. |
| 7 | **Nuclei** | "Observed in official demo" | **Level 2 (PDCP UI preview)** / **Level 1 (CLI)** | Yes (`cloud.projectdiscovery.io` unauthenticated preview) | `02_projectdiscovery_cloud.png` (live SaaS layout) | Accurate observation. Open-source Nuclei CLI was NOT installed or tested. Docs redirected `/tools/nuclei/overview` → `/opensource/nuclei/overview`. |
| 8 | **Nessus** | Documented only | **Level 1** | No | None (3 marketing/docs pages; `02_nessus_docs.png` has a large cookie popup covering the lower-left sidebar) | Accurate status. Essentials (free for 5 IPs) was not tested. |
| 9 | **OpenVAS** | Documented only | **Level 1** | No | None (3 website/docs pages) | Accurate status. Open-source GVM/Greenbone was not deployed locally. |
| 10 | **Qualys VMDR** | Documented only | **Level 1** (`INACCESSIBLE WITHOUT PAYMENT`) | No | None (`02_qualys_docs.png` has Cookiebot overlay; **`03_qualys_trurisk.png` is mislabeled**) | **Misleading capture found:** `https://www.qualys.com/apps/vulnerability-management-detection-response/trurisk/` silently redirected to `https://www.qualys.com/subscriptions/smb` ("Qualys Cybersecurity for SMBs: Tailored Protection"), NOT a TruRisk overview page. Also `docs.qualys.com` failed TLS CN validation (`ERR_CERT_COMMON_NAME_INVALID`). |
| 11 | **OpenCTI** | "Observed in official demo" | **Level 1** (`BLOCKED BY AUTHENTICATION`) | Login gate only (`demo.opencti.io/dashboard`) | `03_opencti_demo.png` (login screen) | Accurate that login was not bypassed, but "Observed in official demo" should be downgraded to `BLOCKED BY AUTHENTICATION` since no internal dashboard was seen. |
| 12 | **MISP** | Documented only | **Level 1** | No | None (3 website/docs/GitHub pages) | Accurate status. Open-source MISP was not deployed locally. |
| 13 | **Shodan** | "Hands-on tested" | **Level 2 / Partial Level 3** | Yes (`shodan.io/search?query=apache`) | `02_shodan_public_search.png` (live search results) | Query was executed via URL parameter and live results (13,424,407) rendered. However, no facets, map/report tabs, or host detail pages were clicked, and no API testing occurred. |
| 14 | **Censys** | Documented only | **Level 1** | Blocked (`403 Forbidden` on `search.censys.io`) | `02_censys_search.png` (403 error page) | Accurate status. No bypass attempted. |
| 15 | **Nmap** | Documented only | **Level 1** | No | None (3 website/docs pages; `03_zenmap_gui.png` embeds tiny vendor thumbnails of Zenmap) | Accurate status. Open-source/NPSL Nmap was not installed or run locally. |
| 16 | **Semgrep** | "Hands-on tested" | **Level 3 (Public Playground)** / **Level 1 (CLI/Pro)** | Yes (`semgrep.dev/playground/new`) | `03_semgrep_playground.png`, `04_semgrep_playground_run.png` | **Genuine functional test:** `pw_research.py` clicked `Run`, executing `Semgrep v1.190.0` in `0.6s`, producing `Valid rule | 2 matches` (Lines 1 and 4). Only the default rule was run; custom rule creation, taint mode, and local CLI scanning were NOT tested. |
| 17 | **Trivy** | Documented only | **Level 1** | No | None (3 website/docs/GitHub pages) | Accurate status. Open-source Trivy CLI was not installed or tested locally. |

---

## 3. Unsupported, Overstated, or Inaccurate Claims Identified

1. **`03_HANDS_ON_TEST_RESULTS.md` — Wazuh CTI Dropdowns:** Claimed *"working dropdowns for Min CVSS Score..."*. **Audit Finding:** The Playwright script (`batch1_extra.json`) had **no `clicks`** configured for `cti.wazuh.com`. Only page render/presence of dropdown elements was observed, not interactive filtering.
2. **`products/10_QUALYS_VMDR.md` — Mislabelled Screenshot:** Described `screenshots/qualys/03_qualys_trurisk.png` as *"Qualys VMDR TruRisk overview page"*. **Audit Finding:** In `batch3_out.json`, `final_url` is `https://www.qualys.com/subscriptions/smb` with title *"Qualys Cybersecurity for SMBs: Tailored Protection"*.
3. **`01_COMPETITOR_INVENTORY.md` & `RESEARCH_PROGRESS.md` — OpenCTI Demo Classification:** Categorized as *"Observed in official demo"*. **Audit Finding:** Only the login screen (`demo.opencti.io/dashboard`) was captured. Should be labeled `BLOCKED BY AUTHENTICATION`.
4. **Inconsistent Redirect Tracking:** 12 of the URLs visited redirected to different canonical URLs (e.g., `docs.rapid7.com` → `documentation.rapid7.com/home/home.htm`, `semgrep.dev/playground` → `/playground/new`, `docs.opencti.io/latest/` → `filigran.io/docs/opencti/`). `RESEARCH_SOURCES.md` listed the requested URLs rather than the resolved canonical `final_url`s.
5. **Pricing & Licensing Verification Gaps:** Several specific pricing figures (e.g., Rapid7 InsightVM `$1.62/asset/mo`, InsightIDR `$2,100+/mo`, Nessus Pro `$4,790/yr`, Expert `$6,790/yr`, Invicti `$7k–$100k+/yr`, Shodan tiers `$49` / `$69` / `$359` / `$1,099`, Semgrep Team `$30–$40/dev/mo`) and deep architectural details were sourced via `search_web` summaries (including third-party review/comparison sites like G2, Vendr, AppSecSanta, UnderDefense, CheckThat) rather than direct primary vendor pricing pages captured via Playwright. They must be tagged as `REPORTED BY INDEPENDENT SOURCE` or re-verified directly against official vendor pricing/license files before final architectural/budget decisions.
6. **Screenshot Hygiene Issues:**
   - `screenshots/nessus/02_nessus_docs.png` has a prominent cookie/tracking popup obscuring navigation and content.
   - `screenshots/qualys/02_qualys_docs.png` and `03_qualys_trurisk.png` have a large Cookiebot banner covering the bottom viewport.
   - Most screenshots (`48+` of `57`) are **marketing, documentation, GitHub, error, or login pages**, not actual operating software interfaces.

---

## 4. Playwright Scripts & Execution Logs Inspected

All scratch files were located and audited in:
`C:\Users\Vinay\.gemini\antigravity\brain\dbccbb09-ee2a-458f-a3e4-b45c7e54154e\scratch\`
- Script: `pw_research.py` (67 lines)
- Config JSONs: `batch1.json`, `batch1_extra.json`, `batch2.json`, `batch3.json`, `batch4.json`, `batch5.json`, `invicti_fix.json`, `qualys_fix.json`, `semgrep_run.json`
- Output JSONs: Corresponding `*_out.json` files (note: `batch1_out.json` and `batch1_extra_out.json` were encoded as UTF-16LE via PowerShell `>`; subsequent batches were clean UTF-8).
- **Key Observation:** `pw_research.py` launched Chromium with `headless=True` (no visible browser window on the owner's desktop) and only performed a single click action across the entire 5-batch run (`button:has-text('Run')` on `semgrep.dev/playground`). *(A deeper Phase 2 audit of Playwright execution is deferred until Phase 2 is approved.)*

---

## 5. Evaluation of Previous Recommendations

- **Directionally Sound (Retain as Hypotheses):** Building Sentinel's web UI/asset graph/triage layer around permissive open-source engines (**Nuclei** MIT, **Trivy** Apache 2.0, **OWASP ZAP** Apache 2.0) and isolating copyleft/restricted tools (**Nmap** NPSL, **MISP** AGPLv3, **Security Onion** ELv2) is technically reasonable and prudent.
- **Not Yet Empirically Validated:** Because **0** open-source scanners were actually installed and run locally, claims about resource consumption, real-world false-positive rates, scan latency, SARIF/JSON normalization quirks, and API ergonomics are **unverified** and must be validated in Phase 4 before committing to Sentinel's architecture.

---

## 6. Recommended Corrective Actions

1. **Correct Labeling & Evidence Levels** in final Phase 7 consolidation:
   - Downgrade **Wazuh CTI** from "tested dropdowns" to "public CVE listing rendered (Level 2)".
   - Re-label **OpenCTI** as `BLOCKED BY AUTHENTICATION`.
   - Replace or re-label `qualys/03_qualys_trurisk.png` (it shows the SMB subscription page, not TruRisk).
   - Record resolved `final_url`s in `RESEARCH_SOURCES.md`.
2. **Proceed to Phase 2 (Playwright & Browser Execution Audit)** upon owner approval to document the headless execution setup and establish visible/interactive browser standards.
3. **Prioritize Local Hands-On Testing (Phase 3 → Phase 4)** of genuinely open-source tools in priority order:
   - Batch 1: **OWASP ZAP**, **Nuclei**
   - Batch 2: **Trivy**, **Semgrep**
   - Batch 3: **Nmap**, **OpenVAS / Greenbone CE**
   - Batch 4: **Wazuh**, **MISP**, **OpenCTI**
   - Batch 5: **Security Onion** (only if hardware allows)
4. **Re-verify Primary Sources** for pricing/licensing directly from official vendor `LICENSE` files and pricing pages in Phase 5/6.

---

**Phase 1 Status:** Complete. Original research preserved untouched.  
**Next Step:** **STOPPED awaiting review and approval to proceed to Phase 2 — Playwright and Browser Execution Audit.**
