# PHASE 2 — PLAYWRIGHT AND BROWSER EXECUTION AUDIT (`PLAYWRIGHT_EXECUTION_AUDIT.md`)

**Audit Date:** 2026-12-21  
**Audited Script:** `C:\Users\Vinay\.gemini\antigravity\brain\dbccbb09-ee2a-458f-a3e4-b45c7e54154e\scratch\pw_research.py` (67 lines)  
**Audited Configs & Logs:** `batch1.json`–`batch5.json`, `batch1_extra.json`, `invicti_fix.json`, `qualys_fix.json`, `semgrep_run.json`, and matching `*_out.json` logs (61 total page visits; 57 PNG screenshots retained).

---

## 1. Environment & Browser Installation Audit

| Item | Audited Value | Audit Finding |
|---|---|---|
| **Python Playwright Package** | `1.66.1` (`...\Python312\Lib\site-packages\playwright\__init__.py`) | Expects bundled Chromium revision **`1260`**. |
| **Bundled `ms-playwright` Cache** | `%LOCALAPPDATA%\ms-playwright` contains `chromium-1259`, `chromium_headless_shell-1259`, `ffmpeg-1013`, `winldd-1007` | **Version mismatch:** Initial `p.chromium.launch(headless=True)` failed looking for `chromium_headless_shell-1260`. |
| **System Google Chrome** | `C:\Program Files\Google\Chrome\Application\chrome.exe` (**Exists**) | Used automatically via `channel="chrome"` fallback after `pw_research.py` was patched. |
| **System Microsoft Edge** | `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` (**Exists**) | Secondary fallback (`channel="msedge"`), not needed while Chrome launches. |
| **Node.js `npx playwright`** | Failed due to PowerShell script execution policy (`UnauthorizedAccess` on `D:\node\npx.ps1`) | All browser automation ran via **Python Playwright**, not Node. |

---

## 2. Launch Configuration, Context & Interaction Audit

### Launch Settings (`pw_research.py` lines 8–16)
```python
browser = p.chromium.launch(headless=True, channel="chrome")
context = browser.new_context(viewport={"width": 1440, "height": 900})
```
- **Browser Type:** Chromium (system Google Chrome via `channel="chrome"`).
- **Mode:** **`headless=True`** — **invisible**. No browser window was displayed on the project owner's desktop.
- **Execution Location:** Local Windows host running in the background via `run_command` (`BypassSandbox: true` for outbound network access). **Not** a remote container.
- **Browser Context:** Ephemeral, unauthenticated, single-viewport (`1440×900`). No persistent profile, no saved cookies/login state, no custom user-agent or stealth overrides (which likely contributed to `search.censys.io` returning `403 Forbidden`).
- **Navigation Strategy:** `page.goto(url, timeout=30000, wait_until="domcontentloaded")` followed by a fixed `wait_ms` (`2000` default; `3000`–`4000` on 5 dynamic pages). Did **not** wait for `networkidle`, dismiss cookie banners, or scroll.
- **Screenshot Capture:** `page.screenshot(path=shot, full_page=False)` — viewport-only above-the-fold PNGs.
- **Interaction Logic:** Only supported a `clicks` array with `except Exception: pass` (silently swallowed click errors without logging!). Across all **61** page visits:
  - **60 visits** performed **zero interactions** (pure page load + screenshot + `innerText`/link extraction).
  - **1 visit** (`semgrep_run.json`) clicked `button:has-text('Run')` on `https://semgrep.dev/playground`. The captured log (`semgrep_run_out.json`) confirms success: `Valid rule 2 matches Semgrep v1.190.0 · Ran in 0.6s`, `Line 1`, `Line 4`.
- **Encoding Issue in Early Logs:** `batch1_out.json` and `batch1_extra_out.json` were written via PowerShell `>` redirection (UTF-16LE with BOM). Subsequent runs passed an explicit output filename to Python and wrote clean UTF-8.

---

## 3. Summary Verdict on Previous Browser Execution

| Question | Answer | Evidence |
|---|---|---|
| Visible on the owner's desktop? | **NO** | `headless=True` in `pw_research.py`. |
| Running in headless mode? | **YES** | All 9 script invocations ran headless system Chrome. |
| Running in a remote environment? | **NO** | Executed locally on the Windows host with `BypassSandbox: true`. |
| Actually interacting with products? | **Minimally (1/17)** | Only `semgrep.dev/playground` clicked `Run`. |
| Merely retrieving pages & screenshots? | **YES (16/17)** | 60 of 61 page visits performed no UI actions. |

---

## 4. Errors & Failed Operations Recorded

| Log File | HTTP Status | Requested URL | Error / Outcome | Action Taken |
|---|---|---|---|---|
| Initial test (pre-patch) | N/A | N/A | `Executable doesn't exist at ...\chromium_headless_shell-1260\...` | Patched `pw_research.py` to use `channel="chrome"`. |
| `batch2_out.json` | **404** | `https://www.invicti.com/support/docs/` | Not Found | Replaced with `/platform-overview`. |
| `batch2_out.json` | **404** | `https://www.invicti.com/product/proof-based-scanning/` | Not Found | Replaced with `/product/dast`. |
| `batch3_out.json` | **None** | `https://docs.qualys.com/` | `net::ERR_CERT_COMMON_NAME_INVALID` | Replaced with `https://www.qualys.com/documentation/`. |
| `batch4_out.json` | **403** | `https://search.censys.io/` | `Access denied · Censys` | Kept error screenshot; did not bypass. |
| `batch3_out.json` | **200** (silent redirect) | `https://www.qualys.com/apps/vulnerability-management-detection-response/trurisk/` | Redirected to `https://www.qualys.com/subscriptions/smb` | **Flagged in Phase 1 audit** as mislabeled capture. |

*(No other HTTP errors or navigation timeouts occurred across the remaining 56 visits.)*

---

## 5. Product Access Classification Matrix (7-Step Scale)

| # | Product | 1. Official Site | 2. Docs | 3. Product UI | 4. Auth Completed | 5. Interactive Features | 6. Functional Test | 7. Security Function Executed |
|---|---|---|---|---|---|---|---|---|
| 1 | **Wazuh** | Yes | Yes | Partial (`cti.wazuh.com`) | No | No (dropdowns not clicked) | No | No |
| 2 | **Security Onion** | Yes | Yes | No | No | No | No | No |
| 3 | **Rapid7** | Yes | Yes | No (sales-gated) | No | No | No | No |
| 4 | **Burp Suite** | Yes | Yes | No | No | No | No | No |
| 5 | **OWASP ZAP** | Yes | Yes | No | No | No | No | No |
| 6 | **Invicti** | Yes | No (marketing only) | No (login-gated) | No | No | No | No |
| 7 | **Nuclei** | Yes (GitHub) | Yes | Partial (`cloud.projectdiscovery.io` preview) | No | No | No | No |
| 8 | **Nessus** | Yes | Yes | No | No | No | No | No |
| 9 | **OpenVAS** | Yes | Yes | No | No | No | No | No |
| 10 | **Qualys VMDR** | Yes | Yes | No (login-gated) | No | No | No | No |
| 11 | **OpenCTI** | Yes | Yes | Login gate only (`demo.opencti.io`) | No | No | No | No |
| 12 | **MISP** | Yes | Yes | No | No | No | No | No |
| 13 | **Shodan** | Yes | Yes | Yes (`shodan.io/search?query=apache`) | No | Partial (URL search query) | Partial (results rendered) | No |
| 14 | **Censys** | Yes | Yes | Blocked (`403 Forbidden`) | No | No | No | No |
| 15 | **Nmap** | Yes | Yes | No | No | No | No | No |
| 16 | **Semgrep** | Yes | Yes | Yes (`semgrep.dev/playground/new`) | No | Yes (clicked `Run`) | Yes (`v1.190.0`, 2 matches in `0.6s`) | Yes (default SAST pattern matched sample Python) |
| 17 | **Trivy** | Yes | Yes | No | No | No | No | No |

---

## 6. Requirements & Capabilities for Future Browser Testing

1. **Visible Headed Mode (`headless=False`):** Python Playwright (`1.66.1`) with system Chrome (`channel="chrome"`) **supports headed mode on Windows** when executed with `BypassSandbox: true` in an interactive desktop session. Future interactive sessions should use `headless=False, channel="chrome"` so the project owner can observe navigation and enter credentials directly whenever authentication is required.
2. **Strict Error Logging:** Remove `except Exception: pass` from future scripts; log every selector failure, timeout, redirect (`url != final_url`), and console/network error explicitly.
3. **Cookie/Banner Handling & Full-Page Evidence:** Capture clean UI states without cookie overlays where legitimate (`Reject all` / dismiss button), and use `full_page=True` for architecture/documentation diagrams when appropriate.
4. **No Headless-Only Claims:** Never state that a browser was visibly opened or interactively operated unless `headless=False` was used and verified interaction logs exist.

---

**Phase 2 Status:** Complete.  
**Next Step:** **STOPPED awaiting review and approval to proceed to Phase 3 — Open-Source Installation Planning.**
