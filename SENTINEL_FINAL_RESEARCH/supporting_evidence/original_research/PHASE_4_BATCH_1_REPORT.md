# PHASE 4 — BATCH 1 REPORT: NUCLEI & OWASP ZAP

**Date:** 2026-12-21  
**Batch:** Phase 4, Batch 1 — Web Security (Local Hands-On Testing)  
**Evidence Level Achieved:** **Level 4 (Local Testing)** & **Level 5 (Passive Security Functionality Testing on Localhost)** for both **Nuclei** and **OWASP ZAP**.  
**Safety Compliance:** Strictly passive/non-intrusive checks against a benign local HTTP server (`http://127.0.0.1:18080`). **No active exploit scans, no public websites, no third-party targets, no administrator privileges, no paid accounts, and no Batch 2+ tools installed.**

---

## 1. Installation Details & Integrity Verification

| Field | Nuclei | OWASP ZAP |
|---|---|---|
| **Official Version** | `v3.11.1` (released `2026-08-08`) | `v2.17.1` (released `2026-11-29`) |
| **Download Source** | `https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip` | `https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Crossplatform.zip` |
| **Archive Size** | `46,067,128` bytes (~43.9 MB) | `304,366,443` bytes (~290.3 MB) |
| **SHA256 Checksum** | `bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2` (**MATCHED official `nuclei_3.11.1_checksums.txt`**) | `128968bed4afebc7bc4d6170d34d31927f69e2b52913b164450c8567eef7100e` (recorded) |
| **Install Location** | `D:\sentinel_lab\nuclei\nuclei.exe` | `D:\sentinel_lab\zap\ZAP_2.17.1\zap-2.17.1.jar` |
| **Config / Data / Home** | `D:\sentinel_lab\nuclei\config` (via env overrides), `templates\`, `reports\` | `D:\sentinel_lab\zap\home` (via `-dir`), `reports\` |
| **Runtime Dependency** | None (single static Go binary) | Existing `Java 21.0.11 LTS` (no new Java installed) |
| **Admin / UAC Required?** | **No** | **No** |

### Disk Space Before vs. After Installation
| Drive | Before | After | Delta |
|---|---|---|---|
| **`C:`** | `11.98 GB` free | `12.09 GB` free | **No bloat (`+0.11 GB` free)** |
| **`D:`** | `92.28 GB` free | `91.22 GB` free | **`-1.06 GB`** (`downloads`: 334.20 MB, `nuclei`: 138.71 MB, `zap`: 614.19 MB) |
| **`E:`** | `23.78 GB` free | `23.78 GB` free | `0.00 GB` |

*(Note: Initial `nuclei.exe -version` without env overrides printed default paths on `C:\Users\Vinay\AppData\...`; during actual testing we redirected `USERPROFILE`, `APPDATA`, and `LOCALAPPDATA` to `D:\sentinel_lab\nuclei\config` so all cache/config stayed on `D:`.)*

---

## 2. Controlled Localhost Test Environment

- **Target:** Benign local Python `HTTPServer` bound strictly to **`127.0.0.1:18080`** (`test_target_app.py`), automatically terminated right after the test run.
- **Routes:** `/` (HTML + debug comment), `/about`, `/login` (form without CSRF token), `/robots.txt`, `/api/info` (JSON with `Access-Control-Allow-Origin: *`).
- **Intentional Passive Misconfigurations:** Missing `CSP`, `X-Frame-Options`, `X-Content-Type-Options`; verbose `Server: SentinelTestApp/1.0 Python/3.12` and `X-Powered-By: DemoWeb/0.1`; `Set-Cookie: sentinel_demo_session=demo123456; Path=/` missing `HttpOnly`/`SameSite`/`Secure`; HTML comment `<!-- debug: internal_build=2026.12.21 env=local-lab -->`.

---

## 3. Test 1 — Nuclei `v3.11.1` (Passive Custom YAML Templates)

### Command Executed
```powershell
D:\sentinel_lab\nuclei\nuclei.exe -u http://127.0.0.1:18080 `
  -t D:\sentinel_lab\nuclei\templates -nc -duc -ni `
  -ud D:\sentinel_lab\nuclei\templates `
  -jsonl-export D:\sentinel_lab\nuclei\reports\nuclei_passive_localhost.jsonl -v
```
*(Templates used: `sentinel-passive-headers.yaml` and `sentinel-passive-cookie.yaml` — both strictly `GET /` passive checks.)*

### Performance & Results
- **Exit Code:** `0`
- **Wall Time:** **`0.21s`** (Internal scan duration: **`7.474ms`**)
- **Request Efficiency:** **Clustered 2 templates into 1 single HTTP request** (`Templates clustered: 2 (Reduced 1 Requests)`).
- **Confirmed Findings (4 matches):**
  1. `[low]` `sentinel-passive-cookie-flags:raw_cookie` — `Set-Cookie: sentinel_demo_session=demo123456; Path=/`
  2. `[info]` `sentinel-passive-headers-and-banner:missing-x-frame-options`
  3. `[info]` `sentinel-passive-headers-and-banner:missing-csp`
  4. `[info]` `sentinel-passive-headers-and-banner:verbose-server-banner` (`BaseHTTP/0.6 Python/3.12.10`, `SentinelTestApp/1.0 Python/3.12`, `DemoWeb/0.1`)
- **Evidence Files:** `D:\sentinel_lab\nuclei\reports\nuclei_passive_localhost.jsonl`, `D:\sentinel_lab\logs\nuclei_run.log`.

### Real-World Issues & Sentinel Insights Discovered
1. **First-Run Hang Without `-duc -ni -ud`:** The initial attempt (without `-duc -ni -ud` and with redirected empty `USERPROFILE`) timed out at **60 seconds**. Adding `-duc -ni -ud` reduced execution to **0.21s**. *Lesson for Sentinel:* Always invoke Nuclei workers with explicit non-interactive offline flags and pre-managed template directories.
2. **Partial Secret Redaction Quirk:** Nuclei's JSONL exporter redacted `Set-Cookie: ***` in the raw `response` field, **yet still wrote the unredacted cookie value into `extracted-results`**. *Lesson for Sentinel:* Apply Sentinel's own secret-redaction filter to `extracted-results` and `curl-command` before storing or sending findings to AI models!
3. **Default Config Path on Windows:** Redirecting `USERPROFILE`/`APPDATA`/`LOCALAPPDATA` cleanly forced Nuclei config/cache onto `D:\sentinel_lab\nuclei\config`.
4. **Unsigned Template Warning:** Expected `[WRN] Loading 2 unsigned templates for scan. Use with caution.` — confirms Sentinel should sandbox/validate custom or community templates.

---

## 4. Test 2 — OWASP ZAP `v2.17.1` (Passive-Only Automation Framework)

### Command Executed
```powershell
java -Xmx1g -jar D:\sentinel_lab\zap\ZAP_2.17.1\zap-2.17.1.jar `
  -cmd -dir D:\sentinel_lab\zap\home `
  -autorun D:\sentinel_lab\zap\reports\zap_passive_plan.yaml
```
*(Jobs: `passiveScan-config`, `spider` [maxDepth=2, maxDuration=1], `passiveScan-wait`, `report` [JSON + HTML]. **No `activeScan` job.**)*

### Performance & Results
- **Total Run Duration:** `< 21s` (capped cleanly at `-Xmx1g` JVM heap).
- **Coverage:** Discovered and passively analyzed all **5** routes (`/`, `/about`, `/api/info`, `/robots.txt`, `/login`).
- **Output Artifacts:**
  - `D:\sentinel_lab\zap\reports\zap_passive_localhost.json` (`32,835` bytes)
  - `D:\sentinel_lab\zap\reports\zap_passive_localhost_html.html` (`87,521` bytes)
  - **Visible-Browser Screenshot:** `screenshots/owasp-zap/04_zap_passive_localhost_report.png` (captured with Playwright **`headless=False, channel="chrome"`**, `full_page=True`).
- **Findings Summary (11 distinct passive alert types — Risk (Confidence) | Alert | Count):**
  - `Medium (Low)` | Absence of Anti-CSRF Tokens | `1` *(confirmed on `/login` form)*
  - `Medium (High)` | Content Security Policy (CSP) Header Not Set | `5` *(confirmed)*
  - `Medium (Medium)` | Cross-Domain Misconfiguration | `1` *(confirmed on `/api/info` `Access-Control-Allow-Origin: *`)*
  - `Medium (Medium)` | Missing Anti-clickjacking Header | `4` *(confirmed)*
  - `Low (Medium)` | Cookie No HttpOnly Flag | `5` *(confirmed)*
  - `Low (Medium)` | Cookie without SameSite Attribute | `5` *(confirmed)*
  - `Low (Medium)` | Server Leaks Information via `"X-Powered-By"` Header | `5` *(confirmed)*
  - `Low (High)` | Server Leaks Version Information via `"Server"` Header | `5` *(confirmed)*
  - `Low (Medium)` | `X-Content-Type-Options` Header Missing | `5` *(confirmed)*
  - `Informational (Medium)` | Information Disclosure - Suspicious Comments | `2` *(confirmed `<!-- debug: ... -->`)*
  - `Informational (Medium)` | Session Management Response Identified | `2` *(informational detection — not a vulnerability)*

### Real-World Issues & Sentinel Insights Discovered
1. **Windows Encoding Crash (`0x97`):** ZAP stdout emitted a CP1252 em-dash (`0x97`) that caused Python's `subprocess.run(..., text=True)` to throw `UnicodeDecodeError` under default UTF-8 decoding. *Lesson for Sentinel:* Always decode worker stdout/stderr with `encoding="utf-8", errors="replace"` on Windows.
2. **Strength vs. Nuclei:** Out of the box (without writing custom rules), ZAP's spider + passive rules caught **all 11** header, cookie, CORS, CSRF, and HTML comment issues automatically, with built-in **Risk + Confidence** pairs. **Nuclei** was **~100× faster** (`0.21s` vs `~20s`) and ultra-lightweight (`< 100 MB` RAM vs `1 GB` JVM cap), making them **complementary** in Sentinel.

---

## 5. Temporary-Use Cleanup / Uninstall Plan (DO NOT EXECUTE YET)

Nothing has been uninstalled. When the owner later approves cleanup:
1. **Preserve Research Evidence First:** Copy `D:\sentinel_lab\nuclei\reports\*`, `D:\sentinel_lab\zap\reports\*`, `D:\sentinel_lab\nuclei\templates\*`, and `D:\sentinel_lab\logs\*` if needed into the final Phase 7 archive (the key screenshot is already in `SENTINEL_COMPETITOR_RESEARCH\screenshots\owasp-zap\04_zap_passive_localhost_report.png`).
2. **Safe Removal Scope (Zero Impact on Sentinel, Personal Files, or Java):**
   - Remove `D:\sentinel_lab\downloads\`, `D:\sentinel_lab\nuclei\`, and `D:\sentinel_lab\zap\` (`~1.06 GB` reclaimed on `D:`).
   - Optionally remove `C:\Users\Vinay\AppData\Roaming\nuclei` and `Local\nuclei` if created during initial `-version` check.
   - **Do NOT touch:** Java `21.0.11`, Python `3.12.10`, Node.js, Git, WSL2 `Ubuntu-24.04`, or `E:\Projects\New folder\SENTINEL_COMPETITOR_RESEARCH\`.

---

**Phase 4, Batch 1 Status:** Complete. **No Batch 2 tools installed. No cleanup executed.**  
**Next Step:** **STOPPED awaiting ChatGPT review and owner approval before Batch 2 (Trivy + Semgrep) or any cleanup.**
