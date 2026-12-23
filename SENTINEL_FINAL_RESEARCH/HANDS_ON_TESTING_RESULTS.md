# HANDS-ON TESTING RESULTS (CONSOLIDATED — LEVEL 4 & 5)

**Date:** 2026-12-21  
**All Local Tests Conducted On:** `D:\sentinel_lab\` against benign localhost HTTP server (`127.0.0.1:18080`) or benign local repo (`D:\sentinel_lab\batch2_test_repo`). **Zero external scanning, zero exploitation, zero admin/UAC, zero Docker, `0.00 GB` bloat on `C:`.**

| # | Tool | Version | Install Size (`D:`) | Checksum Verified? | Test Target | Time | Exit | Key Verified Findings | Raw Evidence (`supporting_evidence/lab_reports/`) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **Nuclei** | `v3.11.1` | `138.71 MB` | **Yes** (SHA256) | `127.0.0.1:18080` (2 custom passive YAML) | **`0.21s`** (`7.47ms` scan) | `0` | **4 matches** (clustered into 1 request): missing CSP, missing X-Frame-Options, verbose Server/X-Powered-By, insecure `Set-Cookie`. | `nuclei_passive_localhost.jsonl` |
| 2 | **OWASP ZAP** | `v2.17.1` | `614.19 MB` | SHA256 recorded | `127.0.0.1:18080` (spider + passive YAML AF) | `<21s` (`-Xmx1g`) | `0` | **11 passive alert types** across 5 routes (4 Medium, 5 Low, 2 Info), incl. CSRF, CORS `*`, CSP, cookies, debug comment. | `zap_passive_localhost.json`, `zap_passive_localhost_html.html`, `04_zap_passive_localhost_report.png` |
| 3 | **Trivy** | `v0.77.0` | `2,098.57 MB` (`1.93 GB` cache) | **Yes** (SHA256) | `batch2_test_repo` (`vuln,misconfig,secret`) | `37.41s` (1st run) | `0` | **20 CVEs** in `requirements.txt` (2 Critical, 8 High, 10 Med); **3 Dockerfile misconfigs** (DS-0031, DS-0002, DS-0026); 0 fake secrets. | `trivy_fs.json`, `trivy_fs.sarif`, `trivy_fs_table.txt` |
| 4 | **Semgrep** | `1.190.0` (CE) | `445.07 MB` (`venv`) | Official PyPI wheel | `batch2_test_repo/app.py` (custom + taint + `p/python`) | `5.74s` / `3.60s` | `0` | Custom: **5 findings** (incl. **single-file `mode: taint`**, 0 FP). `p/python`: **1 finding**. | `semgrep_custom.json`, `semgrep_custom.sarif`, `semgrep_registry_python.json` |
| 5 | **Nmap** | `7.92` (portable) | `41.21 MB` | **Yes** (SHA256 & SHA1) | `127.0.0.1:18080` (`-sT -sV -Pn --script=http-title,http-headers`) | **`7.00s`** | `0` | `18080/tcp open http BaseHTTPServer 0.6`, title `Sentinel Local Test Target`, full headers parsed cleanly from `-oX` XML. | `nmap_localhost_18080.xml`, `nmap_localhost_18080.txt`, `nmap_run.log` |

## Operational Quirks Verified Hands-On
1. **Nuclei `-duc -ni -ud`:** Required for fast offline/automated runs (avoided 60s hang).
2. **Nuclei secret redaction gap:** `Set-Cookie: ***` in `response`, **but unredacted inside `extracted-results`**.
3. **ZAP Windows stdout encoding:** Emitted CP1252 `0x97` em-dash; workers must use `encoding="utf-8", errors="replace"`.
4. **Trivy cache & flag:** OCI DB cache consumes **`1.93 GB`**; `v0.77.0` flag is `--skip-check-update` (not `--skip-check-bundle-update`).
5. **Semgrep CE taint & dedup:** Single-file `mode: taint` works in free CE; `eval(user_expr)` fired both `pattern` and `taint` rules on line 24 (requires dedup).
6. **Nmap portable:** No Npcap/admin needed for `-sT -sV`; `-oX` XML parses cleanly with Python `xml.etree.ElementTree`.

## Public Online Tests (Level 2–3)
- **Semgrep Playground:** Clicked `Run`, `v1.190.0` executed in `0.6s`, 2 matches.
- **Shodan Public Search:** `query=apache` returned `13,424,407` live banner results (no clicks/API used).
- **Wazuh CTI Explorer:** `cti.wazuh.com` rendered `449,470` CVEs (dropdowns not clicked).
