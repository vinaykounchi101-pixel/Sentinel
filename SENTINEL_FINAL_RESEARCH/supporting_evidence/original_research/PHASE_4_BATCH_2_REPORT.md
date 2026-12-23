# PHASE 4 — BATCH 2 REPORT: TRIVY & SEMGREP

**Date:** 2026-12-21  
**Batch:** Phase 4, Batch 2 — Code & Container Security (Local Hands-On Testing)  
**Evidence Level Achieved:** **Level 4 (Local Installation & Execution)** & **Level 5 (Security Functionality Tested on Local Benign Repo)** for both **Trivy** and **Semgrep**.  
**Preservation Compliance:** **Nuclei `v3.11.1`**, **OWASP ZAP `v2.17.1`**, all Batch 1 reports, screenshots, and logs were **not touched, deleted, or modified**. **No Batch 3 tools, Docker, or cleanup were executed.**

---

## 1. Disk Space & Environment Comparison (Before vs. After Batch 2)

| Drive / Metric | Before Batch 2 | After Batch 2 | Delta |
|---|---|---|---|
| **`C:` Free Space** | `12.07 GB` | `12.06 GB` | **`-0.01 GB` (virtually zero impact)** |
| **`D:` Free Space** | `91.22 GB` | `88.65 GB` | **`-2.57 GB`** |
| **`E:` Free Space** | `23.78 GB` | `23.78 GB` | `0.00 GB` |
| **RAM (at start)** | `5.06 GB` free / `15.32 GB` total | Normal (CLI runs exited cleanly) | — |

### Folder Sizes on `D:\sentinel_lab\` (Post-Batch 2)
- `D:\sentinel_lab\downloads`: `385.97 MB` *(includes Batch 1 + Trivy ZIP)*
- `D:\sentinel_lab\nuclei`: `138.71 MB` *(preserved untouched)*
- `D:\sentinel_lab\zap`: `614.19 MB` *(preserved untouched)*
- `D:\sentinel_lab\trivy`: **`2,098.49 MB`** (`trivy.exe`: `172.55 MB`; **`cache`: `1,925.76 MB`**; `reports`: `0.15 MB`)
- `D:\sentinel_lab\semgrep`: **`445.07 MB`** *(isolated `venv` + `pip_cache` + `reports`)*
- `D:\sentinel_lab\batch2_test_repo`: `< 0.01 MB`

---

## 2. Why Semgrep Was Installed in a `venv` on `D:` Instead of WSL2

During pre-install inspection, we checked the registry path of the existing `Ubuntu-24.04` WSL2 distro:
```text
Ubuntu-24.04 -> C:\Users\Vinay\AppData\Local\wsl\{d9be7bdf-75dd-4a86-b03e-5447e13ada9b}
```
Because **`C:` only had `12.07 GB` free** and WSL2's `ext4.vhdx` lives on `C:`, installing `semgrep` (`~445 MB` with dependencies + pip cache) inside an isolated **native Windows Python virtual environment (`D:\sentinel_lab\semgrep\venv`)** with `PIP_CACHE_DIR` and `TEMP`/`TMP` redirected to `D:` kept **`C:` completely protected** (`-0.01 GB` delta). This is documented as an intentional, safety-driven deviation from the Phase 3 WSL2 preference.

---

## 3. Tool 1 — Trivy `v0.77.0`

1. **Official Source & Version:** `aquasecurity/trivy` **`v0.77.0`** (released `2026-12-01`), `https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip` (`54,285,569` bytes).
2. **Install Method & Location:** Extracted official ZIP to `D:\sentinel_lab\trivy\trivy.exe`. No admin/UAC required. Cache: `D:\sentinel_lab\trivy\cache` (`TRIVY_CACHE_DIR`).
3. **Checksum Verification:** SHA256 `a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb` — **MATCHED official `trivy_0.77.0_checksums.txt`**.
4. **Disk Usage:** **`2,098.49 MB`** total (`172.55 MB` binary + **`1,925.76 MB` OCI DB/checks cache**). *(Major empirical correction: Phase 3 estimated 0.5–1.5 GB; actual measured cache is ~1.93 GB!)*
5. **Commands Used:**
   ```powershell
   trivy.exe fs --scanners vuln,misconfig,secret --format json --output D:\sentinel_lab\trivy\reports\trivy_fs.json D:\sentinel_lab\batch2_test_repo
   trivy.exe fs --scanners vuln,misconfig,secret --format sarif --output D:\sentinel_lab\trivy\reports\trivy_fs.sarif --skip-db-update --skip-check-update D:\sentinel_lab\batch2_test_repo
   trivy.exe fs --scanners vuln,misconfig,secret --format table --output D:\sentinel_lab\trivy\reports\trivy_fs_table.txt --skip-db-update --skip-check-update D:\sentinel_lab\batch2_test_repo
   ```
6. **Test Project (`D:\sentinel_lab\batch2_test_repo`):** Benign local project containing `requirements.txt` (`requests==2.19.1`, `urllib3==1.24.1`, `PyYAML==3.13`), `Dockerfile` (EOL `python:3.8-slim`, runs as root, `ENV DEMO_API_KEY=...`, no `HEALTHCHECK`), and `app.py` (with synthetic placeholder `FAKE_API_KEY = "sk-TESTFAKE000..."`).
7. **Actual Results:**
   - **`requirements.txt` (`pip`):** **20 CVEs** (`CRITICAL: 2`, `HIGH: 8`, `MEDIUM: 10`, `LOW: 0`), including `CRITICAL CVE-2017-18342` (`PyYAML`), `CRITICAL CVE-2020-14343` (`PyYAML`), `HIGH CVE-2018-18074` (`requests`).
   - **`Dockerfile` (`dockerfile`):** **3 misconfigurations** — `CRITICAL DS-0031` (secret in ENV), `HIGH DS-0002` (runs as root), `LOW DS-0026` (no `HEALTHCHECK`).
   - **Secrets scanner:** **0 matches** on the synthetic placeholder `sk-TESTFAKE000...` (demonstrates built-in secret rules target exact vendor key patterns rather than arbitrary fake strings).
   - **Generated Outputs:** `trivy_fs.json` (`107,866` B), `trivy_fs.sarif` (`93,184` B), `trivy_fs_table.txt` (`21,321` B).
8. **Execution Time:** **`37.41s`** on first run (includes downloading ~1.93 GB DB cache onto `D:`); subsequent cached runs (`--skip-db-update --skip-check-update`) completed in seconds with exit code `0`.
9. **Errors / Flag Deviations:** First cached attempt used deprecated/wrong flag `--skip-check-bundle-update` (exited showing usage help without writing SARIF/table). Corrected to **`--skip-check-update`** in `v0.77.0`; both succeeded with exit code `0`.
10. **Licensing:** **Apache License 2.0** (`D:\sentinel_lab\trivy\LICENSE`). Permissive for commercial embedding and redistribution.

---

## 4. Tool 2 — Semgrep `1.190.0` (Community Edition)

1. **Official Source & Version:** PyPI official wheel `semgrep-1.190.0-...-win_amd64.whl` installed via `pip` into `D:\sentinel_lab\semgrep\venv`. No login, no paid trial, no telemetry (`--metrics=off`).
2. **Install Method & Location:** Isolated Python `venv` at `D:\sentinel_lab\semgrep\venv\Scripts\semgrep.exe`. No admin/UAC required.
3. **Disk Usage:** **`445.07 MB`** (venv + pip cache + reports).
4. **Commands Used:**
   ```powershell
   semgrep.exe scan --metrics=off --config D:\sentinel_lab\batch2_test_repo\custom_sentinel_rules.yaml --json --output D:\sentinel_lab\semgrep\reports\semgrep_custom.json D:\sentinel_lab\batch2_test_repo\app.py
   semgrep.exe scan --metrics=off --config D:\sentinel_lab\batch2_test_repo\custom_sentinel_rules.yaml --sarif --output D:\sentinel_lab\semgrep\reports\semgrep_custom.sarif D:\sentinel_lab\batch2_test_repo\app.py
   semgrep.exe scan --metrics=off --config p/python --json --output D:\sentinel_lab\semgrep\reports\semgrep_registry_python.json D:\sentinel_lab\batch2_test_repo\app.py
   ```
5. **Actual Results:**
   - **Custom Rules (`custom_sentinel_rules.yaml`: 3 `search` rules + 1 `mode: taint` rule):** **5 findings, 0 errors** in **`5.74s`**:
     - `ERROR` `sentinel-custom-python-eval` — lines `11` & `24`
     - `WARNING` `sentinel-custom-yaml-load` — line `14`
     - `ERROR` `sentinel-custom-sql-concat` — line `18`
     - **`ERROR` `sentinel-custom-taint-request-to-eval` (`mode: taint`)** — line `24`
     - **0 false positives** on benign `safe_hello()`.
   - **Registry Rules (`p/python`):** **1 finding, 0 errors** in **`3.60s`**:
     - `WARNING` `python.django.security.injection.code.user-eval.user-eval` — line `23`.
     - **Observation:** Generic `p/python` missed bare `eval(user_input)`, `yaml.load(raw_text)`, and SQL concat lacking framework imports — proving registry rules prioritize low false positives over exhaustive custom-code recall.
   - **Generated Outputs:** `semgrep_custom.json` (`3,691` B), `semgrep_custom.sarif` (`5,150` B), `semgrep_registry_python.json` (`2,821` B).
6. **Free vs. Paid Taint Analysis (Verified!):**
   - **Single-file (intra-procedural) `mode: taint`:** **WORKS in free open-source Semgrep CE `1.190.0`** (verified live above!).
   - **Cross-file / inter-procedural taint, Semgrep Supply Chain reachability, and Pro Rules:** Require commercial **Semgrep Pro** (not tested / no paid plan activated).
7. **Licensing:**
   - **Core Engine:** **LGPL-2.1**.
   - **Official Registry Rules (`p/...`):** **Semgrep Rules License v1.0** — permits internal use, **restricts third-party commercial/SaaS resale or wrapping**. *Legal review recommended if Sentinel ever bundles registry rules commercially.*

---

## 5. Sentinel-Specific Research Assessment (Research Only — Not Implementation)

- **Integration Pattern:** Subprocess/CLI integration (`trivy fs --format sarif/json`, `semgrep scan --metrics=off --sarif/json`) is vastly cleaner and better isolated than direct code embedding. Keep **Trivy** as an **optional/on-demand or default container/SCA module** (note its **~1.93 GB** DB cache!) and **Semgrep** as an **optional SAST module** using Sentinel's own/permissive rules (avoiding commercial bundling of Rules License v1.0 packs).
- **Normalization & Severity Mapping:** Both tools natively output **SARIF** (`trivy_fs.sarif`, `semgrep_custom.sarif`). Map Trivy `CRITICAL/HIGH/MEDIUM/LOW` and Semgrep `ERROR/WARNING/INFO` into Sentinel's unified severity scale (`Critical`, `High`, `Medium`, `Low`, `Info`), and retain `CWE`/`CVE`/`file:line` for deduplication (notice `eval(user_expr)` on line 24 fired **both** `pattern` and `taint` rules in Semgrep — deduplicating by `file:line + sink/CWE` will be valuable!).
- **Resource Profile:** Semgrep is lightweight (`~445 MB` install, `~3–6s` per file); Trivy has a **~1.93 GB** persistent OCI cache that should be shared across scans via `TRIVY_CACHE_DIR`.

---

## 6. Installed Files Summary & Stop Condition

- **New Installations (Preserved Untouched):** `D:\sentinel_lab\trivy\` (`v0.77.0`), `D:\sentinel_lab\semgrep\` (`1.190.0` venv), `D:\sentinel_lab\batch2_test_repo\`, `D:\sentinel_lab\downloads\trivy_0.77.0_*`.
- **Batch 1 Files (Preserved Untouched):** `D:\sentinel_lab\nuclei\`, `D:\sentinel_lab\zap\`, all Batch 1 reports/logs/screenshots.
- **Note on Screenshots:** Both Trivy and Semgrep are pure CLI tools (no native GUI installed); structured raw outputs (`trivy_fs_table.txt`, `*.json`, `*.sarif`, `*.log`) were preserved directly on `D:\sentinel_lab\{trivy,semgrep}\reports\`. Online Semgrep Playground screenshots remain in `screenshots/semgrep/03_semgrep_playground.png` and `04_semgrep_playground_run.png`.

---

**Phase 4, Batch 2 Status:** Complete. **No cleanup performed. No Batch 3 tools installed.**  
**Next Step:** **STOPPED awaiting ChatGPT independent review and explicit owner approval before Batch 3 (Nmap + OpenVAS/GVM).**
