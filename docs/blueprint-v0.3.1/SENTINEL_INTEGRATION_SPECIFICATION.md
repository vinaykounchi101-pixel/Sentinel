# Sentinel — Integration and Plugin Specification

**Version:** 0.3.1-proposal  
**Status:** Proposed integration contract for review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md` (`SRS-INT-*`, `SRS-EVID-006`), `SENTINEL_LICENSING_STRATEGY.md`, `HANDS_ON_TESTING_RESULTS.md`

---

## 1. Purpose

Sentinel integrates proven specialist tools behind versioned adapters while retaining ownership of orchestration, scope/security policy, assets, **Normalized Findings**, **Redacted Original-Format Scanner Output**, reporting, and UX. External tools are replaceable capabilities.

## 2. Standard Adapter Lifecycle

`discover → preflight → validate_scope → validate_options → build_argument_array (shell=False) → execute_isolated (Job Object containment + proven ISO-01..ISO-08 restriction) → collect_bounded_output (in-memory UTF-8 replace preferred; controlled user-DACL per-job temp dir for file-writing tools) → parse → validate_schema → central_redact (pre-persistence) → persist_redacted_original → delete_temp_files → normalize → persist_normalized_findings → report`

*(Adapters for file-writing scanners must never write output to web root, repo dir, or shared `%TEMP%`; orphaned temp workspaces are purged on startup per `SRS-EVID-006`.)*

## 3. Research-Grounded External Tool Matrix (Qualified Licensing)

*(All license entries are `[Documented]` research observations, **not legal advice**. Obligations vary by internal use, modification, bundling/redistribution, subprocess invocation, and hosted-service/SaaS arrangements — verify current official license texts with legal counsel prior to release.)*

| Tool | Tested Version & Level | Executable / Deps | Windows Feasibility (No Docker/Npcap/Admin) | Measured Disk & Runtime | Output Formats | Verified Operational Issues / Flags | Qualified License Note | `0.1.0` Role | Replaceable? |
|---|---|---|---|---|---|---|---|---|---|
| **Nuclei** | `v3.11.1` `[Tested]` L4/5 (localhost `127.0.0.1:18080`, 2 passive YAML) | `nuclei.exe` (SHA-256 verified) | **Yes** *(isolation level gated by Stage 1 test)* | `138.71 MB` (`D:`); `0.21s` (`7.47ms` scan) | JSONL | `[Tested]` Hung 60s without **`-duc -ni -ud`**. **Redacted `Set-Cookie` in `response` but leaked raw cookie in `extracted-results`.** | **MIT** engine — preserve copyright/license notices if bundled/redistributed; review third-party templates separately. | **Inc. A** (Web/API) | Yes |
| **OWASP ZAP** | `v2.17.1` `[Tested]` L4/5 (localhost passive AF YAML) | JAR + Java runtime (SHA-256 recorded) | **Yes** (`-Xmx1g`; *isolation gated by Stage 1*) | `614.19 MB` (`D:`); `<21s` | JSON, HTML, XML/SARIF | `[Tested]` Emitted **CP1252 byte `0x97`** on Windows stdout; require `encoding="utf-8", errors="replace"`. | **Apache 2.0** — preserve license, `NOTICE`, and modification notices if bundled/modified/redistributed; review add-on licenses separately. | **Inc. A** (Web/API) | Yes |
| **Semgrep CE** | `1.190.0` `[Tested]` L4/5 (`batch2_test_repo/app.py`) + Playground L3 | Python `venv` (PyPI wheel) | **Yes** *(isolation gated by Stage 1)* | `445.07 MB` (`D:`); `5.74s` custom / `3.60s` registry | JSON, SARIF | `[Tested]` Single-file **`mode: taint` works in free CE**. Line 24 (`eval(user_expr)`) double-fired `pattern` + `taint` (requires dedup). `p/python` missed non-framework cases. | **LGPL-2.1** engine (evaluate dynamic/subprocess coupling & redistribution obligations with legal counsel); **`Semgrep Rules License v1.0`** restricts registry rules (`p/...`) from commercial/SaaS resale — use Sentinel-owned/permissive rules only. | **Inc. B** (Code/Dep) | Yes |
| **Trivy** | `v0.77.0` `[Tested]` L4/5 (`batch2_test_repo`) | `trivy.exe` (SHA-256 verified) | **Yes** (cache off `C:`; *isolation gated by Stage 1*) | `2,098.57 MB` (`172.55 MB` bin + **`1,925.76 MB`** OCI DB cache / `~1.88 GiB` / `~1.93 GB`); `37.41s` 1st run | JSON, SARIF, Table | `[Tested]` `v0.77.0` flag is **`--skip-check-update`** (not `--skip-check-bundle-update`). Huge cache footprint. | **Apache 2.0** — preserve license/NOTICE if bundled/modified/redistributed; review downloaded vulnerability DB/feed terms separately. | **Inc. B** (Optional / On-Demand) | Yes |
| **Nmap** | `7.92` portable `[Tested]` L4/5 (`-sT -sV -Pn`, localhost) | Portable ZIP + NSE (SHA-256 & SHA-1 verified) | **Yes** for `-sT -sV` (no Npcap/admin); `-sS`/`-O` **not tested** | `41.21 MB` (`D:`); `7.00s` | `-oX` XML, TXT | `[Tested]` Clean XML (disable XXE). v0.1 note of `7.993` is **unverified** in local research archive. | **NPSL** — internal use differs from redistribution/embedding; proprietary embedding/bundling typically requires **Nmap OEM License**. Npcap is proprietary freeware/OEM; do NOT bundle. | **Later** (Stage 6 BYO) | Yes |
| **OpenVAS / GVM** | Deferred (`[Documented]` L1) | Multi-daemon Linux | **No** (workstation constrained) | Est. `4–8 GB` RAM, `20–60 GB` SSD | GMP XML | Dedicated Linux host required. | **GPLv2+ / AGPLv3** components — review modification/redistribution/hosted-service (network-use) obligations per component. | Deferred | Yes |
| **Wazuh** | Deferred (`[Documented]`; CTI L2) | Mgr/Indexer/Dashboard | **No** | Est. `8 GB` RAM, `50–120 GB` SSD | REST JSON | External alert ingestion only. | **GPLv2** (mgr/agent) + **Apache 2.0** (indexer/UI) — review component-by-component obligations for modification/bundling/hosting. | Deferred | Yes |
| **MISP** | Deferred (`[Documented]` L1) | Web/DB stack | **No** | Est. `4–16 GB` RAM, `80+ GB` SSD | REST / PyMISP / STIX | External connector only. | **AGPLv3** — strong network copyleft if modified or offered as hosted service. | Deferred | Yes |
| **OpenCTI CE** | Deferred (`[Documented]`; demo auth-gated) | Multi-service stack | **No** | Est. `8–16+ GB` RAM, `50–100 GB` SSD | GraphQL / STIX 2.1 | Exclude Filigran EE enterprise files. | **Apache 2.0** (CE core only; exclude proprietary EE). | Deferred | Yes |
| **Security Onion 2.4** | Deferred (`[Documented]` L1) | Bare-metal/VM | **No** | Est. `24 GB+` RAM, `200 GB+` SSD | Alert export | **Do NOT embed or host as SaaS.** | **ELv2** components — restricts managed-service/SaaS resale. | Excluded / external ingest only | Yes |
| **Shodan / Censys** | Shodan L2 `[Tested]`; Censys `403` `[Documented]` | External SaaS REST API | N/A | Minimal | JSON | BYOK keys; obey API terms & rate limits. | Proprietary API terms. | Optional BYOK (Stage 6+) | Yes |
| **Burp / Nessus / Rapid7 / Invicti / Qualys** | L1 docs only `[Documented]` | Commercial products | N/A | N/A | `.nessus`, Burp XML, CSV | Authorized report import only. | Commercial proprietary. | Excluded (import only) | N/A |

## 4. Plugin Model & Acceptance Criteria

- Initial `0.1.0` release: **first-party adapters only** inside `workers/scanner_worker/`. Future third-party plugins require explicit capability manifests, out-of-process sandboxing, package signing, and central revocation.
- Release acceptance requires passing: scope enforcement, `shell=False` injection tests, timeout & process-tree cancellation, Stage 1 isolation gate status disclosure, resource caps, malformed/CP1252 resilience, recursive redaction across **all** fields (incl. `extracted-results`), provenance recording, missing-binary handling, and regression tests.
